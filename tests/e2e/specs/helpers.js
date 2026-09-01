// @ts-check
const path = require( 'path' );
const { execSync } = require( 'child_process' );
const { expect } = require( '@playwright/test' );

const KC = 'http://localhost:8091';
const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );

/**
 * A real SP-initiated login through Keycloak. Handles both optional SSO
 * (click the login link) and force mode (wp-login.php redirects itself), and
 * an already-active Keycloak session (no form shown). Ends on wp-admin.
 */
async function loginViaKeycloak( page, base, username, password = 'editor-pass' ) {
	await page.goto( `${ base }/wp-login.php` );
	const link = page.locator( '#login-via-sso' );
	if ( await link.count() ) {
		await link.click();
	}
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( password );
		await page.locator( '#kc-login' ).click();
	}
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
}

/** Password login as the instance's local administrator (VIP refuses the username "admin"). */
async function loginLocally( page, base, user = 'e2e-admin', pass = 'e2e-admin-pass' ) {
	await page.goto( `${ base }/wp-login.php` );
	await page.locator( '#user_login' ).fill( user );
	await page.locator( '#user_pass' ).fill( pass );
	await page.locator( '#wp-submit' ).click();
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
}

async function kcAdminToken( request ) {
	const response = await request.post( `${ KC }/realms/master/protocol/openid-connect/token`, {
		form: { grant_type: 'password', client_id: 'admin-cli', username: 'admin', password: 'admin' },
	} );
	return ( await response.json() ).access_token;
}

/**
 * Force a Keycloak user's group membership to exactly the named groups.
 * Idempotent: Keycloak's PUT/DELETE membership endpoints no-op when already
 * in / already out, so specs can pin a known starting state regardless of
 * what a previous run against the same stack left behind.
 */
async function setUserGroups( request, username, groupNames ) {
	const token = await kcAdminToken( request );
	const headers = { Authorization: `Bearer ${ token }` };
	const [ user ] = await ( await request.get( `${ KC }/admin/realms/vip-e2e/users?username=${ username }&exact=true`, { headers } ) ).json();
	expect( user, `Keycloak user ${ username } exists` ).toBeTruthy();
	const groups = await ( await request.get( `${ KC }/admin/realms/vip-e2e/groups`, { headers } ) ).json();
	for ( const g of groups ) {
		const url = `${ KC }/admin/realms/vip-e2e/users/${ user.id }/groups/${ g.id }`;
		if ( groupNames.includes( g.name ) ) {
			await request.put( url, { headers } );
		} else {
			await request.delete( url, { headers } );
		}
	}
}

/**
 * Run wp-cli inside one of the e2e cli sidecars; returns stdout AND stderr
 * merged - WP_CLI::warning()/success() go to stderr, and specs assert on
 * them.
 */
function wp( service, args ) {
	return execSync(
		`docker compose -f "${ COMPOSE }" exec -T ${ service } wp --path=/var/www/html --allow-root ${ args } 2>&1`,
		{ encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] }
	);
}

/** Put the UI-configured instance back to its pristine, unconfigured state. */
function resetUiConfiguredInstance() {
	for ( const opt of [ 'sso_idp_metadata', 'sso_enabled' ] ) {
		try { wp( 'cli-uiconfig', `option delete ${ opt }` ); } catch ( e ) { /* already absent */ }
	}
}

/** Run a shell command inside a sidecar as root. */
function sh( service, command ) {
	return execSync(
		`docker compose -f "${ COMPOSE }" exec -T -u root ${ service } sh -c ${ JSON.stringify( command ) }`,
		{ encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] }
	);
}

/** Overwrite attributes on a Keycloak SAML client; returns the previous values for restoring. */
async function setClientAttributes( request, clientId, attrs ) {
	const headers = { Authorization: `Bearer ${ await kcAdminToken( request ) }`, 'Content-Type': 'application/json' };
	const [ client ] = await ( await request.get( `${ KC }/admin/realms/vip-e2e/clients?clientId=${ encodeURIComponent( clientId ) }`, { headers } ) ).json();
	expect( client, `Keycloak client ${ clientId } exists` ).toBeTruthy();
	const previous = {};
	for ( const k of Object.keys( attrs ) ) {
		previous[ k ] = client.attributes[ k ];
		client.attributes[ k ] = attrs[ k ];
	}
	const r = await request.put( `${ KC }/admin/realms/vip-e2e/clients/${ client.id }`, { headers, data: client } );
	expect( r.ok(), `update ${ clientId }` ).toBe( true );
	return previous;
}

module.exports = { KC, loginViaKeycloak, loginLocally, kcAdminToken, setUserGroups, setClientAttributes, wp, sh, resetUiConfiguredInstance };
