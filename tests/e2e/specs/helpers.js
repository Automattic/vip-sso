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
/**
 * Fill wp-login.php's form without racing WordPress. The page runs
 * wp_attempt_focus() on a 200 ms timer, which focuses and selects
 * #user_login; landing mid-fill it sent the password into the username
 * box, the required password field stayed empty and the browser silently
 * refused to submit (support-access flakes, 2026-09-28). Wait for that
 * focus first, then confirm both values actually stuck.
 */
async function fillLoginForm( page, user, pass ) {
	await page.waitForFunction( () => document.activeElement && document.activeElement.id === 'user_login', null, { timeout: 2000 } ).catch( () => {} );
	await page.locator( '#user_login' ).fill( user );
	await page.locator( '#user_pass' ).fill( pass );
	await expect( page.locator( '#user_login' ) ).toHaveValue( user );
	await expect( page.locator( '#user_pass' ) ).toHaveValue( pass );
}

async function loginLocally( page, base, user = 'e2e-admin', pass = 'e2e-admin-pass' ) {
	await page.goto( `${ base }/wp-login.php` );
	await fillLoginForm( page, user, pass );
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

/**
 * Send the X-E2E-Dashboard-Env header (per-request WPVIP_SSO_* variables, the
 * client-mu-dashboard-env.php fixture) on every request the page's context
 * makes to `base`. `vars` is name => value; the header does nothing on an
 * instance without the fixture or without VIP_SSO_E2E. One route per base: a
 * test that also needs to change other headers on the same URLs sets them in
 * its own route, because a later route does not chain to this one.
 */
async function withDashboardEnv( page, base, vars ) {
	const header = Object.entries( vars ).map( ( [ k, v ] ) => `${ k }=${ v }` ).join( ';' );
	await page.context().route( `${ base }/**`, ( route ) => route.continue( {
		headers: { ...route.request().headers(), 'x-e2e-dashboard-env': header },
	} ) );
}

/** The 0.15.0 strict signature mode: the Assertion itself must be signed (WPVIP_SSO_WANT_ASSERTIONS_SIGNED=true). */
const STRICT_SIGNATURE = { WPVIP_SSO_WANT_ASSERTIONS_SIGNED: 'true' };

/**
 * Like wp(), but for commands expected to fail: WP_CLI::error() exits
 * non-zero, which execSync turns into a throw. Returns the exit code and the
 * merged output either way.
 */
function wpResult( service, args ) {
	try {
		return { code: 0, out: wp( service, args ) };
	} catch ( e ) {
		return { code: e.status, out: `${ e.stdout || '' }${ e.stderr || '' }` };
	}
}

/**
 * Configure the UI instance (8095) the way ui-configured-idp.spec.js does
 * through the screen, but via WP-CLI: Keycloak's live descriptor as the
 * pasted metadata, SSO Status "Display log-in link". For specs that need a
 * working IdP there without re-testing the paste box.
 */
async function configureUiInstance( request ) {
	const descriptor = await ( await request.get( `${ KC }/realms/vip-e2e/protocol/saml/descriptor` ) ).text();
	expect( descriptor ).toContain( 'EntityDescriptor' );
	execSync(
		`docker compose -f "${ COMPOSE }" exec -T cli-uiconfig wp --path=/var/www/html --allow-root option update sso_idp_metadata`,
		{ input: descriptor, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
	);
	wp( 'cli-uiconfig', 'option update sso_enabled link' );
}

/**
 * The plugin's structured audit lines (`vip-sso audit {...}`) a web container
 * has written to its error log (Apache's, i.e. the container's stderr), in
 * order, parsed. Specs take the length before an action and slice after it:
 * `docker logs --since` compares against the Docker VM's clock, which can
 * drift from the host's.
 */
function auditEvents( service ) {
	const raw = execSync(
		`docker compose -f "${ COMPOSE }" logs --no-color --no-log-prefix ${ service } 2>&1`,
		{ encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ], maxBuffer: 64 * 1024 * 1024 }
	);
	const events = [];
	for ( const match of raw.matchAll( /vip-sso audit (\{.*?\})(?:, referer: .*)?$/gm ) ) {
		events.push( JSON.parse( match[ 1 ] ) );
	}
	return events;
}

module.exports = { KC, withDashboardEnv, STRICT_SIGNATURE, loginViaKeycloak, loginLocally, fillLoginForm, kcAdminToken, setUserGroups, setClientAttributes, wp, wpResult, sh, resetUiConfiguredInstance, configureUiInstance, auditEvents };
