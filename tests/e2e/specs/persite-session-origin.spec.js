// @ts-check
const path = require( 'path' );
const { execSync } = require( 'child_process' );
const { test, expect } = require( '@playwright/test' );
const { KC, kcAdminToken, loginLocally, loginViaKeycloak, wp, wpResult, auditEvents } = require( './helpers' );

/**
 * PA-vip-sso-082 (e2e for PA-vip-sso-077, red-team 0.9.1 P-01). In per-site
 * mode (VIP_SAML_NETWORK_MODE=false) forced SSO used to be enforced only at
 * login, and sibling sites that share the sign-in cookie accepted a password
 * session started on a site that is not forced.
 *
 * `wordpress-sharedcookie` (8101) is a SUBDIRECTORY multisite in per-site
 * mode: the main site (localhost:8101/) is never forced, the site at
 * localhost:8101/forced/ is. A subdirectory network leaves COOKIE_DOMAIN
 * unset and both sites share the cookie path, so the cookies a password
 * sign-in on the main site sets are valid on the forced site too (the
 * subdomain per-site instance on 8100 defines COOKIE_DOMAIN empty and shares
 * nothing). The first test proves that: before the forced site is forced,
 * the main-site session opens its wp-admin. Then:
 *  - password sign-in on the non-forced main site, then the forced site's
 *    wp-admin is refused (302 to its sign-in) with the auth cookie alone,
 *    the logged-in cookie alone and both, requests made without redirects;
 *    the main site still accepts the same session (it is not destroyed);
 *  - a SAML sign-in on the forced site is accepted there.
 *
 * The forced site trusts realm vip-e2e (its metadata is stored from the
 * realm's live descriptor); its Keycloak SAML client is built from the
 * site's own SP metadata through the admin API and removed afterwards, so
 * keycloak/realm-export.json is untouched. The SAML user is the imported
 * `editor-user` (CMS-Editors).
 */
test.describe.configure( { mode: 'serial' } );

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const MAIN = 'http://localhost:8101';
const FORCED = 'http://localhost:8101/forced';
const FORCED_FLAG = `--url=${ FORCED }/`;
const CLI = 'cli-sharedcookie';
const WEB = 'wordpress-sharedcookie';
const REALM = 'vip-e2e';
const SAML_USER = 'editor-user';
const REASON = 'not_saml_on_forced_site';

const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );

function lastLine( out ) {
	return out.trim().split( '\n' ).pop().trim();
}

/** `wp option update <name>` on the forced site with the value on stdin, so XML and quotes survive. */
function setForcedOption( name, value ) {
	execSync(
		`docker compose -f "${ COMPOSE }" exec -T ${ CLI } wp --path=/var/www/html --allow-root ${ FORCED_FLAG } option update ${ name }`,
		{ input: value, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
	);
}

function resetForcedSite() {
	for ( const option of [ 'sso_enabled', 'sso_idp_metadata' ] ) {
		try { wp( CLI, `${ FORCED_FLAG } option delete ${ option }` ); } catch ( e ) { /* already absent */ }
	}
}

/** The Cookie header for the named cookies of a browser context, picked by name pattern. */
async function cookieHeader( context, kinds ) {
	const all = await context.cookies();
	const patterns = { auth: /^wordpress_[0-9a-f]{32}$/, loggedIn: /^wordpress_logged_in_[0-9a-f]{32}$/ };
	const picked = [];
	for ( const kind of kinds ) {
		const found = all.filter( ( c ) => patterns[ kind ].test( c.name ) );
		expect( found.length, `the password sign-in set a ${ kind } cookie` ).toBeGreaterThan( 0 );
		picked.push( ...found );
	}
	return picked.map( ( c ) => `${ c.name }=${ c.value }` ).join( '; ' );
}

async function kc( request, method, apiPath, data ) {
	const headers = { Authorization: `Bearer ${ await kcAdminToken( request ) }` };
	return request.fetch( `${ KC }/admin/realms/${ REALM }${ apiPath }`, { method, headers, data } );
}

async function deleteSiteClient( request, entityId ) {
	const found = await ( await kc( request, 'GET', `/clients?clientId=${ encodeURIComponent( entityId ) }` ) ).json();
	for ( const client of found ) {
		await kc( request, 'DELETE', `/clients/${ client.id }` );
	}
}

/** The shape keycloak/realm-export.json uses for the other instances' SAML clients. */
function siteClient( entityId, acsUrl ) {
	return {
		clientId: entityId,
		protocol: 'saml',
		enabled: true,
		publicClient: false,
		clientAuthenticatorType: 'client-secret',
		redirectUris: [ `${ FORCED }/sso/*` ],
		attributes: {
			'saml.assertion.signature': 'true',
			'saml.server.signature': 'true',
			'saml.client.signature': 'false',
			'saml.authnstatement': 'true',
			saml_name_id_format: 'email',
			saml_force_name_id_format: 'true',
			saml_assertion_consumer_url_post: acsUrl,
		},
		protocolMappers: [
			{
				name: 'groups',
				protocol: 'saml',
				protocolMapper: 'saml-group-membership-mapper',
				config: { 'attribute.name': 'groups', 'friendly.name': 'groups', single: 'true', 'full.path': 'false' },
			},
			{
				name: 'email',
				protocol: 'saml',
				protocolMapper: 'saml-user-property-mapper',
				config: { 'attribute.name': 'email', 'user.attribute': 'email', 'friendly.name': 'email' },
			},
		],
	};
}

test.describe( 'Per-site mode: a forced site refuses a session SAML did not start on it', () => {
	let forcedSiteId = 0;
	let adminId = 0;
	let entityId = '';
	let passwordCookies = '';
	let authOnly = '';
	let loggedInOnly = '';
	/** @type {import('@playwright/test').BrowserContext} */
	let passwordContext;

	test.beforeAll( async ( { browser, request } ) => {
		forcedSiteId = Number( lastLine( wp( CLI, `${ FORCED_FLAG } eval 'echo get_current_blog_id();'` ) ) );
		expect( forcedSiteId, 'the forced site was created' ).toBeGreaterThan( 1 );
		adminId = Number( lastLine( wp( CLI, 'user get e2e-admin --field=ID' ) ) );
		resetForcedSite();

		// The forced site trusts realm vip-e2e; its SP metadata then names its entity ID and ACS URL.
		const descriptor = await ( await request.get( `${ KC }/realms/${ REALM }/protocol/saml/descriptor` ) ).text();
		expect( descriptor ).toContain( 'EntityDescriptor' );
		setForcedOption( 'sso_idp_metadata', descriptor );
		await sleep( 500 );

		const sp = await request.get( `${ FORCED }/sso/metadata/` );
		expect( sp.ok(), 'the forced site serves SP metadata once its IdP is stored' ).toBe( true );
		const xml = await sp.text();
		const entity = xml.match( /entityID="([^"]+)"/ );
		const acs = xml.match( /<md:AssertionConsumerService[^>]*Location="([^"]+)"/ );
		expect( entity && acs, 'SP metadata carries an entityID and an ACS URL' ).toBeTruthy();
		entityId = /** @type {RegExpMatchArray} */ ( entity )[ 1 ];
		await deleteSiteClient( request, entityId );
		const created = await kc( request, 'POST', '/clients', siteClient( entityId, /** @type {RegExpMatchArray} */ ( acs )[ 1 ] ) );
		expect( created.ok(), 'create the forced site Keycloak client' ).toBe( true );

		// Remove a leftover SAML user from an earlier run so the first sign-in is a fresh JIT one.
		wpResult( CLI, `user delete ${ SAML_USER }@example.test --network --yes` );

		// One password sign-in on the non-forced main site; every test reuses its cookies.
		passwordContext = await browser.newContext();
		const page = await passwordContext.newPage();
		await loginLocally( page, MAIN );
		passwordCookies = await cookieHeader( passwordContext, [ 'auth', 'loggedIn' ] );
		authOnly = await cookieHeader( passwordContext, [ 'auth' ] );
		loggedInOnly = await cookieHeader( passwordContext, [ 'loggedIn' ] );
		await page.close();
	} );

	test.afterAll( async ( { request } ) => {
		if ( passwordContext ) {
			await passwordContext.close();
		}
		resetForcedSite();
		if ( entityId ) {
			await deleteSiteClient( request, entityId );
		}
		wpResult( CLI, `user delete ${ SAML_USER }@example.test --network --yes` );
	} );

	test( 'control: before the forced site is forced, the main-site password session opens its wp-admin', async ( { request } ) => {
		const response = await request.get( `${ FORCED }/wp-admin/`, { headers: { Cookie: passwordCookies }, maxRedirects: 0 } );
		expect( response.status(), 'the cookies are shared across the two sites and valid on the forced one' ).toBe( 200 );
	} );

	test( 'the forced site refuses a main-site password session: both cookies, auth alone, logged-in alone', async ( { request } ) => {
		wp( CLI, `${ FORCED_FLAG } option update sso_enabled force` );

		const before = auditEvents( WEB ).length;
		for ( const [ label, cookie ] of /** @type {Array<[string, string]>} */ ( [
			[ 'both cookies', passwordCookies ],
			[ 'the auth cookie alone', authOnly ],
			[ 'the logged-in cookie alone', loggedInOnly ],
		] ) ) {
			const response = await request.get( `${ FORCED }/wp-admin/`, { headers: { Cookie: cookie }, maxRedirects: 0 } );
			expect( response.status(), `forced wp-admin with ${ label } is redirected, not served` ).toBe( 302 );
			expect( response.headers().location || '', `forced wp-admin with ${ label } goes to sign-in` ).toMatch( /\/forced\/wp-login\.php/ );
		}
		await sleep( 1000 ); // let the log driver catch up

		const refused = auditEvents( WEB ).slice( before ).filter( ( e ) => 'session_refused' === e.event );
		expect( refused.length, 'the refusal is audited' ).toBeGreaterThan( 0 );
		for ( const line of refused ) {
			expect( line.reason ).toBe( REASON );
			expect( Number( line.site_id ) ).toBe( forcedSiteId );
			expect( Number( line.user_id ) ).toBe( adminId );
		}
	} );

	test( 'the refused session is not destroyed: the non-forced main site still accepts it', async ( { request } ) => {
		const response = await request.get( `${ MAIN }/wp-admin/`, { headers: { Cookie: passwordCookies }, maxRedirects: 0 } );
		expect( response.status() ).toBe( 200 );
	} );

	test( 'a SAML sign-in on the forced site is accepted there', async ( { browser } ) => {
		const context = await browser.newContext();
		try {
			const page = await context.newPage();
			const before = auditEvents( WEB ).length;
			await loginViaKeycloak( page, FORCED, SAML_USER );
			await page.goto( `${ FORCED }/wp-admin/` );
			await expect( page ).toHaveURL( /\/forced\/wp-admin\// );
			await expect( page.locator( 'body.wp-admin' ) ).toHaveCount( 1 );
			await sleep( 1000 );

			const savedId = Number( lastLine( wp( CLI, `user get ${ SAML_USER }@example.test --field=ID` ) ) );
			const refusedForUser = auditEvents( WEB ).slice( before )
				.filter( ( e ) => 'session_refused' === e.event && Number( e.user_id ) === savedId );
			expect( refusedForUser, 'the SAML session on the forced site is never refused' ).toHaveLength( 0 );
		} finally {
			await context.close();
		}
	} );
} );
