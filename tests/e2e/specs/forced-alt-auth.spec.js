// @ts-check
const { test, expect } = require( '@playwright/test' );
const { wp } = require( './helpers' );

const FORCED = 'http://localhost:8092';     // VIP_SAML_FORCE=true
const OPTIONAL = 'http://localhost:8090';   // SSO configured but not forced

/**
 * F3 (found during the additional-issues pass): forced SSO must not be
 * bypassable by a non-SSO credential path. Upstream enforces forced SSO only
 * on the `wp_authenticate` action (the interactive login form); application
 * passwords, XML-RPC, and REST Basic auth never fire it, so before the fix an
 * app password authenticated to the REST API on a forced-SSO site - a full
 * bypass of the control PubSec deployments turn on. Security\
 * block_alt_auth_when_forced() closes those paths while SSO is forced.
 *
 * Basic-auth header built by hand (Playwright's httpCredentials would only
 * kick in on a 401 challenge, which app-password auth does not always send).
 */
function basic( user, pass ) {
	return 'Basic ' + Buffer.from( `${ user }:${ pass }` ).toString( 'base64' );
}

/** Reset and mint one application password for e2e-admin on the given cli sidecar. */
function mintAppPassword( cli ) {
	try { wp( cli, 'user application-password delete e2e-admin --all' ); } catch ( e ) { /* none yet */ }
	const out = wp( cli, 'user application-password create e2e-admin altauthtest --porcelain' );
	return out.trim().split( '\n' ).pop().trim();
}

test( 'forced SSO: an application password does NOT authenticate to REST', async ( { request } ) => {
	const appPw = mintAppPassword( 'cli-forced' );
	expect( appPw, 'minted an app password' ).toMatch( /\w{16,}/ );

	const res = await request.get( `${ FORCED }/wp-json/wp/v2/users/me`, {
		headers: { Authorization: basic( 'e2e-admin', appPw ) },
	} );

	expect( res.status(), 'app-password auth is refused under forced SSO' ).toBe( 401 );
} );

test( 'forced SSO: XML-RPC is disabled', async ( { request } ) => {
	const body = `<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value>e2e-admin</value></param><param><value>e2e-admin-pass</value></param></params></methodCall>`;
	const res = await request.post( `${ FORCED }/xmlrpc.php`, {
		headers: { 'Content-Type': 'text/xml' },
		data: body,
	} );

	const text = await res.text();
	// Either a hard 405, or a fault - never a successful blog listing.
	expect( text ).not.toContain( '<name>blogid</name>' );
	expect( text.toLowerCase() ).toMatch( /disabled|faultcode|not allowed/ );
} );

test( 'control: without forced SSO, an application password still works', async ( { request } ) => {
	const appPw = mintAppPassword( 'cli' );
	expect( appPw ).toMatch( /\w{16,}/ );

	const res = await request.get( `${ OPTIONAL }/wp-json/wp/v2/users/me`, {
		headers: { Authorization: basic( 'e2e-admin', appPw ) },
	} );

	// Optional-SSO sites keep app passwords; the fix is scoped to forced mode.
	expect( res.status(), 'app passwords keep working when SSO is not forced' ).toBe( 200 );
} );

/**
 * Security review 2026-09-28: Jetpack SSO ("Log in with WordPress.com")
 * handles wp-login.php?action=jetpack-sso on login_init and sets the auth
 * cookie itself, never reaching wp_authenticate. Jetpack isn't loaded here,
 * so fixtures/client-mu-jetpack-sso-stub.php plays its handler: without our
 * guard it signs e2e-admin in with no IdP at all.
 */
function authCookie( res ) {
	return res.headersArray().some( ( h ) => h.name.toLowerCase() === 'set-cookie' && /wordpress_logged_in_/.test( h.value ) );
}

test( 'forced SSO: the Jetpack WordPress.com sign-in is refused before it can set a session', async ( { request } ) => {
	const res = await request.get( `${ FORCED }/wp-login.php?action=jetpack-sso`, { maxRedirects: 0 } );
	expect( res.status() ).toBe( 403 );
	expect( authCookie( res ), 'no session issued' ).toBe( false );
} );

test( 'optional SSO: the same request signs in, proving the stub is a real bypass', async ( { request } ) => {
	const res = await request.get( `${ OPTIONAL }/wp-login.php?action=jetpack-sso`, { maxRedirects: 0 } );
	expect( res.status() ).toBe( 302 );
	expect( authCookie( res ) ).toBe( true );
} );
