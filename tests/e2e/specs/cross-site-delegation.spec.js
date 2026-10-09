// @ts-check
const { test, expect } = require( '@playwright/test' );
const { setUserGroups, wp, auditEvents } = require( './helpers' );

const MAIN = 'http://localhost:8094';
const SUB = 'http://sub.localhost:8094';
const CLI = 'cli-multisite';

/**
 * Cross-site delegation on the subdomain multisite (run.sh creates the
 * subsite). The main site is the network's only SP, so a login started on
 * the subsite is verified at the main-site ACS and forwarded to the subsite
 * by upstream's auto-submitting form, gated by the host allowlist that
 * Security\allowed_hosts() extends from VIP_SAML_ALLOWED_HOSTS.
 */
test.describe.configure( { mode: 'serial' } );

let captured = null;

test( 'a login started on a subsite is verified at the main site and forwarded to the subsite, signed in', async ( { page, request } ) => {
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
	await page.context().clearCookies();

	const verifyPosts = [];
	page.on( 'request', ( r ) => {
		if ( r.method() === 'POST' && r.url().includes( '/sso/verify' ) ) {
			verifyPosts.push( r );
		}
	} );

	await page.goto( `${ SUB }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( 'editor-user' );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}
	await page.waitForURL( /sub\.localhost:8094\/wp-admin\//, { timeout: 20000 } );
	await expect( page.locator( '#wpadminbar' ), 'signed in on the subsite' ).toBeVisible();

	const urls = verifyPosts.map( ( r ) => r.url() );
	expect( urls.some( ( u ) => u.startsWith( `${ MAIN }/sso/verify` ) ), 'IdP posted to the main-site ACS' ).toBe( true );
	expect( urls.some( ( u ) => u.startsWith( `${ SUB }/sso/verify` ) ), 'main site forwarded the response to the subsite' ).toBe( true );
	expect( wp( CLI, '--url=http://sub.localhost:8094/ user list --field=user_login' ), 'user is a member of the subsite' ).toContain( 'editor-user@example.test' );

	const params = new URLSearchParams( verifyPosts[ 0 ].postData() );
	captured = { samlResponse: params.get( 'SAMLResponse' ), relayState: params.get( 'RelayState' ) };
} );

test( 'a forwarding target outside the allowlist is refused at the main site', async ( { browser } ) => {
	expect( captured, 'previous test captured a response' ).toBeTruthy();
	const ctx = await browser.newContext();
	const before = auditEvents( 'wordpress-multisite' ).length;
	const res = await ctx.request.post( `${ MAIN }/sso/verify?redirect_to=${ encodeURIComponent( 'http://evil.localhost:8094/wp-admin/' ) }`, {
		form: { SAMLResponse: captured.samlResponse, RelayState: 'http://evil.localhost:8094/wp-admin/' },
	} );
	const body = await res.text();
	// PA-vip-sso-036: the uniform message, without the host; the reason is
	// in the audit line.
	expect( res.status() ).toBe( 400 );
	expect( body ).toContain( 'The sign-in response could not be accepted.' );
	expect( body, 'the refused host is not echoed' ).not.toContain( 'evil.localhost' );
	expect( body ).not.toContain( 'not a whitelisted cross-network SSO site' );
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
	const refused = auditEvents( 'wordpress-multisite' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
	expect( refused.map( ( e ) => `${ e.reason }:${ e.error }` ) ).toContain( 'upstream_refusal:cross_site_host_refused' );
	expect( body, 'no forwarding form is rendered' ).not.toContain( 'id="sso_form"' );
	expect( ( await ctx.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ) ).toBe( false );
	await ctx.close();
} );

/**
 * PA-vip-sso-039 (review I-2): upstream's cross_site_sso() runs on the login
 * action too, so a response POSTed to /sso/login with a redirect_to on
 * another host was forwarded from there, `.local` included, while the
 * `.local` refusal ran only on /sso/verify. No documented flow posts a
 * response to /sso/login (the ACS is /sso/verify, and the forward above
 * targets the subsite's /sso/verify), so every one is refused there.
 */
async function postToLogin( browser, redirectTo ) {
	const ctx = await browser.newContext();
	const seen = auditEvents( 'wordpress-multisite' ).length;
	const res = await ctx.request.post( `${ MAIN }/sso/login?redirect_to=${ encodeURIComponent( redirectTo ) }`, {
		form: { SAMLResponse: captured.samlResponse, RelayState: redirectTo },
		maxRedirects: 0,
	} );
	const result = {
		status: res.status(),
		body: await res.text(),
		location: res.headers().location || '',
		signedIn: ( await ctx.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ),
		refusals: auditEvents( 'wordpress-multisite' ).slice( seen ).filter( ( e ) => e.event === 'sign_in_response_refused' ),
	};
	await ctx.close();
	return result;
}

test( 'a response POSTed to /sso/login for a .local host is refused, not forwarded', async ( { browser } ) => {
	expect( captured, 'first test captured a response' ).toBeTruthy();
	const r = await postToLogin( browser, 'https://anything.local/' );

	expect( r.status ).toBe( 400 );
	expect( r.body ).toContain( 'The sign-in response could not be accepted.' );
	expect( r.body, 'no forwarding form is rendered' ).not.toContain( 'id="sso_form"' );
	expect( r.body ).not.toContain( 'anything.local' );
	expect( r.location ).toBe( '' );
	expect( r.signedIn ).toBe( false );
	expect( r.refusals.map( ( e ) => [ e.reason, e.host ] ) ).toEqual( [ [ 'implicit_local_forward', 'anything.local' ] ] );
} );

test( 'a response POSTed to /sso/login is refused even for the allowlisted subsite', async ( { browser } ) => {
	expect( captured, 'first test captured a response' ).toBeTruthy();
	const r = await postToLogin( browser, `${ SUB }/wp-admin/` );

	expect( r.status ).toBe( 400 );
	expect( r.body ).toContain( 'The sign-in response could not be accepted.' );
	expect( r.body, 'no forwarding form is rendered' ).not.toContain( 'id="sso_form"' );
	expect( r.signedIn ).toBe( false );
	expect( r.refusals.map( ( e ) => e.reason ) ).toEqual( [ 'response_at_login' ] );
} );

test( 'GET /sso/login still starts an SP-initiated sign-in at the IdP', async ( { browser } ) => {
	const ctx = await browser.newContext();
	const res = await ctx.request.get( `${ MAIN }/sso/login/?redirect_to=${ encodeURIComponent( `${ MAIN }/wp-admin/` ) }`, { maxRedirects: 0 } );

	expect( res.status() ).toBe( 302 );
	expect( res.headers().location ).toMatch( /^http:\/\/localhost:8091\/.*SAMLRequest=/ );
	await ctx.close();
} );
