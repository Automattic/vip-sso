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
