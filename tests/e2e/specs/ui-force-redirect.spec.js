// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, loginLocally, fillLoginForm, setUserGroups, wp, configureUiInstance, auditEvents } = require( './helpers' );

const BASE = 'http://localhost:8095';
const CLI = 'cli-uiconfig';

// Stand-in for VIP's edge marking Automattic-proxy traffic (run.sh defines
// A8C_PROXIED_REQUEST from this header on this instance and on 8092).
const PROXIED = { 'X-E2E-A8C-Proxied': '1' };

const SUPPORT = { login: 'vip_e2e_support', email: 'vip-support+e2e@automattic.com', pass: 'e2e-support-pass-8472' };
const OPTION = 'vip_simple_saml_settings';

/**
 * Forced SSO chosen on the screen (upstream's "SSO Status" field set to
 * "Force Redirect") rather than by VIP_SAML_FORCE: the instance with no
 * VIP_SAML_* constants, so the saved SSO Status is what Security\force_sso()
 * reads. force-mode.spec.js covers the constant; this covers the other source.
 */
test.describe( 'Force Redirect chosen in the settings screen', () => {
	test.beforeAll( async ( { request } ) => {
		await configureUiInstance( request ); // SSO Status: "Display log-in link"
	} );

	test.afterAll( () => {
		wp( CLI, 'option update sso_enabled link' ); // whatever happened above
	} );

	test( 'switching SSO Status to Force Redirect forces SSO, and switching back restores the login form', async ( { page, browser, request } ) => {
		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		await page.locator( '#sso_enabled' ).selectOption( 'force' );
		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );
		await expect( page.locator( '#sso_enabled' ) ).toHaveValue( 'force' );

		expect( wp( CLI, 'vip-sso status' ) ).toMatch( /force_sso\s+yes/ );

		// Signed out, wp-login.php no longer offers a form: it sends you to the IdP.
		const bounce = await request.get( `${ BASE }/wp-login.php` );
		expect( bounce.url() ).toMatch( /^http:\/\/localhost:8091\/realms\/vip-e2e\// );

		// And a real login completes that way.
		await setUserGroups( request, 'ui-unmapped-user', [] );
		const fresh = await browser.newContext();
		const other = await fresh.newPage();
		await loginViaKeycloak( other, BASE, 'ui-unmapped-user' );
		await expect( other.locator( '#wpadminbar' ) ).toBeVisible();
		await fresh.close();

		// Revert through the same screen, on the still-signed-in admin session.
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		await page.locator( '#sso_enabled' ).selectOption( 'link' );
		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );

		expect( wp( CLI, 'vip-sso status' ) ).toMatch( /force_sso\s+no/ );
		const form = await request.get( `${ BASE }/wp-login.php`, { maxRedirects: 0 } );
		expect( form.status() ).toBe( 200 );
		expect( await form.text() ).toContain( 'id="login-via-sso"' );
	} );
} );

function setAllow( value ) {
	wp( CLI, `eval '$o = (array) get_option( "${ OPTION }", [] ); $o["allow_vip_support"] = ${ value ? 'true' : 'false' }; update_option( "${ OPTION }", $o );'` );
}

function mintAppPassword( login ) {
	try { wp( CLI, `user application-password delete ${ login } --all` ); } catch ( e ) { /* none yet */ }
	return wp( CLI, `user application-password create ${ login } uiforced --porcelain` ).trim().split( '\n' ).pop().trim();
}

const basic = ( user, pass ) => 'Basic ' + Buffer.from( `${ user }:${ pass }` ).toString( 'base64' );

/**
 * PA-vip-sso-024 (findings M-1, L-1, I-6 of the 0.6.0 security review). Upstream
 * switches forced SSO off for a proxied request and for the sso_debug cookie;
 * VIP SSO now decides from the saved SSO Status instead, so a site forced from
 * this screen stays forced for them: the VIP Support gate applies, the VIP
 * Support switch means what it says, application passwords stay closed, and a
 * refused password sign-in gives one answer whatever the account or password.
 */
test.describe.serial( 'A site forced from the settings screen stays forced for proxied requests and the debug cookie', () => {
	test.beforeAll( async ( { request } ) => {
		await configureUiInstance( request );
		try { wp( CLI, `vipsupport remove-user ${ SUPPORT.email }` ); } catch ( e ) { /* not there yet */ }
		wp( CLI, `vipsupport create-user ${ SUPPORT.login } ${ SUPPORT.email } ${ SUPPORT.pass }` );
		setAllow( true );
		wp( CLI, 'option update sso_enabled force' );
	} );

	test.afterAll( () => {
		wp( CLI, 'option update sso_enabled link' ); // whatever happened above
		try { wp( CLI, 'option delete sso_debug' ); } catch ( e ) { /* already absent */ }
		setAllow( true );
		try { wp( CLI, `vipsupport remove-user ${ SUPPORT.email }` ); } catch ( e ) { /* already gone */ }
	} );

	async function passwordLogin( page, user, pass ) {
		await page.goto( `${ BASE }/wp-login.php` );
		await fillLoginForm( page, user, pass );
		await page.locator( '#wp-submit' ).click();
	}

	test( 'through the proxy, an ordinary account with the right password is refused and the refusal is logged', async ( { page } ) => {
		await page.setExtraHTTPHeaders( PROXIED );
		const before = auditEvents( 'wordpress-uiconfig' ).length;

		await passwordLogin( page, 'e2e-admin', 'e2e-admin-pass' );

		await expect( page.locator( '#login_error' ) ).toContainText( 'only available to VIP Support' );
		await expect( page ).not.toHaveURL( /wp-admin/ );
		expect( auditEvents( 'wordpress-uiconfig' ).slice( before ).map( ( e ) => e.event ) ).toContain( 'vip_support_login_refused' );
	} );

	test( 'through the proxy, a VIP Support account signs in with a password', async ( { page } ) => {
		await page.setExtraHTTPHeaders( PROXIED );
		const before = auditEvents( 'wordpress-uiconfig' ).length;

		await passwordLogin( page, SUPPORT.login, SUPPORT.pass );
		await page.waitForURL( /localhost:8095\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

		expect( auditEvents( 'wordpress-uiconfig' ).slice( before ).map( ( e ) => e.event ) ).toContain( 'vip_support_login' );
	} );

	test( 'a right password, a wrong password, and an unknown username get the same answer; a support account with a wrong password gets core\'s', async ( { browser } ) => {
		const answer = async ( user, pass ) => {
			const ctx = await browser.newContext( { extraHTTPHeaders: PROXIED } );
			const page = await ctx.newPage();
			await passwordLogin( page, user, pass );
			await expect( page.locator( '#login_error' ) ).toBeVisible();
			const text = ( await page.locator( '#login_error' ).innerText() ).trim();
			await ctx.close();
			return text;
		};

		const right = await answer( 'e2e-admin', 'e2e-admin-pass' );
		expect( right ).toContain( 'only available to VIP Support' );
		expect( await answer( 'e2e-admin', 'not-the-password' ), 'wrong password' ).toBe( right );
		expect( await answer( 'no-such-user-e2e', 'not-the-password' ), 'unknown username' ).toBe( right );
		expect( await answer( SUPPORT.login, 'not-the-password' ), 'support account: core\'s own error' ).not.toContain( 'only available to VIP Support' );
	} );

	test( 'without the proxy, wp-login.php still goes straight to the IdP', async ( { page } ) => {
		await page.goto( `${ BASE }/wp-login.php` );
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	} );

	test( 'with the VIP Support switch off, even a proxied request goes to the IdP', async ( { page } ) => {
		setAllow( false );
		try {
			await page.setExtraHTTPHeaders( PROXIED );
			await page.goto( `${ BASE }/wp-login.php` );
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		} finally {
			setAllow( true );
		}
	} );

	test( 'the proxy does not reopen application passwords or XML-RPC', async ( { request } ) => {
		const appPw = mintAppPassword( 'e2e-admin' );
		expect( appPw, 'minted an app password' ).toMatch( /\w{16,}/ );

		const rest = await request.get( `${ BASE }/wp-json/wp/v2/users/me`, { headers: { ...PROXIED, Authorization: basic( 'e2e-admin', appPw ) } } );
		expect( rest.status() ).toBe( 401 );

		const body = '<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value>e2e-admin</value></param><param><value>e2e-admin-pass</value></param></params></methodCall>';
		const rpc = await request.post( `${ BASE }/xmlrpc.php`, { headers: { ...PROXIED, 'Content-Type': 'text/xml' }, data: body } );
		const text = await rpc.text();
		expect( text ).not.toContain( '<name>blogid</name>' );
		expect( text.toLowerCase() ).toMatch( /disabled|faultcode|not allowed/ );
	} );

	test( 'with SSO Debug via Cookies on, the debug cookie does not lift forced SSO', async ( { browser, request } ) => {
		wp( CLI, 'option update sso_debug 1' );
		try {
			const ctx = await browser.newContext();
			await ctx.addCookies( [ { name: 'sso_debug', value: 'force', url: BASE } ] );
			const page = await ctx.newPage();
			await page.goto( `${ BASE }/wp-login.php` );
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
			await ctx.close();

			const post = await request.post( `${ BASE }/wp-login.php`, {
				headers: { Cookie: 'sso_debug=force' },
				form: { log: 'e2e-admin', pwd: 'e2e-admin-pass', 'wp-submit': 'Log In' },
				maxRedirects: 0,
			} );
			expect( post.headersArray().some( ( h ) => 'set-cookie' === h.name.toLowerCase() && /wordpress_logged_in_/.test( h.value ) ), 'no session issued' ).toBe( false );

			const appPw = mintAppPassword( 'e2e-admin' );
			const rest = await request.get( `${ BASE }/wp-json/wp/v2/users/me`, { headers: { Cookie: 'sso_debug=force', Authorization: basic( 'e2e-admin', appPw ) } } );
			expect( rest.status() ).toBe( 401 );
		} finally {
			wp( CLI, 'option delete sso_debug' );
		}
	} );
} );
