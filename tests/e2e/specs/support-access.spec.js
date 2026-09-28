// @ts-check
const { test, expect } = require( '@playwright/test' );
const { wp, loginLocally, fillLoginForm, auditEvents } = require( './helpers' );

const FORCED = 'http://localhost:8092';   // VIP_SAML_FORCE=true
const OPTIONAL = 'http://localhost:8090'; // settings screen reachable with a password
const OPTION = 'vip_simple_saml_settings';

// Stand-in for VIP's edge marking Automattic-proxy traffic (run.sh defines
// A8C_PROXIED_REQUEST from this header on the forced instance only).
const PROXIED = { 'X-E2E-A8C-Proxied': '1' };

const SUPPORT = { login: 'vip_e2e_support', email: 'vip-support+e2e@automattic.com', pass: 'e2e-support-pass-8472' };

/** Set allow_vip_support in the stored settings, keeping everything else. */
function setAllow( cli, value ) {
	wp( cli, `eval '$o = (array) get_option( "${ OPTION }", [] ); $o["allow_vip_support"] = ${ value ? 'true' : 'false' }; update_option( "${ OPTION }", $o );'` );
}

async function passwordLogin( page, user, pass ) {
	await page.goto( `${ FORCED }/wp-login.php` );
	await fillLoginForm( page, user, pass );
	await page.locator( '#wp-submit' ).click();
}

/**
 * VIP Support under forced SSO. The account is created exactly the way the
 * platform does it (the real vip-support mu-plugin's `wp vipsupport
 * create-user`), and the login goes through the ordinary password form.
 */
test.describe( 'VIP Support access under forced SSO', () => {
	test.beforeAll( () => {
		try { wp( 'cli-forced', `vipsupport remove-user ${ SUPPORT.email }` ); } catch ( e ) { /* not there yet */ }
		wp( 'cli-forced', `vipsupport create-user ${ SUPPORT.login } ${ SUPPORT.email } ${ SUPPORT.pass }` );
		setAllow( 'cli-forced', true );
	} );

	test.afterAll( () => {
		setAllow( 'cli-forced', true );
		try { wp( 'cli-forced', `vipsupport remove-user ${ SUPPORT.email }` ); } catch ( e ) { /* already gone */ }
	} );

	test( 'through the proxy, a VIP Support user signs in with a password', async ( { page } ) => {
		await page.setExtraHTTPHeaders( PROXIED );
		const before = auditEvents( 'wordpress-forced' ).length;

		await passwordLogin( page, SUPPORT.login, SUPPORT.pass );
		await page.waitForURL( /localhost:8092\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

		const events = auditEvents( 'wordpress-forced' ).slice( before ).map( ( e ) => e.event );
		expect( events ).toContain( 'vip_support_login' );
	} );

	test( 'through the proxy, an ordinary account with the right password is refused', async ( { page } ) => {
		await page.setExtraHTTPHeaders( PROXIED );
		await passwordLogin( page, 'e2e-admin', 'e2e-admin-pass' );

		await expect( page.locator( '#login_error' ) ).toContainText( 'only available to VIP Support' );
		await expect( page ).not.toHaveURL( /wp-admin/ );
	} );

	test( 'without the proxy, wp-login.php still goes straight to the IdP', async ( { page } ) => {
		await page.goto( `${ FORCED }/wp-login.php` );
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	} );

	test( 'with the setting off, even proxied support goes to the IdP', async ( { page } ) => {
		setAllow( 'cli-forced', false );
		try {
			await page.setExtraHTTPHeaders( PROXIED );
			await page.goto( `${ FORCED }/wp-login.php` );
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		} finally {
			setAllow( 'cli-forced', true );
		}
	} );

	test( 'the proxy does not reopen application passwords', async ( { request } ) => {
		try { wp( 'cli-forced', `user application-password delete ${ SUPPORT.login } --all` ); } catch ( e ) { /* none */ }
		const appPw = wp( 'cli-forced', `user application-password create ${ SUPPORT.login } supporttest --porcelain` ).trim().split( '\n' ).pop().trim();

		const res = await request.get( `${ FORCED }/wp-json/wp/v2/users/me`, {
			headers: { ...PROXIED, Authorization: 'Basic ' + Buffer.from( `${ SUPPORT.login }:${ appPw }` ).toString( 'base64' ) },
		} );
		expect( res.status() ).toBe( 401 );
	} );
} );

test.describe( 'VIP Support access setting on the settings screen', () => {
	test.afterAll( () => setAllow( 'cli', true ) );

	test( 'defaults on, and unchecking it saves', async ( { page } ) => {
		await loginLocally( page, OPTIONAL );
		await page.goto( `${ OPTIONAL }/wp-admin/options-general.php` );

		const box = page.locator( `input[name="${ OPTION }[allow_vip_support]"]` );
		await expect( box ).toBeChecked();

		await box.uncheck();
		await page.locator( '#submit' ).click();
		// Not /settings-updated=true/: core's admin JS strips that query arg
		// with history.replaceState once the page loads, so a URL wait can
		// miss it and hang. Wait for the page, then the saved notice.
		await page.waitForURL( /options-general\.php/ );
		await expect( page.locator( '#setting-error-settings_updated' ) ).toBeVisible();
		await expect( page.locator( `input[name="${ OPTION }[allow_vip_support]"]` ) ).not.toBeChecked();
	} );
} );
