// @ts-check
const { test, expect } = require( '@playwright/test' );
const AxeBuilder = require( '@axe-core/playwright' ).default;
const { loginViaKeycloak, loginLocally, wp, wpResult, auditEvents } = require( './helpers' );
const {
	CHALLENGE_ACTION,
	totp,
	evalJson,
	setSettings,
	clearTwoFactorSettings,
	resetUser,
	seedTotp,
	clearTotpHistory,
	challengeRecord,
	sessionKeys,
	signInToChallenge,
	submitCode,
	cookieHeaderFor,
	hasLoggedInCookie,
	auditSince,
	provisionUser,
} = require( './two-factor' );

/**
 * 0.17.0, plan 11 specs 8, 9 and 10 (users without a factor, and scope), on the default
 * instance (8090) against PA-vip-sso-208's real screens.
 *
 * - 8: `refuse` mode. An unenrolled administrator is refused at the ACS (403, no cookie). An
 *   administrator who signed in with a code allows setup from the user-edit screen (the real
 *   button, the real admin-post form); the user then reaches a setup page whose GET creates
 *   nothing, continues, and has a one-hour setup session: profile only, no application
 *   passwords, no email change. The user enrolls an authenticator through the real profile UI,
 *   signs out, signs in, and is challenged. The pass is spent. Revoked before use, or between
 *   the page and its button, it gives a 403.
 * - 9: `enroll` mode: the setup session needs no pass, and shows VIP SSO's own setup notice.
 *   The platform's notice and downgrade are not expected there: the setup session's
 *   capability limits are stricter than the platform's, and they are already in force when the
 *   platform looks (plan 3.3 deviation, ruled by SecUnit on verify r1 V-09).
 * - 10: scope `admins`: an unenrolled editor signs in normally; an enrolled editor is
 *   challenged; the exemption ends if the editor becomes an administrator.
 *
 * Accounts: `admin-sso-user` is the administrator who signed in with a code and grants;
 * `bind-admin-user` (an administrator) is the unenrolled one; `editor-user` is spec 10's.
 */
const BASE = 'http://localhost:8090';
const WEB = 'wordpress';
const CLI = 'cli';
const GRANTER = 'admin-sso-user';
const TARGET = 'bind-admin-user';
const EDITOR = 'editor-user';
const REFUSAL = 'Two-factor authentication is required on this site and this sign-in could not be completed.';
const SETUP_HEADING = 'Set up two-factor authentication to continue';
const NEW_EMAIL = 'changed-in-setup@example.test';

test.describe.configure( { mode: 'serial' } );

/** @type {{ granter: number, target: number, editor: number }} */
const ids = { granter: 0, target: 0, editor: 0 };

function resetInstance() {
	try { clearTwoFactorSettings( CLI ); } catch ( e ) { /* best effort */ }
	for ( const opt of [ 'e2e_2fa_enforce', 'e2e_2fa_filter_off', 'e2e_2fa_disable', 'e2e_env_overrides' ] ) {
		try { wp( CLI, `option delete ${ opt }` ); } catch ( e ) { /* absent */ }
	}
	for ( const id of Object.values( ids ) ) {
		if ( id ) {
			resetUser( CLI, id );
		}
	}
	if ( ids.target ) {
		wpResult( CLI, `user update ${ ids.target } --user_email=${ TARGET }@example.test` );
	}
}

/** The pass meta, or null: `{ until: <future?>, keys }`. */
function passState( id ) {
	return evalJson( CLI, [
		`$p = get_user_meta( ${ id }, "_vip_sso_2fa_setup_pass", true );`,
		'echo "E2E:" . wp_json_encode( is_array( $p ) ? array( "keys" => array_keys( $p ), "live" => (int) $p["until"] > time(), "site" => (int) $p["site"] ) : null );',
	].join( ' ' ) );
}


/**
 * `wp vip-sso two-factor allow-setup|revoke-setup` as documented.
 */
function passCommand( op, id, extra = '' ) {
	const result = wpResult( CLI, `vip-sso two-factor ${ op }-setup ${ id } ${ extra }` );
	expect( result.code, `wp vip-sso two-factor ${ op }-setup works as documented: ${ result.out.slice( 0, 160 ) }` ).toBe( 0 );
}

/** A real SSO sign-in that is expected to be refused at the ACS: the POST to /sso/verify and what it answered. */
async function signInRefused( page, base, username ) {
	await page.goto( `${ base }/wp-login.php` );
	const link = page.locator( '#login-via-sso' );
	if ( await link.count() ) {
		await link.click();
	}
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	const verify = page.waitForResponse( ( r ) => r.url().includes( '/sso/verify' ) && 'POST' === r.request().method(), { timeout: 20000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}
	return verify;
}

test.beforeAll( async ( { browser, request } ) => {
	resetInstance();
	ids.granter = await provisionUser( browser, request, { base: BASE, cli: CLI, username: GRANTER, groups: [ 'CMS-Admins' ] } );
	ids.target = await provisionUser( browser, request, { base: BASE, cli: CLI, username: TARGET, groups: [ 'CMS-Admins' ] } );
	ids.editor = await provisionUser( browser, request, { base: BASE, cli: CLI, username: EDITOR, groups: [ 'CMS-Editors' ] } );
} );

test.beforeEach( () => {
	resetInstance();
} );

test.afterAll( () => {
	resetInstance();
} );

test.describe( '8. refuse mode: a setup pass', () => {
	test.describe.configure( { mode: 'default' } );

	test( 'refused without a pass; allowed from the user-edit screen; a one-hour setup session that enrolls; then challenged', async ( { browser, request } ) => {
		test.setTimeout( 180000 );
		setSettings( CLI, { require_2fa: true } );
		const granter = seedTotp( CLI, ids.granter );
		const before = auditEvents( WEB ).length;

		// 1. No factor, no pass: refused at the ACS, no cookie, audited.
		const refusedContext = await browser.newContext();
		try {
			const page = await refusedContext.newPage();
			const response = await signInRefused( page, BASE, TARGET );
			expect( response.status(), 'the ACS refuses an unenrolled user' ).toBe( 403 );
					expect( await response.text(), 'the refusal text reaches the user' ).toContain( REFUSAL );
			expect( await hasLoggedInCookie( refusedContext, BASE ) ).toBe( false );
			expect( challengeRecord( CLI, ids.target ).exists, 'nothing pending' ).toBe( false );
		} finally {
			await refusedContext.close();
		}
		let lines = await auditSince( WEB, before );
		expect( lines.some( ( e ) => 'two_factor_refused' === e.event && 'unenrolled' === e.reason && e.user_id === ids.target ) ).toBe( true );

		// 2. An administrator who passed a code allows setup from the user-edit screen.
		const adminContext = await browser.newContext();
		try {
			const admin = await adminContext.newPage();
			await signInToChallenge( admin, BASE, GRANTER );
			clearTotpHistory( CLI, ids.granter );
			await submitCode( admin, totp( granter.secret ) );
			await admin.waitForURL( /\/wp-admin\//, { timeout: 15000 } );

			await admin.goto( `${ BASE }/wp-admin/user-edit.php?user_id=${ ids.target }` );
			await expect( admin.getByRole( 'heading', { name: 'SSO two-factor setup' } ) ).toBeVisible();
			await expect( admin.locator( 'th[scope="row"]', { hasText: 'Setup pass' } ) ).toBeVisible();
			const grant = admin.getByRole( 'button', { name: 'Allow setup for 72 hours' } );
			await expect( grant ).toBeVisible();
			await expect( grant, 'the button belongs to its own form, not the profile form' ).toHaveAttribute( 'form', 'vip-sso-2fa-setup-form' );

			// Your own account has no row.
			await admin.goto( `${ BASE }/wp-admin/user-edit.php?user_id=${ ids.granter }` );
			await expect( admin.getByRole( 'heading', { name: 'SSO two-factor setup' } ) ).toHaveCount( 0 );

			await admin.goto( `${ BASE }/wp-admin/user-edit.php?user_id=${ ids.target }` );
			await admin.getByRole( 'button', { name: 'Allow setup for 72 hours' } ).click();
			await admin.waitForURL( /vip_sso_2fa_setup=granted/ );
			await expect( admin.locator( '.notice' ).filter( { hasText: 'Setup allowed.' } ) ).toBeVisible();
			await expect( admin.getByRole( 'button', { name: 'Revoke' } ), 'the button now revokes' ).toBeVisible();
			expect( passState( ids.target ), 'a live pass for this site' ).toEqual( { keys: expect.arrayContaining( [ 'site', 'until', 'granted_by' ] ), live: true, site: 1 } );

			// Revoke and grant again through the same form (the pass is a decision, not a one-way door).
			await admin.getByRole( 'button', { name: 'Revoke' } ).click();
			await admin.waitForURL( /vip_sso_2fa_setup=revoked/ );
			expect( passState( ids.target ) ).toBeNull();
			await admin.getByRole( 'button', { name: 'Allow setup for 72 hours' } ).click();
			await admin.waitForURL( /vip_sso_2fa_setup=granted/ );
		} finally {
			await adminContext.close();
		}
		lines = await auditSince( WEB, before );
		const granted = lines.filter( ( e ) => 'two_factor_setup_pass_granted' === e.event && e.user_id === ids.target );
		expect( granted.length ).toBeGreaterThanOrEqual( 2 );
		expect( granted[ 0 ].by, 'by the signed-in administrator' ).toBe( ids.granter );
		expect( granted[ 0 ].hours ).toBe( 72 );
		expect( lines.some( ( e ) => 'two_factor_setup_pass_revoked' === e.event && e.user_id === ids.target ) ).toBe( true );

		// 3. The user signs in: a setup page; the GET creates nothing; the button starts a setup session.
		const userContext = await browser.newContext();
		try {
			const page = await userContext.newPage();
			await signInToChallenge( page, BASE, TARGET );
			await expect( page.getByRole( 'heading', { name: SETUP_HEADING } ) ).toBeVisible();
			await expect( page.getByRole( 'link', { name: 'Cancel sign-in' } ) ).toBeVisible();
			expect( await hasLoggedInCookie( userContext, BASE ), 'a GET of the setup page makes no session' ).toBe( false );
			expect( challengeRecord( CLI, ids.target ).outcome ).toBe( 'setup' );
			expect( passState( ids.target ), 'the pass is not spent by looking' ).not.toBeNull();

			await page.getByRole( 'button', { name: 'Continue to set up' } ).click();
			await page.waitForURL( /\/wp-admin\/profile\.php/, { timeout: 15000 } );
			expect( page.url() ).toContain( '#two-factor-options' );
			expect( passState( ids.target ), 'the pass is spent' ).toBeNull();
			await expect( page.locator( '.notice-info' ).filter( { hasText: 'You are signed in to set up two-factor authentication.' } ) ).toBeVisible();

			const keys = ( await sessionKeys( CLI, ids.target ) ).flat();
			expect( keys ).toContain( 'vip_saml_2fa_setup' );
			expect( keys, 'a setup session is not a two-factor session' ).not.toContain( 'vip_saml_2fa' );
			expect( keys ).not.toContain( 'two-factor-login' );

			// 4. What a setup session cannot do (our own capability filter; the platform's enforcement is off here).
			const cookie = await cookieHeaderFor( userContext, BASE );
			const nonce = ( await ( await request.get( `${ BASE }/wp-admin/admin-ajax.php?action=rest-nonce`, { headers: { Cookie: cookie } } ) ).text() ).trim();
			expect( nonce, 'the session works: it gets a REST nonce' ).toMatch( /^[0-9a-f]{10}$/ );
			const rest = { Cookie: cookie, 'X-WP-Nonce': nonce };

			const appPassword = await request.post( `${ BASE }/wp-json/wp/v2/users/me/application-passwords`, { headers: rest, maxRedirects: 0, form: { name: 'e2e-setup-session' } } );
			expect( appPassword.ok(), 'no application password in a setup session' ).toBe( false );
			expect( evalJson( CLI, `echo "E2E:" . wp_json_encode( count( WP_Application_Passwords::get_user_application_passwords( ${ ids.target } ) ) );` ), 'none was created' ).toBe( 0 );

			const hashBefore = evalJson( CLI, `echo "E2E:" . wp_json_encode( get_userdata( ${ ids.target } )->user_pass );` );
			const email = await request.post( `${ BASE }/wp-json/wp/v2/users/me`, { headers: rest, maxRedirects: 0, form: { email: NEW_EMAIL } } );
			const password = await request.post( `${ BASE }/wp-json/wp/v2/users/me`, { headers: rest, maxRedirects: 0, form: { password: 'a-setup-session-test-value-1' } } );
			expect( email.status(), 'REST email change answers 403' ).toBe( 403 );
			expect( password.status(), 'REST password change answers 403' ).toBe( 403 );
			expect( evalJson( CLI, `echo "E2E:" . wp_json_encode( get_userdata( ${ ids.target } )->user_email );` ), 'the REST email change did nothing' ).toBe( `${ TARGET }@example.test` );
			expect( evalJson( CLI, `echo "E2E:" . wp_json_encode( get_userdata( ${ ids.target } )->user_pass );` ), 'the REST password change did nothing' ).toBe( hashBefore );

			// REST email and password through /batch/v1 and through the method-override header, and a case-only email.
			const batch = await request.post( `${ BASE }/wp-json/batch/v1`, {
				headers: { ...rest, 'Content-Type': 'application/json' },
				maxRedirects: 0,
				data: { requests: [ { method: 'POST', path: '/wp/v2/users/me', body: { email: NEW_EMAIL } }, { method: 'POST', path: '/wp/v2/users/me', body: { password: 'a-setup-session-test-value-1' } } ] },
			} );
			const batched = ( await batch.json() ).responses ?? [];
			expect( batched.map( ( r ) => r.status ), 'every batch sub-request is refused' ).toEqual( [ 403, 403 ] );
			const override = await request.post( `${ BASE }/wp-json/wp/v2/users/me`, { headers: { ...rest, 'X-HTTP-Method-Override': 'PATCH' }, maxRedirects: 0, form: { email: NEW_EMAIL } } );
			expect( override.status(), 'a method override does not get past the guard' ).toBe( 403 );
			const caseOnly = await request.post( `${ BASE }/wp-json/wp/v2/users/me`, { headers: rest, maxRedirects: 0, form: { email: `${ TARGET }@EXAMPLE.test` } } );
			expect( caseOnly.status(), 'a case-only email change is a change' ).toBe( 403 );
			expect( evalJson( CLI, `echo "E2E:" . wp_json_encode( get_userdata( ${ ids.target } )->user_email );` ), 'none of them changed the address' ).toBe( `${ TARGET }@example.test` );

			// RT-P-01: only the authentication cookie, no logged-in cookie, is still the setup session.
			const authOnly = cookie.split( '; ' ).filter( ( c ) => ! c.startsWith( 'wordpress_logged_in_' ) ).join( '; ' );
			expect( authOnly, 'the test dropped the logged-in cookie' ).not.toBe( cookie );
			const authOnlyNonce = ( await ( await request.get( `${ BASE }/wp-admin/admin-ajax.php?action=rest-nonce`, { headers: { Cookie: authOnly } } ) ).text() ).trim();
			const authOnlyRest = { Cookie: authOnly, 'X-WP-Nonce': authOnlyNonce };
			const authOnlyEmail = await request.post( `${ BASE }/wp-json/wp/v2/users/me`, { headers: authOnlyRest, maxRedirects: 0, form: { email: NEW_EMAIL } } );
			expect( authOnlyEmail.ok(), 'the authentication cookie alone does not lift the email limit' ).toBe( false );
			const authOnlyAppPassword = await request.post( `${ BASE }/wp-json/wp/v2/users/me/application-passwords`, { headers: authOnlyRest, maxRedirects: 0, form: { name: 'e2e-auth-cookie-only' } } );
			expect( authOnlyAppPassword.ok(), 'nor the application password limit' ).toBe( false );
			const authOnlyScreen = await request.get( `${ BASE }/wp-admin/options-general.php`, { headers: { Cookie: authOnly }, maxRedirects: 0 } );
			expect( authOnlyScreen.status(), 'nor a screen the role would allow' ).toBe( 403 );
			expect( evalJson( CLI, `echo "E2E:" . wp_json_encode( count( WP_Application_Passwords::get_user_application_passwords( ${ ids.target } ) ) );` ), 'no application password exists' ).toBe( 0 );

			for ( const screen of [ 'plugins.php', 'users.php', 'options-general.php' ] ) {
				const denied = await page.goto( `${ BASE }/wp-admin/${ screen }` );
				expect( /** @type {import('@playwright/test').Response} */ ( denied ).status(), `${ screen } is refused` ).toBe( 403 );
			}

			await page.goto( `${ BASE }/wp-admin/profile.php` );
			await page.locator( '#email' ).fill( NEW_EMAIL );
			await page.locator( '#submit' ).click();
			await page.waitForLoadState( 'load' );
			expect( await page.locator( '.error, .notice-error' ).filter( { hasText: 'The email address cannot be changed in a two-factor setup session.' } ).count(), 'the setup-session message shows' ).toBeGreaterThan( 0 );
			expect( evalJson( CLI, `echo "E2E:" . wp_json_encode( (bool) get_user_meta( ${ ids.target }, "_new_email", true ) );` ), 'no pending email change is parked' ).toBe( false );
			expect( evalJson( CLI, `echo "E2E:" . wp_json_encode( get_userdata( ${ ids.target } )->user_email );` ), 'the address is unchanged' ).toBe( `${ TARGET }@example.test` );

			// 5. Enroll an authenticator through the real profile UI (Two Factor's own REST route).
			await page.goto( `${ BASE }/wp-admin/profile.php` );
			const secret = ( await page.locator( '#two-factor-totp-options code' ).first().innerText() ).trim();
			expect( secret, 'the page shows the shared secret' ).toMatch( /^[A-Z2-7]{16,}$/ );
			await page.locator( '#two-factor-totp-authcode' ).fill( totp( secret ) );
			await page.locator( '.totp-submit' ).click();
			await expect( page.getByText( 'An authenticator app is currently configured.' ) ).toBeVisible();
			expect( evalJson( CLI, `echo "E2E:" . wp_json_encode( get_user_meta( ${ ids.target }, "_two_factor_totp_key", true ) === "${ secret }" );` ), 'the key was stored' ).toBe( true );

			// Still a setup session after enrolling: never upgraded.
			const stillRefused = await request.post( `${ BASE }/wp-json/wp/v2/users/me/application-passwords`, { headers: rest, maxRedirects: 0, form: { name: 'e2e-after-enroll' } } );
			expect( stillRefused.ok() ).toBe( false );

			// 6. Sign out, sign in: now challenged, and the code gives a full session.
			await page.goto( /** @type {string} */ ( await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' ) ) );
			await signInToChallenge( page, BASE, TARGET );
			await expect( page.locator( '#authcode' ), 'a code is asked for now' ).toBeVisible();
			expect( challengeRecord( CLI, ids.target ).outcome ).toBe( 'challenge' );
			clearTotpHistory( CLI, ids.target );
			await submitCode( page, totp( secret ) );
			await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
			const plugins = await page.goto( `${ BASE }/wp-admin/plugins.php` );
			expect( /** @type {import('@playwright/test').Response} */ ( plugins ).status(), 'a full session opens Plugins' ).toBe( 200 );
			expect( ( await sessionKeys( CLI, ids.target ) ).flat() ).toContain( 'vip_saml_2fa' );
		} finally {
			await userContext.close();
		}

		lines = await auditSince( WEB, before );
		const setup = lines.find( ( e ) => 'two_factor_setup_session' === e.event && e.user_id === ids.target );
		expect( setup, 'the setup session is audited' ).toBeTruthy();
		expect( setup.via ).toBe( 'pass' );
		const restricted = lines.filter( ( e ) => 'two_factor_setup_restricted' === e.event && e.user_id === ids.target ).map( ( e ) => e.action );
		expect( restricted ).toEqual( expect.arrayContaining( [ 'rest_email', 'rest_password' ] ) );
	} );

	test( 'the user-edit row says why a session without a code cannot allow setup, and shows no button', async ( { page } ) => {
		setSettings( CLI, { require_2fa: true } );
		await loginLocally( page, BASE ); // a password session: no two-factor markers
		await page.goto( `${ BASE }/wp-admin/user-edit.php?user_id=${ ids.target }` );
		await expect( page.getByRole( 'heading', { name: 'SSO two-factor setup' } ) ).toBeVisible();
		await expect( page.getByText( 'Your session did not use two-factor authentication' ) ).toBeVisible();
		await expect( page.getByRole( 'button', { name: /Allow setup for/ } ) ).toHaveCount( 0 );
	} );

	test( 'a pass revoked before use, or between the setup page and its button, gives a 403 and no session', async ( { browser } ) => {
		setSettings( CLI, { require_2fa: true } );

		// Granted and revoked from WP-CLI: the next sign-in is refused again.
		passCommand( 'allow', ids.target, '--hours=1' );
		expect( passState( ids.target ) ).toEqual( { keys: expect.arrayContaining( [ 'site', 'until', 'granted_by' ] ), live: true, site: 1 } );
		expect.soft( wpResult( CLI, 'vip-sso two-factor unenrolled --format=ids' ).out ).toContain( String( ids.target ) );
		passCommand( 'revoke', ids.target );
		expect( passState( ids.target ) ).toBeNull();

		const first = await browser.newContext();
		try {
			const response = await signInRefused( await first.newPage(), BASE, TARGET );
			expect( response.status() ).toBe( 403 );
		} finally {
			await first.close();
		}

		// Granted, the page shown, then revoked before the button is pressed.
		passCommand( 'allow', ids.target );
		const second = await browser.newContext();
		try {
			const page = await second.newPage();
			await signInToChallenge( page, BASE, TARGET );
			await expect( page.getByRole( 'heading', { name: SETUP_HEADING } ) ).toBeVisible();
			passCommand( 'revoke', ids.target );

			const post = page.waitForResponse( ( r ) => r.url().includes( `action=${ CHALLENGE_ACTION }` ) && 'POST' === r.request().method() );
			await page.getByRole( 'button', { name: 'Continue to set up' } ).click();
			expect( ( await post ).status(), 'the pass is judged again at the button' ).toBe( 403 );
			expect( await hasLoggedInCookie( second, BASE ) ).toBe( false );
		} finally {
			await second.close();
		}
	} );
} );

test.describe( '9. enroll mode, and the notice on a setup session', () => {
	test( 'a setup session needs no pass and shows the plugin\'s own setup notice, not the platform\'s', async ( { page, context } ) => {
		setSettings( CLI, { require_2fa: true, two_factor_unenrolled: 'enroll' } );
		wp( CLI, 'option update e2e_2fa_enforce 1' );
		const before = auditEvents( WEB ).length;

		await signInToChallenge( page, BASE, TARGET );
		await expect( page.getByRole( 'heading', { name: SETUP_HEADING } ) ).toBeVisible();
		expect( await hasLoggedInCookie( context, BASE ) ).toBe( false );

		await page.getByRole( 'button', { name: 'Continue to set up' } ).click();
		await page.waitForURL( /\/wp-admin\/profile\.php/, { timeout: 15000 } );
		await expect( page.locator( '.notice-info' ).filter( { hasText: 'You are signed in to set up two-factor authentication.' } ) ).toBeVisible();

		// Our own capability limits are already in force when the platform looks, so the platform
		// sees no administrator to downgrade and prints no notice of its own. Nothing is lost: our
		// limits are stricter, and the notice above is ours. The spec makes no platform-notice claim.
		await expect( page.locator( '#adminmenu' ), 'no Plugins menu: our limits, not the platform\'s' ).not.toContainText( 'Plugins' );

		const lines = await auditSince( WEB, before );
		const setup = lines.find( ( e ) => 'two_factor_setup_session' === e.event && e.user_id === ids.target );
		expect( setup ).toBeTruthy();
		expect( setup.via ).toBe( 'enroll' );
	} );

	test( 'a wrong or reused form token on the setup page is expired (400), not a session', async ( { page, context } ) => {
		setSettings( CLI, { require_2fa: true, two_factor_unenrolled: 'enroll' } );
		await signInToChallenge( page, BASE, TARGET );
		const response = await context.request.post( `${ BASE }/wp-login.php?action=${ CHALLENGE_ACTION }`, {
			form: { vip_sso_2fa_token: 'not-the-token', vip_sso_2fa_setup: '1' },
			maxRedirects: 0,
		} );
		expect( response.status() ).toBe( 400 );
		expect( await response.text() ).toContain( 'This sign-in has expired' );
		expect( await hasLoggedInCookie( context, BASE ) ).toBe( false );
	} );
} );

test.describe( '10. scope admins', () => {
	test( 'an unenrolled editor signs in normally, an enrolled editor is challenged, and the exemption ends if the editor becomes an administrator', async ( { browser } ) => {
		setSettings( CLI, { require_2fa: true, two_factor_scope: 'admins' } );

		// Out of scope and unenrolled: a normal session, no challenge.
		const plain = await browser.newContext();
		let cookie = '';
		try {
			const page = await plain.newPage();
			await loginViaKeycloak( page, BASE, EDITOR );
			expect( page.url(), 'no challenge' ).not.toContain( `action=${ CHALLENGE_ACTION }` );
			await expect( page.locator( '#wp-admin-bar-my-account' ) ).toBeVisible();
			cookie = await cookieHeaderFor( plain, BASE );

			// It is accepted only while the user stays out of scope.
			const request = plain.request;
			const ok = await request.get( `${ BASE }/wp-admin/`, { maxRedirects: 0 } );
			expect( ok.status(), 'the exempt session works' ).toBe( 200 );

			wp( CLI, `user set-role ${ ids.editor } administrator` );
			const before = auditEvents( WEB ).length;
			const refused = await request.get( `${ BASE }/wp-admin/`, { maxRedirects: 0 } );
			expect( refused.status(), 'now in scope and unchallenged: refused' ).toBe( 302 );
			expect( cookie ).toBeTruthy();
			const lines = await auditSince( WEB, before );
			expect( lines.some( ( e ) => 'two_factor_session_refused' === e.event && 'exempt_in_scope' === e.reason && e.user_id === ids.editor ) ).toBe( true );
		} finally {
			wp( CLI, `user set-role ${ ids.editor } editor` );
			await plain.close();
		}

		// Enrolled: challenged whatever the scope (D4).
		const { secret } = seedTotp( CLI, ids.editor );
		const enrolled = await browser.newContext();
		try {
			const page = await enrolled.newPage();
			await signInToChallenge( page, BASE, EDITOR );
			await expect( page.locator( '#authcode' ) ).toBeVisible();
			clearTotpHistory( CLI, ids.editor );
			await submitCode( page, totp( secret ) );
			await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
			await expect( page.locator( '#wp-admin-bar-my-account' ) ).toBeVisible();
		} finally {
			await enrolled.close();
		}
	} );
} );

test.describe( '16. axe: the user-edit row and the setup page', () => {
	const TAGS = [ 'wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa' ];
	// Query Monitor's admin bar item and the VIP "A8C Debug" badge are VIP mu-plugin markup (see accessibility.spec.js).
	// The user-edit screen also carries the Two Factor plugin's own provider select, which has no
	// accessible name (axe select-name): that markup is the plugin's, not this one's, so it is excluded too.
	const clean = async ( page, label ) => {
		const results = await new AxeBuilder( { page } ).withTags( TAGS ).exclude( '#wp-admin-bar-query-monitor' ).exclude( '#wp-admin-bar-root-default' ).exclude( 'select[name="_two_factor_provider"]' ).analyze();
		const ours = results.violations
			.map( ( v ) => ( { id: v.id, nodes: v.nodes.filter( ( n ) => ! n.html.includes( 'a8c-debug' ) ).map( ( n ) => n.target.join( ' ' ) ) } ) )
			.filter( ( v ) => v.nodes.length );
		expect( ours, `${ label }: axe WCAG 2.2 AA violations` ).toEqual( [] );
	};

	test( 'the Setup pass row on the user-edit screen and the setup page', async ( { browser } ) => {
		setSettings( CLI, { require_2fa: true } );
		const granter = seedTotp( CLI, ids.granter );

		const adminContext = await browser.newContext();
		try {
			const admin = await adminContext.newPage();
			await signInToChallenge( admin, BASE, GRANTER );
			await submitCode( admin, totp( granter.secret ) );
			await admin.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
			await admin.goto( `${ BASE }/wp-admin/user-edit.php?user_id=${ ids.target }` );
			await expect( admin.getByRole( 'heading', { name: 'SSO two-factor setup' } ) ).toBeVisible();
			const button = admin.getByRole( 'button', { name: /Allow setup for/ } );
			expect( await button.getAttribute( 'aria-describedby' ), 'the button is described by the status text' ).toBe( 'vip-sso-2fa-setup-status' );
			await clean( admin, 'user-edit screen, setup pass row' );
		} finally {
			await adminContext.close();
		}

		setSettings( CLI, { two_factor_unenrolled: 'enroll' } );
		const userContext = await browser.newContext();
		try {
			const page = await userContext.newPage();
			await signInToChallenge( page, BASE, TARGET );
			await expect( page.getByRole( 'heading', { name: SETUP_HEADING } ) ).toBeVisible();
			await clean( page, 'two-factor setup page' );
		} finally {
			await userContext.close();
		}
	} );
} );
