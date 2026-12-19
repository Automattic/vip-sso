// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, wp, auditEvents, KC } = require( './helpers' );
const {
	CHALLENGE_ACTION,
	TOTP_PROVIDER,
	BACKUP_PROVIDER,
	totp,
	wrongCode,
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
 * 0.17.0, opt-in WordPress two-factor after SAML sign-in, on the real VIP mu-plugins stack
 * (plan 11, specs 1 to 6). The default instance (8090): optional SSO, Keycloak realm
 * vip-e2e, VIP's real two-factor.php and Two Factor 0.14.2.
 *
 * The user is `admin-sso-user` (CMS-Admins, an administrator). A first sign-in with the option
 * off makes the account; the authenticator is then seeded with user meta the way Two Factor
 * stores one, and the option is switched on through the settings array (the screen's storage).
 * Codes come from an RFC 6238 generator on Node's crypto (two-factor.js). Nothing here waits
 * for a clock: Two Factor's backoff is set by writing its own user meta, never by sleeping,
 * and TOTP's "one step, one use" rule is cleared between sign-ins.
 *
 * Audit assertions look for lines by event and the fields named here only: a line may gain
 * fields (Lessons 0.13.0).
 */
const BASE = 'http://localhost:8090';
const WEB = 'wordpress';
const CLI = 'cli';
const USERNAME = 'admin-sso-user';
const DEEP_LINK = `${ BASE }/wp-admin/edit.php?post_type=page`;
const EXPIRED = 'This sign-in has expired. Sign in again.';

test.describe.configure( { mode: 'serial' } );

/** @type {number} */
let userId;

function resetInstance() {
	try { clearTwoFactorSettings( CLI ); } catch ( e ) { /* best effort */ }
	for ( const opt of [ 'e2e_2fa_enforce', 'e2e_2fa_filter_off', 'e2e_2fa_disable', 'e2e_env_overrides' ] ) {
		try { wp( CLI, `option delete ${ opt }` ); } catch ( e ) { /* absent */ }
	}
	if ( userId ) {
		resetUser( CLI, userId );
	}
}

/** Challenge on, the user holding an authenticator (and optionally recovery codes). */
function requireTwoFactor( seed = {} ) {
	setSettings( CLI, { require_2fa: true } );
	return seedTotp( CLI, userId, seed );
}

test.beforeAll( async ( { browser, request } ) => {
	resetInstance();
	userId = await provisionUser( browser, request, { base: BASE, cli: CLI, username: USERNAME, groups: [ 'CMS-Admins' ] } );
} );

test.beforeEach( () => {
	resetInstance();
} );

test.afterAll( () => {
	resetInstance();
} );

test.describe( 'opt-in two-factor after SAML sign-in (8090)', () => {
	test( '1. option off: an administrator with an authenticator signs in with no challenge (0.16.0 unchanged)', async ( { page } ) => {
		seedTotp( CLI, userId );
		const before = auditEvents( WEB ).length;

		await loginViaKeycloak( page, BASE, USERNAME );

		await expect( page.locator( '#wp-admin-bar-my-account' ), 'signed in' ).toBeVisible();
		expect( page.url(), 'never saw the challenge' ).not.toContain( `action=${ CHALLENGE_ACTION }` );

		const lines = await auditSince( WEB, before );
		expect( lines.some( ( e ) => 'two_factor_challenge_issued' === e.event ), 'no challenge issued' ).toBe( false );
		const login = lines.find( ( e ) => 'login' === e.event && e.user_id === userId );
		expect( login, 'a login line for the user' ).toBeTruthy();
		expect( login.two_factor, 'a plain SSO login carries no two_factor flag' ).toBeFalsy();
	} );

	test( '2. on: the challenge appears, the RelayState deep link is where the code lands, and the session carries SAML data (SP-initiated SLO reaches Keycloak)', async ( { page, context } ) => {
		const { secret } = requireTwoFactor();
		const before = auditEvents( WEB ).length;

		await signInToChallenge( page, BASE, USERNAME, { redirectTo: DEEP_LINK } );

		// The challenge page: our form over Two Factor's own provider markup.
		await expect( page.getByRole( 'heading', { name: 'Two-factor authentication', level: 2 } ) ).toBeVisible(); // WP 7.1 also prints a screen-reader h1 with the title.
		await expect( page.locator( '#authcode' ), 'a labeled one-time-code field' ).toHaveAttribute( 'autocomplete', 'one-time-code' );
		await expect( page.getByLabel( 'Authentication Code:' ) ).toBeVisible();
		await expect( page.getByRole( 'link', { name: 'Cancel sign-in' } ) ).toBeVisible();
		expect( await hasLoggedInCookie( context, BASE ), 'no WordPress session before the code' ).toBe( false );

		// The challenge cookie: per site, HttpOnly, SameSite Lax, ten minutes.
		const cookie = ( await context.cookies( BASE ) ).find( ( c ) => 'vip_sso_2fa_1' === c.name );
		expect( cookie, 'the challenge cookie is set' ).toBeTruthy();
		expect( cookie.httpOnly ).toBe( true );
		expect( cookie.sameSite ).toBe( 'Lax' );
		expect( cookie.path ).toBe( '/' );

		const record = challengeRecord( CLI, userId );
		expect( record ).toEqual( { exists: true, site: 1, outcome: 'challenge' } );

		clearTotpHistory( CLI, userId );
		await submitCode( page, totp( secret ) );
		await page.waitForURL( /\/wp-admin\/edit\.php\?post_type=page/, { timeout: 15000 } );

		expect( page.url(), 'the user lands where the sign-in was headed' ).toBe( DEEP_LINK );
		await expect( page.locator( '#wp-admin-bar-my-account' ) ).toBeVisible();
		expect( challengeRecord( CLI, userId ).exists, 'the record is deleted on use' ).toBe( false );
		expect( ( await context.cookies( BASE ) ).some( ( c ) => 'vip_sso_2fa_1' === c.name ), 'the challenge cookie is cleared' ).toBe( false );

		// The session has the SAML data SLO needs, plus the two-factor markers.
		const keys = sessionKeys( CLI, userId ).flat();
		for ( const key of [ 'vip_saml', 'vip_saml_site', 'vip_saml_name_id', 'vip_saml_session_index', 'vip_saml_2fa', 'two-factor-login', 'two-factor-provider' ] ) {
			expect( keys, `the session carries ${ key }` ).toContain( key );
		}
		expect( keys, 'the held-session marker is not on the real session' ).not.toContain( 'vip_saml_2fa_pending' );

		// Audit: issued, then passed, then the login line, in that order, and the login says it passed a factor.
		const lines = await auditSince( WEB, before );
		const index = ( event ) => lines.findIndex( ( e ) => event === e.event && e.user_id === userId );
		expect( index( 'two_factor_challenge_issued' ), 'issued' ).toBeGreaterThanOrEqual( 0 );
		expect( index( 'two_factor_passed' ), 'passed' ).toBeGreaterThan( index( 'two_factor_challenge_issued' ) );
		expect( index( 'login' ), 'the login line is written when the code passes, not at the ACS' ).toBeGreaterThan( index( 'two_factor_challenge_issued' ) );
		expect( lines[ index( 'two_factor_passed' ) ].provider ).toBe( TOTP_PROVIDER );
		expect( lines[ index( 'login' ) ].two_factor ).toBe( true );
		expect( JSON.stringify( lines ), 'no secret or code in any line' ).not.toContain( secret );

		// SP-initiated single logout still finds the session: a LogoutRequest goes to Keycloak.
		const visited = [];
		page.on( 'request', ( r ) => visited.push( r.url() ) );
		const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
		await page.goto( /** @type {string} */ ( href ) );
		expect( visited.some( ( u ) => u.startsWith( `${ KC }/realms/vip-e2e/protocol/saml` ) && u.includes( 'SAMLRequest=' ) ), 'a LogoutRequest went to the IdP' ).toBe( true );
		await page.goto( `${ BASE }/wp-admin/` );
		await expect( page, 'the WordPress session is gone' ).toHaveURL( /wp-login\.php/ );
	} );

	test( '3. a wrong code is refused, Two Factor\'s backoff holds a right one off, and the right code passes once the wait is over', async ( { page } ) => {
		const { secret } = requireTwoFactor();
		const before = auditEvents( WEB ).length;

		await signInToChallenge( page, BASE, USERNAME );

		await submitCode( page, wrongCode( secret ) );
		await expect( page.locator( '#login_error' ), 'the failure is announced in an alert region' ).toContainText( 'Invalid verification code' );
		await expect( page.locator( '#login_error' ) ).toHaveAttribute( 'role', 'alert' );

		// Two Factor's backoff doubles per failure from one second. Writing its own
		// attempt count and last-failure time stands in for the failures and the
		// clock (no sleeping): with eight failures the next attempt is 256 s away.
		evalJson( CLI, [
			`update_user_meta( ${ userId }, Two_Factor_Core::USER_FAILED_LOGIN_ATTEMPTS_KEY, 8 );`,
			`update_user_meta( ${ userId }, Two_Factor_Core::USER_RATE_LIMIT_KEY, time() );`,
			'echo "E2E:true";',
		].join( ' ' ) );

		await submitCode( page, totp( secret ) );
		await expect( page.locator( '#login_error' ), 'a correct code is held off by the backoff and not checked (PA-222)' ).toContainText( 'Too many attempts in a short time. Your code was not checked.' );
		expect( page.url(), 'still on the challenge' ).toContain( `action=${ CHALLENGE_ACTION }` );

		// The wait is over: Two Factor reads the last-failure time, so removing it is the wait.
		evalJson( CLI, `delete_user_meta( ${ userId }, Two_Factor_Core::USER_RATE_LIMIT_KEY ); echo "E2E:true";` );

		await submitCode( page, totp( secret ) );
		await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wp-admin-bar-my-account' ) ).toBeVisible();

		const lines = await auditSince( WEB, before );
		const failed = lines.filter( ( e ) => 'two_factor_failed' === e.event && e.user_id === userId );
		expect( failed.length, 'only the wrong code is judged and audited; the held-off one is not (PA-222)' ).toBe( 1 );
		expect( failed[ 0 ].count, 'the count only, never the code; the held-off submission spent no attempt' ).toBe( 1 );
		expect( lines.some( ( e ) => 'two_factor_passed' === e.event && e.user_id === userId ), 'then passed' ).toBe( true );
	} );

	test( '3b. a recovery code passes the challenge from the alternative link, and Cancel ends the sign-in at home', async ( { page, browser } ) => {
		const { backupCodes } = requireTwoFactor( { backup: 2 } );
		expect( backupCodes ).toHaveLength( 2 );

		await signInToChallenge( page, BASE, USERNAME );
		await page.getByRole( 'link', { name: 'Use a recovery code' } ).click();
		await expect( page.locator( 'input[name="two-factor-backup-code"]' ) ).toBeVisible();
		await submitCode( page, backupCodes[ 0 ] );
		await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wp-admin-bar-my-account' ) ).toBeVisible();
		expect( ( await sessionKeys( CLI, userId ) ).flat() ).toContain( 'vip_saml_2fa' );

		// Cancel: a second sign-in in a fresh context, abandoned.
		const other = await browser.newContext();
		try {
			const second = await other.newPage();
			await signInToChallenge( second, BASE, USERNAME );
			await second.getByRole( 'link', { name: 'Cancel sign-in' } ).click();
			await expect( second, 'cancel is local: back to the home page' ).toHaveURL( new RegExp( `^${ BASE }/?$` ) );
			expect( challengeRecord( CLI, userId ).exists, 'the record is gone' ).toBe( false );
			expect( await hasLoggedInCookie( other, BASE ) ).toBe( false );

			await second.goto( `${ BASE }/wp-login.php?action=${ CHALLENGE_ACTION }` );
			await expect( second.getByText( EXPIRED ), 'the challenge URL no longer works' ).toBeVisible();
		} finally {
			await other.close();
		}
	} );

	test( '3c. a form token works once: the page\'s old token, replayed after a refused code, ends the challenge', async ( { page, context } ) => {
		const { secret } = requireTwoFactor();
		await signInToChallenge( page, BASE, USERNAME );

		const oldToken = await page.locator( 'input[name="vip_sso_2fa_token"]' ).inputValue();
		expect( oldToken.length, 'a long random token' ).toBeGreaterThan( 30 );

		await submitCode( page, wrongCode( secret ) );
		await expect( page.locator( '#login_error' ) ).toBeVisible();
		const freshToken = await page.locator( 'input[name="vip_sso_2fa_token"]' ).inputValue();
		expect( freshToken, 'every render has its own token' ).not.toBe( oldToken );

		// The right code with the page's first token: the token is spent, the challenge ends.
		const replay = await context.request.post( `${ BASE }/wp-login.php?action=${ CHALLENGE_ACTION }`, {
			form: { provider: TOTP_PROVIDER, vip_sso_2fa_token: oldToken, authcode: totp( secret ) },
			maxRedirects: 0,
		} );
		expect( replay.status() ).toBe( 400 );
		expect( await replay.text() ).toContain( EXPIRED );
		expect( challengeRecord( CLI, userId ).exists, 'a bad token deletes the record' ).toBe( false );
		expect( await hasLoggedInCookie( context, BASE ) ).toBe( false );
	} );

	test( '4. with every cookie captured during the challenge, wp-admin, REST, admin-ajax and the front end are all anonymous', async ( { page, context, request } ) => {
		const { secret } = requireTwoFactor();
		await signInToChallenge( page, BASE, USERNAME );

		const cookie = await cookieHeaderFor( context, BASE );
		expect( cookie, 'the challenge cookie is among them' ).toContain( 'vip_sso_2fa_1=' );
		const headers = { Cookie: cookie };

		const adminResponse = await request.get( `${ BASE }/wp-admin/`, { headers, maxRedirects: 0 } );
		expect( adminResponse.status(), 'wp-admin redirects to sign-in' ).toBe( 302 );
		expect( adminResponse.headers().location || '' ).toMatch( /wp-login\.php/ );

		const profile = await request.get( `${ BASE }/wp-admin/profile.php`, { headers, maxRedirects: 0 } );
		expect( profile.status() ).toBe( 302 );

		const me = await request.get( `${ BASE }/wp-json/wp/v2/users/me`, { headers } );
		expect( me.status(), 'REST has no user' ).toBe( 401 );
		expect( ( await me.json() ).code ).toBe( 'rest_not_logged_in' );

		const nonce = await request.get( `${ BASE }/wp-admin/admin-ajax.php?action=rest-nonce`, { headers } );
		expect( ( await nonce.text() ).trim(), 'no REST nonce is issued without a session' ).not.toMatch( /^[0-9a-f]{10}$/ );

		const heartbeat = await request.post( `${ BASE }/wp-admin/admin-ajax.php`, { headers, form: { action: 'heartbeat', _nonce: 'x', data: '{}' } } );
		expect( await heartbeat.text(), 'the heartbeat does not see a logged-in user' ).not.toContain( '"wp-auth-check":true' );

		const front = await request.get( `${ BASE }/`, { headers } );
		expect( await front.text(), 'no signed-in admin bar on the front end (an anonymous page can show a bar with no account node)' ).not.toContain( 'wp-admin-bar-my-account' );

		// Posting to Two Factor's own endpoint does not mint a session: it knows nothing of our record.
		const posted = await request.post( `${ BASE }/wp-login.php?action=validate_2fa`, {
			headers,
			form: { 'wp-auth-id': String( userId ), 'wp-auth-nonce': 'x', provider: TOTP_PROVIDER, authcode: totp( secret ) },
			maxRedirects: 0,
		} );
		expect( JSON.stringify( posted.headersArray() ), 'no session cookie from it' ).not.toContain( 'wordpress_logged_in' );
		expect( posted.headers().location || '', 'and no way into wp-admin' ).not.toContain( '/wp-admin' );

		// Control: the same requests are NOT anonymous once the code has passed (the checks above are not vacuous).
		clearTotpHistory( CLI, userId );
		await submitCode( page, totp( secret ) );
		await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
		const after = await cookieHeaderFor( context, BASE );
		const allowed = await request.get( `${ BASE }/wp-admin/profile.php`, { headers: { Cookie: after }, maxRedirects: 0 } );
		expect( allowed.status(), 'the real session opens wp-admin' ).toBe( 200 );
		const realNonce = ( await ( await request.get( `${ BASE }/wp-admin/admin-ajax.php?action=rest-nonce`, { headers: { Cookie: after } } ) ).text() ).trim();
		expect( realNonce ).toMatch( /^[0-9a-f]{10}$/ );
		const meNow = await request.get( `${ BASE }/wp-json/wp/v2/users/me`, { headers: { Cookie: after, 'X-WP-Nonce': realNonce } } );
		expect( meNow.status() ).toBe( 200 );
	} );

	test( '5. a session from before the option was turned on is refused, cookie by cookie, and the user signs in again with a code', async ( { page, context, request } ) => {
		// Option off: a plain SSO sign-in, and its cookies.
		const { secret } = seedTotp( CLI, userId );
		await loginViaKeycloak( page, BASE, USERNAME );
		const all = await context.cookies(); // not ( BASE ): the auth cookie's path is /wp-admin, so a URL filter leaves it out.
		const named = ( pattern ) => all.filter( ( c ) => pattern.test( c.name ) ).map( ( c ) => `${ c.name }=${ c.value }` ).join( '; ' );
		const both = [ named( /^wordpress_[0-9a-f]{32}$/ ), named( /^wordpress_logged_in_[0-9a-f]{32}$/ ) ].join( '; ' );
		const authOnly = named( /^wordpress_[0-9a-f]{32}$/ );
		const loggedInOnly = named( /^wordpress_logged_in_[0-9a-f]{32}$/ );
		expect( authOnly && loggedInOnly, 'the sign-in set both cookies' ).toBeTruthy();

		// Control, option still off: the cookies are a working session.
		const control = await request.get( `${ BASE }/wp-admin/`, { headers: { Cookie: both }, maxRedirects: 0 } );
		expect( control.status(), 'control: the session opens wp-admin' ).toBe( 200 );
		expect( await ( await request.get( `${ BASE }/`, { headers: { Cookie: loggedInOnly } } ) ).text(), 'control: the logged-in cookie alone shows the signed-in admin bar' ).toContain( 'wp-admin-bar-my-account' );

		// Turn the option on: the same session ends (D8), whichever cookie is sent.
		setSettings( CLI, { require_2fa: true } );
		const before = auditEvents( WEB ).length;

		for ( const [ label, header ] of /** @type {Array<[string, string]>} */ ( [ [ 'both cookies', both ], [ 'the auth cookie alone', authOnly ], [ 'the logged-in cookie alone', loggedInOnly ] ] ) ) {
			const admin = await request.get( `${ BASE }/wp-admin/`, { headers: { Cookie: header }, maxRedirects: 0 } );
			expect( admin.status(), `wp-admin with ${ label } is redirected, not served` ).toBe( 302 );
			expect( admin.headers().location || '', `wp-admin with ${ label } goes to sign-in` ).toMatch( /wp-login\.php/ );
			const front = await request.get( `${ BASE }/`, { headers: { Cookie: header } } );
			expect( await front.text(), `the front end with ${ label } shows no signed-in admin bar` ).not.toContain( 'wp-admin-bar-my-account' );
		}

		const lines = await auditSince( WEB, before );
		expect(
			lines.filter( ( e ) => 'two_factor_session_refused' === e.event && e.user_id === userId ).map( ( e ) => e.reason ),
			'refused as an unchallenged SAML session'
		).toContain( 'unchallenged' );

		// The browser follows to sign-in; a fresh SSO sign-in is challenged and the code gets the user in.
		await page.goto( `${ BASE }/wp-admin/` );
		await expect( page ).toHaveURL( /wp-login\.php/ );
		clearTotpHistory( CLI, userId );
		await signInToChallenge( page, BASE, USERNAME );
		await submitCode( page, totp( secret ) );
		await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wp-admin-bar-my-account' ) ).toBeVisible();
	} );

	test( '6. a second SAML sign-in in another browser voids the first challenge: the latest wins', async ( { browser } ) => {
		const { secret } = requireTwoFactor();
		const first = await browser.newContext();
		const second = await browser.newContext();

		try {
			const pageA = await first.newPage();
			const pageB = await second.newPage();
			await signInToChallenge( pageA, BASE, USERNAME );
			await signInToChallenge( pageB, BASE, USERNAME );
			expect( challengeRecord( CLI, userId ), 'one record per user' ).toEqual( { exists: true, site: 1, outcome: 'challenge' } );

			// A's cookie no longer matches the record: a correct code from A gets nothing.
			const before = auditEvents( WEB ).length;
			const response = pageA.waitForResponse( ( r ) => r.url().includes( `action=${ CHALLENGE_ACTION }` ) && 'POST' === r.request().method() );
			await submitCode( pageA, totp( secret ) );
			expect( ( await response ).status() ).toBe( 400 );
			await expect( pageA.getByText( EXPIRED ) ).toBeVisible();
			expect( await hasLoggedInCookie( first, BASE ), 'A has no session' ).toBe( false );
			await pageA.goto( `${ BASE }/wp-admin/` );
			await expect( pageA ).toHaveURL( /wp-login\.php/ );
			expect( challengeRecord( CLI, userId ).exists, 'A\'s attempt did not delete B\'s pending challenge' ).toBe( true );

			const lines = await auditSince( WEB, before );
			expect( lines.some( ( e ) => 'two_factor_refused' === e.event && 'expired' === e.reason ), 'audited as expired' ).toBe( true );

			// B, the latest, passes.
			clearTotpHistory( CLI, userId );
			await submitCode( pageB, totp( secret ) );
			await pageB.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
			await expect( pageB.locator( '#wp-admin-bar-my-account' ) ).toBeVisible();
		} finally {
			await first.close();
			await second.close();
		}
	} );
} );

// The recovery-code provider is part of the accepted set (D5); its key is pinned here so a rename in Two Factor fails loudly.
test.describe( 'provider keys', () => {
	test( 'the keys the specs and the plugin rely on exist in the pinned Two Factor', () => {
		const present = evalJson( CLI, 'echo "E2E:" . wp_json_encode( array( class_exists( "Two_Factor_Totp" ), class_exists( "Two_Factor_Backup_Codes" ) ) );' );
		expect( present ).toEqual( [ true, true ] );
		expect( [ TOTP_PROVIDER, BACKUP_PROVIDER ] ).toEqual( [ 'Two_Factor_Totp', 'Two_Factor_Backup_Codes' ] );
	} );
} );
