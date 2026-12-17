// @ts-check
const crypto = require( 'crypto' );
const { test, expect } = require( '@playwright/test' );
const { wp, wpResult, auditEvents } = require( './helpers' );
const {
	CHALLENGE_ACTION,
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
	hasLoggedInCookie,
	auditSince,
	provisionUser,
} = require( './two-factor' );

/**
 * 0.17.0 fix batch r1, lane D: the live checks for four red-team and review findings, on the
 * default instance (8090), against the fixed behavior in redteam-0.17.0-validated.md.
 *
 * - RT-P-01: a setup session's limits hold when the request carries only the auth cookie, or
 *   the auth cookie plus a forged logged-in token. Email change (profile screen), REST
 *   password change, application-password creation and an admin screen that needs more than
 *   read are all refused, and the stored values do not move.
 * - RT-P-03: five parallel POSTs with one challenge form token and a wrong code are processed
 *   at most once; the fifth failure of a challenge ends it and a new one needs a fresh sign-in.
 * - Q8: `admin-post.php?action=vip_sso_2fa_setup` with no nonce, or with a nonce made for
 *   another target user, is refused and stores no pass.
 *
 * RT-P-07 (a setup cookie on a sibling site) and Q13 (network-mode delegation) are in
 * two-factor-multisite.spec.js, on the instances that have siblings.
 *
 * On plain HTTP the auth cookie is `wordpress_<hash>`; on HTTPS it is `wordpress_sec_<hash>`
 * (SECURE_AUTH). The spec matches either name.
 *
 * Accounts: `admin-sso-user` signs in with a code and is the administrator who posts to
 * admin-post.php; `bind-admin-user` is the unenrolled target; `editor-user` is the challenge
 * user for RT-P-03 and the owner of the foreign nonce in Q8.
 */
const BASE = 'http://localhost:8090';
const WEB = 'wordpress';
const CLI = 'cli';
const GRANTER = 'admin-sso-user';
const TARGET = 'bind-admin-user';
const EDITOR = 'editor-user';
const SETUP_HEADING = 'Set up two-factor authentication to continue';
const EXPIRED = 'This sign-in has expired. Sign in again.';
const NEW_EMAIL = 'rtp01-changed@example.test';
const NEW_PASSWORD = 'a-setup-session-test-value-1';

test.describe.configure( { mode: 'serial' } );

/** @type {{ granter: number, target: number, editor: number }} */
const ids = { granter: 0, target: 0, editor: 0 };

function resetInstance() {
	try { clearTwoFactorSettings( CLI ); } catch ( e ) { /* best effort */ }
	for ( const id of Object.values( ids ) ) {
		if ( id ) {
			resetUser( CLI, id );
		}
	}
	if ( ids.target ) {
		wpResult( CLI, `user update ${ ids.target } --user_email=${ TARGET }@example.test` );
		evalJson( CLI, [
			`foreach ( WP_Application_Passwords::get_user_application_passwords( ${ ids.target } ) as $p ) { WP_Application_Passwords::delete_application_password( ${ ids.target }, $p["uuid"] ); }`,
			'echo "E2E:true";',
		].join( ' ' ) );
	}
}

/** The pass meta, or null. */
function passState( id ) {
	return evalJson( CLI, [
		`$p = get_user_meta( ${ id }, "_vip_sso_2fa_setup_pass", true );`,
		'echo "E2E:" . wp_json_encode( is_array( $p ) ? array( "live" => (int) $p["until"] > time(), "site" => (int) $p["site"] ) : null );',
	].join( ' ' ) );
}

/** What a setup session must not be able to change, read from the database. */
function accountState( id ) {
	return evalJson( CLI, [
		`$u = get_userdata( ${ id } );`,
		'echo "E2E:" . wp_json_encode( array(',
		'"email" => $u->user_email,',
		'"hash" => $u->user_pass,',
		`"pending" => (bool) get_user_meta( ${ id }, "_new_email", true ),`,
		`"app_passwords" => count( WP_Application_Passwords::get_user_application_passwords( ${ id } ) ),`,
		') );',
	].join( ' ' ) );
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

// --- RT-P-01 -------------------------------------------------------------------------

test.describe( 'RT-P-01: a setup session keeps its limits without a trustworthy logged-in cookie', () => {
	test( 'RT-P-01: auth cookie only, and auth cookie plus a forged logged-in token, change nothing', async ( { browser } ) => {
		test.setTimeout( 180000 );
		setSettings( CLI, { require_2fa: true } );
		wp( CLI, `vip-sso two-factor allow-setup ${ ids.target } --hours=1` );

		// A real setup session, made through the real setup page.
		const owner = await browser.newContext();
		try {
			const page = await owner.newPage();
			await signInToChallenge( page, BASE, TARGET );
			await expect( page.getByRole( 'heading', { name: SETUP_HEADING } ) ).toBeVisible();
			await page.getByRole( 'button', { name: 'Continue to set up' } ).click();
			await page.waitForURL( /\/wp-admin\/profile\.php/, { timeout: 15000 } );
			expect( ( await sessionKeys( CLI, ids.target ) ).flat(), 'a setup session' ).toContain( 'vip_saml_2fa_setup' );

			const jar = ( await owner.cookies() ).filter( ( c ) => /^wordpress_/.test( c.name ) );
			const auth = jar.filter( ( c ) => /^wordpress_(sec_)?[0-9a-f]{32}$/.test( c.name ) );
			const loggedIn = jar.filter( ( c ) => /^wordpress_logged_in_[0-9a-f]{32}$/.test( c.name ) );
			expect( auth.length, 'the session has an auth cookie' ).toBeGreaterThan( 0 );
			expect( loggedIn.length, 'and one logged-in cookie' ).toBe( 1 );

			/** The logged-in cookie with its session-token element replaced by random bytes. */
			const forged = loggedIn.map( ( c ) => {
				const parts = decodeURIComponent( c.value ).split( '|' );
				expect( parts.length, 'the logged-in cookie has four elements' ).toBe( 4 );
				parts[ 2 ] = crypto.randomBytes( 22 ).toString( 'hex' );
				parts[ 3 ] = crypto.randomBytes( 32 ).toString( 'hex' );
				return { ...c, value: encodeURIComponent( parts.join( '|' ) ) };
			} );

			const variants = [
				{ label: 'auth cookie only', cookies: auth },
				{ label: 'auth cookie plus a forged logged-in token', cookies: [ ...auth, ...forged ] },
			];
			const before = accountState( ids.target );
			expect( before.app_passwords ).toBe( 0 );

			for ( const variant of variants ) {
				const attacker = await browser.newContext();
				try {
					await attacker.addCookies( variant.cookies );
					const label = variant.label;

					// REST: the nonce is asked for with the same cookies, so it matches whatever token the server derives.
					const nonceReply = await attacker.request.get( `${ BASE }/wp-admin/admin-ajax.php?action=rest-nonce`, { maxRedirects: 0 } );
					const text = ( await nonceReply.text() ).trim();
					const headers = /^[0-9a-f]{10}$/.test( text ) ? { 'X-WP-Nonce': text } : {};

					const password = await attacker.request.post( `${ BASE }/wp-json/wp/v2/users/me`, { headers, maxRedirects: 0, form: { password: NEW_PASSWORD } } );
					expect( password.ok(), `${ label }: REST password change is refused (${ password.status() })` ).toBe( false );

					const restEmail = await attacker.request.post( `${ BASE }/wp-json/wp/v2/users/me`, { headers, maxRedirects: 0, form: { email: NEW_EMAIL } } );
					expect( restEmail.ok(), `${ label }: REST email change is refused (${ restEmail.status() })` ).toBe( false );

					const appPassword = await attacker.request.post( `${ BASE }/wp-json/wp/v2/users/me/application-passwords`, { headers, maxRedirects: 0, form: { name: 'e2e-rtp01' } } );
					expect( appPassword.ok(), `${ label }: application-password creation is refused (${ appPassword.status() })` ).toBe( false );

					// The profile screen, through the real form: whatever it shows, the address must not move.
					const page2 = await attacker.newPage();
					await page2.goto( `${ BASE }/wp-admin/profile.php` );
					if ( await page2.locator( '#email' ).count() ) {
						await page2.locator( '#email' ).fill( NEW_EMAIL );
						await page2.locator( '#submit' ).click();
						await page2.waitForLoadState( 'load' );
					}

					// An admin screen that needs more than read.
					for ( const screen of [ 'plugins.php', 'users.php', 'options-general.php' ] ) {
						const reply = await page2.goto( `${ BASE }/wp-admin/${ screen }` );
						const status = /** @type {import('@playwright/test').Response} */ ( reply ).status();
						expect( [ 302, 401, 403 ], `${ label }: ${ screen } is refused (${ status })` ).toContain( status );
					}
					await page2.close();

					expect( accountState( ids.target ), `${ label }: nothing about the account moved` ).toEqual( before );
				} finally {
					await attacker.close();
				}
			}
		} finally {
			await owner.close();
		}
	} );
} );

// --- RT-P-03 -------------------------------------------------------------------------

test.describe( 'RT-P-03: one challenge form token is processed once; the fifth failure ends the challenge', () => {
	test( 'RT-P-03: five parallel POSTs with one form token and a wrong code are processed at most once', async ( { browser } ) => {
		test.setTimeout( 120000 );
		setSettings( CLI, { require_2fa: true } );
		const { secret } = seedTotp( CLI, ids.editor );
		const before = auditEvents( WEB ).length;

		const context = await browser.newContext();
		try {
			const page = await context.newPage();
			await signInToChallenge( page, BASE, EDITOR );
			await expect( page.locator( '#authcode' ) ).toBeVisible();

			const form = await page.evaluate( () => {
				const el = /** @type {HTMLFormElement} */ ( document.querySelector( '#loginform' ) );
				/** @type {Record<string, string>} */ const fields = {};
				new FormData( el ).forEach( ( value, key ) => {
					fields[ key ] = String( value );
				} );
				return { action: el.action, fields };
			} );
			expect( Object.keys( form.fields ), 'the form carries the code and the one-use token' ).toEqual( expect.arrayContaining( [ 'authcode', 'vip_sso_2fa_token' ] ) );
			form.fields.authcode = wrongCode( secret );

			const replies = await Promise.all( [ 1, 2, 3, 4, 5 ].map( () => context.request.post( form.action, { form: form.fields, maxRedirects: 0 } ) ) );
			const bodies = await Promise.all( replies.map( ( r ) => r.text() ) );
			const processed = bodies.filter( ( b ) => ! b.includes( EXPIRED ) );
			expect( processed.length, 'at most one POST reached the code check; the rest are refused as replays' ).toBeLessThanOrEqual( 1 );
			expect( await hasLoggedInCookie( context, BASE ), 'a wrong code makes no session' ).toBe( false );

			const lines = await auditSince( WEB, before );
			const failed = lines.filter( ( e ) => 'two_factor_failed' === e.event && e.user_id === ids.editor );
			expect( failed.length, 'one failure was counted, not five' ).toBe( 1 );
			const failures = evalJson( CLI, `echo "E2E:" . wp_json_encode( (int) get_user_meta( ${ ids.editor }, "_two_factor_failed_login_attempts", true ) );` );
			expect( failures, 'Two Factor counted one failed attempt' ).toBeLessThanOrEqual( 1 );
		} finally {
			await context.close();
		}
	} );

	test( 'RT-P-03: the fifth failure ends the challenge, and a new one needs a fresh sign-in', async ( { browser } ) => {
		test.setTimeout( 180000 );
		setSettings( CLI, { require_2fa: true } );
		const { secret } = seedTotp( CLI, ids.editor );
		const before = auditEvents( WEB ).length;

		const context = await browser.newContext();
		try {
			const page = await context.newPage();
			await signInToChallenge( page, BASE, EDITOR );

			for ( let attempt = 1; attempt <= 5; attempt++ ) {
				clearTotpHistory( CLI, ids.editor ); // Two Factor's own delay must not stand in for our cap
				const posted = page.waitForResponse( ( r ) => r.url().includes( `action=${ CHALLENGE_ACTION }` ) && 'POST' === r.request().method() );
				await submitCode( page, wrongCode( secret ) );
				await posted;
				await page.waitForLoadState( 'load' );

				if ( attempt < 5 ) {
					await expect( page.locator( '#authcode' ), `failure ${ attempt }: the challenge is still open` ).toBeVisible();
					expect( challengeRecord( CLI, ids.editor ).exists, `failure ${ attempt }: the record is kept` ).toBe( true );
				}
			}

			expect( challengeRecord( CLI, ids.editor ).exists, 'the fifth failure ended the challenge' ).toBe( false );
			await expect( page.locator( '#authcode' ), 'no code form after the fifth failure' ).toHaveCount( 0 );
			expect( await hasLoggedInCookie( context, BASE ) ).toBe( false );

			// The cap is the plugin's own counter (one claim slot per judged code, five per challenge),
			// not Two Factor's failure meta: it ends with its own audit reason.
			const lines = await auditSince( WEB, before );
			const capped = lines.filter( ( e ) => 'two_factor_refused' === e.event && e.user_id === ids.editor );
			expect( capped.map( ( e ) => e.reason ), 'the fifth failure is audited as the attempt cap' ).toContain( 'too_many_attempts' );
			expect( lines.filter( ( e ) => 'two_factor_failed' === e.event && e.user_id === ids.editor ).length, 'five codes were judged, no more' ).toBe( 5 );

			await page.goto( `${ BASE }/wp-login.php?action=${ CHALLENGE_ACTION }` );
			await expect( page.getByText( EXPIRED ), 'the old challenge is gone' ).toBeVisible();

			// A new challenge needs a new SAML sign-in; then the right code works.
			clearTotpHistory( CLI, ids.editor );
			await signInToChallenge( page, BASE, EDITOR );
			expect( challengeRecord( CLI, ids.editor ), 'a fresh challenge' ).toEqual( { exists: true, site: 1, outcome: 'challenge' } );
			await submitCode( page, totp( secret ) );
			await page.waitForURL( /\/wp-admin\//, { timeout: 20000 } );
			await expect( page.locator( '#wp-admin-bar-my-account' ) ).toBeVisible();
		} finally {
			await context.close();
		}
	} );
} );

// --- Q8 ------------------------------------------------------------------------------

test.describe( 'Q8: the setup-pass admin-post handler needs a nonce made for its target', () => {
	test( 'Q8: no nonce, and a nonce made for another target user, are refused and store no pass', async ( { browser } ) => {
		test.setTimeout( 180000 );
		setSettings( CLI, { require_2fa: true } );
		const granter = seedTotp( CLI, ids.granter );
		const before = auditEvents( WEB ).length;

		const context = await browser.newContext();
		try {
			const admin = await context.newPage();
			await signInToChallenge( admin, BASE, GRANTER );
			clearTotpHistory( CLI, ids.granter );
			await submitCode( admin, totp( granter.secret ) );
			await admin.waitForURL( /\/wp-admin\//, { timeout: 15000 } );

			const post = ( fields ) => context.request.post( `${ BASE }/wp-admin/admin-post.php`, { form: { action: 'vip_sso_2fa_setup', op: 'grant', ...fields }, maxRedirects: 0 } );

			/** The nonce the real row renders for one user. */
			async function rowNonce( userId ) {
				await admin.goto( `${ BASE }/wp-admin/user-edit.php?user_id=${ userId }` );
				await expect( admin.getByRole( 'button', { name: 'Allow setup for 72 hours' } ) ).toBeVisible();
				const value = await admin.locator( 'input[name="vip_sso_2fa_setup_nonce"]' ).getAttribute( 'value' );
				expect( value, 'the row renders a nonce' ).toMatch( /^[0-9a-f]{10}$/ );
				return /** @type {string} */ ( value );
			}

			const foreign = await rowNonce( ids.editor ); // valid for the editor, not for the target
			expect( passState( ids.target ) ).toBeNull();

			const none = await post( { user_id: String( ids.target ) } );
			expect( none.status(), 'no nonce is refused' ).toBe( 403 );
			expect( passState( ids.target ), 'no pass stored after a missing nonce' ).toBeNull();

			const wrong = await post( { user_id: String( ids.target ), vip_sso_2fa_setup_nonce: foreign } );
			expect( wrong.status(), 'a nonce made for another user is refused' ).toBe( 403 );
			expect( passState( ids.target ), 'no pass stored after a foreign nonce' ).toBeNull();
			expect( passState( ids.editor ), 'and none for the nonce\'s own user either' ).toBeNull();

			const empty = await post( { user_id: String( ids.target ), vip_sso_2fa_setup_nonce: '' } );
			expect( empty.status(), 'an empty nonce is refused' ).toBe( 403 );
			expect( passState( ids.target ) ).toBeNull();

			// Control: the nonce made for the target does the job, so the refusals above are about the nonce.
			const own = await rowNonce( ids.target );
			const granted = await post( { user_id: String( ids.target ), vip_sso_2fa_setup_nonce: own } );
			expect( granted.status(), 'control: the right nonce is accepted' ).toBe( 302 );
			expect( granted.headers().location || '' ).toContain( 'vip_sso_2fa_setup=granted' );
			expect( passState( ids.target ), 'control: the pass is stored' ).toEqual( { live: true, site: 1 } );
		} finally {
			await context.close();
		}

		const lines = await auditSince( WEB, before );
		const grants = lines.filter( ( e ) => 'two_factor_setup_pass_granted' === e.event && e.user_id === ids.target );
		expect( grants.length, 'only the control granted a pass' ).toBe( 1 );
	} );
} );
