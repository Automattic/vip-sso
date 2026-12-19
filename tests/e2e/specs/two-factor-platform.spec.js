// @ts-check
const { spawnSync } = require( 'child_process' );
const path = require( 'path' );
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, loginLocally, wp, auditEvents } = require( './helpers' );
const {
	totp,
	evalJson,
	setSettings,
	clearTwoFactorSettings,
	resetUser,
	seedTotp,
	clearTotpHistory,
	signInToChallenge,
	submitCode,
	hasLoggedInCookie,
	auditSince,
	provisionUser,
	TOTP_PROVIDER,
} = require( './two-factor' );

/**
 * 0.17.0, plan 11 specs 11, 12, 14 and 15, on the default instance (8090) against VIP's real
 * mu-plugins (pinned in run.sh) and the Two Factor 0.14.2 they carry.
 *
 * - 11: Two Factor itself is off (fixtures/client-mu-2fa-switch.php, `e2e_2fa_disable`, through
 *   VIP's documented `wpcom_vip_enable_two_factor` filter): with the option on, SSO fails
 *   closed with the refusal page, the settings screen says why and preflight fails; the
 *   documented break-glass (`VIP_SAML_REQUIRE_2FA=false`, here through the env-override
 *   fixture as the Dashboard variable would arrive) restores sign-in.
 * - 12: platform interplay. With VIP's own enforcement on (`e2e_2fa_enforce`) and the option
 *   on, an enrolled and challenged administrator keeps the full menu and no notice. (A setup
 *   session shows our own notice and no platform notice: two-factor-unenrolled, spec 9.)
 * - 14: the contract with Two Factor, read from the pinned files by reflection: the methods
 *   the plugin calls (one list, TwoFactor\REQUIRED_API_METHODS), their shape, the constants
 *   and session keys it relies on, and the provider methods the challenge page calls.
 * - 15: the session gate costs no query: /wp-admin/ issues the same number of queries with
 *   the option on and off.
 */
const BASE = 'http://localhost:8090';
const WEB = 'wordpress';
const CLI = 'cli';
const USERNAME = 'admin-sso-user';
const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const UNAVAILABLE = 'Two-factor authentication is required on this site and this sign-in could not be completed. Contact the site administrator.';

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

/** wp-cli with stdout and stderr kept apart, so JSON on stdout is read as it is. */
function wpSplit( args ) {
	const cmd = `docker compose -f "${ COMPOSE }" exec -T ${ CLI } wp --path=/var/www/html --allow-root ${ args }`;
	const r = spawnSync( '/bin/sh', [ '-c', cmd ], { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] } );
	return { code: r.status, stdout: `${ r.stdout || '' }`, stderr: `${ r.stderr || '' }` };
}

test( '11. Two Factor off with the option on: SSO fails closed with a refusal, the settings screen and preflight say so, and the Dashboard variable is the way out', async ( { page, context, browser } ) => {
	setSettings( CLI, { require_2fa: true } );
	seedTotp( CLI, userId );
	wp( CLI, 'option update e2e_2fa_disable 1' );
	const before = auditEvents( WEB ).length;

	// The sign-in is refused at the ACS: 403, the fixed text, no cookie.
	await page.goto( `${ BASE }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	const verify = page.waitForResponse( ( r ) => r.url().includes( '/sso/verify' ) && 'POST' === r.request().method(), { timeout: 20000 } );
	await page.locator( '#username' ).fill( USERNAME );
	await page.locator( '#password' ).fill( 'editor-pass' );
	await page.locator( '#kc-login' ).click();
	const response = await verify;
	expect( response.status() ).toBe( 403 );
	// Soft: see two-factor-unenrolled.spec.js (security.php masks the text).
	expect.soft( await response.text(), 'the refusal text reaches the user' ).toContain( UNAVAILABLE );
	expect( await hasLoggedInCookie( context, BASE ), 'no session' ).toBe( false );

	const lines = await auditSince( WEB, before );
	expect( lines.some( ( e ) => 'two_factor_refused' === e.event && 'unavailable' === e.reason ), 'audited as unavailable' ).toBe( true );

	// Preflight fails, in the machine-readable report.
	const report = wpSplit( 'vip-sso preflight --format=json' );
	let parsed;
	expect( () => { parsed = JSON.parse( report.stdout.trim() ); }, `preflight prints one JSON object:\n${ report.stdout }\n${ report.stderr }` ).not.toThrow();
	const check = parsed.checks.find( ( c ) => 'two_factor' === c.id );
	expect( check, 'the two_factor check is present' ).toBeTruthy();
	expect( check.status ).toBe( 'fail' );
	expect( check.detail.require_2fa ).toBe( true );
	expect( check.detail.two_factor_api ).toBe( false );
	expect( check.message ).toContain( 'WPVIP_SSO_REQUIRE_2FA' );

	// The settings screen tells the administrator what is wrong (a local administrator: the password path is not SSO).
	const admin = await browser.newContext();
	try {
		const adminPage = await admin.newPage();
		await loginLocally( adminPage, BASE );
		await adminPage.goto( `${ BASE }/wp-admin/options-general.php` );
		await expect( adminPage.locator( '#vip-sso-require-2fa-status' ) ).toContainText( 'Two Factor is not available on this site' );
	} finally {
		await admin.close();
	}

	// The way out: the Dashboard variable decides either way and wins over the checkbox. It arrives here
	// as the env-override fixture's VIP_SAML_REQUIRE_2FA, the same name the platform delivers.
	wp( CLI, `option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_REQUIRE_2FA: 'false' } ) }' --format=json` );
	const recovered = await browser.newContext();
	try {
		const recoveredPage = await recovered.newPage();
		await loginViaKeycloak( recoveredPage, BASE, USERNAME );
		await expect( recoveredPage.locator( '#wp-admin-bar-my-account' ), 'SSO works again with the requirement off' ).toBeVisible();
	} finally {
		await recovered.close();
	}
} );

test( '12. platform interplay: with VIP\'s enforcement on and the option on, an enrolled and challenged administrator keeps the full menu', async ( { page } ) => {
	setSettings( CLI, { require_2fa: true } );
	wp( CLI, 'option update e2e_2fa_enforce 1' );
	const { secret } = seedTotp( CLI, userId );

	await signInToChallenge( page, BASE, USERNAME );
	clearTotpHistory( CLI, userId );
	await submitCode( page, totp( secret ) );
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );

	await expect( page.locator( '#vip-2fa-error' ), 'the platform sees a two-factor session: no notice' ).toHaveCount( 0 );
	await expect( page.locator( '#adminmenu' ), 'full administrator menu' ).toContainText( 'Plugins' );
	const plugins = await page.goto( `${ BASE }/wp-admin/plugins.php` );
	expect( /** @type {import('@playwright/test').Response} */ ( plugins ).status() ).toBe( 200 );
} );

test( '14. Two Factor contract: the methods, constants, session keys and provider methods the plugin relies on exist in the pinned files', async () => {
	const found = evalJson( CLI, [
		'$core = new ReflectionClass( "Two_Factor_Core" ); $out = array( "methods" => array(), "constants" => array(), "source" => array(), "provider" => array() );',
		'foreach ( \\WPVIP\\SSO\\TwoFactor\\REQUIRED_API_METHODS as $m ) {',
		'$r = $core->hasMethod( $m ) ? $core->getMethod( $m ) : null;',
		'$out["methods"][ $m ] = $r ? array( "public" => $r->isPublic(), "static" => $r->isStatic(), "params" => $r->getNumberOfParameters(), "required" => $r->getNumberOfRequiredParameters() ) : null;',
		'}',
		'foreach ( array( "USER_RATE_LIMIT_KEY", "USER_FAILED_LOGIN_ATTEMPTS_KEY", "ENABLED_PROVIDERS_USER_META_KEY", "PROVIDER_USER_META_KEY" ) as $c ) { $out["constants"][ $c ] = $core->hasConstant( $c ) ? $core->getConstant( $c ) : null; }',
		'$src = (string) file_get_contents( $core->getFileName() );',
		'foreach ( array( "two-factor-login", "two-factor-provider", "two_factor_user_authenticated" ) as $s ) { $out["source"][ $s ] = false !== strpos( $src, $s ); }',
		'$provider = new ReflectionClass( "Two_Factor_Provider" );',
		'foreach ( array( "get_key", "authentication_page", "pre_process_authentication", "validate_authentication", "is_available_for_user", "get_alternative_provider_label" ) as $m ) { $out["provider"][ $m ] = $provider->hasMethod( $m ) && $provider->getMethod( $m )->isPublic() && ! $provider->getMethod( $m )->isStatic(); }',
		'$out["classes"] = array( class_exists( "Two_Factor_Totp" ), class_exists( "Two_Factor_Backup_Codes" ), class_exists( "Two_Factor_Email" ) );',
		'$out["available"] = \\WPVIP\\SSO\\TwoFactor\\available();',
		'echo "E2E:" . wp_json_encode( $out );',
	].join( ' ' ) );

	expect( Object.keys( found.methods ).sort(), 'the plugin calls exactly these four' ).toEqual( [
		'get_available_providers_for_user', 'get_provider_for_user', 'maybe_show_last_login_failure_notice', 'process_provider',
	] );
	for ( const [ name, shape ] of Object.entries( found.methods ) ) {
		expect( shape, `${ name } exists` ).toBeTruthy();
		expect( shape.public && shape.static, `${ name } is public static` ).toBe( true );
	}
	expect( found.methods.process_provider.required, 'process_provider( $provider, $user, $is_post_request )' ).toBe( 3 );
	expect( found.methods.get_available_providers_for_user.params ).toBeGreaterThanOrEqual( 1 );
	expect( found.methods.get_provider_for_user.params ).toBeGreaterThanOrEqual( 1 );
	expect( found.methods.maybe_show_last_login_failure_notice.params ).toBeGreaterThanOrEqual( 1 );

	expect( found.constants.USER_RATE_LIMIT_KEY ).toBe( '_two_factor_last_login_failure' );
	expect( found.constants.USER_FAILED_LOGIN_ATTEMPTS_KEY ).toBe( '_two_factor_failed_login_attempts' );
	expect( found.constants.ENABLED_PROVIDERS_USER_META_KEY ).toBe( '_two_factor_enabled_providers' );
	expect( found.constants.PROVIDER_USER_META_KEY ).toBe( '_two_factor_provider' );
	expect( found.source, 'the session keys and the success action the completed session mirrors' ).toEqual( {
		'two-factor-login': true, 'two-factor-provider': true, two_factor_user_authenticated: true,
	} );
	expect( Object.values( found.provider ), `the provider methods the challenge page calls: ${ JSON.stringify( found.provider ) }` ).toEqual( [ true, true, true, true, true, true ] );
	expect( found.classes, 'TOTP, recovery codes and Email (the excluded one) exist under these names' ).toEqual( [ true, true, true ] );
	expect( TOTP_PROVIDER ).toBe( 'Two_Factor_Totp' );
	expect( found.available, 'and the plugin\'s own check agrees' ).toBe( true );
} );

test( '15. the session gate adds no query: /wp-admin/ issues the same number with the option on and off', async ( { browser } ) => {
	test.setTimeout( 120000 );
	const MU = '/var/www/html/wp-content/client-mu-plugins/e2e-query-count.php';
	const PHP = [
		'<?php',
		'if ( ! defined( "VIP_SSO_E2E" ) || ! VIP_SSO_E2E ) { return; }',
		'add_action( "admin_footer", function () { global $wpdb; echo "<!-- e2e-queries:" . (int) $wpdb->num_queries . " -->"; }, PHP_INT_MAX );',
	].join( '\n' );
	const compose = ( args ) => spawnSync( '/bin/sh', [ '-c', `docker compose -f "${ COMPOSE }" ${ args }` ], { encoding: 'utf8' } );

	// A throwaway mu-plugin the spec writes into the web container and removes: it prints num_queries
	// into the admin footer (the file is guarded by VIP_SSO_E2E like every fixture).
	const written = spawnSync( '/bin/sh', [ '-c', `docker compose -f "${ COMPOSE }" exec -T -u root ${ WEB } sh -c 'cat > ${ MU }'` ], { input: PHP, encoding: 'utf8' } );
	expect( written.status, written.stderr ).toBe( 0 );

	const measure = async ( page ) => {
		let last = -1;
		const seen = [];
		for ( let i = 0; i < 4; i++ ) {
			const html = await ( await page.request.get( `${ BASE }/wp-admin/` ) ).text();
			const match = html.match( /<!-- e2e-queries:(\d+) -->/ );
			expect( match, 'the footer carries the query count' ).toBeTruthy();
			last = Number( /** @type {RegExpMatchArray} */ ( match )[ 1 ] );
			seen.push( last );
		}
		return { last, seen };
	};

	try {
		const { secret } = seedTotp( CLI, userId );

		// Off.
		const offContext = await browser.newContext();
		let off;
		try {
			const page = await offContext.newPage();
			await loginViaKeycloak( page, BASE, USERNAME );
			off = await measure( page );
		} finally {
			await offContext.close();
		}

		// On, after the code.
		setSettings( CLI, { require_2fa: true } );
		const onContext = await browser.newContext();
		let on;
		try {
			const page = await onContext.newPage();
			await signInToChallenge( page, BASE, USERNAME );
			clearTotpHistory( CLI, userId );
			await submitCode( page, totp( secret ) );
			await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
			on = await measure( page );
		} finally {
			await onContext.close();
		}

		expect( on.last, `queries on /wp-admin/ with the option on (${ on.seen }) equal those with it off (${ off.seen })` ).toBe( off.last );
	} finally {
		compose( `exec -T -u root ${ WEB } rm -f ${ MU }` );
	}
} );
