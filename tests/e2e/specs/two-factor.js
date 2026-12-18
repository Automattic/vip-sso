// @ts-check
const crypto = require( 'crypto' );
const { expect } = require( '@playwright/test' );
const { wp, wpResult, loginViaKeycloak, setUserGroups, auditEvents } = require( './helpers' );

/**
 * Shared pieces of the 0.17.0 two-factor-after-SSO specs (two-factor-*.spec.js).
 * Not a spec file.
 *
 * - A TOTP generator (RFC 6238, HMAC-SHA1, 6 digits, 30 s) on Node's crypto: no new
 *   dependency. Two Factor's own calc_totp() is the other side of it.
 * - Factor seeding with user meta, the way Two Factor stores a configured authenticator
 *   (`_two_factor_totp_key`, `_two_factor_enabled_providers`, `_two_factor_provider`).
 * - Settings written the way the settings screen stores them (the `vip_simple_saml_settings`
 *   array, a site option in network mode), through `wp eval`, so a spec states the option
 *   it needs and a test starts from the never-saved state (Lessons 0.8.0).
 * - The sign-in up to the challenge page, and the code form.
 *
 * Generated TOTP secrets are test fixtures made per call; nothing here reads or prints
 * a real credential.
 */

const OPTION_NAME = 'vip_simple_saml_settings';
const CHALLENGE_META = '_vip_sso_2fa_challenge';
const CHALLENGE_ACTION = 'vip_sso_2fa';
const TOTP_PROVIDER = 'Two_Factor_Totp';
const BACKUP_PROVIDER = 'Two_Factor_Backup_Codes';

/** Everything the two-factor step and Two Factor itself keep per user, removed between tests. */
const USER_META_KEYS = [
	'_new_email',
	'_two_factor_totp_key',
	'_two_factor_enabled_providers',
	'_two_factor_provider',
	'_two_factor_totp_last_successful_login',
	'_two_factor_last_login_failure',
	'_two_factor_failed_login_attempts',
	'_two_factor_backup_codes',
	'_two_factor_nonce',
	CHALLENGE_META,
	'_vip_sso_2fa_setup_pass',
	'_vip_sso_2fa_trust',
];

// --- TOTP ------------------------------------------------------------------------

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode( buffer ) {
	let bits = '';
	for ( const byte of buffer ) {
		bits += byte.toString( 2 ).padStart( 8, '0' );
	}
	let out = '';
	for ( let i = 0; i < bits.length; i += 5 ) {
		out += BASE32[ parseInt( bits.slice( i, i + 5 ).padEnd( 5, '0' ), 2 ) ];
	}
	return out;
}

function base32Decode( text ) {
	let bits = '';
	for ( const ch of text.replace( /=+$/, '' ).toUpperCase() ) {
		const index = BASE32.indexOf( ch );
		expect( index, `${ ch } is a base32 character` ).toBeGreaterThanOrEqual( 0 );
		bits += index.toString( 2 ).padStart( 5, '0' );
	}
	const bytes = [];
	for ( let i = 0; i + 8 <= bits.length; i += 8 ) {
		bytes.push( parseInt( bits.slice( i, i + 8 ), 2 ) );
	}
	return Buffer.from( bytes );
}

/** A fresh authenticator secret, 160 bits like Two Factor's own, base32. */
function newSecret() {
	return base32Encode( crypto.randomBytes( 20 ) );
}

/**
 * The code for a secret at a time step: RFC 6238 with the defaults Two Factor uses.
 *
 * @param {string} secret Base32 secret.
 * @param {{ step?: number, now?: number, digits?: number }} [options] `step` offsets the 30 s counter, `now` is milliseconds.
 */
function totp( secret, options = {} ) {
	const { step = 0, now = Date.now(), digits = 6 } = options;
	const counter = Math.floor( now / 1000 / 30 ) + step;
	const message = Buffer.alloc( 8 );
	message.writeBigUInt64BE( BigInt( counter ) );
	const hash = crypto.createHmac( 'sha1', base32Decode( secret ) ).update( message ).digest();
	const offset = hash[ hash.length - 1 ] & 0xf;
	const value = ( ( hash[ offset ] & 0x7f ) << 24 ) | ( ( hash[ offset + 1 ] & 0xff ) << 16 ) | ( ( hash[ offset + 2 ] & 0xff ) << 8 ) | ( hash[ offset + 3 ] & 0xff );
	return String( value % ( 10 ** digits ) ).padStart( digits, '0' );
}

/** A six-digit code that no step Two Factor accepts (its window is 4 steps either side) would produce. */
function wrongCode( secret ) {
	const valid = new Set();
	for ( let step = -5; step <= 5; step++ ) {
		valid.add( totp( secret, { step } ) );
	}
	for ( let n = 0; n < 1000; n++ ) {
		const candidate = String( n ).padStart( 6, '0' );
		if ( ! valid.has( candidate ) ) {
			return candidate;
		}
	}
	throw new Error( 'no wrong code found' );
}

// --- WP-CLI ------------------------------------------------------------------------

/**
 * Run PHP in a WP-CLI sidecar and read the JSON it prints on one `E2E:` line. The code goes
 * in as base64, so no quoting of the PHP survives the shell.
 *
 * @param {string} service Sidecar name.
 * @param {string} php     PHP statements (no opening tag). Print with `echo "E2E:" . wp_json_encode( ... );`.
 * @param {string} [url]   Site URL for --url, without a trailing slash.
 */
function evalJson( service, php, url = '' ) {
	// The newline ends the result line: the plugin's audit lines arrive on stderr, after it, in the same stream.
	const encoded = Buffer.from( `${ php } echo "\n";` ).toString( 'base64' );
	const site = url ? `--url=${ url }/ ` : '';
	const out = wp( service, `${ site }eval 'eval( base64_decode( "${ encoded }" ) );'` );
	const line = out.split( '\n' ).reverse().find( ( l ) => l.startsWith( 'E2E:' ) );
	expect( line, `eval printed a result line:\n${ out }` ).toBeTruthy();
	return JSON.parse( /** @type {string} */ ( line ).slice( 4 ) );
}

/**
 * Change keys of the SSO settings array the way the settings screen stores it: a site option,
 * or the network's site option in network mode (the plugin's own `wpsimplesaml_network_activated`
 * answer decides, so the spec cannot disagree with the plugin). A null value removes the key.
 *
 * @param {string} service Sidecar name.
 * @param {Record<string, unknown>} patch Keys to set, or null to remove.
 * @param {string} [url]   Site URL for a per-site network.
 */
function setSettings( service, patch, url = '' ) {
	const encoded = Buffer.from( JSON.stringify( patch ) ).toString( 'base64' );
	evalJson( service, [
		`$k = "${ OPTION_NAME }";`,
		'$net = (bool) apply_filters( "wpsimplesaml_network_activated", false );',
		'$o = $net ? get_site_option( $k, array() ) : get_option( $k, array() );',
		'if ( ! is_array( $o ) ) { $o = array(); }',
		`$p = json_decode( base64_decode( "${ encoded }" ), true );`,
		'foreach ( $p as $n => $v ) { if ( null === $v ) { unset( $o[ $n ] ); } else { $o[ $n ] = $v; } }',
		'if ( $net ) { update_site_option( $k, $o ); } else { update_option( $k, $o ); }',
		'echo "E2E:" . wp_json_encode( array( "network" => $net ) );',
	].join( ' ' ), url );
}

/** The three settings of the 0.17.0 option, removed: the never-saved state. */
function clearTwoFactorSettings( service, url = '' ) {
	setSettings( service, { require_2fa: null, two_factor_scope: null, two_factor_unenrolled: null }, url );
}

/**
 * The WordPress user ID for a Keycloak user. Single sites name the account by the NameID's
 * local part or the email, multisite networks by the email (usernames there allow only
 * lowercase letters and digits), so both are tried. Null when the account does not exist.
 */
function userId( service, name, url = '' ) {
	const site = url ? `--url=${ url }/ ` : '';
	for ( const ref of [ `${ name }@example.test`, name ] ) {
		const r = wpResult( service, `${ site }user get ${ ref } --field=ID` );
		if ( 0 === r.code ) {
			const id = Number( r.out.trim().split( '\n' ).pop() );
			if ( id > 0 ) {
				return id;
			}
		}
	}
	return null;
}

/** Remove every two-factor and challenge meta a test may have left on a user. */
function resetUser( service, id ) {
	if ( ! id ) {
		return;
	}
	const keys = USER_META_KEYS.map( ( key ) => `"${ key }"` ).join( ', ' );
	evalJson( service, `foreach ( array( ${ keys } ) as $key ) { delete_user_meta( ${ id }, $key ); } echo "E2E:true";` );
}

/**
 * Give a user a configured authenticator (TOTP) the way Two Factor stores one, plus an optional
 * set of backup codes. Returns what a spec needs to sign in with them.
 *
 * @param {string} service Sidecar name.
 * @param {number} id      WordPress user ID.
 * @param {{ backup?: number }} [options] `backup`: how many recovery codes to make.
 * @returns {{ secret: string, backupCodes: string[] }}
 */
function seedTotp( service, id, options = {} ) {
	const secret = newSecret();
	const providers = [ TOTP_PROVIDER ];

	wp( service, `user meta update ${ id } _two_factor_totp_key ${ secret }` );
	clearTotpHistory( service, id );
	let backupCodes = [];

	if ( options.backup ) {
		providers.push( BACKUP_PROVIDER );
		const made = evalJson( service, `$c = Two_Factor_Backup_Codes::get_instance()->generate_codes( get_userdata( ${ id } ), array( "number" => ${ Number( options.backup ) } ) ); echo "E2E:" . wp_json_encode( $c );` );
		backupCodes = made.map( String );
	}

	wp( service, `user meta update ${ id } _two_factor_enabled_providers '${ JSON.stringify( providers ) }' --format=json` );
	wp( service, `user meta update ${ id } _two_factor_provider ${ TOTP_PROVIDER }` );

	return { secret, backupCodes };
}

/** Let the same TOTP step be used again (Two Factor refuses a step it has seen), and forget failed attempts. */
function clearTotpHistory( service, id ) {
	evalJson( service, [
		`delete_user_meta( ${ id }, "_two_factor_totp_last_successful_login" );`,
		`delete_user_meta( ${ id }, "_two_factor_last_login_failure" );`,
		`delete_user_meta( ${ id }, "_two_factor_failed_login_attempts" );`,
		'echo "E2E:true";',
	].join( ' ' ) );
}

/** Whether a user has a challenge record, and the site that wrote it. */
function challengeRecord( service, id ) {
	return evalJson( service, [
		`$r = get_user_meta( ${ id }, "${ CHALLENGE_META }", true );`,
		'echo "E2E:" . wp_json_encode( array( "exists" => is_array( $r ), "site" => is_array( $r ) ? (int) $r["site"] : 0, "outcome" => is_array( $r ) ? (string) $r["outcome"] : "" ) );',
	].join( ' ' ) );
}

/** The keys (names only, never values) of every session a user has, for "what does the session carry" checks. */
function sessionKeys( service, id ) {
	return evalJson( service, [
		`$all = WP_Session_Tokens::get_instance( ${ id } )->get_all();`,
		'$out = array(); foreach ( $all as $s ) { $out[] = array_keys( $s ); }',
		'echo "E2E:" . wp_json_encode( $out );',
	].join( ' ' ) );
}

// --- Browser ---------------------------------------------------------------------

/**
 * A SAML sign-in as `username`, stopped on the challenge page. Handles optional SSO (the login
 * link), force mode (wp-login.php goes to the IdP itself) and an existing Keycloak session in
 * this browser context (no form). `redirectTo` goes through /sso/login, which carries it as
 * RelayState.
 *
 * @param {import('@playwright/test').Page} page
 * @param {string} base      Site URL without a trailing slash.
 * @param {string} username  Keycloak user.
 * @param {{ redirectTo?: string, password?: string }} [options]
 */
async function signInToChallenge( page, base, username, options = {} ) {
	const { redirectTo = '', password = 'editor-pass' } = options;

	if ( redirectTo ) {
		await page.goto( `${ base }/sso/login/?redirect_to=${ encodeURIComponent( redirectTo ) }` );
	} else {
		await page.goto( `${ base }/wp-login.php` );
		const link = page.locator( '#login-via-sso' );
		if ( await link.count() ) {
			await link.click();
		}
	}

	await page.waitForURL( /localhost:8091|action=vip_sso_2fa/, { timeout: 15000 } );

	if ( /localhost:8091/.test( page.url() ) ) {
		if ( await page.locator( '#username' ).count() ) {
			await page.locator( '#username' ).fill( username );
			await page.locator( '#password' ).fill( password );
			await page.locator( '#kc-login' ).click();
		}
		await page.waitForURL( new RegExp( `action=${ CHALLENGE_ACTION }` ), { timeout: 20000 } );
	}
}

/** Type a code into the challenge form and submit it. */
async function submitCode( page, code ) {
	await page.locator( '#authcode' ).fill( code );
	await page.getByRole( 'button', { name: 'Verify' } ).click();
}

/**
 * The Cookie header for the WordPress and plugin cookies a context holds for one site. Not
 * `context.cookies( url )`: that filters by path too, so the auth cookie (path /wp-admin) would
 * be left out. Cookies are not scoped by port, so Keycloak's own cookies on the same host are
 * dropped by name.
 */
async function cookieHeaderFor( context, url ) {
	const host = new URL( url ).hostname;
	const cookies = ( await context.cookies() ).filter( ( c ) => c.domain.replace( /^\./, '' ) === host && /^(wordpress|wp-|wp_|vip_sso_)/.test( c.name ) );
	return cookies.map( ( c ) => `${ c.name }=${ c.value }` ).join( '; ' );
}

/** Whether the context holds a WordPress logged-in cookie for the site (a session the browser could use). */
async function hasLoggedInCookie( context, url ) {
	return ( await context.cookies( url ) ).some( ( c ) => /^wordpress_logged_in_[0-9a-f]{32}$/.test( c.name ) );
}

/**
 * The plugin's audit lines a web container wrote after `before` lines were already there. The log
 * driver lags the request a little, so a short wait comes first (no assertion rests on its length:
 * callers filter for the lines they expect).
 */
async function auditSince( service, before ) {
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) );
	return auditEvents( service ).slice( before );
}

/**
 * First sign-in with the option off, so the account exists with its mapped role before a factor
 * is seeded: a real sign-in in a throwaway context, closed again. Returns the WordPress user ID.
 *
 * @param {import('@playwright/test').Browser} browser
 * @param {import('@playwright/test').APIRequestContext} request
 * @param {{ base: string, cli: string, username: string, groups: string[], url?: string }} where
 */
async function provisionUser( browser, request, where ) {
	await setUserGroups( request, where.username, where.groups );
	const context = await browser.newContext();
	try {
		const page = await context.newPage();
		await loginViaKeycloak( page, where.base, where.username );
	} finally {
		await context.close();
	}
	const id = userId( where.cli, where.username, where.url );
	expect( id, `${ where.username } was provisioned by the sign-in` ).toBeTruthy();
	return /** @type {number} */ ( id );
}

module.exports = {
	OPTION_NAME,
	CHALLENGE_META,
	CHALLENGE_ACTION,
	TOTP_PROVIDER,
	BACKUP_PROVIDER,
	USER_META_KEYS,
	newSecret,
	totp,
	wrongCode,
	evalJson,
	setSettings,
	clearTwoFactorSettings,
	userId,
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
};
