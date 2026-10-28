// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, wp, wpResult, auditEvents } = require( './helpers' );

/**
 * PA-vip-sso-125: the replay and NameID claim tables install and heal
 * outside the sign-in request.
 *
 * Runs on its own instance (8102, wordpress-store / cli-store, table prefix
 * wp_store_) because it drops both tables. WP-Cron is off there
 * (DISABLE_WP_CRON), so the install event runs only when this spec runs it.
 *
 * The round trip: the plugin's activation created the tables; drop them (the
 * marker option survives, as it would after a restore from a partial
 * backup); a sign-in is refused, not allowed through without replay
 * protection, and writes `replay_store_unavailable`; the refusal scheduled
 * `vip_sso_install_tables`; running that event recreates the tables; the
 * same person signs in. A second `wp vip-sso install-tables` sends the
 * database no CREATE or ALTER.
 *
 * Needs the replay claims on the table (PA-vip-sso-126), which writes
 * `replay_store_unavailable` and schedules the event.
 */
const BASE = 'http://localhost:8102';
const WEB = 'wordpress-store';
const CLI = 'cli-store';
const HOOK = 'vip_sso_install_tables';
const USER = 'editor-user';
const TABLES = [ 'vip_sso_replay', 'vip_sso_name_id' ];

/** The last line of wp-cli output that is a JSON document (stderr is merged into it). */
function lastJson( output ) {
	const lines = output.trim().split( '\n' ).reverse();
	for ( const line of lines ) {
		if ( /^[[{]/.test( line.trim() ) ) {
			return JSON.parse( line.trim() );
		}
	}
	throw new Error( `no JSON in wp-cli output: ${ output }` );
}

/** Which of the two claim tables exist, by name. */
function tablesPresent() {
	return lastJson( wp( CLI, 'eval \'global $wpdb; $found = array(); foreach ( array( "vip_sso_replay", "vip_sso_name_id" ) as $t ) { $found[ $t ] = null !== $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $wpdb->base_prefix . $t ) ); } echo wp_json_encode( $found );\'' ) );
}

/** Drop both tables by hand. The schema marker option stays. */
function dropTables() {
	wp( CLI, 'eval \'global $wpdb; foreach ( array( "vip_sso_replay", "vip_sso_name_id" ) as $t ) { $wpdb->query( "DROP TABLE IF EXISTS " . $wpdb->base_prefix . $t ); }\'' );
}

/**
 * Run `wp vip-sso install-tables` in-process and return the CREATE and ALTER
 * statements it sent (first 40 characters each) and its printed output.
 *
 * The statements are captured with a `query` filter, which core applies to
 * every `$wpdb->query()` and `get_results()` call. `$wpdb->queries` would stay
 * empty here: core fills it only when SAVEQUERIES is defined at load time,
 * and setting `$wpdb->save_queries` afterward does not do that. An empty list
 * would make "no CREATE or ALTER" pass without checking anything, so the
 * positive control below must see its CREATE statements.
 */
function installTables( flags = '' ) {
	const out = wp(
		CLI,
		`eval 'global $vip_sso_ddl; $vip_sso_ddl = array(); add_filter( "query", static function ( $sql ) { global $vip_sso_ddl; if ( 1 === preg_match( "/^\\s*(CREATE|ALTER)/i", $sql ) ) { $vip_sso_ddl[] = substr( trim( $sql ), 0, 40 ); } return $sql; }, 1 ); WP_CLI::runcommand( "vip-sso install-tables ${ flags }", array( "launch" => false, "exit_error" => false ) ); echo wp_json_encode( $vip_sso_ddl );'`
	);
	return { ddl: lastJson( out ), out };
}

/** Scheduled cron hooks on the instance. */
function cronHooks() {
	const { code, out } = wpResult( CLI, 'cron event list --fields=hook --format=json' );
	if ( 0 !== code || ! out.includes( '[' ) ) {
		return [];
	}
	return JSON.parse( out.slice( out.indexOf( '[' ) ) ).map( ( row ) => row.hook );
}

/**
 * Start a sign-in and return the response to the POST at /sso/verify. Works
 * whether Keycloak shows its form or already has a session.
 */
async function signInResponse( page, username ) {
	const verify = page.waitForResponse(
		( r ) => r.url().includes( '/sso/verify' ) && 'POST' === r.request().method(),
		{ timeout: 30000 }
	);
	await page.goto( `${ BASE }/wp-login.php` );
	const link = page.locator( '#login-via-sso' );
	if ( await link.count() ) {
		await link.click();
	}
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}
	return verify;
}

test.describe.serial( 'Claim table install and self-heal', () => {
	test.afterAll( () => {
		// Leave the instance with its tables, whatever a failure left behind.
		try { wp( CLI, 'vip-sso install-tables --force' ); } catch ( e ) { /* nothing more to do */ }
	} );

	test( 'activation created both tables and recorded the schema', () => {
		expect( tablesPresent() ).toEqual( { vip_sso_replay: true, vip_sso_name_id: true } );
		expect( wp( CLI, 'option get vip_sso_db_version' ).trim() ).toBe( '1' );
	} );

	test( 'with a table missing, sign-in is refused, audited, and schedules the install', async ( { page } ) => {
		dropTables();
		expect( tablesPresent() ).toEqual( { vip_sso_replay: false, vip_sso_name_id: false } );
		expect( wp( CLI, 'option get vip_sso_db_version' ).trim(), 'the marker survives the drop' ).toBe( '1' );

		const before = auditEvents( WEB ).length;
		const response = await signInResponse( page, USER );
		await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up

		expect( response.status(), 'refused like a replay, not let through unprotected' ).toBe( 403 );
		expect( await response.text() ).toContain( 'already been used' );
		const cookies = await page.context().cookies();
		expect( cookies.some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ), 'no session' ).toBe( false );

		const lines = auditEvents( WEB ).slice( before ).filter( ( e ) => 'replay_store_unavailable' === e.event );
		expect( lines, 'one line for the request' ).toHaveLength( 1 );
		expect( lines[ 0 ].reason ).toBe( 'table_missing' );

		expect( cronHooks(), 'the refusal asked cron to install' ).toContain( HOOK );
	} );

	test( 'running the install event recreates the tables and sign-in works again', async ( { page } ) => {
		const { code, out } = wpResult( CLI, `cron event run ${ HOOK }` );
		expect( code, out ).toBe( 0 );
		expect( out ).toContain( '"event":"store_installed"' );
		expect( out ).toContain( '"trigger":"cron"' );

		expect( tablesPresent() ).toEqual( { vip_sso_replay: true, vip_sso_name_id: true } );
		expect( cronHooks(), 'a successful install schedules nothing more' ).not.toContain( HOOK );

		await page.context().clearCookies();
		await loginViaKeycloak( page, BASE, USER );
		expect( page.url() ).toContain( '/wp-admin/' );
	} );

	test( 'a second install-tables sends no CREATE or ALTER', () => {
		const run = installTables();

		expect( run.ddl ).toEqual( [] );
		expect( run.out ).toContain( 'already installed' );
	} );

	test( 'install-tables --force on intact tables sends no CREATE or ALTER either', () => {
		// dbDelta() compares the definitions with what MySQL reports; a
		// definition it cannot match would ALTER on every forced run and
		// every self-heal.
		const run = installTables( '--force' );

		expect( run.ddl ).toEqual( [] );
		expect( run.out ).toContain( 'Installed the VIP SSO tables' );
	} );

	test( 'install-tables --force recreates tables dropped by hand', () => {
		dropTables();

		const run = installTables( '--force' );

		const creates = run.ddl.filter( ( statement ) => /^CREATE TABLE /i.test( statement ) );
		expect( creates, 'one CREATE per table' ).toHaveLength( TABLES.length );
		expect( run.ddl.filter( ( statement ) => /^ALTER/i.test( statement ) ), 'and no ALTER' ).toEqual( [] );
		expect( tablesPresent() ).toEqual( { vip_sso_replay: true, vip_sso_name_id: true } );
	} );
} );
