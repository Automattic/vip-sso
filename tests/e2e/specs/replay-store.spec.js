// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, wp, setUserGroups } = require( './helpers' );

const BASE = 'http://localhost:8090';
const MULTISITE_BASE = 'http://localhost:8094';

/**
 * PA-vip-sso-126 (0.11.0): replay claims live in the plugin's replay table,
 * not in option rows.
 *
 * A real sign-in through Keycloak writes exactly one row of kind 1 (an
 * assertion) to {base_prefix}vip_sso_replay and no `_transient_vip_sso_seen_`
 * (or timeout) option row. The tables exist because activation created them
 * (PA-vip-sso-125). The replay_store preflight check reports `installed`,
 * `oldest_expires_at` and `reason`. The race itself (eight copies, one
 * winner) is replay-race.spec.js, unchanged: it must pass on the table.
 *
 * Counts go through `wp eval` here, in test code. The plugin's own code
 * reaches the database only through src/store.php (R13).
 */

const KIND_ASSERTION = 1;

/** Run PHP in `wp eval` and parse the one line it prints after "JSON:". */
function evalJson( service, php ) {
	const out = wp( service, `eval '${ php }'` );
	const line = out.split( '\n' ).find( ( l ) => l.startsWith( 'JSON:' ) );
	expect( line, `eval printed a JSON line (got: ${ out })` ).toBeTruthy();
	return JSON.parse( line.slice( 'JSON:'.length ) );
}

/** Row counts: replay rows of one kind, and every option row the old claim wrote. */
function counts( service ) {
	return evalJson( service, [
		'global $wpdb;',
		'$replay = $wpdb->base_prefix . "vip_sso_replay";',
		`$claims = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$replay} WHERE kind = %d", ${ KIND_ASSERTION } ) );`,
		'$legacy = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s", "%" . $wpdb->esc_like( "vip_sso_seen_" ) . "%" ) );',
		'echo "JSON:" . wp_json_encode( array( "assertions" => $claims, "option_claims" => $legacy ) );',
	].join( ' ' ) );
}

function tables( service ) {
	return evalJson( service, [
		'global $wpdb;',
		'$found = array();',
		'foreach ( array( "vip_sso_replay", "vip_sso_name_id" ) as $t ) {',
		'  $found[ $t ] = (bool) $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $wpdb->esc_like( $wpdb->base_prefix . $t ) ) );',
		'  $found[ $t . "_on_site_prefix" ] = $wpdb->prefix !== $wpdb->base_prefix && (bool) $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $wpdb->esc_like( $wpdb->prefix . $t ) ) );',
		'}',
		'echo "JSON:" . wp_json_encode( $found );',
	].join( ' ' ) );
}

function replayStoreCheck( service ) {
	const report = JSON.parse( wp( service, 'vip-sso preflight --format=json' ).trim().split( '\n' ).filter( ( l ) => l.startsWith( '{' ) ).pop() );
	return report.checks.find( ( c ) => 'replay_store' === c.id );
}

test.describe( 'Replay claims on the table', () => {
	test( 'a sign-in writes one table row and no _transient_vip_sso_seen_ option rows', async ( { page, request } ) => {
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );

		const before = counts( 'cli' );
		await loginViaKeycloak( page, BASE, 'editor-user' );
		const after = counts( 'cli' );

		expect( after.assertions - before.assertions, 'one replay row of kind 1 for the one assertion' ).toBe( 1 );
		expect( after.option_claims, 'no option claim rows, before or after' ).toBe( 0 );
		expect( before.option_claims ).toBe( 0 );
	} );

	test( 'activation created both tables on the network-wide prefix', () => {
		const t = tables( 'cli' );

		expect( t.vip_sso_replay ).toBe( true );
		expect( t.vip_sso_name_id ).toBe( true );
	} );

	test( 'multisite: one pair of tables on the base prefix, none per site', () => {
		const t = tables( 'cli-multisite' );

		expect( t.vip_sso_replay ).toBe( true );
		expect( t.vip_sso_name_id ).toBe( true );
		expect( t.vip_sso_replay_on_site_prefix, 'not per site' ).toBe( false );
		expect( t.vip_sso_name_id_on_site_prefix, 'not per site' ).toBe( false );
	} );

	test( 'multisite: a sign-in writes one network-wide row and no option rows', async ( { page } ) => {
		const before = counts( 'cli-multisite' );
		await loginViaKeycloak( page, MULTISITE_BASE, 'editor-user' );
		const after = counts( 'cli-multisite' );

		expect( after.assertions - before.assertions ).toBe( 1 );
		expect( after.option_claims ).toBe( 0 );
	} );

	test( 'preflight replay_store passes and reports installed, oldest_expires_at and reason', async ( { page } ) => {
		await loginViaKeycloak( page, BASE, 'editor-user' );

		const check = replayStoreCheck( 'cli' );

		expect( check.status ).toBe( 'pass' );
		expect( check.message ).toBe( 'Replay protection is on: the replay and NameID claim tables are installed.' );
		expect( Object.keys( check.detail ).sort() ).toEqual( [ 'installed', 'oldest_expires_at', 'reason' ] );
		expect( check.detail.installed ).toBe( true );
		expect( check.detail.reason ).toBe( '' );
		// A claim exists now, so the oldest expiry is a Unix time, not null,
		// and the purge is keeping up (within a day).
		expect( typeof check.detail.oldest_expires_at ).toBe( 'number' );
		expect( check.detail.oldest_expires_at ).toBeGreaterThan( Date.now() / 1000 - 86400 );
	} );

	test( 'multisite: preflight replay_store passes', () => {
		const check = replayStoreCheck( 'cli-multisite' );

		expect( check.status ).toBe( 'pass' );
		expect( check.detail.installed ).toBe( true );
	} );
} );
