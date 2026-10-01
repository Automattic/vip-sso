// @ts-check
const { test, expect } = require( '@playwright/test' );
const { wp, wpResult, resetUiConfiguredInstance } = require( './helpers' );

/**
 * `wp vip-sso status` and the Abilities API ability - the two diagnostic
 * surfaces DESIGN.md advertises. Both were only reasoned about before this
 * file; running them for real found that the CLI fataled on a WP_Error
 * config and the ability was registered on the wrong hook name (never
 * registered in core at all).
 */
test.describe( 'Diagnostics: WP-CLI and Abilities API', () => {
	test( 'wp vip-sso status reports a valid, active configuration on the default instance', () => {
		// WP_CLI's table formatter emits tab-separated key/value pairs when
		// stdout is not a TTY (it is not, under docker compose exec -T).
		const out = wp( 'cli', 'vip-sso status' );
		expect( out ).toMatch( /kill_switch\s+off/ );
		expect( out ).toMatch( /config_present\s+yes/ );
		expect( out ).toMatch( /config_valid\s+yes/ );
		expect( out ).toMatch( /idp_entity_id\s+http:\/\/localhost:8091\/realms\/vip-e2e/ );
		expect( out ).toMatch( /role_map_entries\s+3/ );
		expect( out ).toContain( 'SAML configuration is structurally valid' );
	} );

	test( 'wp vip-sso status reports the kill switch and does not fatal on an empty config', () => {
		const out = wp( 'cli-killswitch', 'vip-sso status' );
		expect( out ).toMatch( /kill_switch\s+ON/ );
		expect( out ).toMatch( /config_present\s+no/ );
		expect( out ).toContain( 'Kill switch is on' );
	} );

	test( 'wp vip-sso status does not fatal when upstream returns a WP_Error (no metadata, no env)', () => {
		// The uiconfig instance has nothing configured until
		// ui-configured-idp.spec.js pastes metadata; force that state here so
		// this holds on a re-run against a stack that spec already configured.
		// Upstream's builder returns WP_Error and the old CLI indexed it as an
		// array.
		resetUiConfiguredInstance();
		const out = wp( 'cli-uiconfig', 'vip-sso status' );
		expect( out ).toMatch( /config_present\s+no/ );
		expect( out ).not.toContain( 'Fatal error' );
	} );

	test( 'the vip-sso/status ability is registered in core and executes', () => {
		// execute() runs the ability's own permission callback (manage_options);
		// wp-cli has no current user, so act as the seeded admin (ID 1) -
		// anonymous rejection is asserted separately over REST below.
		const out = wp( 'cli', `eval 'wp_set_current_user(1); $a = wp_get_ability("vip-sso/status"); echo $a ? wp_json_encode($a->execute([])) : "NOT REGISTERED";'` );
		expect( out ).not.toContain( 'NOT REGISTERED' );
		const status = JSON.parse( out.trim().split( '\n' ).pop() );
		expect( status.configured ).toBe( true );
		expect( status.valid ).toBe( true );
		expect( status.forced ).toBe( false );
		expect( status.kill_switch ).toBe( false );
		expect( status.idp_entity_id ).toBe( 'http://localhost:8091/realms/vip-e2e' );
		expect( status ).not.toHaveProperty( 'x509cert' );
	} );

	test( 'the ability is not readable anonymously over REST', async ( { request } ) => {
		const response = await request.get( 'http://localhost:8090/wp-json/wp-abilities/v1/abilities/vip-sso/status' );
		expect( [ 401, 403 ] ).toContain( response.status() );
	} );
} );

/**
 * `wp vip-sso preflight`: readiness checks with a JSON report and an exit
 * code a deploy pipeline can gate on. Unit tests (tests/PreflightTest.php)
 * cover every check; these prove the command against the real stack: the
 * real WP-CLI runner, real VIP mu-plugins, and real Keycloak certificates.
 */
test.describe( 'Diagnostics: wp vip-sso preflight', () => {
	const CHECK_IDS = [
		'kill_switch', 'config', 'config_sources', 'idp_certificate', 'idp_endpoints', 'sp_endpoints',
		'sp_keypair', 'signature_policy', 'role_map', 'force_sso', 'vip_support', 'two_factor',
		'dashboard_sync', 'name_id_index',
	];

	/** The JSON report: the one output line that is a JSON object. */
	function report( out ) {
		const line = out.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '{' ) );
		expect( line, `a JSON line in:\n${ out }` ).toBeTruthy();
		return JSON.parse( line );
	}

	const byId = ( r, id ) => r.checks.find( ( c ) => c.id === id );

	test( 'reports ready on the default instance and exits 0', () => {
		const { code, out } = wpResult( 'cli', 'vip-sso preflight --format=json' );
		expect( out ).not.toContain( 'Fatal error' );
		const r = report( out );

		expect( code ).toBe( 0 );
		expect( r.ready ).toBe( true );
		expect( r.plugin_version ).toMatch( /^\d+\.\d+\.\d+/ );
		expect( r.site ).toBe( 'http://localhost:8090' );
		expect( r.network_mode ).toBe( false );
		expect( r.summary.fail ).toBe( 0 );
		expect( r.checks.map( ( c ) => c.id ) ).toEqual( CHECK_IDS );
		expect( r.summary.pass + r.summary.warn + r.summary.fail + r.summary.skip ).toBe( CHECK_IDS.length );

		// The instance's role map is the VIP_SAML_ROLE_MAP constant, and it
		// maps CMS-Admins to administrator: reported, not failed.
		expect( byId( r, 'role_map' ).status ).toBe( 'warn' );
		expect( byId( r, 'role_map' ).detail.privileged_groups ).toContain( 'CMS-Admins' );
		expect( byId( r, 'config' ).status ).toBe( 'pass' );
		expect( byId( r, 'idp_certificate' ).detail.not_after ).toMatch( /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/ );
		expect( byId( r, 'sp_endpoints' ).status ).toBe( 'pass' );
		expect( byId( r, 'two_factor' ).status ).toBe( 'pass' );
	} );

	test( 'the table output ends with a ready summary', () => {
		const out = wp( 'cli', 'vip-sso preflight' );
		expect( out ).toMatch( /kill_switch\s+pass/ );
		expect( out ).toMatch( /Success: Ready: \d+ passed/ );
	} );

	test( 'writes nothing: options and cron events are identical before and after', () => {
		// Every wp invocation runs init, which may schedule the plugin's own
		// cron events; one warm-up call settles that before the snapshot.
		// Relative cron times change by the second, so compare the stable
		// fields of each event.
		const options = () => wp( 'cli', 'option list --search="vip_*" --format=json' ).trim();
		const cron = () => wp( 'cli', 'cron event list --fields=hook,next_run_gmt,recurrence --format=json' ).trim();
		options();
		cron();

		const beforeOptions = options();
		const beforeCron = cron();
		wpResult( 'cli', 'vip-sso preflight --format=json' );

		expect( options() ).toBe( beforeOptions );
		expect( cron() ).toBe( beforeCron );
	} );

	test( 'stays inside the query and time budget and never queries users or sites', () => {
		const out = wp( 'cli', `eval 'define( "SAVEQUERIES", true ); global $wpdb; $n = count( (array) $wpdb->queries ); $t = microtime( true ); WPVIP\\SSO\\Preflight\\run(); $q = array_slice( (array) $wpdb->queries, $n ); echo wp_json_encode( [ "queries" => count( $q ), "seconds" => microtime( true ) - $t, "user_or_site_queries" => array_values( array_filter( array_column( $q, 0 ), function ( $sql ) { return preg_match( "/(users|usermeta|blogs|site)\\b/", $sql ); } ) ) ] );'` );
		const m = report( out );
		expect( m.queries ).toBeLessThanOrEqual( 20 );
		expect( m.seconds ).toBeLessThan( 2 );
		expect( m.user_or_site_queries ).toEqual( [] );
	} );

	test( 'fails on the kill-switch instance and skips everything else', () => {
		const { code, out } = wpResult( 'cli-killswitch', 'vip-sso preflight --format=json' );
		const r = report( out );

		expect( code ).toBe( 1 );
		expect( r.ready ).toBe( false );
		expect( byId( r, 'kill_switch' ).status ).toBe( 'fail' );
		for ( const c of r.checks.filter( ( x ) => x.id !== 'kill_switch' ) ) {
			expect( c.status, c.id ).toBe( 'skip' );
			expect( c.message ).toBe( 'Kill switch is on.' );
		}
	} );

	test( 'fails config without a fatal when upstream returns a WP_Error', () => {
		// Same reset as the status test above: independent of whether
		// ui-configured-idp.spec.js already configured this instance.
		resetUiConfiguredInstance();
		const { code, out } = wpResult( 'cli-uiconfig', 'vip-sso preflight --format=json' );

		expect( out ).not.toContain( 'Fatal error' );
		const r = report( out );
		expect( code ).toBe( 1 );
		expect( r.ready ).toBe( false );
		expect( byId( r, 'config' ).status ).toBe( 'fail' );
		expect( byId( r, 'config' ).message ).toContain( 'Invalid IdP XML metadata' );
	} );

	test( 'rejects an unsupported format', () => {
		const { code, out } = wpResult( 'cli', 'vip-sso preflight --format=yaml' );
		expect( code ).toBe( 1 );
		expect( out ).toContain( 'Error: Invalid format "yaml". Use table or json.' );
	} );

	test( 'is listed in wp help vip-sso', () => {
		expect( wp( 'cli', 'help vip-sso' ) ).toMatch( /preflight/ );
	} );
} );
