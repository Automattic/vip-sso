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
		// 0.12.0: the Dashboard sync is gone, so status has no Dashboard rows.
		expect( out ).not.toMatch( /^dashboard/im );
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
		expect( status, '0.12.0: the Dashboard sync is gone' ).not.toHaveProperty( 'dashboard' );
	} );

	test( 'the ability is not readable anonymously over REST', async ( { request } ) => {
		const response = await request.get( 'http://localhost:8090/wp-json/wp-abilities/v1/abilities/vip-sso/status' );
		expect( [ 401, 403 ] ).toContain( response.status() );
	} );

	test( 'any input key to the status ability is a 400 from core, never a 500, even anonymously (011-R2-1)', async ( { request } ) => {
		// Core validates input before the permission check; a stdClass
		// `properties` in the schema made this a PHP fatal for anyone.
		const response = await request.post( 'http://localhost:8090/?rest_route=/wp-abilities/v1/abilities/vip-sso/status/run', {
			data: { input: { x: 1 } },
		} );
		const body = await response.text();

		expect( response.status(), body ).toBe( 400 );
		expect( body ).toContain( 'ability_invalid_input' );
		expect( body ).not.toContain( 'critical error' );
	} );

	/** Run the status ability over REST in-process as the seeded admin, after `setup` PHP. */
	function statusOverRest( setup = '' ) {
		const php = [
			'wp_set_current_user(1);',
			setup,
			'$res=rest_do_request(new WP_REST_Request("POST","/wp-abilities/v1/abilities/vip-sso/status/run"));',
			'echo "JSON:".wp_json_encode(array("status"=>$res->get_status(),"data"=>$res->get_data()),JSON_UNESCAPED_SLASHES);',
		].join( ' ' );
		const line = wp( 'cli', `eval '${ php }'` ).split( '\n' ).find( ( l ) => l.startsWith( 'JSON:' ) );
		expect( line, 'eval printed a JSON line' ).toBeTruthy();
		return JSON.parse( line.slice( 'JSON:'.length ) );
	}

	test( 'a REST run of the status ability with no request body succeeds (fix round 1)', () => {
		// Core applies the input schema's top-level default to null input;
		// without one, a body-less run fails "input is not of type object".
		const r = statusOverRest();
		expect( r.status ).toBe( 200 );
		expect( r.data.configured ).toBe( true );
	} );

	test( 'the status ability redacts a user name and password in its URL fields, as preflight does (SEC-2)', () => {
		const r = statusOverRest( [
			'add_filter("wpsimplesaml_config",function($c){',
			'if(!is_array($c)){$c=array();}',
			'$c["idp"]["entityId"]="https://admin:SENTPW@idp.example.test/x";',
			'$c["sp"]["entityId"]="https://admin:SENTPW@sp.example.test/";',
			'$c["sp"]["assertionConsumerService"]["url"]="//admin:SENTPW@sp.example.test/sso/verify/";',
			'return $c;},999);',
		].join( '' ) );
		expect( r.status ).toBe( 200 );
		expect( JSON.stringify( r.data ) ).not.toContain( 'SENTPW' );
		// The redacted form is preflight's redact_userinfo() to define; only
		// require that every field is redacted.
		for ( const field of [ 'idp_entity_id', 'sp_entity_id', 'acs_url' ] ) {
			expect( r.data[ field ], field ).toContain( '[redacted]' );
		}
	} );

	test( 'the status ability and wp vip-sso status say why when a filter returns a non-array (REV-011-1)', () => {
		const filter = 'add_filter("wpsimplesaml_config",function(){return "oops";},999);';
		const r = statusOverRest( filter );
		const reason = 'a wpsimplesaml_config filter returned string, not an array.';
		expect( r.status ).toBe( 200 );
		expect( r.data.configured ).toBe( false );
		expect( r.data.error ).toBe( reason );
		expect( r.data.error ).not.toMatch( /\/|\.php/ );

		const out = wp( 'cli', `eval '${ filter } WP_CLI::run_command(array("vip-sso","status"));'` );
		expect( out ).toMatch( /config_present\s+no/ );
		expect( out ).toContain( `NO: ${ reason }` );
		expect( out ).not.toContain( 'Fatal error' );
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
		'sp_keypair', 'signature_policy', 'crypto_posture', 'role_map', 'force_sso', 'jetpack_sso', 'jetpack_connection', 'vip_support', 'two_factor',
		'idps', 'idp_credentials', 'idp_roles', 'dashboard_sync_removed', 'identity_binding', 'replay_store', 'back_channel_logout',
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

		// Both claim tables are installed (activation created
		// them) and the purge keeps up. oldest_expires_at is null on an empty
		// table and a Unix time once a sign-in has been claimed.
		const replay = byId( r, 'replay_store' );
		expect( replay ).toMatchObject( {
			id: 'replay_store',
			status: 'pass',
			message: 'Replay protection is on: the replay and NameID claim tables are installed.',
			detail: { installed: true, reason: '' },
		} );
		expect( Object.keys( replay.detail ).sort() ).toEqual( [ 'installed', 'oldest_expires_at', 'reason' ] );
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

	/*
	 * (plan 3.2 j): the identity_binding check lists
	 * administrator-level accounts with one capped role query (users joined to
	 * usermeta on the capabilities key) and loads their meta in chunks of 500
	 * (usermeta by user_id). Those are the only user-table queries preflight
	 * may make, they never touch the site tables, and their number does not
	 * grow with the number of users (the multisite test below proves that at
	 * +300 users). BINDING_QUERIES is a ceiling for them, not a measurement:
	 * tighten it to the measured count after the first full run.
	 */
	const BINDING_QUERIES = 4;
	// (0.11.0): replay_store runs one query, Store\status(). Verify reports the measured value.
	const REPLAY_STORE_QUERIES = 1;
	// (0.18.0): the additional identity provider list is one option read on a cold single site.
	const IDPS_LIST_QUERIES = 1;
	// Kept in step with acceptance-pa-003-preflight.spec.js (verify 0.12.1 r3
	// V3-01): besides the single-site role query and the usermeta chunk, the
	// network-wide count runs the store's exact-key statement
	// on the meta_key index, get_sites() for the network's sites and the
	// Super Admin login query. This test runs on the single-site instance,
	// where only the first two alternatives ever match.
	const BINDING_QUERY = new RegExp( [
		"capabilities'",
		'\\buser_id IN\\b',
		'^SELECT user_id FROM \\S+ FORCE INDEX \\(meta_key\\) WHERE meta_key IN \\(',
		'\\bFROM \\S*blogs\\s+WHERE site_id = \\d+\\s+ORDER BY \\S*blog_id ASC\\s+LIMIT (?:\\d+,\\s*)?\\d+\\b',
		'\\bCOUNT\\(\\*\\) FROM \\S*blogs\\b',
		'\\bFROM \\S*users\\s+WHERE 1=1 AND user_login IN \\(',
	].join( '|' ) );

	test( 'stays inside the query and time budget and never queries users or sites, except the identity_binding check', () => {
		const out = wp( 'cli', `eval 'define( "SAVEQUERIES", true ); global $wpdb; $n = count( (array) $wpdb->queries ); $t = microtime( true ); WPVIP\\SSO\\Preflight\\run(); $q = array_slice( (array) $wpdb->queries, $n ); echo wp_json_encode( [ "queries" => count( $q ), "seconds" => microtime( true ) - $t, "user_or_site_queries" => array_values( array_filter( array_column( $q, 0 ), function ( $sql ) { return preg_match( "/(users|usermeta|blogs|site)\\b/", $sql ); } ) ) ] );'` );
		const m = report( out );
		expect( m.queries ).toBeLessThanOrEqual( 20 + BINDING_QUERIES + REPLAY_STORE_QUERIES + IDPS_LIST_QUERIES );
		expect( m.seconds ).toBeLessThan( 2 );
		expect( m.user_or_site_queries.filter( ( sql ) => ! BINDING_QUERY.test( sql ) ), 'user or site queries other than the identity_binding check' ).toEqual( [] );
		expect( m.user_or_site_queries.length, 'identity_binding user queries' ).toBeLessThanOrEqual( BINDING_QUERIES );
	} );

	/*
	 * Performance NFR as restated by SecUnit for QA-003-2. On network-mode
	 * multisite, core's get_home_url( $id ) switches even to the current
	 * site, VIP mu-plugins run a DESCRIBE on every switch_blog, and WP-CLI's
	 * --url home_url filter nests a second switch inside each one.
	 * Preflight resolves the SP root once and reads sso_sp_base from its
	 * option. Config\sp_home_url() still looks the main site up from the
	 * main site (REV-15: that function is out of this ticket's scope), and
	 * upstream builds the config (Admin\get_config() and
	 * get_config_from_db()) and decides forced SSO (filter_forced_sso(),
	 * two get_sso_settings() calls), the same cost wp vip-sso status pays.
	 *
	 * Before the trim (QA r1, 2026-10-01, 7de4ba9): 43 queries, 36
	 * switch_blog events.
	 *
	 * MEASURED (QA r2, 2026-10-01, 9390e40, after the REV-15 revert) on
	 * cli-multisite with the pinned mu-plugins: 27 queries (20 x DESCRIBE
	 * wp_multi_posts + 7 sitemeta reads) and 20 switch_blog events, all
	 * same-blog 1->1: 5 get_home_url( main ) calls x 4 events (1 from
	 * Config\sp_home_url() in sp_endpoints; 4 from upstream get_config(),
	 * get_config_from_db() and filter_forced_sso()). Identical at 2, 10 and
	 * 40 sites and with 1,001 users.
	 *
	 * (0.7.0) added one query: the dashboard_sync check read
	 * the stored member role index, an uncached sitemeta miss on the main
	 * site: 27 + 1 = 28. (0.12.0) removed the Dashboard sync and
	 * that read with it; the figures below were derived while it existed.
	 *
	 * (0.9.1, verify 0.8.0 V-05: 32 measured of a 32 ceiling):
	 * run() primes the 8 sitemeta options it reads with one
	 * wp_prime_network_option_caches() query instead of 8 single-row reads,
	 * 7 fewer: 28 - 7 = 21. The 20 DESCRIBE queries (one per switch_blog
	 * event) and the 20 events are unchanged. verify-0.9.1-r1 (F-05) measured
	 * 26: these 21 plus 5 identity_binding queries on multisite (2
	 * SQL_CALC_FOUND_ROWS, 2 FOUND_ROWS(), 1 usermeta), one more than the
	 * single-site allowance. The extra FOUND_ROWS() is not chased in 0.9.1.
	 */
	const MULTISITE_MAIN_SWITCH_EVENTS = 20;
	const MULTISITE_MAIN_QUERIES = 22 + REPLAY_STORE_QUERIES; // + replay_store's Store\status() query; 0.18.0: + 1, the bound-IdP registry read (red team PR-01).
	// (0.14.0, plan D7): 5 + 1, the main site's own Store\role_holders() statement (28 queries at the P1 cell, 27 before). Verify reports the measured value.
	const MULTISITE_BINDING_QUERIES = 6;

	// Counts, for the command alone: queries, switch_blog events, and events
	// that land on a site other than the main site or the site the command
	// runs on ("off"). Reported on stderr as one line.
	const MEASURE_EXEC = [
		'define("SAVEQUERIES", true);',
		'WP_CLI::add_hook("before_invoke:vip-sso preflight", function () {',
		'  global $wpdb; $GLOBALS["pa003m"] = [ "q" => $wpdb->num_queries, "switch" => 0, "off" => 0, "main" => get_main_site_id(), "home" => get_current_blog_id() ];',
		'  add_action( "switch_blog", function ( $new ) { $m = &$GLOBALS["pa003m"]; $m["switch"]++; if ( ! in_array( (int) $new, [ $m["main"], $m["home"] ], true ) ) { $m["off"]++; } } );',
		'});',
		'register_shutdown_function( function () {',
		'  global $wpdb; if ( empty( $GLOBALS["pa003m"] ) ) { return; } $m = $GLOBALS["pa003m"];',
		'  fwrite( STDERR, "PA003_COST " . json_encode( [ "queries" => $wpdb->num_queries - $m["q"], "switch" => $m["switch"], "off" => $m["off"], "main" => $m["main"], "home" => $m["home"] ] ) . "\\n" );',
		'});',
	].join( ' ' );

	function cost( service, extra = '' ) {
		const { out } = wpResult( service, `--exec='${ MEASURE_EXEC }' ${ extra } vip-sso preflight --format=json` );
		const line = out.split( '\n' ).find( ( l ) => l.startsWith( 'PA003_COST ' ) );
		expect( line, `cost line in:\n${ out }` ).toBeTruthy();
		return JSON.parse( line.slice( 'PA003_COST '.length ) );
	}

	test( 'single site: at most 20 queries, plus the identity_binding check, and no switch_blog (QA-003-2)', () => {
		const c = cost( 'cli' );
		expect( c.queries ).toBeLessThanOrEqual( 20 + BINDING_QUERIES + REPLAY_STORE_QUERIES );
		expect( c.switch ).toBe( 0 );
	} );

	test( 'multisite main site: cost is constant as sites and users grow, and nothing switches off the main site (QA-003-2)', () => {
		test.setTimeout( 300_000 );
		const ids = ( cmd ) => wp( 'cli-multisite', cmd ).trim().split( /\s+/ ).filter( ( x ) => /^\d+$/.test( x ) );
		const sitesBefore = ids( 'site list --field=blog_id' );
		const usersBefore = ids( 'user list --network --field=ID' );
		const grow = ( toSites ) => {
			for ( let n = ids( 'site list --field=blog_id' ).length; n < toSites; n++ ) {
				wp( 'cli-multisite', `site create --slug=pa003-scale-${ n } --title=Scale${ n }` );
			}
		};

		try {
			const at = {};
			at[ sitesBefore.length ] = cost( 'cli-multisite' );
			grow( 10 );
			at[ 10 ] = cost( 'cli-multisite' );
			grow( 40 );
			wp( 'cli-multisite', 'user generate --count=300' );
			at[ '40+300 users' ] = cost( 'cli-multisite' );

			for ( const [ k, c ] of Object.entries( at ) ) {
				expect( c.home, `${ k }: ran on the main site` ).toBe( c.main );
				expect( c.off, `${ k }: switch_blog to a site other than the main site` ).toBe( 0 );
				expect( c.switch, `${ k }: switch_blog events` ).toBe( at[ sitesBefore.length ].switch );
				expect( c.queries, `${ k }: queries` ).toBe( at[ sitesBefore.length ].queries );
			}

			const base = at[ sitesBefore.length ];
			expect( base.switch ).toBeLessThanOrEqual( MULTISITE_MAIN_SWITCH_EVENTS );
			expect( base.queries ).toBeLessThanOrEqual( MULTISITE_MAIN_QUERIES + MULTISITE_BINDING_QUERIES );
		} finally {
			for ( const id of ids( 'site list --field=blog_id' ) ) {
				if ( ! sitesBefore.includes( id ) ) {
					wp( 'cli-multisite', `site delete ${ id } --yes` );
				}
			}
			const extraUsers = ids( 'user list --network --field=ID' ).filter( ( id ) => ! usersBefore.includes( id ) );
			if ( extraUsers.length ) {
				wp( 'cli-multisite', `user delete ${ extraUsers.join( ' ' ) } --network --yes` );
			}
		}
	} );

	test( 'multisite subsite: switches only to the main site (QA-003-2)', () => {
		const c = cost( 'cli-multisite', '--url=http://sub.localhost:8094/' );
		expect( c.home ).not.toBe( c.main );
		expect( c.switch, 'guards the guard: a subsite does look up the main site' ).toBeGreaterThan( 0 );
		expect( c.off, 'switch_blog to a site other than the main site and this one' ).toBe( 0 );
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
		// Nothing pasted and no IdP values: say so, not "invalid metadata".
		expect( byId( r, 'config' ).message ).toMatch( /^No identity provider is configured yet, so SSO cannot work\./ );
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

/**
 * The vip-sso/preflight ability: `wp vip-sso preflight --format=json` for
 * agents, behind the status ability's gate. Unit tests
 * (tests/DiagnosticsAbilitiesTest.php) record the registration; only here
 * does core's Abilities API run it: input and output schema validation, the
 * permission error, and the REST run endpoint. The multisite gate is in
 * status-ability-idor.spec.js.
 */
test.describe( 'Diagnostics: the vip-sso/preflight ability', () => {
	const ABILITY = 'vip-sso/preflight';

	/** The one output line that starts with `prefix`, parsed as JSON. */
	function jsonAfter( out, prefix ) {
		const line = out.split( '\n' ).find( ( l ) => l.startsWith( prefix ) );
		expect( line, `a ${ prefix } line in:\n${ out }` ).toBeTruthy();
		return JSON.parse( line.slice( prefix.length ) );
	}

	/**
	 * 0.14.0: the ability's identity_binding check reads the census snapshot,
	 * which holds counts and no account IDs, and the CLI counts live, so the two differ in that check's message and
	 * detail by design (`census_source`, `computed_at`, `unbound_ids`). Everything else must still be identical, and
	 * the check's status must agree, which is why the comparison keeps its id and status and nothing else.
	 */
	const comparable = ( report ) => ( {
		...report,
		checks: report.checks.map( ( c ) => ( 'identity_binding' === c.id ? { id: c.id, status: c.status } : c ) ),
	} );

	/** The census job, run until the snapshot the ability reads exists (the job is cron's; the spec does not wait for it). */
	test.beforeAll( () => {
		for ( let run = 0; run < 12; run += 1 ) {
			wp( 'cli', 'eval \'\\WPVIP\\SSO\\Census\\run_job();\'' );
			const r = wpResult( 'cli', 'option get vip_sso_census --format=json' );
			if ( 0 === r.code && /"complete":true/.test( r.out ) ) {
				return;
			}
		}
		throw new Error( 'the census job did not complete in 12 runs' );
	} );

	/** stdout of `wp vip-sso preflight --format=json`, decoded. */
	function cliReport( service, extra = '' ) {
		const { out } = wpResult( service, `vip-sso preflight --format=json ${ extra }` );
		const line = out.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '{' ) );
		expect( line, `a JSON report line in:\n${ out }` ).toBeTruthy();
		return JSON.parse( line );
	}

	/**
	 * PHP (double quotes only, for the shell's single quotes) that makes the
	 * current user either user 1 (the instance's administrator) or a local
	 * editor created on first use.
	 */
	const AS_ADMIN = 'wp_set_current_user(1);';
	const AS_EDITOR = [
		'$u=get_user_by("login","pa011-editor");',
		'$id=$u?$u->ID:wp_insert_user(array("user_login"=>"pa011-editor","user_email"=>"pa011-editor@example.test","user_pass"=>wp_generate_password(),"role"=>"editor"));',
		'wp_set_current_user($id);',
	].join( '' );

	/**
	 * Execute the ability through core as the given user with `inputPhp` (a
	 * PHP expression, or "null" for no input). Reports the result or the
	 * WP_Error code, and whether execution got past validation and the
	 * permission check (wp_before_execute_ability fires only then).
	 */
	function execute( service, asUser, inputPhp ) {
		const php = [
			asUser,
			'$GLOBALS["pa011_ran"]=false;',
			'add_action("wp_before_execute_ability",function(){$GLOBALS["pa011_ran"]=true;});',
			`$a=wp_get_ability("${ ABILITY }");`,
			`$r=$a?$a->execute(${ inputPhp }):null;`,
			'echo "JSON:".wp_json_encode(array(',
			'"registered"=>(bool)$a,',
			'"error"=>is_wp_error($r)?$r->get_error_code():null,',
			'"ran"=>$GLOBALS["pa011_ran"],',
			'"result"=>is_wp_error($r)?null:$r',
			'),JSON_UNESCAPED_SLASHES);',
		].join( ' ' );
		return jsonAfter( wp( service, `eval '${ php }'` ), 'JSON:' );
	}

	/** GET the REST run endpoint in-process as the given user (rest_do_request). */
	function restRun( service, asUser, query = '' ) {
		const php = [
			asUser,
			`$q=new WP_REST_Request("GET","/wp-abilities/v1/abilities/${ ABILITY }/run");`,
			query,
			'$res=rest_do_request($q);',
			'echo "JSON:".wp_json_encode(array("status"=>$res->get_status(),"data"=>$res->get_data()),JSON_UNESCAPED_SLASHES);',
		].join( ' ' );
		return jsonAfter( wp( service, `eval '${ php }'` ), 'JSON:' );
	}

	test( 'is registered in core with its category, label, input, and read-only annotations (EO1)', () => {
		const php = [
			`$a=wp_get_ability("${ ABILITY }");`,
			'echo "JSON:".wp_json_encode($a?array(',
			'"category"=>$a->get_category(),',
			'"label"=>$a->get_label(),',
			'"input"=>$a->get_input_schema(),',
			'"meta"=>$a->get_meta()',
			'):null);',
		].join( ' ' );
		const a = jsonAfter( wp( 'cli', `eval '${ php }'` ), 'JSON:' );

		expect( a, 'registered' ).not.toBeNull();
		expect( a.category ).toBe( 'vip-sso' );
		expect( a.label ).toBe( 'SAML SSO preflight' );
		expect( Object.keys( a.input.properties ) ).toEqual( [ 'expiry_warn_days' ] );
		expect( a.input.properties.expiry_warn_days ).toMatchObject( { type: 'integer', minimum: 0, maximum: 3650, default: 30 } );
		expect( a.input.additionalProperties ).toBe( false );
		expect( a.meta.annotations ).toMatchObject( { readonly: true, destructive: false, idempotent: true } );
		expect( a.meta.show_in_rest ).toBe( true );
	} );

	test( 'an administrator gets exactly the CLI JSON report (EO2)', () => {
		const r = execute( 'cli', AS_ADMIN, 'array()' );

		expect( r.registered ).toBe( true );
		expect( r.error, 'core validated the input and the real report against the output schema' ).toBeNull();
		expect( comparable( r.result ) ).toEqual( comparable( cliReport( 'cli' ) ) );
		expect( r.result.checks.length ).toBeGreaterThanOrEqual( 14 );
	} );

	test( 'the ability\'s identity_binding reads the snapshot and the CLI counts live (0.14.0, plan 3.2)', () => {
		const ability = execute( 'cli', AS_ADMIN, 'array()' ).result.checks.find( ( c ) => 'identity_binding' === c.id );
		const live = cliReport( 'cli' ).checks.find( ( c ) => 'identity_binding' === c.id );

		expect( ability.detail.census_source, 'an HTTP request must not page a network' ).toBe( 'snapshot' );
		expect( Number.isInteger( ability.detail.computed_at ) && ability.detail.computed_at > 0, 'with the snapshot\'s time' ).toBe( true );
		expect( live.detail.census_source, 'the command counts' ).toBe( 'live' );
		expect( ability.status, 'the two agree on the status' ).toBe( live.status );
		expect( JSON.stringify( ability ), 'the snapshot holds no account' ).not.toMatch( /unbound_ids":\[[0-9]/ );
	} );

	test( 'no input at all runs with the defaults (EO2)', () => {
		const r = execute( 'cli', AS_ADMIN, 'null' );

		expect( r.error ).toBeNull();
		expect( comparable( r.result ) ).toEqual( comparable( cliReport( 'cli' ) ) );
	} );

	test( 'expiry_warn_days 60 is the CLI with --expiry-warn-days=60 (EO3)', () => {
		const r = execute( 'cli', AS_ADMIN, 'array("expiry_warn_days"=>60)' );

		expect( r.error ).toBeNull();
		expect( comparable( r.result ) ).toEqual( comparable( cliReport( 'cli', '--expiry-warn-days=60' ) ) );
	} );

	test( 'the REST run endpoint answers GET with the same report, input from the query string (EO2, EO3)', () => {
		const plain = restRun( 'cli', AS_ADMIN );
		expect( plain.status ).toBe( 200 );
		expect( comparable( plain.data ) ).toEqual( comparable( cliReport( 'cli' ) ) );

		const sixty = restRun( 'cli', AS_ADMIN, '$q->set_query_params(array("input"=>array("expiry_warn_days"=>"60")));' );
		expect( sixty.status ).toBe( 200 );
		expect( comparable( sixty.data ) ).toEqual( comparable( cliReport( 'cli', '--expiry-warn-days=60' ) ) );
	} );

	for ( const [ what, input ] of [
		[ 'a negative window', 'array("expiry_warn_days"=>-1)' ],
		[ 'a window that is not a number', 'array("expiry_warn_days"=>"x")' ],
		[ 'a window above ten years', 'array("expiry_warn_days"=>3651)' ],
		[ 'run()\'s test-only now argument', 'array("now"=>2000000000)' ],
	] ) {
		test( `core refuses ${ what } before any check runs (EO4)`, () => {
			const r = execute( 'cli', AS_ADMIN, input );

			expect( r.error ).toBe( 'ability_invalid_input' );
			expect( r.ran, 'execution never started' ).toBe( false );
			expect( r.result ).toBeNull();
		} );
	}

	test( 'an editor is refused, in PHP and over REST (EO5)', () => {
		const r = execute( 'cli', AS_EDITOR, 'array()' );
		expect( r.error ).toBe( 'ability_invalid_permissions' );
		expect( r.ran ).toBe( false );
		expect( r.result ).toBeNull();

		const rest = restRun( 'cli', AS_EDITOR );
		expect( rest.status ).toBe( 403 );
		expect( JSON.stringify( rest.data ) ).not.toContain( '"checks"' );
	} );

	test( 'is not readable or runnable anonymously over REST (EO6)', async ( { request } ) => {
		const base = 'http://localhost:8090/wp-json/wp-abilities/v1/abilities/vip-sso/preflight';

		for ( const url of [ base, `${ base }/run`, `${ base }/run?input[expiry_warn_days]=60` ] ) {
			const response = await request.get( url );
			expect( [ 401, 403 ], url ).toContain( response.status() );
			const body = await response.text();
			expect( body, url ).not.toContain( '"checks"' );
			expect( body, url ).not.toContain( '"ready"' );
		}
	} );

	test( 'on the kill-switch instance it returns the kill-switch report, not an error (EO8)', () => {
		const r = execute( 'cli-killswitch', AS_ADMIN, 'array()' );

		expect( r.error, 'the kill-switch report validates against the output schema' ).toBeNull();
		expect( r.result.ready ).toBe( false );
		expect( r.result.checks[ 0 ] ).toMatchObject( { id: 'kill_switch', status: 'fail' } );
		for ( const c of r.result.checks.slice( 1 ) ) {
			expect( c.status, c.id ).toBe( 'skip' );
		}
		expect( comparable( r.result ) ).toEqual( comparable( cliReport( 'cli-killswitch' ) ) );
	} );

	test( 'with the WP_Error config on the UI instance it reports, not errors', () => {
		resetUiConfiguredInstance();
		const r = execute( 'cli-uiconfig', AS_ADMIN, 'array()' );

		expect( r.error ).toBeNull();
		expect( r.result.ready ).toBe( false );
		expect( comparable( r.result ) ).toEqual( comparable( cliReport( 'cli-uiconfig' ) ) );
	} );
} );
