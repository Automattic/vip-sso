// @ts-check
const path = require( 'path' );
const { spawnSync } = require( 'child_process' );
const { test, expect } = require( '@playwright/test' );
const { wp, resetUiConfiguredInstance } = require( './helpers' );
const { CLI: MULTIIDP_CLI, entryB, setIdps, clearIdps } = require( './multi-idp' );

/**
 * Acceptance (PresAux QA): `wp vip-sso preflight` on the real
 * e2e stack.
 *
 * Written from the ticket's Expected Output, Acceptance Criteria and NFRs,
 * not from the implementation. It lives in its own file instead of extending
 * cli-and-abilities.spec.js (which the developer extends per AC7) so the two
 * cannot collide at merge; SecUnit may fold them together. Traceability:
 * vault Projects/vip-sso/reports/qa-plan-.md.
 *
 * Sidecars: cli (8090, default: Keycloak IdP, no SP keypair, constant role
 * map with CMS-Admins -> administrator), cli-killswitch (8093),
 * cli-uiconfig (8095, nothing configured), cli-signed (8096, SP keypair as
 * bare base64 bodies), cli-dashboard (8097, leftover VIP_SAML_DASHBOARD_* settings in env),
 * cli-multisite (8094 + sub.localhost:8094).
 */

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );

const IDS = [
	'kill_switch', 'config', 'config_sources', 'idp_certificate', 'idp_endpoints', 'sp_endpoints', 'sp_keypair',
	'signature_policy', 'crypto_posture', 'role_map', 'force_sso', 'jetpack_sso', 'jetpack_connection', 'vip_support', 'two_factor', 'idps', 'idp_credentials', 'idp_roles', 'dashboard_sync_removed', 'identity_binding', 'replay_store', 'back_channel_logout',
];
const CONFIG_DEPENDENT = [ 'config', 'idp_certificate', 'idp_endpoints', 'sp_endpoints', 'sp_keypair', 'signature_policy' ];

/**
 * wp-cli in a sidecar with stdout and stderr kept apart (helpers.wp() merges
 * them), so "prints one JSON object" can be checked on stdout alone.
 */
function wpSplit( service, args ) {
	// Reconciled at verify r1: execSync returns only stdout on exit 0, which
	// dropped the PA003_METRICS stderr line whenever preflight succeeded.
	// spawnSync keeps both streams on every exit code.
	const cmd = `docker compose -f "${ COMPOSE }" exec -T ${ service } wp --path=/var/www/html --allow-root ${ args }`;
	const r = spawnSync( '/bin/sh', [ '-c', cmd ], { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] } );
	return { code: r.status, stdout: `${ r.stdout || '' }`, stderr: `${ r.stderr || '' }` };
}

function preflightJson( service, extra = '' ) {
	const r = wpSplit( service, `vip-sso preflight --format=json ${ extra }` );
	let report;
	expect( () => { report = JSON.parse( r.stdout.trim() ); }, `stdout is exactly one JSON object:\n${ r.stdout }\n${ r.stderr }` ).not.toThrow();
	return { ...r, report };
}

const check = ( report, id ) => {
	const found = report.checks.filter( ( c ) => c.id === id );
	expect( found, `${ id } present once` ).toHaveLength( 1 );
	return found[ 0 ];
};

/**
 * Wrap the command with WP-CLI hooks that measure only the command itself:
 * queries (num_queries and SAVEQUERIES text), wall time, switch_to_blog
 * calls, and outbound HTTP attempts. Reported on stderr as one JSON line.
 * PHP is double-quote only so it survives the shell's single quotes.
 */
/*
 * (plan 3.2 j): the identity_binding check lists
 * administrator-level accounts with one capped role query (users joined to
 * usermeta on the capabilities key) and loads their meta in chunks of 500
 * (usermeta by user_id). Those are the only user-table queries preflight may
 * make, they never touch the site tables, and their number does not grow with
 * the number of users (the multisite scale test below proves it at +500
 * users).
 *
 * (followups 39c): the ceilings are the measured counts, not
 * headroom. verify-0.6.1 V-2 measured them with SAVEQUERIES around
 * Preflight\run(): 2 on a single site (the capped role query plus one usermeta
 * chunk) and 3 on the multisite main site (the same plus the Super Admin login
 * query). verify-0.9.1-r1 F-05 saw the same on multisite: of its 5 binding
 * queries, the 2 FOUND_ROWS() reads name no table and are not counted here.
 * A new user-table read in the check fails this spec instead of fitting under
 * a spare allowance. Verify must run it and report the measured value.
 *
 * (0.12.1, red-team PR-02) and verify 0.12.1 r3 V3-01, V3-03:
 * in network mode on a multisite the check counts the administrator-level
 * accounts of every site of the network, so its statements there are four,
 * each naming a user or site table (verify r3 measured 4, constant at 2, 10
 * and 40 sites and with 500 more users; 26 queries and 20 switches in all):
 *   1. the network's sites: get_sites(), `FROM <prefix>blogs WHERE site_id =
 *      N ORDER BY <prefix>blogs.blog_id ASC LIMIT 201`;
 *   2. the role holders: Store\role_holders(), `SELECT user_id FROM
 *      <prefix>usermeta FORCE INDEX (meta_key) WHERE meta_key IN (...exact
 *      capabilities keys...) AND meta_value REGEXP ... LIMIT 20001`. One
 *      statement since V3-03: no DISTINCT, no ORDER BY, no count statement;
 *   3. the Super Admin logins: WP_User_Query with blog_id 0, `FROM
 *      <prefix>users WHERE 1=1 AND user_login IN (...)`, which has no
 *      capabilities join;
 *   4. their meta: `FROM <prefix>usermeta WHERE user_id IN (...)`.
 * A single site is unchanged: the capped role query and one usermeta chunk.
 * Developer-derived for statement 2 (the others are verify r3's measured
 * text); verify must run it and report the measured value.
 */
const BINDING_QUERIES = 2;
// (0.14.0, plan 3.1 and D7): the network count pages sites and puts the main site first. It is one
// statement more than the four above: Store\role_holders() for the main site alone, get_sites() (a page of 200 other
// sites), Store\role_holders() for that page, the Super Admin logins, the usermeta read = 5. Developer-derived from the
// plan (28 queries at the P1 cell, 27 before); verify reports the measured value and tightens these.
const MULTISITE_BINDING_USER_QUERIES = 5;
// The restated NFR's total (20 plus the check's own allowance of 4) is unchanged by the tightening above.
// (0.11.0): replay_store runs one query, Store\status() (the oldest expiry and a probe of both claim tables), so the total is 20 + 4 + 1. Verify reports the measured value.
const REPLAY_STORE_QUERIES = 1;
// (0.18.0, plan 0.17.0 section 8 and the PA-003 spec): reading the additional identity provider list is one option
// read, which is a query when there is no persistent object cache (the CLI sidecar has none). It is the most the list
// may add to a single site, with no additional IdP stored or with the maximum; the multi-IdP test below pins it.
// On a network the list is primed with the other network options, so the multisite budget does not move.
const IDPS_LIST_QUERIES = 1;
// (0.18.1, PA-vip-sso-225): with an additional IdP loaded, the idps check makes one capped, indexed read of the
// bound-IdP meta key (accounts bound under an entity ID nothing has). It runs only when an additional IdP is loaded and
// not with per-site configs, so a site with none, and every budget scenario that loads none, sees no new query.
const IDPS_STALE_BINDING_QUERIES = 1;
const SINGLE_SITE_TOTAL_QUERIES = 20 + 4 + REPLAY_STORE_QUERIES + IDPS_LIST_QUERIES;
// The identity_binding check's own statements, each by what only it runs:
// the single-site role query (a join on the capabilities key) and the store's
// exact-key list both name a `...capabilities'` key; the usermeta chunk reads
// `user_id IN`; the store statement names the meta_key index; the site query
// is get_sites() ordered by blog ID with the cap plus one as its limit; the
// Super Admin query selects by login alone.
const BINDING_QUERY = new RegExp( [
	"capabilities'",
	'\\buser_id IN\\b',
	'^SELECT user_id FROM \\S+ FORCE INDEX \\(meta_key\\) WHERE meta_key IN \\(',
	'\\bFROM \\S*blogs\\s+WHERE site_id = \\d+\\s+ORDER BY \\S*blog_id ASC\\s+LIMIT (?:\\d+,\\s*)?\\d+\\b',
	'\\bCOUNT\\(\\*\\) FROM \\S*blogs\\b',
	'\\bFROM \\S*users\\s+WHERE 1=1 AND user_login IN \\(',
	// PA-vip-sso-225: the idps check's capped stale-binding read, only with an additional IdP loaded.
	'^SELECT user_id FROM \\S+ FORCE INDEX \\(meta_key\\) WHERE meta_key = \\S+ AND INSTR\\(',
].join( '|' ) );
const otherUserTableQueries = ( m ) => m.user_or_site_table_queries.filter( ( sql ) => ! BINDING_QUERY.test( sql ) );

const METRICS_EXEC = [
	'define("SAVEQUERIES", true);',
	'WP_CLI::add_hook("before_invoke:vip-sso preflight", function () {',
	'  global $wpdb; $GLOBALS["pa003"] = [ "q" => $wpdb->num_queries, "i" => count( (array) $wpdb->queries ), "t" => microtime( true ), "switch" => 0, "off" => 0, "main" => get_main_site_id(), "home" => get_current_blog_id(), "http" => [] ];',
	// "off" counts switch_blog events that land on a site other than the
	// main site or the site the command runs on (QA r2, restated NFR).
	'  add_action( "switch_blog", function ( $new ) { $m = &$GLOBALS["pa003"]; $m["switch"]++; if ( ! in_array( (int) $new, [ $m["main"], $m["home"] ], true ) ) { $m["off"]++; } } );',
	'  add_filter( "pre_http_request", function ( $pre, $args, $url ) { $GLOBALS["pa003"]["http"][] = $url; return $pre; }, 1, 3 );',
	'});',
	'register_shutdown_function( function () {',
	'  global $wpdb; if ( empty( $GLOBALS["pa003"] ) ) { return; } $m = $GLOBALS["pa003"];',
	'  $sql = array_map( function ( $q ) { return is_array( $q ) ? $q[0] : (string) $q; }, array_slice( (array) $wpdb->queries, $m["i"] ) );',
	// Reconciled at verify r1: $wpdb->blogs is empty on single site, and an
	// empty alternative matched every query. Only non-empty table names count.
	'  $tables = implode( "|", array_map( "preg_quote", array_filter( [ $wpdb->users, $wpdb->usermeta, (string) $wpdb->blogs ] ) ) );',
	'  $big = array_values( array_filter( $sql, function ( $s ) use ( $tables ) { return (bool) preg_match( "/\\\\b(" . $tables . ")\\\\b/", $s ); } ) );',
	'  fwrite( STDERR, "PA003_METRICS " . json_encode( [ "queries" => $wpdb->num_queries - $m["q"], "seconds" => microtime( true ) - $m["t"], "switch" => $m["switch"], "off" => $m["off"], "main" => $m["main"], "home" => $m["home"], "http" => $m["http"], "user_or_site_table_queries" => $big ] ) . "\\n" );',
	'});',
].join( ' ' );

function metrics( r ) {
	const line = `${ r.stderr }\n${ r.stdout }`.split( '\n' ).find( ( l ) => l.startsWith( 'PA003_METRICS ' ) );
	expect( line, 'metrics hook ran' ).toBeTruthy();
	return JSON.parse( line.slice( 'PA003_METRICS '.length ) );
}

test.describe( 'wp vip-sso preflight', () => {
	test( 'AC1: preflight appears in wp help vip-sso', () => {
		expect( wp( 'cli', 'help vip-sso' ) ).toMatch( /^\s*preflight\b/m );
	} );

	test( 'EO1 / AC7: default instance: one JSON object, every id once in order, ready true, exit 0', () => {
		const { code, report } = preflightJson( 'cli' );

		expect( code ).toBe( 0 );
		expect( report.ready ).toBe( true );
		expect( report.site.replace( /\/$/, '' ) ).toBe( 'http://localhost:8090' );
		expect( report.network_mode ).toBe( false );
		expect( typeof report.plugin_version ).toBe( 'string' );
		expect( report.plugin_version ).toMatch( /^\d+\.\d+\.\d+/ );
		expect( Object.keys( report.summary ) ).toEqual( [ 'pass', 'warn', 'fail', 'skip' ] );
		expect( report.summary.fail ).toBe( 0 );
		expect( report.checks.map( ( c ) => c.id ) ).toEqual( IDS );
		for ( const c of report.checks ) {
			expect( [ 'pass', 'warn', 'fail', 'skip' ] ).toContain( c.status );
			expect( c.message, `${ c.id } one-line message` ).not.toContain( '\n' );
		}
	} );

	test( 'EO1: default instance specifics: local http IdP allowed, CMS-Admins flagged as privileged, plugin version matches', () => {
		const { report } = preflightJson( 'cli' );

		expect( check( report, 'idp_endpoints' ).status, 'local environment: http Keycloak is not a fail' ).not.toBe( 'fail' );
		const roleMap = check( report, 'role_map' );
		expect( roleMap.status ).toBe( 'warn' );
		expect( roleMap.detail.privileged_groups ).toContain( 'CMS-Admins' );
		expect( check( report, 'config' ).status ).toBe( 'pass' );

		const version = wp( 'cli', 'plugin get vip-sso --field=version' ).trim().split( '\n' ).pop();
		expect( report.plugin_version ).toBe( version );
	} );

	test( 'jetpack_connection passes as jetpack_inactive on the stack, which does not load Jetpack', () => {
		const { report } = preflightJson( 'cli' );

		expect( check( report, 'jetpack_connection' ) ).toEqual( {
			id: 'jetpack_connection',
			status: 'pass',
			message: 'Jetpack is not active or not connected to WordPress.com.',
			detail: { reason: 'jetpack_inactive' },
		} );
	} );

	test( 'default format is table and lists every check id', () => {
		const r = wpSplit( 'cli', 'vip-sso preflight' );

		expect( r.code ).toBe( 0 );
		for ( const id of IDS ) {
			expect( r.stdout ).toContain( id );
		}
	} );

	test( 'EO2 / AC7: kill-switch instance: kill_switch fail, config checks skip, ready false, exit 1', () => {
		const { code, report } = preflightJson( 'cli-killswitch' );

		expect( code ).toBe( 1 );
		expect( report.ready ).toBe( false );
		expect( check( report, 'kill_switch' ).status ).toBe( 'fail' );
		for ( const id of CONFIG_DEPENDENT ) {
			const c = check( report, id );
			expect( c.status, id ).toBe( 'skip' );
			expect( c.message, id ).toBe( 'Kill switch is on.' );
		}
	} );

	test( 'EO3 / AC7: UI-config instance with no metadata: config fail with upstream text, no fatal, exit 1', () => {
		resetUiConfiguredInstance(); // order-independent of ui-configured-idp.spec.js
		const { code, report, stdout, stderr } = preflightJson( 'cli-uiconfig' );

		expect( code ).toBe( 1 );
		expect( report.ready ).toBe( false );
		const config = check( report, 'config' );
		expect( config.status ).toBe( 'fail' );
		expect( config.message.length ).toBeGreaterThan( 0 );
		// SecUnit ruling after QA r1 (QA-003-3): a fresh install names the
		// real problem instead of only upstream's metadata error.
		expect( config.message ).toMatch( /no identity provider is configured/i );
		expect( `${ stdout }${ stderr }` ).not.toMatch( /Fatal error|Uncaught/ );
	} );

	test( 'EO10: unsupported --format is a WP-CLI error with the exact message, exit 1', () => {
		for ( const format of [ 'yaml', 'csv' ] ) {
			const r = wpSplit( 'cli', `vip-sso preflight --format=${ format }` );
			expect( r.code, format ).toBe( 1 );
			expect( `${ r.stdout }${ r.stderr }` ).toContain( `Error: Invalid format "${ format }". Use table or json.` );
		}
	} );

	test( '--expiry-warn-days widens the certificate window (warn, still ready, exit 0)', () => {
		const wide = preflightJson( 'cli', '--expiry-warn-days=100000' );

		expect( check( wide.report, 'idp_certificate' ).status ).toBe( 'warn' );
		expect( wide.report.ready ).toBe( true );
		expect( wide.code ).toBe( 0 );

		const normal = preflightJson( 'cli' );
		expect( check( normal.report, 'idp_certificate' ).status ).toBe( 'pass' );
	} );

	test( 'AC7 / EO9: read-only: vip_* options and cron events identical before and after a run', () => {
		const snapshot = () => ( {
			options: wp( 'cli', 'option list --search="vip_*" --format=json' ).trim(),
			sso: wp( 'cli', 'option list --search="*sso*" --format=json' ).trim(),
			transients: wp( 'cli', 'option list --search="*_transient_*" --format=json --fields=option_name' ).trim(),
			cron: wp( 'cli', 'cron event list --format=json --fields=hook,next_run_gmt,recurrence' ).trim(),
		} );
		const before = snapshot();

		const r = wpSplit( 'cli', 'vip-sso preflight --format=json' );
		expect( r.code ).toBe( 0 );

		expect( snapshot() ).toEqual( before );
	} );

	test( 'NFR: under 2 s, at most 20 queries plus the identity_binding check, no user/usermeta/site table query beyond it, no outbound HTTP', () => {
		const r = wpSplit( 'cli', `--exec='${ METRICS_EXEC }' vip-sso preflight --format=json` );
		expect( r.code, r.stderr ).toBe( 0 );
		const m = metrics( r );

		expect( m.seconds ).toBeLessThan( 2 );
		expect( m.queries ).toBeLessThanOrEqual( SINGLE_SITE_TOTAL_QUERIES );
		expect( otherUserTableQueries( m ), 'user/usermeta/site table queries other than the identity_binding check' ).toEqual( [] );
		expect( m.user_or_site_table_queries.length, 'identity_binding user queries' ).toBeLessThanOrEqual( BINDING_QUERIES );
		expect( m.http, 'no IdP metadata fetch, no VIP API call' ).toEqual( [] );
		expect( m.switch ).toBe( 0 );
	} );

	test( 'NFR (0.18.0): a single site with additional IdPs stored costs at most two queries more than the same site with none (the list and the capped stale-binding read), and no blog switch', async ( { request } ) => {
		const run = () => {
			const r = wpSplit( MULTIIDP_CLI, `--exec='${ METRICS_EXEC }' vip-sso preflight --format=json` );
			expect( r.code, r.stderr ).toBeLessThanOrEqual( 1 );
			return metrics( r );
		};

		clearIdps();
		const none = run();

		setIdps( [ await entryB( request ) ] );

		try {
			const several = run();

			expect( several.queries - none.queries, 'the list read plus the capped stale-binding read (PA-vip-sso-225)' ).toBeLessThanOrEqual( IDPS_LIST_QUERIES + IDPS_STALE_BINDING_QUERIES );
			expect( several.queries ).toBeLessThanOrEqual( SINGLE_SITE_TOTAL_QUERIES + IDPS_STALE_BINDING_QUERIES );
			expect( otherUserTableQueries( several ), 'no user/usermeta/site table query beyond the identity_binding check and the stale-binding read' ).toEqual( [] );
			expect( several.user_or_site_table_queries.length, 'the user queries grow by the stale-binding read only' ).toBeLessThanOrEqual( none.user_or_site_table_queries.length + IDPS_STALE_BINDING_QUERIES );
			expect( several.http, 'no outbound HTTP' ).toEqual( [] );
			expect( several.switch ).toBe( 0 );
		} finally {
			clearIdps();
		}
	} );

	test( 'NFR: leftover-Dashboard-settings instance: no outbound HTTP and the Dashboard token never printed', () => {
		const r = wpSplit( 'cli-dashboard', `--exec='${ METRICS_EXEC }' vip-sso preflight --format=json` );
		const out = `${ r.stdout }${ r.stderr }`;

		expect( out ).not.toContain( 'e2e-dashboard-token' );
		expect( metrics( r ).http ).toEqual( [] );
		expect( () => JSON.parse( r.stdout.trim() ) ).not.toThrow();
	} );

	test( 'EO8: keypair instance: sp_keypair passes on bare base64 bodies and no key or cert body is printed', () => {
		const spKey = wp( 'cli-signed', `eval 'echo VIP_SAML_SP_KEY;'` ).trim().split( '\n' ).pop();
		const spCert = wp( 'cli-signed', `eval 'echo VIP_SAML_SP_CERT;'` ).trim().split( '\n' ).pop();
		const idpCert = wp( 'cli-signed', `eval 'echo VIP_SAML_IDP_CERT;'` ).trim().split( '\n' ).pop();
		expect( spKey.length ).toBeGreaterThan( 200 );

		for ( const format of [ 'json', 'table' ] ) {
			const r = wpSplit( 'cli-signed', `vip-sso preflight --format=${ format }` );
			const out = `${ r.stdout }${ r.stderr }`;
			for ( const [ what, body ] of [ [ 'SP key', spKey ], [ 'SP cert', spCert ], [ 'IdP cert', idpCert ] ] ) {
				for ( const at of [ 0, Math.floor( body.length / 2 ), body.length - 48 ] ) {
					expect( out, `${ format }: ${ what } body leaked` ).not.toContain( body.slice( at, at + 40 ) );
				}
			}
			expect( out ).not.toMatch( /PRIVATE KEY|BEGIN CERTIFICATE/ );
		}

		// Reconciled at verify r1: tests/e2e/run.sh signs the SP cert for one
		// day (openssl -days 1), so with the default 30-day window the correct
		// answer is warn, for expiry only. A zero-day window must then pass,
		// which proves the bare-base64 cert and key parsed and matched.
		const { report } = preflightJson( 'cli-signed' );
		const sp = check( report, 'sp_keypair' );
		expect( sp.status ).toBe( 'warn' );
		expect( sp.message ).toMatch( /^SP certificate expires on \d{4}-\d{2}-\d{2} \((0|1) days?\)\.$/ );
		expect( check( preflightJson( 'cli-signed', '--expiry-warn-days=0' ).report, 'sp_keypair' ).status ).toBe( 'pass' );
		expect( check( report, 'signature_policy' ).status ).toBe( 'pass' );
	} );

	/*
	 * Restated performance NFR (SecUnit ruling after QA r1, QA-003-2): on
	 * VIP multisite every switch_to_blog(), even to the current main site,
	 * runs a mu-plugins DESCRIBE, and upstream builds its config through
	 * get_home_url( main ). So the budget is: zero switches to any site other
	 * than the main site, query and switch counts constant as sites and users
	 * grow, and the main-site counts at most the post-trim measured values.
	 *
	 * MEASURED by QA r2 on 2026-10-01 at feat/ 9390e40,
	 * cli-multisite (subdomain, network mode), pinned VIP mu-plugins
	 * b40595c9: 27 queries (20 x DESCRIBE wp_multi_posts + 7 sitemeta reads)
	 * and 20 switch_blog events, all 1->1 (5 get_home_url( main ) calls x 4
	 * events: 1 from Config\sp_home_url() in sp_endpoints, 4 from upstream
	 * get_config(), get_config_from_db() and filter_forced_sso()). Identical
	 * at 2, 10 and 40 sites and with 1,001 users. QA r1 at 7de4ba9: 43 and 36.
	 *
	 * (0.7.0) added one read: the dashboard_sync check read the
	 * stored member role index, an uncached sitemeta miss on the multisite
	 * main site: 27 + 1 = 28 (verify 0.6.2 r1 measured 28 + 4 binding = 32).
	 * (0.12.0) removed the Dashboard sync and that read; the
	 * figures below were derived while it existed.
	 *
	 * (0.9.1, verify 0.8.0 V-05 had no headroom at 32 of 32):
	 * run() primes the 8 sitemeta options it reads (the 6 upstream
	 * get_sso_settings() options, vip_simple_saml_settings and the stored
	 * Dashboard role index, the last since removed) with one wp_prime_network_option_caches() query,
	 * replacing 8 single-row reads: 8 - 1 = 7 fewer, 28 - 7 = 21. The 20
	 * DESCRIBE queries (one per switch_blog event) are unchanged. Derived from
	 * the code; verify-0.9.1-r1 (F-05) measured 26 on cli-multisite: these 21
	 * plus 5 identity_binding queries (2 SQL_CALC_FOUND_ROWS, 2 FOUND_ROWS(), 1
	 * usermeta). The binding allowance on multisite is therefore 5, not the 4 of
	 * a single site (0.8.0 measured 32 = 27 + 5). The extra FOUND_ROWS() is not
	 * chased in 0.9.1 (SecUnit ruling).
	 */
	// (0.11.0): +1 for replay_store's Store\status() query (21 + 1 = 22; 27 with the 5 binding queries). The 20 switch events are unchanged: the claim tables are network-wide, so the check switches no site.
	// 0.18.0 (red team PR-01): + 1, the bound-IdP registry read (sitemeta vip_sso_idp_bound) on a cold cache.
	const MULTISITE_MAIN_MEASURED = { queries: 22 + REPLAY_STORE_QUERIES, switch: 20 };
	// 0.14.0 (plan D7): 5 + 1, the main site's own role_holders() statement. Verify reports the measured value.
	const MULTISITE_BINDING_QUERIES = 6;

	test( 'Compatibility: multisite main site: network mode, superadmin mapping is a warn not a fail, budget per the restated NFR', () => {
		const r = wpSplit( 'cli-multisite', `--exec='${ METRICS_EXEC }' vip-sso preflight --format=json` );
		const report = JSON.parse( r.stdout.trim() );

		expect( report.network_mode ).toBe( true );
		const roleMap = check( report, 'role_map' );
		expect( roleMap.status ).toBe( 'warn' );
		expect( JSON.stringify( roleMap ) ).toContain( 'CMS-Super' );

		const m = metrics( r );
		expect( m.home, 'ran on the main site' ).toBe( m.main );
		expect( m.off, 'no switch_to_blog to a site other than the main site' ).toBe( 0 );
		expect( m.switch ).toBeLessThanOrEqual( MULTISITE_MAIN_MEASURED.switch );
		expect( m.queries ).toBeLessThanOrEqual( MULTISITE_MAIN_MEASURED.queries + MULTISITE_BINDING_QUERIES );
		expect( otherUserTableQueries( m ), 'user/usermeta/blogs queries other than the identity_binding check' ).toEqual( [] );
		expect( m.user_or_site_table_queries.length, 'identity_binding user queries' ).toBeLessThanOrEqual( MULTISITE_BINDING_USER_QUERIES );
		expect( m.http ).toEqual( [] );
		expect( m.seconds ).toBeLessThan( 2 );
	} );

	test( 'NFR: multisite main site with a leftover VIP_SAML_DASHBOARD_TOKEN stays within the same budget (verify 0.12.0 r2 V2-01)', () => {
		// The leftover is a per-call process variable, set before the command
		// runs, so no other spec or instance sees it. The check reads getenv().
		const leftover = 'putenv("VIP_SAML_DASHBOARD_TOKEN=e2e-leftover-token");';
		const r = wpSplit( 'cli-multisite', `--exec='${ leftover } ${ METRICS_EXEC }' vip-sso preflight --format=json` );
		const report = JSON.parse( r.stdout.trim() );
		const removed = check( report, 'dashboard_sync_removed' );

		expect( removed.status, 'the leftover is seen' ).toBe( 'warn' );
		expect( removed.detail.removed_settings ).toContain( 'VIP_SAML_DASHBOARD_TOKEN' );
		expect( `${ r.stdout }${ r.stderr }` ).not.toContain( 'e2e-leftover-token' );

		const m = metrics( r );
		expect( m.off, 'no switch_to_blog to a site other than the main site' ).toBe( 0 );
		expect( m.switch, 'site switches' ).toBeLessThanOrEqual( 20 );
		expect( m.queries, 'queries' ).toBeLessThanOrEqual( 29 ); // 0.14.0: 27 + the main site's own role_holders() statement; 0.18.0: + 1, the bound-IdP registry read (PR-01)
		expect( m.http ).toEqual( [] );
	} );

	test( 'NFR: multisite main site cost is identical at the default site count, 10 sites, 40 sites, and 40 sites + 500 users', () => {
		test.setTimeout( 600_000 );
		const W = ( args ) => wp( 'cli-multisite', args );
		const ids = ( args ) => W( args ).trim().split( /\s+/ ).filter( ( x ) => /^\d+$/.test( x ) );
		const sitesBefore = ids( 'site list --field=blog_id' );
		const usersBefore = ids( 'user list --network --field=ID' );
		const grow = ( to ) => {
			for ( let n = ids( 'site list --field=blog_id' ).length; n < to; n++ ) {
				W( `site create --slug=qa003-scale-${ n } --title=QA${ n } --porcelain` );
			}
		};
		const measure = () => metrics( wpSplit( 'cli-multisite', `--exec='${ METRICS_EXEC }' vip-sso preflight --format=json` ) );

		try {
			const at = [ [ `${ sitesBefore.length } sites`, measure() ] ];
			grow( 10 );
			at.push( [ '10 sites', measure() ] );
			grow( 40 );
			at.push( [ '40 sites', measure() ] );
			W( 'user generate --count=500' );
			at.push( [ '40 sites + 500 users', measure() ] );

			const base = at[ 0 ][ 1 ];
			for ( const [ k, m ] of at ) {
				expect( m.off, `${ k }: switch to a site other than the main site` ).toBe( 0 );
				expect( m.switch, `${ k }: switch_blog events constant` ).toBe( base.switch );
				expect( m.queries, `${ k }: queries constant` ).toBe( base.queries );
				expect( otherUserTableQueries( m ), `${ k }: no users/usermeta/blogs query beyond the identity_binding check` ).toEqual( [] );
				expect( m.user_or_site_table_queries.length, `${ k }: identity_binding user queries constant` ).toBe( base.user_or_site_table_queries.length );
			}
			expect( base.switch ).toBeLessThanOrEqual( MULTISITE_MAIN_MEASURED.switch );
			expect( base.queries ).toBeLessThanOrEqual( MULTISITE_MAIN_MEASURED.queries + MULTISITE_BINDING_QUERIES );
		} finally {
			for ( const id of ids( 'site list --field=blog_id' ) ) {
				if ( ! sitesBefore.includes( id ) ) {
					W( `site delete ${ id } --yes` );
				}
			}
			const extra = ids( 'user list --network --field=ID' ).filter( ( id ) => ! usersBefore.includes( id ) );
			if ( extra.length ) {
				W( `user delete ${ extra.join( ' ' ) } --network --yes` );
			}
		}
	} );

	/*
	 * Expected Output 17 (SEC-15), real hooks: the unit
	 * bootstrap does not load upstream, so this runs the sign-in config
	 * build (upstream's Admin\get_config(), through every registered
	 * wpsimplesaml_* filter) and preflight in one WP-CLI process on the
	 * default instance, with VIP_SAML_IDP_METADATA_XML_PATH set to an ftp://
	 * URL on a listener inside the container. The kernel queues a client's
	 * handshake in the listen backlog, so a non-blocking accept after each
	 * call shows whether that call connected. The control file_exists() runs
	 * last, so it cannot mask either result, and proves the probe works in
	 * this container. Before the fix, get_config is true.
	 */
	test( 'EO17: no outbound connection for a URL metadata path on the sign-in config build or preflight', () => {
		const php = `
			ini_set( 'default_socket_timeout', '2' );
			$srv  = stream_socket_server( 'tcp://127.0.0.1:0' );
			$port = (int) substr( strrchr( stream_socket_get_name( $srv, false ), ':' ), 1 );
			$url  = "ftp://127.0.0.1:{$port}/idp.xml";
			putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $url );
			$accepted = function () use ( $srv ) {
				$c = @stream_socket_accept( $srv, 0 );
				if ( $c ) {
					fclose( $c );
					return true;
				}
				return false;
			};
			$out = [];
			try { \\HumanMade\\SimpleSaml\\Admin\\get_config(); } catch ( \\Throwable $e ) { $out['get_config_threw'] = get_class( $e ); }
			$out['get_config'] = $accepted();
			$report = \\WPVIP\\SSO\\Preflight\\run();
			$out['preflight'] = $accepted();
			@file_exists( $url );
			$out['control'] = $accepted();
			foreach ( $report['checks'] as $c ) {
				if ( 'config' === $c['id'] ) {
					$out['config_status'] = $c['status'];
				}
			}
			putenv( 'VIP_SAML_IDP_METADATA_XML_PATH' );
			echo 'PA010_PROBE=' . wp_json_encode( $out ) . "\\n";
		`;
		const out = wp( 'cli', `eval 'eval( base64_decode( "${ Buffer.from( php ).toString( 'base64' ) }" ) );'` );
		const line = out.split( '\n' ).find( ( l ) => l.startsWith( 'PA010_PROBE=' ) );
		expect( line, `probe output:\n${ out }` ).toBeTruthy();
		const r = JSON.parse( line.slice( 'PA010_PROBE='.length ) );

		expect( { control: r.control, get_config: r.get_config, preflight: r.preflight } ).toEqual( { control: true, get_config: false, preflight: false } );
		expect( r.config_status, 'SSO works from the IdP constants; the URL path only warns' ).toBe( 'warn' );
	} );

	test( 'Compatibility: multisite subsite run reports the main site as the SP', () => {
		const r = wpSplit( 'cli-multisite', '--url=http://sub.localhost:8094/ vip-sso preflight --format=json' );
		const report = JSON.parse( r.stdout.trim() );

		expect( check( report, 'sp_endpoints' ).status ).not.toBe( 'fail' );
		expect( JSON.stringify( check( report, 'sp_endpoints' ) ) ).toContain( 'http://localhost:8094' );
	} );
} );
