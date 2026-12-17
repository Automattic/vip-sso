// @ts-check
const path = require( 'path' );
const crypto = require( 'crypto' );
const { spawnSync } = require( 'child_process' );
const { test, expect } = require( '@playwright/test' );
const { wp, wpResult, loginLocally, resetUiConfiguredInstance } = require( './helpers' );

/**
 * Acceptance (PresAux QA): the `vip-sso/preflight` ability in
 * core's Abilities API on the real stack: registration, equality with
 * `wp vip-sso preflight --format=json`, core input validation, the
 * capability gate (single site, REST, network mode), the kill switch, and
 * output-schema validation on every instance.
 *
 * Written from the ticket's Expected Output, not the implementation. Own
 * file so it cannot collide with the developer's edits to
 * cli-and-abilities.spec.js and status-ability-idor.spec.js (the ticket's
 * "no new spec files" applies to the dev's deliverable); SecUnit may fold
 * it in. Traceability: vault Projects/vip-sso/reports/qa-plan-followups.md.
 *
 * To confirm at first run: the REST run route method for a readonly
 * ability (this spec uses GET with ?input=), and that 8093/8095/8096/8097
 * have user 1 as an administrator (cli-and-abilities.spec.js assumes it on
 * 8090).
 */

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const BASE = 'http://localhost:8090';
/**
 * Core's run endpoint reads GET input from the query string as-is: `?input={}`
 * arrives as the string "{}", which core's validate_input() refuses with 400
 * ability_invalid_input before the permission check, for every caller. An
 * object goes as PHP array syntax (`input[key]=value`); no input means {}.
 */
const RUN = `${ BASE }/wp-json/wp-abilities/v1/abilities/vip-sso/preflight/run`;
const RUN_WITH_INPUT = `${ RUN }?${ encodeURIComponent( 'input[expiry_warn_days]' ) }=30`;
const SUB = 'http://sub.localhost:8094/';
const IDS = [
	'kill_switch', 'config', 'config_sources', 'idp_certificate', 'idp_endpoints', 'sp_endpoints', 'sp_keypair',
	'signature_policy', 'crypto_posture', 'role_map', 'force_sso', 'jetpack_sso', 'jetpack_connection', 'vip_support', 'two_factor', 'idps', 'idp_credentials', 'idp_roles', 'dashboard_sync_removed', 'identity_binding', 'replay_store', 'back_channel_logout',
];

/** wp-cli stdout only, with the exit code (helpers.wp merges stderr). */
function wpStdout( service, args ) {
	const cmd = `docker compose -f "${ COMPOSE }" exec -T ${ service } wp --path=/var/www/html --allow-root ${ args }`;
	const r = spawnSync( '/bin/sh', [ '-c', cmd ], { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] } );
	return { code: r.status, stdout: `${ r.stdout || '' }`, stderr: `${ r.stderr || '' }` };
}

/** Run PHP in `wp eval` and parse the one line it prints after "JSON:". */
function evalJson( service, php, extra = '' ) {
	const out = wp( service, `${ extra } eval '${ php }'` );
	const line = out.split( '\n' ).find( ( l ) => l.startsWith( 'JSON:' ) );
	expect( line, `eval printed a JSON line (got: ${ out })` ).toBeTruthy();
	return JSON.parse( line.slice( 'JSON:'.length ) );
}

/** Execute the ability as user 1 with an input literal (PHP array syntax), via core's execute(). */
function executeAsAdmin( service, inputPhp = 'array()', extra = '' ) {
	return evalJson( service, [
		'wp_set_current_user(1);',
		'$a=wp_get_ability("vip-sso/preflight");',
		'if(!$a){echo "JSON:".wp_json_encode(array("registered"=>false));return;}',
		`$r=$a->execute(${ inputPhp });`,
		'echo "JSON:".wp_json_encode(array("registered"=>true,"is_wp_error"=>is_wp_error($r),"code"=>is_wp_error($r)?$r->get_error_code():null,"result"=>is_wp_error($r)?null:$r),JSON_UNESCAPED_SLASHES);',
	].join( ' ' ), extra );
}

function cliJson( service, extra = '' ) {
	const r = wpStdout( service, `vip-sso preflight --format=json ${ extra }` );
	return JSON.parse( r.stdout.trim() );
}

/**
 * 0.14.0 (decision D6): the ability's identity_binding reads the census
 * snapshot and the CLI counts live, so that one check differs by design
 * (message and detail). Every other check, and the rest of the report, must
 * still be equal (verify 0.14.0 r1 V1-01).
 */
function withoutBinding( report ) {
	return { ...report, checks: report.checks.filter( ( c ) => 'identity_binding' !== c.id ) };
}

function binding( report ) {
	return report.checks.find( ( c ) => 'identity_binding' === c.id );
}

/** Run the census job on 8090 until the snapshot the ability reads is complete (the job is cron's; the spec does not wait). */
function runCensusJob() {
	for ( let run = 0; run < 12; run += 1 ) {
		wp( 'cli', 'eval \'\\WPVIP\\SSO\\Census\\run_job();\'' );
		const r = wpResult( 'cli', 'option get vip_sso_census --format=json' );
		if ( 0 === r.code && /"complete":true/.test( r.out ) ) {
			return;
		}
	}
	throw new Error( 'the census job did not complete in 12 runs' );
}

test.describe( 'vip-sso/preflight ability', () => {
	test.beforeAll( () => {
		runCensusJob();
	} );

	test( 'EO1: registered in core with category, label, input schema, and annotations', () => {
		const r = evalJson( 'cli', [
			'$a=wp_get_ability("vip-sso/preflight");',
			'echo "JSON:".wp_json_encode($a?array("category"=>$a->get_category(),"label"=>$a->get_label(),"input"=>$a->get_input_schema(),"meta"=>$a->get_meta()):null);',
		].join( ' ' ) );

		expect( r, 'registered' ).not.toBeNull();
		expect( r.category ).toBe( 'vip-sso' );
		expect( r.label ).toBe( 'SAML SSO preflight' );
		expect( Object.keys( r.input.properties ) ).toEqual( [ 'expiry_warn_days' ] );
		expect( r.input.properties.expiry_warn_days ).toMatchObject( { type: 'integer', minimum: 0, maximum: 3650, default: 30 } );
		expect( r.meta.show_in_rest ).toBe( true );
		expect( r.meta.annotations ).toMatchObject( { readonly: true, destructive: false, idempotent: true } );
	} );

	test( 'EO2: execute({}) equals wp vip-sso preflight --format=json on 8090, identity_binding from the snapshot', () => {
		const ability = executeAsAdmin( 'cli' );
		const cli = cliJson( 'cli' );

		expect( ability.registered ).toBe( true );
		expect( ability.is_wp_error, `no WP_Error (output validated by core): ${ ability.code }` ).toBe( false );
		expect( ability.result.checks.map( ( c ) => c.id ) ).toEqual( IDS );
		expect( withoutBinding( ability.result ) ).toEqual( withoutBinding( cli ) );
		expect( binding( ability.result ).detail.census_source, 'the ability reads the snapshot' ).toBe( 'snapshot' );
		expect( binding( cli ).detail.census_source, 'the CLI counts live' ).toBe( 'live' );
		expect( binding( ability.result ).detail.unbound_count, 'after a job run, the snapshot counts what the CLI counts' ).toBe( binding( cli ).detail.unbound_count );
	} );

	test( 'EO3: expiry_warn_days 60 equals --expiry-warn-days=60, identity_binding from the snapshot', () => {
		const ability = executeAsAdmin( 'cli', 'array("expiry_warn_days"=>60)' );
		const cli = cliJson( 'cli', '--expiry-warn-days=60' );

		expect( ability.is_wp_error ).toBe( false );
		expect( withoutBinding( ability.result ) ).toEqual( withoutBinding( cli ) );
		expect( binding( ability.result ).detail.census_source ).toBe( 'snapshot' );
		expect( binding( ability.result ).detail.unbound_count ).toBe( binding( cli ).detail.unbound_count );
	} );

	for ( const [ name, input ] of Object.entries( { negative: 'array("expiry_warn_days"=>-1)', string: 'array("expiry_warn_days"=>"x")', 'above max': 'array("expiry_warn_days"=>3651)', 'float': 'array("expiry_warn_days"=>1.5)' } ) ) {
		test( `EO4: invalid input (${ name }) is a WP_Error and the checks never run`, () => {
			const r = evalJson( 'cli', [
				'wp_set_current_user(1);',
				'$GLOBALS["pa011_runs"]=0;',
				'add_filter("wpsimplesaml_config",function($c){$GLOBALS["pa011_runs"]++;return $c;},1);',
				`$r=wp_get_ability("vip-sso/preflight")->execute(${ input });`,
				'echo "JSON:".wp_json_encode(array("is_wp_error"=>is_wp_error($r),"runs"=>$GLOBALS["pa011_runs"]));',
			].join( ' ' ) );

			expect( r.is_wp_error, 'core input validation refuses it' ).toBe( true );
			expect( r.runs, 'build_config() never ran' ).toBe( 0 );
		} );
	}

	test( 'EO5: an editor gets core\'s permission WP_Error in PHP and 403 over REST', async ( { browser } ) => {
		const login = `pa011-editor-${ Date.now() }`;
		const pass = crypto.randomBytes( 18 ).toString( 'base64url' );
		wpResult( 'cli', `user create ${ login } ${ login }@example.test --role=editor --user_pass=${ pass }` );

		try {
			const php = evalJson( 'cli', [
				`$u=get_user_by("login","${ login }"); wp_set_current_user($u->ID);`,
				'$r=wp_get_ability("vip-sso/preflight")->execute(array());',
				'echo "JSON:".wp_json_encode(array("is_wp_error"=>is_wp_error($r),"has_checks"=>is_array($r)&&isset($r["checks"])));',
			].join( ' ' ) );
			expect( php.is_wp_error ).toBe( true );
			expect( php.has_checks ).toBe( false );

			const context = await browser.newContext();
			const page = await context.newPage();
			await loginLocally( page, BASE, login, pass );
			const nonce = ( await ( await context.request.get( `${ BASE }/wp-admin/admin-ajax.php?action=rest-nonce` ) ).text() ).trim();
			const res = await context.request.get( RUN, { headers: { 'X-WP-Nonce': nonce } } );
			const body = await res.text();

			expect( res.status(), `editor REST run: ${ body.slice( 0, 300 ) }` ).toBe( 403 );
			expect( body ).not.toContain( '"checks"' );
			await context.close();
		} finally {
			wpResult( 'cli', `user delete ${ login } --yes` );
		}
	} );

	test( 'EO5 control: an administrator can run it over REST (so the 403 above is the gate, not the route)', async ( { browser } ) => {
		const context = await browser.newContext();
		const page = await context.newPage();
		await loginLocally( page, BASE );
		const nonce = ( await ( await context.request.get( `${ BASE }/wp-admin/admin-ajax.php?action=rest-nonce` ) ).text() ).trim();
		const res = await context.request.get( RUN, { headers: { 'X-WP-Nonce': nonce } } );
		const body = await res.json();

		expect( res.status() ).toBe( 200 );
		expect( body.checks.map( ( c ) => c.id ) ).toEqual( IDS );

		// Input as core takes it over GET (input[key]=value) reaches the ability.
		const withInput = await context.request.get( RUN_WITH_INPUT, { headers: { 'X-WP-Nonce': nonce } } );
		expect( withInput.status() ).toBe( 200 );
		expect( ( await withInput.json() ).checks.map( ( c ) => c.id ) ).toEqual( IDS );
		await context.close();
	} );

	test( 'EO6: anonymous REST gets 401 or 403 and no report, for the ability and its run endpoint', async ( { request } ) => {
		for ( const url of [
			`${ BASE }/wp-json/wp-abilities/v1/abilities/vip-sso/preflight`,
			`${ BASE }/wp-json/wp-abilities/v1/abilities/vip-sso/preflight/run`,
			RUN_WITH_INPUT,
		] ) {
			const res = await request.get( url );
			const body = await res.text();
			expect( [ 401, 403 ], url ).toContain( res.status() );
			expect( body, url ).not.toContain( '"checks"' );
			expect( body, url ).not.toContain( 'idp_entity_id' );
		}
		// Input core cannot read as an object is refused before the permission
		// check (400 ability_invalid_input), still with no report.
		const malformed = await request.get( `${ RUN }?input=${ encodeURIComponent( '{}' ) }` );
		expect( [ 400, 401, 403 ] ).toContain( malformed.status() );
		expect( await malformed.text() ).not.toContain( '"checks"' );

		const post = await request.post( `${ BASE }/wp-json/wp-abilities/v1/abilities/vip-sso/preflight/run`, { data: { input: {} } } );
		expect( [ 401, 403, 405 ] ).toContain( post.status() );
		expect( await post.text() ).not.toContain( '"checks"' );
	} );

	/**
	 * SEC-7 (security review): the REST paths a real caller can take, each
	 * with an exact status. QA's probe (b-pa011-sec7) observed these on WP
	 * 7.1; they are core Abilities API behavior around VIP SSO's gate.
	 */
	test( 'SEC-7: an administrator cookie without a REST nonce gets 401 and no report', async ( { browser } ) => {
		const context = await browser.newContext();
		const page = await context.newPage();
		await loginLocally( page, BASE );

		const res = await context.request.get( RUN );
		const body = await res.text();

		expect( res.status(), `cookie, no nonce: ${ body.slice( 0, 200 ) }` ).toBe( 401 );
		expect( body ).toContain( 'rest_ability_cannot_execute' );
		expect( body ).not.toContain( '"checks"' );
		await context.close();
	} );

	test( 'SEC-7: an administrator with a nonce gets 200 with Cache-Control no-store; POST to the read-only ability is 405', async ( { browser } ) => {
		const context = await browser.newContext();
		const page = await context.newPage();
		await loginLocally( page, BASE );
		const nonce = ( await ( await context.request.get( `${ BASE }/wp-admin/admin-ajax.php?action=rest-nonce` ) ).text() ).trim();

		const ok = await context.request.get( RUN, { headers: { 'X-WP-Nonce': nonce } } );
		expect( ok.status() ).toBe( 200 );
		expect( ok.headers()[ 'cache-control' ] || '', 'the report is never cached' ).toContain( 'no-store' );
		expect( ( await ok.json() ).checks.map( ( c ) => c.id ) ).toEqual( IDS );

		const post = await context.request.post( RUN, { headers: { 'X-WP-Nonce': nonce }, data: { input: {} } } );
		const body = await post.text();
		expect( post.status(), `POST: ${ body.slice( 0, 200 ) }` ).toBe( 405 );
		expect( body ).toContain( 'rest_ability_invalid_method' );
		expect( body ).not.toContain( '"checks"' );
		await context.close();
	} );

	test( 'SEC-7: an editor with an application password gets 403 and no report', async ( { request } ) => {
		const login = `pa011-sec7-editor-${ Date.now() }`;
		const pass = crypto.randomBytes( 18 ).toString( 'base64url' );
		wpResult( 'cli', `user create ${ login } ${ login }@example.test --role=editor --user_pass=${ pass }` );

		try {
			const app = wp( 'cli', `user application-password create ${ login } pa011-sec7 --porcelain` ).trim().split( '\n' ).pop().trim();
			const auth = { Authorization: `Basic ${ Buffer.from( `${ login }:${ app }` ).toString( 'base64' ) }` };

			// Control: the application password authenticates, as the editor.
			const me = await request.get( `${ BASE }/wp-json/wp/v2/users/me?context=edit`, { headers: auth } );
			expect( me.status(), 'the application password works' ).toBe( 200 );
			expect( ( await me.json() ).slug ).toBe( login );

			const res = await request.get( RUN, { headers: auth } );
			const body = await res.text();
			expect( res.status(), `editor app password: ${ body.slice( 0, 200 ) }` ).toBe( 403 );
			expect( body ).toContain( 'rest_ability_cannot_execute' );
			expect( body ).not.toContain( '"checks"' );
		} finally {
			wpResult( 'cli', `user delete ${ login } --yes` );
		}
	} );

	test( 'EO7: network mode: a subsite-only admin is refused, a super admin gets the report', () => {
		const run = ( email, login, superAdmin ) => evalJson( 'cli-multisite', [
			`$e="${ email }"; $u=get_user_by("email",$e);`,
			`if(!$u){$uid=wp_insert_user(array("user_login"=>"${ login }","user_email"=>$e,"user_pass"=>wp_generate_password()));$u=get_user_by("id",$uid);}`,
			'$uid=$u->ID; add_user_to_blog(get_current_blog_id(),$uid,"administrator");',
			superAdmin ? 'if(!is_super_admin($uid)){grant_super_admin($uid);}' : 'if(is_super_admin($uid)){revoke_super_admin($uid);}',
			'wp_set_current_user($uid);',
			'$r=wp_get_ability("vip-sso/preflight")->execute(array());',
			'echo "JSON:".wp_json_encode(array("blog"=>get_current_blog_id(),"manage_options"=>current_user_can("manage_options"),"is_wp_error"=>is_wp_error($r),"ids"=>is_wp_error($r)?null:array_column($r["checks"],"id"),"network_mode"=>is_wp_error($r)?null:$r["network_mode"]));',
		].join( ' ' ), `--url=${ SUB }` );

		const sub = run( 'pa011-subsite-admin@example.test', 'pa011-subsite-admin', false );
		expect( sub.blog ).not.toBe( 1 );
		expect( sub.manage_options, 'admin on the subsite' ).toBe( true );
		expect( sub.is_wp_error, 'refused' ).toBe( true );
		expect( sub.ids ).toBeNull();

		const net = run( 'pa011-net-admin@example.test', 'pa011-net-admin', true );
		expect( net.is_wp_error ).toBe( false );
		expect( net.ids ).toEqual( IDS );
		expect( net.network_mode ).toBe( true );
	} );

	test( 'EO7: anonymous REST on the subsite is refused', async ( { request } ) => {
		const res = await request.get( `${ SUB }wp-json/wp-abilities/v1/abilities/vip-sso/preflight` );
		expect( [ 401, 403 ] ).toContain( res.status() );
	} );

	test( 'EO8: kill switch on 8093 returns the kill-switch report, not an error', () => {
		const r = executeAsAdmin( 'cli-killswitch' );

		expect( r.is_wp_error, `not an error: ${ r.code }` ).toBe( false );
		expect( r.result.ready ).toBe( false );
		expect( r.result.checks[ 0 ] ).toMatchObject( { id: 'kill_switch', status: 'fail' } );
		for ( const c of r.result.checks.slice( 1 ) ) {
			expect( c.status, c.id ).toBe( 'skip' );
		}
		expect( r.result ).toEqual( cliJson( 'cli-killswitch' ) );
	} );

	test( 'AC2: the real report validates against the output schema on every instance (core validates at execute)', () => {
		resetUiConfiguredInstance();
		for ( const service of [ 'cli', 'cli-killswitch', 'cli-uiconfig', 'cli-signed', 'cli-dashboard', 'cli-forced' ] ) {
			const r = executeAsAdmin( service );
			expect( r.registered, `${ service }: registered` ).toBe( true );
			expect( r.is_wp_error, `${ service }: core output validation passed (${ r.code })` ).toBe( false );
			expect( r.result.checks.map( ( c ) => c.id ), service ).toEqual( IDS );
		}
		const ms = executeAsAdmin( 'cli-multisite' );
		expect( ms.is_wp_error, 'multisite main site' ).toBe( false );
	} );

	test( 'NFR security: the ability output carries no certificate or key body', () => {
		const r = executeAsAdmin( 'cli-signed' );
		const text = JSON.stringify( r.result );

		expect( text ).not.toMatch( /BEGIN (CERTIFICATE|PRIVATE KEY|RSA PRIVATE KEY)/ );
		expect( text ).not.toMatch( /MII[A-Za-z0-9+/]{60,}/ );
	} );
} );
