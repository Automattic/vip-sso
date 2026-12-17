// @ts-check
const path = require( 'path' );
const { spawnSync } = require( 'child_process' );
const { test, expect } = require( '@playwright/test' );
const { sh } = require( './helpers' );

/**
 * Acceptance (PresAux QA): `wp vip-sso preflight` on the real
 * WP-CLI runner survives a bad vip_simple_saml_settings value (exit 1, not
 * 255; one JSON object on stdout; nothing on stderr but WP-CLI's own
 * "Error: Not ready" line in table mode) and never prints a password or a
 * host from a URL value that holds an @ (SecUnit "009 redaction FINAL").
 *
 * Written from the ticket's Expected Output, not the implementation. The
 * bad value is injected with `wp --require=<file>` whose file calls
 * WP_CLI::add_wp_hook(), so it exists only for that one command run in the
 * cli sidecar (8090); the file is removed afterwards. Traceability: vault
 * Projects/vip-sso/reports/qa-plan-followups.md.
 */

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const SERVICE = 'cli';
const IDS = [
	'kill_switch', 'config', 'config_sources', 'idp_certificate', 'idp_endpoints', 'sp_endpoints', 'sp_keypair',
	'signature_policy', 'crypto_posture', 'role_map', 'force_sso', 'jetpack_sso', 'jetpack_connection', 'vip_support', 'two_factor', 'idps', 'idp_credentials', 'idp_roles', 'dashboard_sync_removed', 'identity_binding', 'replay_store', 'back_channel_logout',
];

/** wp-cli with stdout and stderr kept apart and the exit code. */
function wpSplit( service, args ) {
	const cmd = `docker compose -f "${ COMPOSE }" exec -T ${ service } wp --path=/var/www/html --allow-root ${ args }`;
	const r = spawnSync( '/bin/sh', [ '-c', cmd ], { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] } );
	return { code: r.status, stdout: `${ r.stdout || '' }`, stderr: `${ r.stderr || '' }` };
}

/** Write a one-off WP-CLI --require file that sets one settings path to a PHP expression. */
function requireFile( name, phpPath, phpValue ) {
	const file = `/tmp/${ name }.php`;
	const php = `<?php WP_CLI::add_wp_hook( 'vip_simple_saml_settings', function ( $c ) { $c${ phpPath } = ${ phpValue }; return $c; }, 100 );`;
	// base64, so neither shell layer (host sh, then sh -c in the sidecar) expands $c.
	sh( SERVICE, `echo ${ Buffer.from( php ).toString( 'base64' ) } | base64 -d > ${ file }` );
	return file;
}

function removeFile( file ) {
	try {
		sh( SERVICE, `rm -f ${ file }` );
	} catch ( e ) { /* already gone */ }
}

const byId = ( report, id ) => report.checks.find( ( c ) => c.id === id );

test.describe( 'preflight robustness on the real runner', () => {
	test( 'EO1: an object ACS URL exits 1 with one JSON object and every check', () => {
		const file = requireFile( 'pa009-acs-object', "['sp']['assertionConsumerService']['url']", 'new stdClass()' );

		try {
			const r = wpSplit( SERVICE, `--require=${ file } vip-sso preflight --format=json` );
			let report;
			expect( () => { report = JSON.parse( r.stdout.trim() ); }, `stdout is exactly one JSON object:\n${ r.stdout }\n${ r.stderr }` ).not.toThrow();

			expect( r.code, 'exit 1 (not ready), not 255 (fatal)' ).toBe( 1 );
			expect( r.stdout ).not.toContain( 'Fatal error' );
			expect( r.stderr.trim(), 'nothing on stderr in JSON mode' ).toBe( '' );
			expect( report.checks.map( ( c ) => c.id ) ).toEqual( IDS );
			expect( report.ready ).toBe( false );
			expect( byId( report, 'sp_endpoints' ).status ).toBe( 'fail' );
			expect( byId( report, 'sp_endpoints' ).message ).toBe( 'The ACS URL in the final SAML settings is not a text value, usually set by a vip_simple_saml_settings filter.' );
			expect( byId( report, 'kill_switch' ).status ).toBe( 'pass' );
		} finally {
			removeFile( file );
		}
	} );

	test( 'EO1: table mode prints every check and only the WP-CLI "Error: Not ready" line on stderr', () => {
		const file = requireFile( 'pa009-acs-object-table', "['sp']['assertionConsumerService']['url']", 'new stdClass()' );

		try {
			const r = wpSplit( SERVICE, `--require=${ file } vip-sso preflight` );

			expect( r.code ).toBe( 1 );
			for ( const id of IDS ) {
				expect( r.stdout, `${ id } row printed` ).toMatch( new RegExp( `^${ id }\\s`, 'm' ) );
			}
			const errLines = r.stderr.split( '\n' ).map( ( l ) => l.trim() ).filter( Boolean );
			expect( errLines.length, `stderr:\n${ r.stderr }` ).toBe( 1 );
			expect( errLines[ 0 ] ).toMatch( /^Error: Not ready/ );
			expect( r.stderr ).not.toMatch( /Warning|Notice|Fatal|Stack trace/ );
		} finally {
			removeFile( file );
		}
	} );

	test( 'EO2: an array SLO URL fails idp_endpoints with no PHP warning anywhere', () => {
		const file = requireFile( 'pa009-slo-array', "['idp']['singleLogoutService']['url']", "array( 'x' )" );

		try {
			const r = wpSplit( SERVICE, `--require=${ file } vip-sso preflight --format=json` );
			const report = JSON.parse( r.stdout.trim() );

			expect( r.code ).toBe( 1 );
			expect( `${ r.stdout }${ r.stderr }` ).not.toMatch( /Array to string conversion|Warning:/ );
			expect( byId( report, 'idp_endpoints' ).status ).toBe( 'fail' );
			expect( byId( report, 'idp_endpoints' ).message ).toContain( 'The IdP single logout URL in the final SAML settings is not a text value' );
		} finally {
			removeFile( file );
		}
	} );

	// SecUnit "009 redaction FINAL": an @ anywhere prints only the http(s)://
	// scheme (when the value starts with one) plus [redacted], never a host.
	const shapes = {
		'scheme-less with /': [ 'admin:se/cret@idp.example.com/sso', 'se/cret', '[redacted]' ],
		'scheme-less with #': [ 'admin:se#cret@idp.example.com', 'se#cret', '[redacted]' ],
		'five-digit password': [ 'https://u:12345/x@idp.example.com/', ':12345', 'https://[redacted]' ],
		'@ in the query': [ 'https://idp.example.com/sso?login_hint=me@example.com', 'me@example.com', 'https://[redacted]' ],
		// Lookalike @ shapes (009-R2-2): no real @ in the value, and the
		// redaction still applies.
		'%40 in place of @': [ 'https://admin:pctsecret%40idp.example.com/sso', 'pctsecret', 'https://[redacted]' ],
		'U+FF20 fullwidth @': [ 'https://admin:fwsecret\uFF20idp.example.com/sso', 'fwsecret', 'https://[redacted]' ],
		'U+FE6B small @': [ 'https://admin:smsecret\uFE6Bidp.example.com/sso', 'smsecret', 'https://[redacted]' ],
	};
	for ( const [ name, [ url, secret, shown ] ] of Object.entries( shapes ) ) {
		test( `EO6: ${ name } prints only the ruled redaction in JSON and table`, () => {
			const file = requireFile( `pa009-redact-${ name.replace( /\W+/g, '-' ) }`, "['idp']['singleLogoutService']['url']", JSON.stringify( url ).replace( /"/g, "'" ) );

			try {
				const json = wpSplit( SERVICE, `--require=${ file } vip-sso preflight --format=json` );
				const table = wpSplit( SERVICE, `--require=${ file } vip-sso preflight` );
				const report = JSON.parse( json.stdout.trim() );

				expect( json.stdout + json.stderr, 'JSON' ).not.toContain( secret );
				expect( table.stdout + table.stderr, 'table' ).not.toContain( secret );
				expect( json.stdout + json.stderr, 'no host from an @-bearing value (JSON)' ).not.toContain( 'idp.example.com' );
				expect( table.stdout + table.stderr, 'no host from an @-bearing value (table)' ).not.toContain( 'idp.example.com' );
				expect( byId( report, 'idp_endpoints' ).detail.slo_url ).toBe( shown );
			} finally {
				removeFile( file );
			}
		} );
	}

	test( 'EO8: the default instance report is unchanged in shape and ready', () => {
		const r = wpSplit( SERVICE, 'vip-sso preflight --format=json' );
		const report = JSON.parse( r.stdout.trim() );

		expect( r.code ).toBe( 0 );
		expect( report.ready ).toBe( true );
		expect( report.checks.map( ( c ) => c.id ) ).toEqual( IDS );
		for ( const c of report.checks ) {
			expect( c.message, `${ c.id }: no guard message on a healthy site` ).not.toContain( 'This check could not run' );
		}
	} );
} );
