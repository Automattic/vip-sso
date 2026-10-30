// @ts-check
const path = require( 'path' );
const { spawnSync } = require( 'child_process' );
const { test, expect } = require( '@playwright/test' );

/**
 * PA-vip-sso-138: the VIP Dashboard organization sync is gone (0.12.0), and a
 * site that still has a VIP_SAML_DASHBOARD_* setting is told so.
 *
 * cli-dashboard (8097) carries VIP_SAML_DASHBOARD_SYNC and
 * VIP_SAML_DASHBOARD_TOKEN as real container environment variables
 * (x-dashboard-env in docker-compose.yml), the way the platform delivers them.
 * Preflight must warn with the check `dashboard_sync_removed`, say the setting
 * is ignored and that a token should be revoked, and never print the token
 * value in any format or on either stream. The default instance (cli) sets no
 * such variable, so it must carry no warning from that check and no other
 * Dashboard check. "Does not read VIP_SAML_DASHBOARD_* env vars as config" is
 * separate from the kept WPVIP_SSO_* feature (dashboard-env-vars.spec.js).
 */

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const TOKEN = 'e2e-dashboard-token';
const CHECK = 'dashboard_sync_removed';

/** wp-cli in a sidecar with stdout and stderr kept apart and the exit code kept. */
function wpSplit( service, args ) {
	const cmd = `docker compose -f "${ COMPOSE }" exec -T ${ service } wp --path=/var/www/html --allow-root ${ args }`;
	const r = spawnSync( '/bin/sh', [ '-c', cmd ], { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] } );
	return { code: r.status, stdout: `${ r.stdout || '' }`, stderr: `${ r.stderr || '' }` };
}

function preflight( service, format = 'json' ) {
	return wpSplit( service, `vip-sso preflight --format=${ format }` );
}

function report( service ) {
	const r = preflight( service );
	let parsed;
	expect( () => { parsed = JSON.parse( r.stdout.trim() ); }, `stdout is one JSON object:\n${ r.stdout }\n${ r.stderr }` ).not.toThrow();
	return { r, parsed };
}

test.describe( 'Dashboard sync removed: leftover-setting warning', () => {
	test( 'with VIP_SAML_DASHBOARD_TOKEN set via env, preflight warns dashboard_sync_removed and the token value appears nowhere', () => {
		// The fixture really delivers the token to PHP, so the absence below is
		// the plugin's doing, not an unset variable.
		const env = wpSplit( 'cli-dashboard', `eval 'echo getenv( "VIP_SAML_DASHBOARD_TOKEN" );'` );
		expect( env.stdout.trim().split( '\n' ).pop(), 'fixture precondition: the token is in the environment' ).toBe( TOKEN );

		const { r, parsed } = report( 'cli-dashboard' );
		const found = parsed.checks.filter( ( c ) => c.id === CHECK );
		expect( found, `${ CHECK } present once` ).toHaveLength( 1 );
		expect( found[ 0 ].status ).toBe( 'warn' );
		expect( found[ 0 ].message ).toMatch( /ignored/i );
		expect( found[ 0 ].message ).toContain( '0.12.0' );
		expect( found[ 0 ].message ).toMatch( /revoke/i );

		for ( const format of [ 'json', 'table', 'yaml', 'csv' ] ) {
			const out = format === 'json' ? r : preflight( 'cli-dashboard', format );
			expect( `${ out.stdout }${ out.stderr }`, `${ format }: the token value is never printed` ).not.toContain( TOKEN );
		}
	} );

	test( 'the leftover-setting check is the only Dashboard check in the report', () => {
		const { parsed } = report( 'cli-dashboard' );
		expect( parsed.checks.map( ( c ) => c.id ).filter( ( id ) => /dashboard/i.test( id ) ) ).toEqual( [ CHECK ] );
	} );

	test( 'the status ability and wp vip-sso status carry no Dashboard state, and wp vip-sso sync no longer exists', () => {
		const status = wpSplit( 'cli-dashboard', 'vip-sso status' );
		expect( `${ status.stdout }${ status.stderr }`, 'status rows' ).not.toMatch( /^dashboard/im );
		expect( `${ status.stdout }${ status.stderr }` ).not.toContain( TOKEN );

		const sync = wpSplit( 'cli-dashboard', 'vip-sso sync' );
		expect( sync.code, 'the sync command is gone' ).not.toBe( 0 );
		expect( `${ sync.stdout }${ sync.stderr }` ).not.toContain( TOKEN );
	} );

	test( 'a site with no VIP_SAML_DASHBOARD_* setting has no warning from the check', () => {
		const { parsed } = report( 'cli' );
		const found = parsed.checks.filter( ( c ) => c.id === CHECK );
		expect( found.length, 'the check is present once or skipped from the report' ).toBeLessThanOrEqual( 1 );
		for ( const c of found ) {
			expect( [ 'pass', 'skip' ], 'nothing configured: no warning' ).toContain( c.status );
		}
	} );
} );
