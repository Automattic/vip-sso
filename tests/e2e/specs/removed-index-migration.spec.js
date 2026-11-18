// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginLocally, wp, wpResult } = require( './helpers' );

/**
 * PA-vip-sso-162 (0.13.0, plan 3.5, decision D6): the NameID index migration is
 * removed, with its cron event, its WP-CLI command, its preflight check and its
 * network option. An all-new install has no binding written before the indexed
 * key existed, so nothing is migrated and nothing writes outside the account lock.
 *
 * Proves, on the real stack: `wp vip-sso index-name-ids` is not a command and
 * `wp help vip-sso` does not list it; the preflight report has no `name_id_index`
 * check, on a single site and on the multisite main site; after an administrator
 * request (where 0.12.1 booked the migration from `init`) and a run of every due
 * cron event, no `vip_sso_index_name_ids` event is booked and the
 * `vip_sso_name_id_index` network option was never written. The check ids copy in
 * the other preflight specs lost the id too (the contract check pins them to
 * CHECK_IDS).
 *
 * Red on 0.12.1: the command runs, the check is in the report, the event is
 * booked by the first administrator request and its run writes the option.
 * What the migration removal costs the logout path (one query fewer for an
 * unknown NameID) is the unit tests' and verify's measurement, not this spec's.
 */

const BASE = 'http://localhost:8090';
const REMOVED_CHECK = 'name_id_index';
const REMOVED_COMMAND = 'index-name-ids';
const REMOVED_HOOK = 'vip_sso_index_name_ids';
const REMOVED_OPTION = 'vip_sso_name_id_index';

test.describe.configure( { mode: 'serial' } );

/** The preflight report's check ids, in order. */
function checkIds( service ) {
	const run = wpResult( service, 'vip-sso preflight --format=json' );
	const line = run.out.trim().split( '\n' ).filter( ( l ) => l.startsWith( '{' ) ).pop();
	expect( line, `preflight printed a JSON report:\n${ run.out }` ).toBeTruthy();
	return JSON.parse( line ).checks.map( ( c ) => c.id );
}

/** Whether the network option was ever written (WP-CLI process, any site of the instance). */
function optionState( service ) {
	const out = wp( service, `eval 'echo "STATE:" . ( false === get_site_option( "${ REMOVED_OPTION }", false ) ? "absent" : "present" );'` );
	const line = out.split( '\n' ).find( ( l ) => l.startsWith( 'STATE:' ) );
	expect( line, `eval printed a STATE line (got: ${ out })` ).toBeTruthy();
	return line.slice( 'STATE:'.length ).trim();
}

test.describe( 'PA-162: the NameID index migration is gone', () => {
	test( 'wp vip-sso index-name-ids is not a command, and help does not list it', () => {
		const run = wpResult( 'cli', `vip-sso ${ REMOVED_COMMAND }` );

		expect( run.code, 'the command no longer runs' ).not.toBe( 0 );
		expect( run.out, 'WP-CLI says it is not a subcommand' ).toMatch( /not a registered subcommand/ );
		expect( run.out, 'and nothing was indexed' ).not.toMatch( /NameID index complete/ );

		const help = wp( 'cli', 'help vip-sso' );
		expect( help, 'help lists the commands that remain' ).toContain( 'preflight' );
		expect( help ).toContain( 'install-tables' );
		expect( help, 'but not the removed one' ).not.toContain( REMOVED_COMMAND );
	} );

	test( 'the preflight report has no name_id_index check, on a single site and on the multisite main site', () => {
		for ( const service of [ 'cli', 'cli-multisite' ] ) {
			const ids = checkIds( service );

			expect( ids, `${ service }: the check is gone` ).not.toContain( REMOVED_CHECK );
			expect( ids, `${ service }: its neighbors are still there` ).toEqual( expect.arrayContaining( [ 'dashboard_sync_removed', 'identity_binding', 'replay_store' ] ) );
			expect( new Set( ids ).size, `${ service }: every id once` ).toBe( ids.length );
		}
	} );

	test( 'an administrator request books no migration event, and running the due events never writes the option', async ( { page } ) => {
		// 0.12.1 booked the migration from `init` on an administrator request.
		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/` );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

		const events = JSON.parse( wp( 'cli', 'cron event list --fields=hook --format=json' ).trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '[' ) ) || '[]' );
		expect( events.map( ( e ) => e.hook ), 'no index event is booked' ).not.toContain( REMOVED_HOOK );

		// What 0.12.1's event would have done when it ran.
		wpResult( 'cli', 'cron event run --due-now' );
		expect( optionState( 'cli' ), 'the migration state option was never written' ).toBe( 'absent' );
		expect( optionState( 'cli-multisite' ), 'nor on the network' ).toBe( 'absent' );
	} );
} );
