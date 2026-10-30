// @ts-check
const path = require( 'path' );
const { execFileSync } = require( 'child_process' );
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason, activeCert } = require( '../lib/state' );

const OKTA_CLI = path.join( __dirname, '..', 'bin', 'okta.mjs' );

const loaded = loadState();
const why = skipReason( loaded, { apps: [ 'single' ], token: true } );

function okta( ...args ) {
	return execFileSync( process.execPath, [ OKTA_CLI, ...args ], { env: process.env, stdio: [ 'ignore', 'pipe', 'pipe' ], encoding: 'utf8' } );
}
const rotate = ( action ) => {
	okta( 'rotate', 'single', action );
	return loadState().state.apps.single;
};

/**
 * Between `rotate single generate` and `activate`, does the app's metadata
 * (fetched without a kid) already list the new, inactive certificate? That
 * decides whether an admin can read the next certificate from the metadata URL
 * before cutover. Recorded, not asserted: either answer is valid Okta
 * behavior. The restore runs in finally.
 */
test( 'metadata fetched without a kid during rotation: records whether it lists the inactive certificate', async () => {
	test.skip( Boolean( why ), why );
	const original = activeCert( loaded.state.apps.single );
	let restored = false;
	try {
		const staged = rotate( 'generate' ).certNew;
		expect( staged && staged !== original, 'generate staged a different certificate' ).toBeTruthy();

		const meta = JSON.parse( okta( 'metadata', 'single' ) );
		expect( meta.certs, 'the metadata lists the active signing certificate' ).toContain( original );
		const lists = meta.certs.includes( staged );
		test.info().annotations.push( {
			type: 'metadata-lists-inactive-certificate',
			description: `${ lists ? 'yes' : 'no' }: kid-less metadata between generate and activate carries ${ meta.certs.length } signing certificate(s); the inactive one is ${ lists ? 'listed' : 'not listed' }`,
		} );
	} finally {
		try {
			rotate( 'restore' );
			restored = true;
		} catch {
			// Reported by the assertion below; the message names no secret.
		}
	}
	expect( restored, 'okta.mjs rotate single restore succeeded' ).toBe( true );
	expect( activeCert( loadState().state.apps.single ), 'the original key signs again' ).toBe( original );
} );
