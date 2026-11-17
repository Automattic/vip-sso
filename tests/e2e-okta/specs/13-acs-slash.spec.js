// @ts-check
const path = require( 'path' );
const { execFileSync } = require( 'child_process' );
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { auditEvents, eventsSince } = require( '../lib/stack' );
const { loginViaOkta, watchAcs } = require( '../lib/okta-login' );
const { inFreshContext } = require( '../lib/session' );

const BASE = 'http://localhost:8190';
const WEB = 'wordpress-single';
const OKTA_CLI = path.join( __dirname, '..', 'bin', 'okta.mjs' );

const loaded = loadState();
const S = loaded.state;
const why = skipReason( loaded, { apps: [ 'single' ], users: [ 'editor' ], token: true } );

/** `okta.mjs acs single slash|noslash`: re-registers the ACS, recipient and destination. Its output names no secret and is not forwarded. */
function registerAcs( form ) {
	execFileSync( process.execPath, [ OKTA_CLI, 'acs', 'single', form ], { env: process.env, stdio: [ 'ignore', 'pipe', 'pipe' ], encoding: 'utf8' } );
}

/**
 * PA-vip-sso-152: one canonical ACS URL without a trailing slash, and a
 * Recipient check that accepts the configured URL and the same URL with one
 * trailing slash. The single site builds its config from the environment
 * (VIP_SAML_IDP_* constants), the build that advertised `/sso/verify/` on
 * 0.12.0, so an IdP registered without the slash was refused
 * `recipient_mismatch`. The one Okta app `single` is registered both ways in
 * turn; the canonical form is restored in `finally` (setup restores it too).
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Okta: ACS URL with and without a trailing slash', () => {
	test.skip( Boolean( why ), why );

	test.afterAll( () => {
		registerAcs( 'noslash' );
	} );

	for ( const [ form, endsWith ] of [ [ 'noslash', '/sso/verify' ], [ 'slash', '/sso/verify/' ] ] ) {
		test( `the app registered ${ 'slash' === form ? 'WITH' : 'WITHOUT' } a trailing slash signs in`, async ( { browser } ) => {
			registerAcs( form );
			const before = auditEvents( WEB ).length;
			await inFreshContext( browser, async ( page ) => {
				const posts = watchAcs( page );
				await loginViaOkta( page, BASE, S.users.editor );
				await expect( page.locator( '#wpadminbar' ), 'lands authenticated in wp-admin' ).toBeVisible();
				expect( posts.map( ( r ) => new URL( r.url() ).pathname ), `Okta posted the response to ${ endsWith }` ).toContain( endsWith );
			} );

			const events = await eventsSince( WEB, before );
			expect( events.filter( ( e ) => 'sign_in_response_refused' === e.event ), 'no response was refused' ).toEqual( [] );
			expect( JSON.stringify( events ), 'and none for the Recipient' ).not.toContain( 'recipient_mismatch' );
		} );
	}
} );
