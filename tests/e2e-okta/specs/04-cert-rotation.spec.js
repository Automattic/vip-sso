// @ts-check
const path = require( 'path' );
const fs = require( 'fs' );
const { execFileSync } = require( 'child_process' );
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason, activeCert } = require( '../lib/state' );
const { wpResult, lastLine, setEnvOverrides, clearEnvOverrides, eventsSince, auditEvents } = require( '../lib/stack' );
const { loginViaOkta, signInToAcs, expectRefusedAt, atOkta } = require( '../lib/okta-login' );

const BASE = 'http://localhost:8190';
const CLI = 'cli-single';
const WEB = 'wordpress-single';
const OKTA_CLI = path.join( __dirname, '..', 'bin', 'okta.mjs' );
const UNIFORM = 'The sign-in response could not be accepted.';

const loaded = loadState();
const why = skipReason( loaded, { apps: [ 'single' ], users: [ 'editor' ], token: true } ) || ( fs.existsSync( OKTA_CLI ) ? '' : 'tests/e2e-okta/bin/okta.mjs (PA-vip-sso-140) is not in this tree' );

/** `okta.mjs rotate single <action>`; its output is not forwarded (it names ids, never secrets, but the suite prints nothing from Okta). */
function rotate( action ) {
	execFileSync( process.execPath, [ OKTA_CLI, 'rotate', 'single', action ], { env: process.env, stdio: [ 'ignore', 'pipe', 'pipe' ], encoding: 'utf8' } );
	return loadState().state.apps.single;
}

/** True when the page is on Okta's "Resource not found (AppVersion)" error, which can show for a moment after a key switch. */
async function atAppVersionError( page ) {
	try {
		if ( ! atOkta( new URL( page.url() ) ) ) {
			return false;
		}
		const text = await page.locator( 'body' ).innerText( { timeout: 5000 } );
		return /resource not found/i.test( text ) && /appversion/i.test( text );
	} catch ( e ) {
		return false;
	}
}

/**
 * loginViaOkta(), once more on that page after a key switch (PA-vip-sso-170).
 * Any other failure, and a second sight of the page, fails the test as before.
 */
async function loginViaOktaRetryingAppVersion( page, user ) {
	try {
		await loginViaOkta( page, BASE, user );
	} catch ( e ) {
		if ( ! ( await atAppVersionError( page ) ) ) {
			throw e;
		}
		await page.context().clearCookies();
		await loginViaOkta( page, BASE, user );
	}
}

/**
 * Okta signing-certificate rotation on the single site. Okta serves one app
 * per ACS, so one instance plays both roles of cert-rotation.spec.js in
 * tests/e2e, in order: first with the staged cert (VIP_SAML_IDP_CERT_NEW, set
 * per request through the env-override fixture), then with the old cert only.
 * `restore` runs in `finally`.
 */
test( 'rotating the Okta signing key: accepted with the staged cert, refused with the old cert only', async ( { page, browser } ) => {
	test.skip( Boolean( why ), why );
	const S = loaded.state;
	const original = activeCert( S.apps.single );
	let restored = false;

	try {
		const generated = rotate( 'generate' );
		const staged = generated.certNew;
		expect( staged && staged !== original, 'generate staged a different certificate as certNew' ).toBeTruthy();
		setEnvOverrides( CLI, { VIP_SAML_IDP_CERT_NEW: staged } );

		await loginViaOktaRetryingAppVersion( page, S.users.editor );
		await expect( page.locator( '#wpadminbar' ), 'before activate: the old key still signs and is accepted' ).toBeVisible();

		const activated = rotate( 'activate' );
		expect( activeCert( activated ), 'Okta now signs with the new key' ).not.toBe( original );
		await page.context().clearCookies();
		await loginViaOktaRetryingAppVersion( page, S.users.editor );
		await expect( page.locator( '#wpadminbar' ), 'after activate: the staged cert accepts the new signature' ).toBeVisible();

		// An instance that only knows the old certificate (the staged one dropped).
		clearEnvOverrides( CLI );
		const ctx = await browser.newContext();
		try {
			const other = await ctx.newPage();
			const before = auditEvents( WEB ).length;
			const response = await signInToAcs( other, BASE, S.users.editor );
			await expectRefusedAt( other, response, UNIFORM );
			const refused = ( await eventsSince( WEB, before ) ).filter( ( e ) => 'sign_in_response_refused' === e.event );
			expect( refused.map( ( e ) => `${ e.reason }:${ e.error }` ).join( ' ' ), 'refused for the signature' ).toMatch( /(upstream_refusal|validation_failed):\w*signature/ );
		} finally {
			await ctx.close();
		}
	} finally {
		clearEnvOverrides( CLI );
		try {
			rotate( 'restore' );
			restored = true;
		} catch ( e ) {
			// Surfaces below as a failed assertion; the message names no secret.
		}
		const id = lastLine( wpResult( CLI, `user get ${ S.users.editor.login } --field=ID` ).out );
		if ( /^\d+$/.test( id ) ) {
			wpResult( CLI, `user meta delete ${ id } _vip_saml_name_id_cert` ); // forget the recorded certificate set
		}
	}

	expect( restored, 'okta.mjs rotate single restore succeeded' ).toBe( true );
	expect( activeCert( loadState().state.apps.single ), 'the original key signs again' ).toBe( original );
	const ctx2 = await browser.newContext();
	try {
		const again = await ctx2.newPage();
		await loginViaOktaRetryingAppVersion( again, S.users.editor );
		await expect( again.locator( '#wpadminbar' ), 'after restore the site\'s primary cert signs in again' ).toBeVisible();
	} finally {
		await ctx2.close();
	}
} );
