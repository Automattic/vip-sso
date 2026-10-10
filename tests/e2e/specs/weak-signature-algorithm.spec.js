// @ts-check
const { test, expect } = require( '@playwright/test' );
const { setClientAttributes, auditEvents } = require( './helpers' );

const FORCED = 'http://localhost:8092'; // no SP keypair; has the X-E2E-Dashboard-Env fixture
const UNIFORM = 'The sign-in response could not be accepted.';
const USER = 'editor-user';

/**
 * PA-vip-sso-037: SHA-1 signatures are refused by default. The spec switches
 * the 8092 Keycloak client to RSA_SHA1 (Keycloak then signs the response and
 * the assertion with RSA-SHA1 and SHA-1 digests), expects the refusal, then
 * turns the escape hatch on with the WPVIP_SSO_ALLOW_SHA1 Dashboard
 * variable and expects the same IdP to sign in. The client is set back to
 * RSA_SHA256 (Keycloak's default) in `finally`, so a failure here cannot
 * leave later specs facing a SHA-1 IdP.
 */

/** Send the X-E2E-Dashboard-Env header on every request this page makes to base. */
async function withDashboardEnvOn( page, base, value ) {
	await page.context().route( `${ base }/**`, ( route ) => route.continue( {
		headers: { ...route.request().headers(), 'x-e2e-dashboard-env': value },
	} ) );
}

/** Start an SP-initiated sign-in and return the ACS response, whatever the site does with it. */
async function signInToAcs( page, base, username ) {
	const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ base }/sso/verify` ) && r.request().method() === 'POST', { timeout: 30000 } );
	await page.goto( `${ base }/wp-login.php` );
	const link = page.locator( '#login-via-sso' );
	if ( await link.count() ) {
		await link.click();
	}
	await page.waitForURL( /localhost:8091|\/sso\/verify|\/wp-admin\//, { timeout: 15000 } );
	if ( /localhost:8091/.test( page.url() ) && await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}
	return acs;
}

async function loggedIn( page ) {
	return ( await page.context().cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
}

test( 'an RSA-SHA1 IdP is refused before verification; WPVIP_SSO_ALLOW_SHA1=true lets it sign in, audited', async ( { page, request } ) => {
	await setClientAttributes( request, `${ FORCED }/`, { 'saml.signature.algorithm': 'RSA_SHA1' } );

	try {
		await page.context().clearCookies();
		let before = auditEvents( 'wordpress-forced' ).length;
		const refused = await signInToAcs( page, FORCED, USER );

		expect( refused.status(), 'a refused sign-in is a client error' ).toBe( 400 );
		await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
		expect( await loggedIn( page ), 'no auth cookie' ).toBe( false );

		await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
		const refusals = auditEvents( 'wordpress-forced' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refusals ).toEqual( [ { event: 'sign_in_response_refused', reason: 'weak_algorithm', detail: 'signature_method', algorithm: 'rsa_sha1' } ] );

		// Same IdP, same browser (the Keycloak session is reused), escape hatch on.
		await withDashboardEnvOn( page, FORCED, 'WPVIP_SSO_ALLOW_SHA1=true' );
		before = auditEvents( 'wordpress-forced' ).length;
		await signInToAcs( page, FORCED, USER );
		await page.waitForURL( /localhost:8092\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

		await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) );
		const after = auditEvents( 'wordpress-forced' ).slice( before );
		expect( after.filter( ( e ) => e.event === 'sign_in_response_warning' ), 'audited on use' ).toEqual( [ { event: 'sign_in_response_warning', reason: 'weak_algorithm_allowed', detail: 'signature_method', algorithm: 'rsa_sha1' } ] );
		expect( after.some( ( e ) => e.event === 'login' ), 'signed in' ).toBe( true );
	} finally {
		await setClientAttributes( request, `${ FORCED }/`, { 'saml.signature.algorithm': 'RSA_SHA256' } );
	}
} );

test( 'a typo in WPVIP_SSO_ALLOW_SHA1 keeps refusing an RSA-SHA1 IdP', async ( { page, request } ) => {
	await setClientAttributes( request, `${ FORCED }/`, { 'saml.signature.algorithm': 'RSA_SHA1' } );

	try {
		await page.context().clearCookies();
		await withDashboardEnvOn( page, FORCED, 'WPVIP_SSO_ALLOW_SHA1=yes' );
		const refused = await signInToAcs( page, FORCED, USER );

		expect( refused.status() ).toBe( 400 );
		await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
		expect( await loggedIn( page ) ).toBe( false );
	} finally {
		await setClientAttributes( request, `${ FORCED }/`, { 'saml.signature.algorithm': 'RSA_SHA256' } );
	}
} );

test( 'the default RSA-SHA256 IdP signs in with no weak-algorithm line', async ( { page } ) => {
	await page.context().clearCookies();
	const before = auditEvents( 'wordpress-forced' ).length;
	const acs = await signInToAcs( page, FORCED, USER );

	expect( acs.status() ).toBeLessThan( 400 );
	await page.waitForURL( /localhost:8092\/wp-admin\//, { timeout: 15000 } );

	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) );
	const lines = auditEvents( 'wordpress-forced' ).slice( before );
	expect( lines.some( ( e ) => e.reason === 'weak_algorithm' || e.reason === 'weak_algorithm_allowed' ) ).toBe( false );
} );
