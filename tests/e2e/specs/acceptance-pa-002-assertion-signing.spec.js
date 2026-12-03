// @ts-check
const { test, expect } = require( '@playwright/test' );
const { setClientAttributes, wp, auditEvents, withDashboardEnv, STRICT_SIGNATURE } = require( './helpers' );

/**
 * PA-vip-sso-002 acceptance (PresAux QA): the signature policy on a site with
 * no SP keypair and on one with a keypair.
 *
 * PA-vip-sso-177 (0.15.0) changed the default from "the Assertion itself must
 * be signed" to the `covering` mode (a verified signature on the Response or
 * the Assertion that covers the one assertion). The strict mode is now an
 * explicit choice (`WPVIP_SSO_WANT_ASSERTIONS_SIGNED=true`, per request through
 * the Dashboard-env fixture). Where a case here was about the default's
 * strictness it now asserts the new default, and the refusal of a
 * Response-only signature runs in the strict mode.
 *
 * Written from the ticket's Expected Output and Acceptance Criteria, not
 * from the implementation. Traceability: vault
 * Projects/vip-sso/reports/qa-plan-PA-vip-sso-002.md.
 *
 * Instances:
 *  - 8092 (wordpress-forced): IdP from constants, NO SP keypair, forced SSO,
 *    mounts the X-E2E-Dashboard-Env fixture (per-request WPVIP_SSO_* vars).
 *  - 8096 (wordpress-signed): SP keypair, Keycloak encrypts assertions.
 *
 * Every spec that flips a Keycloak client attribute restores it in
 * `finally`, so a failure here cannot leave later specs facing a
 * response-only-signed IdP.
 */

const FORCED = 'http://localhost:8092';
const FORCED_CLIENT = 'http://localhost:8092/';
const SIGNED = 'http://localhost:8096';
const SIGNED_CLIENT = 'http://localhost:8096/';
const NOT_SIGNED = 'The Assertion of the Response is not signed and the SP requires it';
const UNIFORM = 'The sign-in response could not be accepted.';
const KC_USER = 'reviewer-flow-user';
const KC_PASS = 'editor-pass';

const dashboardEnv = ( vars ) => ( { 'X-E2E-Dashboard-Env': Object.entries( vars ).map( ( [ k, v ] ) => `${ k }=${ v }` ).join( ';' ) } );

/** Users and the test user's meta on the forced instance, for a before/after diff. */
function userSnapshot() {
	const users = JSON.parse( wp( 'cli-forced', 'user list --format=json --fields=ID,user_login,user_email,roles' ).trim() || '[]' );
	const me = users.find( ( u ) => u.user_email === `${ KC_USER }@example.test` );
	const meta = me ? wp( 'cli-forced', `user meta list ${ me.ID } --format=json` ) : null;
	return { users, meta };
}

/**
 * Drive the IdP round trip up to the moment the IdP posts back to /sso/verify,
 * and return that POST's response. Works on forced (wp-login.php redirects)
 * and optional (login link) instances, with or without a live Keycloak
 * session.
 */
async function signInUntilVerify( page, base, username = KC_USER ) {
	const verify = page.waitForResponse( ( r ) => r.request().method() === 'POST' && r.url().startsWith( `${ base }/sso/verify` ), { timeout: 30000 } );
	await page.goto( `${ base }/wp-login.php` );
	const link = page.locator( '#login-via-sso' );
	if ( await link.count() ) {
		await link.click();
	}
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( KC_PASS );
		await page.locator( '#kc-login' ).click();
	}
	return verify;
}

const loggedIn = async ( context ) => ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );

/**
 * PA-vip-sso-036: the refusal body is the uniform message, never php-saml's
 * text, and php-saml's code is in a sign_in_response_refused audit line.
 */
async function expectUniformRefusal( verify, seen ) {
	const body = await verify.text();

	expect( verify.status() ).toBe( 400 );
	expect( body ).toContain( UNIFORM );
	expect( body, 'no php-saml detail in the browser' ).not.toContain( NOT_SIGNED );
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
	const refused = auditEvents( 'wordpress-forced' ).slice( seen ).filter( ( e ) => e.event === 'sign_in_response_refused' );
	expect( refused.map( ( e ) => `${ e.reason }:${ e.error }` ), 'the reason is in the audit line' ).toContain( 'upstream_refusal:no_signed_assertion' );
	expect( JSON.stringify( refused ), 'never php-saml\'s text' ).not.toContain( NOT_SIGNED );
}

test.describe( 'PA-002 signature policy (no SP keypair, 8092)', () => {
	test( 'EO2: anonymous /sso/metadata/ advertises WantAssertionsSigned="false" in the covering default and "true" in the strict mode', async ( { request } ) => {
		const res = await request.get( `${ FORCED }/sso/metadata/` );

		expect( res.status() ).toBe( 200 );
		const xml = await res.text();
		expect( xml ).toContain( 'EntityDescriptor' );
		expect( xml ).toContain( 'WantAssertionsSigned="false"' );

		const strict = await request.get( `${ FORCED }/sso/metadata/`, { headers: dashboardEnv( STRICT_SIGNATURE ) } );
		expect( await strict.text() ).toContain( 'WantAssertionsSigned="true"' );
	} );

	test( 'EO3: IdP signs Response and Assertion (e2e default): sign-in succeeds exactly as before', async ( { page } ) => {
		const verify = await signInUntilVerify( page, FORCED );
		expect( verify.status(), 'IdP POST accepted' ).toBeLessThan( 400 );

		await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
		expect( await loggedIn( page.context() ) ).toBe( true );
	} );

	test( 'EO4: IdP signs only the Response, strict mode: refused with the uniform 400 (PA-036), no auth cookie, no user created or updated', async ( { page, request } ) => {
		const before = userSnapshot();
		const previous = await setClientAttributes( request, FORCED_CLIENT, { 'saml.assertion.signature': 'false', 'saml.server.signature': 'true' } );
		const seen = auditEvents( 'wordpress-forced' ).length;

		try {
			await withDashboardEnv( page, FORCED, STRICT_SIGNATURE );
			const verify = await signInUntilVerify( page, FORCED );

			await expectUniformRefusal( verify, seen );
			await expect( page.locator( 'body' ) ).toContainText( UNIFORM );
			await expect( page ).not.toHaveURL( /\/wp-admin\// );
			expect( await loggedIn( page.context() ), 'no auth cookie' ).toBe( false );
		} finally {
			await setClientAttributes( request, FORCED_CLIENT, previous );
		}

		expect( userSnapshot(), 'no WordPress user created or updated' ).toEqual( before );
	} );

	test( 'EO4 (default): IdP signs only the Response and the covering default accepts it', async ( { page, request } ) => {
		const previous = await setClientAttributes( request, FORCED_CLIENT, { 'saml.assertion.signature': 'false', 'saml.server.signature': 'true' } );
		const seen = auditEvents( 'wordpress-forced' ).length;

		try {
			const verify = await signInUntilVerify( page, FORCED );

			expect( verify.status(), 'ACS POST accepted' ).toBeLessThan( 400 );
			await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
			expect( await loggedIn( page.context() ) ).toBe( true );
			await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
			const lines = auditEvents( 'wordpress-forced' ).slice( seen );
			expect( lines.filter( ( e ) => e.event === 'sign_in_response_refused' ), 'nothing refused' ).toEqual( [] );
			expect( lines.filter( ( e ) => e.event === 'assertion_signing_disabled' ), 'the covering mode is not a downgrade' ).toEqual( [] );
		} finally {
			await setClientAttributes( request, FORCED_CLIENT, previous );
		}
	} );

	test( 'EO5: response-only-signed IdP + WPVIP_SSO_WANT_ASSERTIONS_SIGNED=false (Dashboard, the covering mode): sign-in succeeds', async ( { page, request } ) => {
		const previous = await setClientAttributes( request, FORCED_CLIENT, { 'saml.assertion.signature': 'false', 'saml.server.signature': 'true' } );

		try {
			await page.setExtraHTTPHeaders( dashboardEnv( { WPVIP_SSO_WANT_ASSERTIONS_SIGNED: 'false' } ) );
			const verify = await signInUntilVerify( page, FORCED );
			// Reconciled at verify r1: an accepted sign-in answers the ACS POST
			// with a redirect, whose body Playwright cannot read. Check the
			// redirect target instead; read the body only when there is one.
			expect( verify.status(), 'ACS POST accepted' ).toBeLessThan( 400 );
			if ( verify.status() >= 300 ) {
				expect( verify.headers().location || '', 'redirects into wp-admin' ).toMatch( /\/wp-admin\// );
			} else {
				expect( await verify.text() ).not.toContain( NOT_SIGNED );
			}

			await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
			expect( await loggedIn( page.context() ) ).toBe( true );
		} finally {
			await setClientAttributes( request, FORCED_CLIENT, previous );
		}
	} );

	test( 'EO5 (metadata): the explicit Dashboard value is what the SP advertises (false is the covering default)', async ( { request } ) => {
		const res = await request.get( `${ FORCED }/sso/metadata/`, { headers: dashboardEnv( { WPVIP_SSO_WANT_ASSERTIONS_SIGNED: 'false' } ) } );

		expect( await res.text() ).toContain( 'WantAssertionsSigned="false"' );
	} );

	for ( const value of [ 'flase', 'nope' ] ) {
		test( `EO6: unrecognized value "${ value }" keeps the requirement on and logs config_value_ignored once per request`, async ( { request } ) => {
			const seen = auditEvents( 'wordpress-forced' ).length;

			const res = await request.get( `${ FORCED }/sso/metadata/`, { headers: dashboardEnv( { WPVIP_SSO_WANT_ASSERTIONS_SIGNED: value } ) } );

			expect( await res.text(), 'fails closed' ).toContain( 'WantAssertionsSigned="true"' );
			const ignored = auditEvents( 'wordpress-forced' ).slice( seen ).filter( ( e ) => e.event === 'config_value_ignored' && e.name === 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );
			expect( ignored, 'exactly one line for this one request' ).toHaveLength( 1 );
			expect( JSON.stringify( ignored[ 0 ] ), 'the value is never logged' ).not.toContain( value );
		} );
	}

	test( 'EO6: unrecognized value does not let a response-only-signed sign-in through', async ( { page, request } ) => {
		const previous = await setClientAttributes( request, FORCED_CLIENT, { 'saml.assertion.signature': 'false', 'saml.server.signature': 'true' } );

		try {
			await page.setExtraHTTPHeaders( dashboardEnv( { WPVIP_SSO_WANT_ASSERTIONS_SIGNED: 'flase' } ) );
			const seen = auditEvents( 'wordpress-forced' ).length;
			const verify = await signInUntilVerify( page, FORCED );

			await expectUniformRefusal( verify, seen );
			expect( await loggedIn( page.context() ) ).toBe( false );
		} finally {
			await setClientAttributes( request, FORCED_CLIENT, previous );
		}
	} );
} );

test.describe( 'PA-002 keypair site (8096, encrypted assertions)', () => {
	test( 'EO8: encrypted, response-only-signed sign-in is refused in the strict mode with the uniform 400 and the php-saml code is audited', async ( { page, request } ) => {
		const previous = await setClientAttributes( request, SIGNED_CLIENT, { 'saml.assertion.signature': 'false', 'saml.server.signature': 'true' } );
		const seen = auditEvents( 'wordpress-signed' ).length;

		try {
			await withDashboardEnv( page, SIGNED, STRICT_SIGNATURE );
			const verify = await signInUntilVerify( page, SIGNED, 'editor-user' );
			const body = await verify.text();

			expect( verify.status() ).toBe( 400 );
			expect( body ).toContain( UNIFORM );
			expect( body, '0.4.2 masking: no php-saml detail in the browser' ).not.toContain( NOT_SIGNED );
			expect( await loggedIn( page.context() ) ).toBe( false );

			const refused = auditEvents( 'wordpress-signed' ).slice( seen ).filter( ( e ) => e.event === 'sign_in_response_refused' );
			expect( refused.length, 'sign_in_response_refused recorded' ).toBeGreaterThan( 0 );
			expect( refused.map( ( e ) => e.error ), 'audit carries php-saml\'s fixed code (PA-007)' ).toContain( 'no_signed_assertion' );
			expect( JSON.stringify( refused ), 'never php-saml\'s text' ).not.toContain( NOT_SIGNED );
		} finally {
			await setClientAttributes( request, SIGNED_CLIENT, previous );
		}
	} );

	test( 'EO8 (default): encrypted, response-only-signed sign-in is accepted: the Response signature covers the ciphertext', async ( { page, request } ) => {
		const previous = await setClientAttributes( request, SIGNED_CLIENT, { 'saml.assertion.signature': 'false', 'saml.server.signature': 'true' } );
		const seen = auditEvents( 'wordpress-signed' ).length;

		try {
			const verify = await signInUntilVerify( page, SIGNED, 'editor-user' );

			expect( verify.status(), 'ACS POST accepted' ).toBeLessThan( 400 );
			await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
			expect( await loggedIn( page.context() ) ).toBe( true );
			await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
			expect( auditEvents( 'wordpress-signed' ).slice( seen ).filter( ( e ) => e.event === 'sign_in_response_refused' ) ).toEqual( [] );
		} finally {
			await setClientAttributes( request, SIGNED_CLIENT, previous );
		}
	} );

	test( 'EO9: keypair site metadata advertises the covering default and signed AuthnRequests; the strict mode advertises signed assertions', async ( { request } ) => {
		const xml = await ( await request.get( `${ SIGNED }/sso/metadata/` ) ).text();

		expect( xml ).toContain( 'WantAssertionsSigned="false"' );
		expect( xml ).toContain( 'AuthnRequestsSigned="true"' );

		const strict = await ( await request.get( `${ SIGNED }/sso/metadata/`, { headers: dashboardEnv( STRICT_SIGNATURE ) } ) ).text();
		expect( strict ).toContain( 'WantAssertionsSigned="true"' );
		expect( strict ).toContain( 'AuthnRequestsSigned="true"' );
	} );
} );

test( 'restore check: both Keycloak clients sign assertions again after this file', async ( { request } ) => {
	// Writing the expected value returns the live previous value, which proves
	// every `finally` above restored the client.
	for ( const client of [ FORCED_CLIENT, SIGNED_CLIENT ] ) {
		const live = await setClientAttributes( request, client, { 'saml.assertion.signature': 'true' } );
		expect( live[ 'saml.assertion.signature' ], `${ client } signs assertions` ).toBe( 'true' );
	}
} );
