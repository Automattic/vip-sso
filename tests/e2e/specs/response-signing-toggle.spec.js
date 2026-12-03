// @ts-check
const { test, expect } = require( '@playwright/test' );
const { setClientAttributes, wp, wpResult, auditEvents } = require( './helpers' );

/**
 * PA-vip-sso-114 (followups 17, verify-0.6.0 L-2, plan 13.4): the Keycloak
 * client's response signing switched off, then on, on the encrypted
 * instance (8096).
 *
 * Two independent requirements meet here, and the spec shows each one on its
 * own:
 *  - Encrypted content is decrypted only when it is authenticated first: a
 *    signature on the Response root (or AES-GCM, which Keycloak 26.0 cannot
 *    produce). With `saml.server.signature` off the response is unsigned, so
 *    the sign-in is refused before anything is decrypted, audited as
 *    `unauthenticated_ciphertext`. `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` lifts
 *    only this gate and audits every use (docs/guides/certificates.md).
 *  - Some signature must cover the assertion: the Response's or the
 *    assertion's own (the `covering` default since PA-vip-sso-177, 0.15.0;
 *    before it, only the assertion's own counted). Lifting the first gate must
 *    not lift this one: with nothing signed the sign-in is refused as
 *    `no_signature_found`, and with `VIP_SAML_WANT_ASSERTIONS_SIGNED=true`
 *    (the strict mode) as `no_signed_assertion`, which is the code the unsigned
 *    case had before 0.15.0.
 *
 * The escape hatch is switched on with the env-override fixture (option
 * `e2e_env_overrides`, applied with putenv() before the plugin loads) because
 * Keycloak and the browser cannot send the X-E2E-Dashboard-Env header on
 * every request of the round trip. Both client attributes and the option are
 * restored in `finally`, and the last test proves it, so a failure cannot
 * leave later specs facing an unsigned IdP or a standing hatch.
 */
const BASE = 'http://localhost:8096';
const CLIENT = 'http://localhost:8096/';
const SERVICE = 'wordpress-signed';
const CLI = 'cli-signed';
const UNIFORM = 'The sign-in response could not be accepted.';

const hatchOn = ( extra = {} ) => wp( CLI, `option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_ALLOW_UNAUTHENTICATED_CBC: 'true', ...extra } ) }' --format=json` );
const hatchOff = () => {
	try { wp( CLI, 'option delete e2e_env_overrides' ); } catch ( e ) { /* already absent */ }
};

/** Drive the round trip up to the IdP's POST at /sso/verify and return its response. */
async function signInUntilVerify( page, username = 'editor-user' ) {
	const verify = page.waitForResponse( ( r ) => r.request().method() === 'POST' && r.url().startsWith( `${ BASE }/sso/verify` ), { timeout: 30000 } );
	await page.goto( `${ BASE }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}
	return verify;
}

const loggedIn = async ( context ) => ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );

async function auditSince( seen ) {
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
	return auditEvents( SERVICE ).slice( seen );
}

async function expectAccepted( page, verify ) {
	expect( verify.status(), 'ACS POST accepted' ).toBeLessThan( 400 );
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	expect( await loggedIn( page.context() ) ).toBe( true );
}

async function expectUniformRefusal( page, verify ) {
	expect( verify.status() ).toBe( 400 );
	expect( await verify.text() ).toContain( UNIFORM );
	expect( await loggedIn( page.context() ), 'no auth cookie' ).toBe( false );
}

test.describe.configure( { mode: 'serial' } );

test.afterEach( () => hatchOff() );

test( 'response signing on (the realm default): the encrypted sign-in is accepted with no warning', async ( { page } ) => {
	const seen = auditEvents( SERVICE ).length;

	await expectAccepted( page, await signInUntilVerify( page ) );

	const lines = await auditSince( seen );
	expect( lines.filter( ( e ) => e.event === 'sign_in_response_refused' ) ).toEqual( [] );
	expect( lines.filter( ( e ) => e.event === 'sign_in_response_warning' ) ).toEqual( [] );
} );

test( 'response signing off: the encrypted sign-in is refused with the uniform 400 before decrypting, audited as unauthenticated_ciphertext', async ( { page, request } ) => {
	const previous = await setClientAttributes( request, CLIENT, { 'saml.server.signature': 'false' } );
	const seen = auditEvents( SERVICE ).length;

	try {
		await expectUniformRefusal( page, await signInUntilVerify( page ) );

		const lines = await auditSince( seen );
		const refused = lines.filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refused.map( ( e ) => e.reason ), 'refused as unauthenticated ciphertext' ).toContain( 'unauthenticated_ciphertext' );
		expect( lines.filter( ( e ) => e.event === 'sign_in_response_warning' ), 'no hatch, no warning' ).toEqual( [] );
	} finally {
		await setClientAttributes( request, CLIENT, previous );
	}
} );

test( 'response signing off with VIP_SAML_ALLOW_UNAUTHENTICATED_CBC on: accepted, and every use is audited', async ( { page, request } ) => {
	const previous = await setClientAttributes( request, CLIENT, { 'saml.server.signature': 'false' } );
	const seen = auditEvents( SERVICE ).length;

	try {
		hatchOn();

		await expectAccepted( page, await signInUntilVerify( page ) );

		const lines = await auditSince( seen );
		expect(
			lines.filter( ( e ) => e.event === 'sign_in_response_warning' ).map( ( e ) => e.reason ),
			'audited on use'
		).toContain( 'unauthenticated_ciphertext_allowed' );
		expect( lines.filter( ( e ) => e.event === 'sign_in_response_refused' ), 'not refused' ).toEqual( [] );
	} finally {
		hatchOff();
		await setClientAttributes( request, CLIENT, previous );
	}
} );

test( 'response signing off, hatch on, assertion signing off too: still refused, because nothing covers the assertion', async ( { page, request } ) => {
	const previous = await setClientAttributes( request, CLIENT, { 'saml.server.signature': 'false', 'saml.assertion.signature': 'false' } );
	const seen = auditEvents( SERVICE ).length;

	try {
		hatchOn();

		await expectUniformRefusal( page, await signInUntilVerify( page ) );

		const lines = await auditSince( seen );
		const refused = lines.filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refused.map( ( e ) => `${ e.reason }:${ e.error }` ), 'the signature requirement still holds' ).toContain( 'validation_failed:no_signature_found' );
		expect( refused.map( ( e ) => e.reason ), 'the ciphertext gate was the one lifted' ).not.toContain( 'unauthenticated_ciphertext' );
	} finally {
		hatchOff();
		await setClientAttributes( request, CLIENT, previous );
	}
} );

test( 'strict mode, response signing off, hatch on, assertion signing off too: refused as no_signed_assertion', async ( { page, request } ) => {
	const previous = await setClientAttributes( request, CLIENT, { 'saml.server.signature': 'false', 'saml.assertion.signature': 'false' } );
	const seen = auditEvents( SERVICE ).length;

	try {
		hatchOn( { VIP_SAML_WANT_ASSERTIONS_SIGNED: 'true' } );

		await expectUniformRefusal( page, await signInUntilVerify( page ) );

		const lines = await auditSince( seen );
		const refused = lines.filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refused.map( ( e ) => `${ e.reason }:${ e.error }` ), 'the strict mode keeps its own code' ).toContain( 'validation_failed:no_signed_assertion' );
		expect( refused.map( ( e ) => e.reason ), 'the ciphertext gate was the one lifted' ).not.toContain( 'unauthenticated_ciphertext' );
	} finally {
		hatchOff();
		await setClientAttributes( request, CLIENT, previous );
	}
} );

test( 'response signing back on, hatch off: accepted again, no warning', async ( { page, request } ) => {
	// Writing the expected values returns the live previous ones, which proves
	// every `finally` above restored the client.
	const live = await setClientAttributes( request, CLIENT, { 'saml.server.signature': 'true', 'saml.assertion.signature': 'true' } );
	expect( live[ 'saml.server.signature' ], 'the client signs the Response again' ).toBe( 'true' );
	expect( live[ 'saml.assertion.signature' ], 'the client signs the assertion again' ).toBe( 'true' );
	expect( wpResult( CLI, 'option get e2e_env_overrides --format=json' ).out, 'no standing hatch' ).not.toContain( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC' );

	const seen = auditEvents( SERVICE ).length;
	await page.context().clearCookies();

	await expectAccepted( page, await signInUntilVerify( page ) );

	const lines = await auditSince( seen );
	expect( lines.filter( ( e ) => e.event === 'sign_in_response_warning' ) ).toEqual( [] );
} );
