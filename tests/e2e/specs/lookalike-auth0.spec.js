// @ts-check
const { test, expect } = require( '@playwright/test' );
const L = require( './lookalike-idp' );

const inst = L.INSTANCES.auth0;
const EMAIL = 'auth0-user@example.test';
const RSA_SHA1 = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
const CLAIM = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/';

/**
 * PA-vip-sso-186 (plan 0.15.0 section 5, class E): a look-alike of Auth0's SAML defaults
 * (8213, IdP at auth0.localhost:8220). Auth0 signs with RSA-SHA1 and SHA-1 digests unless
 * the SAML2 add-on is changed, and signs the assertion, not the response (Auth0 docs,
 * "Customize SAML Assertions": signatureAlgorithm rsa-sha1, digestAlgorithm sha1,
 * signResponse false). Its default claims are the nameidentifier, emailaddress and name
 * URIs.
 *
 * The plan's expectation: that default is REFUSED (`weak_algorithm`, before any
 * verification) with an operator message that names the way out. The ways out are each
 * proven: the audited escape hatch VIP_SAML_ALLOW_SHA1 (accepted, audited on every use),
 * and fixing Auth0 (SHA-256: accepted with no hatch and no warning).
 */
test.describe.configure( { mode: 'serial' } );

test.afterEach( () => L.setEnvOverrides( inst, null ) );
test.afterAll( async ( { request } ) => {
	L.setEnvOverrides( inst, null );
	await L.resetMode( request, inst );
} );

test( 'Auth0 defaults (RSA-SHA1) are refused with the uniform 400 and a weak_algorithm audit line', async ( { page, request } ) => {
	await L.resetMode( request, inst );
	L.deleteUser( inst, EMAIL );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'auth0-user' );

	const xml = flow.samlResponse();
	expect( L.signatureMethods( xml ), 'the look-alike signs with rsa-sha1, as Auth0 does by default' ).toContain( RSA_SHA1 );
	expect( L.signedElements( xml ).assertion, 'the assertion is signed' ).toBe( true );
	expect( L.attributeNames( xml ) ).toEqual( expect.arrayContaining( [ `${ CLAIM }emailaddress`, `${ CLAIM }name`, `${ CLAIM }nameidentifier` ] ) );

	await L.expectUniformRefusal( page, flow.acs );
	const refused = L.refusals( await L.auditSince( inst, seen ) );
	expect( refused ).toEqual( [ { event: 'sign_in_response_refused', reason: 'weak_algorithm', detail: 'signature_method', algorithm: 'rsa_sha1' } ] );
	expect( L.findUser( inst, EMAIL ), 'no account' ).toBeNull();
} );

test( 'preflight names Auth0 and tells the operator how to get past SHA-1', async () => {
	const profile = L.idpProfile( inst );

	expect( profile.idp ).toBe( 'auth0' );
	expect( profile.needs.join( ' ' ), 'the operator message' ).toContain( 'VIP_SAML_ALLOW_SHA1' );
	expect( profile.needs.join( ' ' ) ).toContain( 'weak_algorithm' );
	expect( profile.notes, 'the hatch is off' ).toEqual( [] );
} );

test( 'with VIP_SAML_ALLOW_SHA1 on the same IdP signs in, every use audited, and preflight says the hatch is on', async ( { page } ) => {
	L.setEnvOverrides( inst, { VIP_SAML_ALLOW_SHA1: 'true' } );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'auth0-user' );
	await L.expectSignedIn( page, flow.acs );

	const lines = await L.auditSince( inst, seen );
	expect( L.refusals( lines ) ).toEqual( [] );
	expect( L.warnings( lines ), 'audited on use' ).toEqual( [ { event: 'sign_in_response_warning', reason: 'weak_algorithm_allowed', detail: 'signature_method', algorithm: 'rsa_sha1' } ] );

	// The email came from Auth0's emailaddress claim; the NameID (auth0|...) is no address.
	const user = L.findUser( inst, EMAIL );
	expect( user, 'provisioned' ).toBeTruthy();
	expect( user.user_email ).toBe( EMAIL );
	expect( user.roles, 'the configured default role' ).toEqual( [ 'author' ] );

	expect( L.idpProfile( inst ).notes.join( ' ' ), 'preflight reports the opt-in' ).toContain( 'VIP_SAML_ALLOW_SHA1' );
} );

test( 'once Auth0 is set to RSA-SHA256 it signs in with no hatch and no warning', async ( { page, request } ) => {
	await L.setMode( request, inst, { algo: 'sha256' } );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'auth0-user' );
	await L.expectSignedIn( page, flow.acs );

	expect( L.signatureMethods( flow.samlResponse() ).join( ' ' ) ).toContain( 'rsa-sha256' );
	const lines = await L.auditSince( inst, seen );
	expect( L.refusals( lines ) ).toEqual( [] );
	expect( L.warnings( lines ), 'nothing to warn about' ).toEqual( [] );
} );
