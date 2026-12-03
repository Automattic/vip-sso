// @ts-check
const { test, expect } = require( '@playwright/test' );
const L = require( './lookalike-idp' );

const inst = L.INSTANCES.google;
const EMAIL = 'google-user@example.test';

/**
 * PA-vip-sso-186 (plan 0.15.0 section 5, class B): a look-alike of Google Workspace's
 * custom SAML app defaults (8212, IdP at google.localhost:8220). Google's NameID is the
 * primary email, format unspecified; with no attribute mapping it sends no attributes at
 * all, so no names and no groups; "Signed response" is unchecked by default, so only the
 * assertion is signed; RSA-SHA256; no encryption (Google Workspace Admin Help, "Set up your
 * own custom SAML application"). Google has no single logout URL, so the site has none set.
 * The plugin is given only the entity ID, sign-in URL and certificate, plus a default role
 * (there are no groups to map).
 *
 * It proves the email comes from the NameID when no attribute carries it (plan 3.4, D-E1),
 * both Google signing options sign in, and logout stays local.
 */
test.describe.configure( { mode: 'serial' } );

test.afterAll( async ( { request } ) => {
	await L.resetMode( request, inst );
} );

test( 'Google defaults sign in: email NameID, no attributes, assertion signed, default role', async ( { page, request } ) => {
	await L.resetMode( request, inst );
	L.deleteUser( inst, EMAIL );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'google-user' );
	await L.expectSignedIn( page, flow.acs );

	const xml = flow.samlResponse();
	expect( L.issuerOf( xml ) ).toBe( inst.entityId );
	expect( L.attributeNames( xml ), 'Google sends no attributes unless an admin maps some' ).toEqual( [] );
	const nameId = L.nameIdOf( xml );
	expect( nameId && nameId.value, 'the primary email is the NameID' ).toBe( EMAIL );
	expect( nameId && nameId.format, 'not a transient NameID' ).not.toMatch( /transient/ );
	expect( L.signedElements( xml ), 'only the assertion is signed (Signed response unchecked)' ).toEqual( { response: false, assertion: true } );
	expect( L.signatureMethods( xml ).join( ' ' ) ).toContain( 'rsa-sha256' );
	expect( xml ).not.toContain( 'EncryptedAssertion' );

	const user = L.findUser( inst, EMAIL );
	expect( user, 'provisioned' ).toBeTruthy();
	expect( user.user_email, 'the email came from the NameID' ).toBe( EMAIL );
	expect( user.roles, 'the configured default role, since Google sends no group' ).toEqual( [ 'contributor' ] );

	const lines = await L.auditSince( inst, seen );
	expect( L.refusals( lines ) ).toEqual( [] );
	expect( L.warnings( lines ) ).toEqual( [] );
	expect( JSON.stringify( lines ), 'a signed assertion is no downgrade' ).not.toContain( 'assertion_signing_disabled' );
} );

test( 'with "Signed response" checked (the Response signed instead) the sign-in works too', async ( { page, request } ) => {
	await L.setMode( request, inst, { sign: 'response' } );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'google-user' );
	await L.expectSignedIn( page, flow.acs );

	expect( L.signedElements( flow.samlResponse() ), 'the Response is signed, the assertion is not' ).toEqual( { response: true, assertion: false } );
	expect( L.refusals( await L.auditSince( inst, seen ) ) ).toEqual( [] );
} );

test( 'preflight recognizes Google from the entity ID', async () => {
	const profile = L.idpProfile( inst );

	expect( profile.idp ).toBe( 'google' );
	expect( profile.needs.join( ' ' ), 'says there is no group attribute' ).toMatch( /group/i );
} );

test( 'logging out stays on the site: no IdP logout URL, so the browser never visits the IdP', async ( { page, request } ) => {
	await L.resetMode( request, inst );
	const urls = [];
	page.on( 'request', ( r ) => urls.push( r.url() ) );

	const flow = await L.signIn( page, inst, 'google-user' );
	await L.expectSignedIn( page, flow.acs );
	urls.length = 0;

	await page.goto( await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' ) );
	await page.goto( `${ inst.base }/wp-admin/` );

	await expect( page ).toHaveURL( /wp-login\.php/ );
	expect( urls.filter( ( u ) => u.startsWith( L.idpOrigin( inst ) ) ), 'no request to the IdP' ).toEqual( [] );
} );
