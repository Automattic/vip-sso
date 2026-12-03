// @ts-check
const { test, expect } = require( '@playwright/test' );
const L = require( './lookalike-idp' );

const inst = L.INSTANCES.adfs;
const EMAIL = 'adfs-user@example.test';
const SLO_EMAIL = 'adfs-slo-user@example.test';
const CBC = 'http://www.w3.org/2001/04/xmlenc#aes128-cbc';
const CLAIM = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/';
const ROLE = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/role';
const LOWER_ESCAPE = /%(?:[0-9][a-f]|[a-f][0-9a-f])/;
const UPPER_ESCAPE = /%(?:[0-9][A-F]|[A-F][0-9A-F])/;

/**
 * PA-vip-sso-186 (plan 0.15.0 section 5, class D): a look-alike of AD FS (8211, IdP at
 * adfs.localhost:8220). AD FS sends nothing until the relying party's issuance transform
 * rules say so, so the look-alike sends what the documented rules send: the email claim as
 * the NameID (format emailAddress), and the email, given name, surname and role claims
 * (Microsoft Learn, "Create a Rule to Send LDAP Attributes as Claims" and "Create a Rule to
 * Transform an Incoming Claim"). The relying party imported from our SP metadata holds our
 * encryption certificate, so AD FS encrypts the assertion with AES-128-CBC, and the
 * signing default modeled is assertion-only (AD FS's SamlResponseSignature setting).
 *
 * The plan's expectation, decision D-K2: that default is REFUSED, because CBC ciphertext is
 * not authenticated unless the Response is signed (`unauthenticated_ciphertext`, before any
 * decryption). The three ways out are each proven: sign the Response too
 * (MessageAndAssertion), no encryption (a relying party without our certificate), or the
 * audited escape hatch VIP_SAML_ALLOW_UNAUTHENTICATED_CBC. AD FS also percent-encodes
 * HTTP-Redirect messages with lowercase hex and signs that exact string; the logout tests
 * prove the plugin verifies such a message, from the IdP and as the answer to a logout.
 */
test.describe.configure( { mode: 'serial' } );

test.afterEach( () => L.setEnvOverrides( inst, null ) );
test.afterAll( async ( { request } ) => {
	L.setEnvOverrides( inst, null );
	await L.resetMode( request, inst );
} );

test( 'AD FS defaults (assertion-only signing, CBC encryption to our certificate) are refused before decryption', async ( { page, request } ) => {
	await L.setMode( request, inst, { sign: 'assertion', encrypt: 'yes' } );
	L.deleteUser( inst, EMAIL );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'adfs-user' );

	const xml = flow.samlResponse();
	const enc = L.encryptionOf( xml );
	expect( enc.encrypted, 'the assertion is encrypted' ).toBe( true );
	expect( enc.dataAlgorithm, 'with AES-128-CBC, as AD FS does' ).toBe( CBC );
	expect( L.signedElements( xml ).response, 'the Response is not signed' ).toBe( false );
	expect( xml, 'nothing readable in transit' ).not.toContain( EMAIL );

	await L.expectUniformRefusal( page, flow.acs );
	const refused = L.refusals( await L.auditSince( inst, seen ) );
	expect( refused.map( ( e ) => e.reason ) ).toEqual( [ 'unauthenticated_ciphertext' ] );
	expect( L.findUser( inst, EMAIL ), 'no account' ).toBeNull();
} );

test( 'with the Response signed too (MessageAndAssertion) the encrypted sign-in works, claims and role included', async ( { page, request } ) => {
	await L.setMode( request, inst, { sign: 'both', encrypt: 'yes' } );
	L.deleteUser( inst, EMAIL );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'adfs-user' );
	await L.expectSignedIn( page, flow.acs );

	const xml = flow.samlResponse();
	expect( L.encryptionOf( xml ).dataAlgorithm ).toBe( CBC );
	expect( L.signedElements( xml ).response, 'the Response signature covers the ciphertext' ).toBe( true );

	const user = L.findUser( inst, EMAIL );
	expect( user, 'provisioned' ).toBeTruthy();
	expect( L.userMeta( inst, user.ID, 'first_name' ) ).toBe( 'Adele' );
	expect( L.userMeta( inst, user.ID, 'last_name' ) ).toBe( 'Federation' );
	expect( user.roles, 'the role claim mapped CMS-Editors' ).toContain( 'editor' );

	const lines = await L.auditSince( inst, seen );
	expect( L.refusals( lines ) ).toEqual( [] );
	expect( L.warnings( lines ) ).toEqual( [] );
} );

test( 'a relying party without our certificate gets no encryption, and the assertion-only default works', async ( { page, request } ) => {
	await L.setMode( request, inst, { sign: 'assertion', encrypt: 'no' } );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'adfs-user' );
	await L.expectSignedIn( page, flow.acs );

	const xml = flow.samlResponse();
	expect( L.encryptionOf( xml ).encrypted ).toBe( false );
	expect( L.signedElements( xml ) ).toEqual( { response: false, assertion: true } );
	expect( L.attributeNames( xml ), 'the claims the rules send' ).toEqual( expect.arrayContaining( [ `${ CLAIM }emailaddress`, `${ CLAIM }givenname`, `${ CLAIM }surname`, ROLE ] ) );
	expect( L.refusals( await L.auditSince( inst, seen ) ) ).toEqual( [] );
} );

test( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC lets the assertion-only CBC default in, and every use is audited', async ( { page, request } ) => {
	await L.setMode( request, inst, { sign: 'assertion', encrypt: 'yes' } );
	L.setEnvOverrides( inst, { VIP_SAML_ALLOW_UNAUTHENTICATED_CBC: 'true' } );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'adfs-user' );
	await L.expectSignedIn( page, flow.acs );

	expect( L.encryptionOf( flow.samlResponse() ).dataAlgorithm ).toBe( CBC );
	const lines = await L.auditSince( inst, seen );
	expect( L.refusals( lines ) ).toEqual( [] );
	expect( L.warnings( lines ).map( ( e ) => e.reason ), 'audited on use' ).toContain( 'unauthenticated_ciphertext_allowed' );
} );

test( 'preflight recognizes AD FS from its /adfs/ entity ID', async () => {
	const profile = L.idpProfile( inst );

	expect( profile.idp ).toBe( 'adfs' );
	expect( profile.class ).toBe( 'D' );
} );

test( 'SP-initiated logout: an AD FS-style answer with lowercase percent-encoding in its signed query is accepted', async ( { browser, request } ) => {
	await L.setMode( request, inst, { sign: 'assertion', encrypt: 'no' } );
	L.deleteUser( inst, SLO_EMAIL );
	const context = await browser.newContext();
	const page = await context.newPage();
	const urls = [];
	page.on( 'request', ( r ) => urls.push( r.url() ) );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'adfs-slo-user' );
	await L.expectSignedIn( page, flow.acs );

	const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
	await page.goto( href );

	const answerUrl = urls.find( ( u ) => u.startsWith( `${ inst.base }/sso/sls?` ) && u.includes( 'SAMLResponse=' ) );
	expect( answerUrl, 'the IdP answered at /sso/sls' ).toBeTruthy();
	expect( answerUrl, 'AD FS-style: lowercase hex escapes' ).toMatch( LOWER_ESCAPE );
	expect( answerUrl, 'and no uppercase ones' ).not.toMatch( UPPER_ESCAPE );

	await expect( page, 'accepted: the user lands on the home page' ).toHaveURL( new RegExp( `^${ inst.base }/?$` ) );
	const lines = await L.auditSince( inst, seen );
	expect( lines.filter( ( e ) => /^slo_/.test( e.event ) && /rejected|refused/.test( e.event ) ), 'no logout message refused' ).toEqual( [] );
	await page.goto( `${ inst.base }/wp-admin/` );
	await expect( page ).toHaveURL( /wp-login\.php/ );
	await context.close();
} );

test( 'IdP-initiated logout: a signed LogoutRequest with lowercase percent-encoding ends the WordPress session', async ( { browser, request } ) => {
	await L.setMode( request, inst, { sign: 'assertion', encrypt: 'no' } );
	const context = await browser.newContext();
	const page = await context.newPage();
	const urls = [];
	page.on( 'request', ( r ) => urls.push( r.url() ) );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'adfs-slo-user' );
	await L.expectSignedIn( page, flow.acs );
	const xml = flow.samlResponse();
	const sessionIndex = ( /SessionIndex="([^"]+)"/.exec( xml ) || [] )[ 1 ];
	expect( sessionIndex, 'the assertion has a SessionIndex' ).toBeTruthy();

	// What AD FS does when the user signs out elsewhere: a signed LogoutRequest to this site.
	const nameId = L.nameIdOf( xml );
	expect( nameId && nameId.value, 'the NameID the site binds the session to' ).toBe( SLO_EMAIL );
	const trigger = `${ L.idpOrigin( inst ) }/lookalike/adfs-slo.php?initiate=1&nameid=${ encodeURIComponent( SLO_EMAIL ) }&format=${ encodeURIComponent( ( nameId && nameId.format ) || '' ) }&sessionindex=${ encodeURIComponent( sessionIndex ) }`;
	await page.goto( trigger );

	const requestUrl = urls.find( ( u ) => u.startsWith( `${ inst.base }/sso/sls?` ) && u.includes( 'SAMLRequest=' ) );
	expect( requestUrl, 'the IdP sent the site a LogoutRequest' ).toBeTruthy();
	expect( requestUrl ).toMatch( LOWER_ESCAPE );
	expect( requestUrl ).not.toMatch( UPPER_ESCAPE );

	await page.goto( `${ inst.base }/wp-admin/` );
	await expect( page, 'the session ended' ).toHaveURL( /wp-login\.php/ );
	const lines = await L.auditSince( inst, seen );
	expect( lines.filter( ( e ) => e.event === 'slo_request_rejected' ), 'the request was accepted' ).toEqual( [] );
	await context.close();
} );
