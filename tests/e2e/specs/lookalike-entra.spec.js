// @ts-check
const { test, expect } = require( '@playwright/test' );
const L = require( './lookalike-idp' );

const inst = L.INSTANCES.entra;
const ENTRA_ISSUER = inst.entityId;
const EDITORS_GUID = 'c4a8e1b0-2f3d-4a57-8d96-1b7c5e9a0d42';
const CLAIM = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/';
const MS = 'http://schemas.microsoft.com/identity/claims/';
const GROUPS = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups';

/**
 * PA-vip-sso-186 (plan 0.15.0 section 8): a look-alike of Microsoft Entra ID's SAML
 * defaults on SimpleSAMLphp (8210, IdP at entra.localhost:8220). What it emits is Entra's
 * documented default for an enterprise app: Issuer https://sts.windows.net/<tenant>/,
 * the assertion signed with RSA-SHA256, no encryption, the user principal name as an
 * emailAddress NameID, the claim URIs of "Customize claims" (emailaddress, givenname,
 * surname, name, displayname, objectidentifier, tenantid) and group object IDs as GUIDs
 * (Microsoft Learn: "Single sign-on SAML protocol", "Customize claims issued in the SAML
 * token", "Configure group claims for applications"). The plugin is configured with
 * nothing beyond the IdP's entity ID, sign-in URL and certificate, and a role map keyed
 * by the group GUID.
 *
 * It proves: a sign-in works on those defaults (0.15.0: covering signature, claim-URI
 * aliases, request defaults); every signing option Entra offers is accepted; a transient
 * NameID binds on the object identifier claim; preflight names the IdP; and a user in
 * more than 150 groups, for whom Entra drops the groups claim, is refused with no account.
 * Single logout has its own spec (lookalike-entra-slo).
 */
test.describe.configure( { mode: 'serial' } );

test.afterAll( async ( { request } ) => {
	await L.resetMode( request, inst );
} );

test( 'Entra defaults sign in: assertion signed, UPN NameID, claim URIs, GUID group maps the role', async ( { page } ) => {
	L.deleteUser( inst, 'entra-user@example.test' );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'entra-user' );
	await L.expectSignedIn( page, flow.acs );

	// The look-alike really is what it claims to be: fidelity checks on what Entra sends.
	const xml = flow.samlResponse();
	expect( L.issuerOf( xml ), 'Issuer is the sts.windows.net tenant URL' ).toBe( ENTRA_ISSUER );
	expect( L.signedElements( xml ), 'the assertion is signed, the response is not (Entra default)' ).toEqual( { response: false, assertion: true } );
	expect( L.signatureMethods( xml ).join( ' ' ), 'RSA-SHA256' ).toContain( 'rsa-sha256' );
	expect( xml ).not.toContain( 'EncryptedAssertion' );
	const nameId = L.nameIdOf( xml );
	expect( nameId && nameId.value, 'the NameID is the user principal name' ).toBe( 'entra-user@example.test' );
	expect( nameId && nameId.format, 'a persistent, non-transient NameID' ).not.toMatch( /transient/ );
	const names = L.attributeNames( xml );
	for ( const name of [ `${ CLAIM }emailaddress`, `${ CLAIM }givenname`, `${ CLAIM }surname`, `${ CLAIM }name`, `${ MS }displayname`, `${ MS }objectidentifier`, GROUPS ] ) {
		expect( names, `Entra claim ${ name }` ).toContain( name );
	}

	// The request the plugin sent needs nothing from Entra's side (0.15.0, plan 3.3): any NameID
	// format is welcome and no authentication context is demanded (Entra answers AADSTS75011 to one).
	const authn = flow.authnRequest();
	expect( authn ).toContain( 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified' );
	expect( authn, 'no RequestedAuthnContext' ).not.toContain( 'RequestedAuthnContext' );

	// The account, built from Entra's claim URIs with no attribute map configured.
	const user = L.findUser( inst, 'entra-user@example.test' );
	expect( user, 'the account was provisioned' ).toBeTruthy();
	expect( user.user_email ).toBe( 'entra-user@example.test' );
	expect( L.userMeta( inst, user.ID, 'first_name' ) ).toBe( 'Enid' );
	expect( L.userMeta( inst, user.ID, 'last_name' ) ).toBe( 'Tenant' );
	expect( user.display_name ).toBe( 'Enid Tenant' );
	expect( user.roles, 'the group GUID mapped to the editor role' ).toContain( 'editor' );

	const lines = await L.auditSince( inst, seen );
	expect( L.refusals( lines ) ).toEqual( [] );
	expect( L.warnings( lines ), 'nothing to warn about on Entra defaults' ).toEqual( [] );
	expect( JSON.stringify( lines ), 'a signed assertion is no downgrade' ).not.toContain( 'assertion_signing_disabled' );
	expect( lines.some( ( e ) => e.event === 'login' ), 'a login line' ).toBe( true );
} );

test( 'every signing option Entra offers is accepted: response, assertion or both', async ( { browser, request } ) => {
	for ( const sign of [ 'response', 'both', 'assertion' ] ) {
		await L.setMode( request, inst, { sign } );
		const context = await browser.newContext();
		const page = await context.newPage();
		const seen = L.auditEvents( inst.service ).length;

		const flow = await L.signIn( page, inst, 'entra-user' );
		await L.expectSignedIn( page, flow.acs );

		const signed = L.signedElements( flow.samlResponse() );
		expect( signed, `signing option ${ sign }` ).toEqual( { response: sign !== 'assertion', assertion: sign !== 'response' } );
		expect( L.refusals( await L.auditSince( inst, seen ) ), `${ sign } refused nothing` ).toEqual( [] );
		await context.close();
	}
} );

test( 'a transient NameID signs in and binds on the Entra object identifier claim', async ( { browser, request } ) => {
	L.deleteUser( inst, 'entra-oid-user@example.test' );
	await L.setMode( request, inst, { nameid: 'transient' } );

	const seen = [];
	const ids = [];
	for ( let run = 0; run < 2; run++ ) {
		const context = await browser.newContext();
		const page = await context.newPage();
		seen.push( L.auditEvents( inst.service ).length );

		const flow = await L.signIn( page, inst, 'entra-oid-user' );
		await L.expectSignedIn( page, flow.acs );
		const xml = flow.samlResponse();
		const nameId = L.nameIdOf( xml );
		expect( nameId && nameId.format, 'the look-alike sent a transient NameID' ).toMatch( /transient/ );
		ids.push( nameId && nameId.value );
		expect( L.attributeNames( xml ), 'the object identifier travels as a claim' ).toContain( `${ MS }objectidentifier` );
		await context.close();
	}

	expect( ids[ 0 ], 'a transient NameID differs on every sign-in' ).not.toBe( ids[ 1 ] );
	const user = L.findUser( inst, 'entra-oid-user@example.test' );
	expect( user, 'one account' ).toBeTruthy();
	const matches = L.wp( inst.cli, 'user list --search=entra-oid-user@example.test --field=ID' ).trim().split( /\s+/ ).filter( Boolean );
	expect( matches, 'the second sign-in matched the first account, not a new one' ).toEqual( [ String( user.ID ) ] );
	expect( L.refusals( await L.auditSince( inst, seen[ 0 ] ) ), 'no refusal on either sign-in' ).toEqual( [] );
} );

test( 'preflight recognizes the Entra IdP and says what VIP SSO works out by itself', async () => {
	const profile = L.idpProfile( inst );

	expect( profile.idp ).toBe( 'entra' );
	expect( profile.class ).toBe( 'B' );
	expect( profile.matched_on ).toBe( 'entity_id' );
	expect( profile.auto_detected.join( ' ' ) ).toContain( 'object ID' );
	expect( profile.needs.join( ' ' ), 'names the overage limit' ).toContain( 'group_overage' );
} );

test( 'a user in more than 150 groups (no groups claim, only groups.link) is refused, with no account and no role change', async ( { page } ) => {
	L.deleteUser( inst, 'entra-overage@example.test' );
	const seen = L.auditEvents( inst.service ).length;

	const flow = await L.signIn( page, inst, 'entra-overage' );

	const xml = flow.samlResponse();
	expect( L.attributeNames( xml ), 'Entra drops the groups claim' ).not.toContain( GROUPS );
	expect( L.attributeNames( xml ), 'and points at the Graph lookup instead' ).toContain( 'http://schemas.microsoft.com/claims/groups.link' );

	await L.expectUniformRefusal( page, flow.acs );
	const refused = L.refusals( await L.auditSince( inst, seen ) );
	expect( refused.map( ( e ) => e.reason ), 'refused as group overage' ).toEqual( [ 'group_overage' ] );
	expect( L.findUser( inst, 'entra-overage@example.test' ), 'no account was created' ).toBeNull();
} );
