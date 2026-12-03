// @ts-check
const zlib = require( 'zlib' );
const { test, expect, request: pwRequest } = require( '@playwright/test' );
const { KC, setClientAttributes, wp, wpResult, auditEvents, withDashboardEnv, STRICT_SIGNATURE } = require( './helpers' );
const { REALM, createKcUser, deleteKcUser, kc } = require( './keycloak-objects' );

/**
 * PA-vip-sso-185 (0.15.0, plan section 8): a Keycloak client that behaves like
 * a Shibboleth IdP's defaults, and the specs that prove "works with the IdP's
 * defaults" with a real sign-in and no network.
 *
 * The client (`vip-sso-shib-default` in keycloak/realm-export.json, client ID
 * `http://localhost:8092/vip-sso-shib-default`):
 *  - signs the Response, not the Assertion (`saml.server.signature` on,
 *    `saml.assertion.signature` off): what Shibboleth does out of the box;
 *  - encrypts the assertion to the SP's key from the SP metadata (the realm
 *    export carries a placeholder certificate; beforeAll swaps in the managed
 *    key the SP publishes, PA-vip-sso-180). Keycloak 26.0 always encrypts with
 *    AES-128-CBC (no client setting; see encrypted-key-transport.spec.js), so
 *    the plan's "GCM" cannot be produced here: the Response signature covers
 *    the CBC ciphertext, which is what the plugin requires for CBC;
 *  - sends a transient NameID, eduPerson OID attribute names, and a
 *    `urn:oasis:names:tc:SAML:attribute:pairwise-id` attribute. The pairwise-id
 *    is the Keycloak username, so a user named `unique@scope` carries a valid
 *    value and one named without an `@` carries a value the plugin treats as
 *    absent (PA-vip-sso-178: the subject profile's `unique@scope` syntax).
 *
 * Instance: 8092 (forced SSO, no SP keypair, so the managed encryption key is
 * the one in play). Its SP entity ID is set to the client's ID for this file
 * through the env-override fixture (`VIP_SAML_SP_ENTITY_ID`, option
 * `e2e_env_overrides`) because the stock 8092 client already owns
 * `http://localhost:8092/`. The option, the WordPress users, the Keycloak users
 * and the client's attributes are put back in afterAll, step by step.
 *
 * Not here, by design: Keycloak cannot emit a wrapped or two-assertion
 * response, so those stay unit-only (CoveringSignatureTest). The stock client
 * (both signed) still signing in is assertion-signing-default.spec.js's second
 * test, on this same instance.
 */

const BASE = 'http://localhost:8092';
const CLI = 'cli-forced';
const WEB = 'wordpress-forced';
const ENTITY = `${ BASE }/vip-sso-shib-default`;
const CLIENT_ID = ENTITY;

const PAIRWISE = 'urn:oasis:names:tc:SAML:attribute:pairwise-id';
const UNIFORM = 'The sign-in response could not be accepted.';

// Keycloak lowercases usernames; the scope part of a pairwise-id is lowercase already.
const MEMBER = { username: 'shib-member@idp.example.test', email: 'shib-member@example.test', login: 'shib-member' };
const ADMIN = { username: 'shib-admin@idp.example.test', email: 'shib-admin@example.test', login: 'shib-admin' };
const NO_SUBJECT = { username: 'shib-nosubject', email: 'shib-nosubject@example.test', login: 'shib-nosubject' };
const UNSIGNED = { username: 'shib-unsigned@idp.example.test', email: 'shib-unsigned@example.test', login: 'shib-unsigned' };
const ALL = [ MEMBER, ADMIN, NO_SUBJECT, UNSIGNED ];

const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );

test.describe.configure( { mode: 'serial' } );

/** The audit lines the instance writes while fn runs. */
async function eventsDuring( fn ) {
	const before = auditEvents( WEB ).length;
	const result = await fn();
	await sleep( 1000 ); // let the log driver catch up
	return { result, events: auditEvents( WEB ).slice( before ) };
}

const loggedIn = async ( context ) => ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );

/** The last JSON line of a wp-cli run (stderr is merged into the output). */
function jsonOut( out ) {
	const line = out.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '[' ) || l.startsWith( '{' ) );
	return JSON.parse( line || 'null' );
}

const userIds = ( email ) => jsonOut( wp( CLI, 'user list --fields=ID,user_email --format=json' ) || '[]' ).filter( ( u ) => u.user_email === email ).map( ( u ) => Number( u.ID ) );
const userCount = () => jsonOut( wp( CLI, 'user list --field=ID --format=json' ) || '[]' ).length;
const bindingHash = ( id ) => wpResult( CLI, `user meta get ${ id } _vip_saml_name_id_hash` ).out.trim().split( '\n' ).pop();

/**
 * SP-initiated sign-in at Keycloak that stops at the ACS POST. Returns the ACS
 * response plus what the browser sent on the way: the AuthnRequest Keycloak
 * received (decoded) and the SAMLResponse the browser posted back (decoded).
 */
async function signIn( page, username ) {
	const seen = { authnRequest: '', samlResponse: '' };
	page.on( 'request', ( r ) => {
		const url = r.url();
		if ( ! seen.authnRequest && 'GET' === r.method() && url.startsWith( `${ KC }/realms/${ REALM }/protocol/saml` ) && url.includes( 'SAMLRequest=' ) ) {
			const raw = new URL( url ).searchParams.get( 'SAMLRequest' ) || '';
			seen.authnRequest = zlib.inflateRawSync( Buffer.from( raw, 'base64' ) ).toString( 'utf8' );
		}
		if ( 'POST' === r.method() && url.startsWith( `${ BASE }/sso/verify` ) ) {
			const raw = new URLSearchParams( r.postData() || '' ).get( 'SAMLResponse' ) || '';
			seen.samlResponse = Buffer.from( raw, 'base64' ).toString( 'utf8' );
		}
	} );
	const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 30000 } );
	await page.goto( `${ BASE }/wp-login.php` );
	await page.waitForURL( /localhost:8091|\/sso\/verify|\/wp-admin\//, { timeout: 15000 } );
	if ( /localhost:8091/.test( page.url() ) && await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}
	return { acs: await acs, seen };
}

async function expectSignedIn( page, who ) {
	const { acs, seen } = await signIn( page, who.username );
	expect( acs.status(), `${ who.username } is accepted` ).toBeLessThan( 400 );
	await page.waitForURL( /localhost:8092\/wp-admin\//, { timeout: 15000 } );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	return seen;
}

/** A refused sign-in: 400, the named message, no session. */
async function expectRefused( page, context, who, message ) {
	const { acs } = await signIn( page, who.username );
	expect( acs.status(), 'a refused sign-in is a client error, not a 5xx' ).toBe( 400 );
	await expect( page.locator( '.wp-die-message' ) ).toContainText( message );
	expect( await loggedIn( context ), 'no session' ).toBe( false );
}

const refusals = ( events ) => events.filter( ( e ) => 'sign_in_response_refused' === e.event );

test.describe( 'PA-185: a client that behaves like Shibboleth IdP defaults', () => {
	/** @type {import('@playwright/test').APIRequestContext} */
	let api;
	let encryptionCert = '';
	let placeholderCert = '';

	test.beforeAll( async () => {
		api = await pwRequest.newContext();

		// This file's SP entity ID, so the realm's shib client is the one Keycloak finds.
		wp( CLI, `option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_SP_ENTITY_ID: ENTITY } ) }' --format=json` );

		// The managed encryption key the SP publishes (PA-vip-sso-180), registered as the client's encryption certificate.
		const metadata = await ( await api.get( `${ BASE }/sso/metadata/` ) ).text();
		const block = ( metadata.match( /<md:KeyDescriptor\b[^>]*use="encryption"[\s\S]*?<\/md:KeyDescriptor>/ ) || [ '' ] )[ 0 ];
		const cert = ( block.match( /<ds:X509Certificate>([\s\S]*?)<\/ds:X509Certificate>/ ) || [ '', '' ] )[ 1 ].replace( /\s+/g, '' );
		expect( cert.length, 'the SP metadata publishes an encryption certificate' ).toBeGreaterThan( 200 );
		encryptionCert = cert;
		const previous = await setClientAttributes( api, CLIENT_ID, { 'saml.encryption.certificate': cert } );
		placeholderCert = previous[ 'saml.encryption.certificate' ] || '';

		for ( const who of ALL ) {
			await createKcUser( api, who.username, who.email, [ 'CMS-Editors' ] );
			try { wp( CLI, `user delete ${ who.email } --yes` ); } catch ( e ) { /* first run */ }
		}
	} );

	test.afterAll( async () => {
		// Each step is independent: one failure must not skip the rest.
		const steps = [
			async () => { wp( CLI, 'option delete e2e_env_overrides' ); },
			async () => { if ( api ) { await setClientAttributes( api, CLIENT_ID, { 'saml.server.signature': 'true', 'saml.assertion.signature': 'false', 'saml.encrypt': 'true', 'saml.encryption.certificate': placeholderCert } ); } },
			...ALL.map( ( who ) => async () => { wp( CLI, `user delete ${ who.email } --yes` ); } ),
			...ALL.map( ( who ) => async () => { if ( api ) { await deleteKcUser( api, who.username ); } } ),
			async () => { if ( api ) { await api.dispose(); } },
		];
		for ( const step of steps ) {
			try { await step(); } catch ( e ) { /* already gone */ }
		}
	} );

	test( 'the SP publishes its managed encryption key for the IdP to encrypt to and its separate signing key, signs requests, and asks for no signed assertions', async () => {
		const xml = await ( await api.get( `${ BASE }/sso/metadata/` ) ).text();

		expect( xml, 'the entity ID this file sets' ).toContain( `entityID="${ ENTITY }"` );
		const block = ( xml.match( /<md:KeyDescriptor\b[^>]*use="encryption"[\s\S]*?<\/md:KeyDescriptor>/ ) || [ '' ] )[ 0 ];
		expect( block, 'an encryption KeyDescriptor' ).toContain( 'X509Certificate' );
		expect( block, 'with its EncryptionMethod list, GCM among them' ).toMatch( /EncryptionMethod\s+Algorithm="[^"]*gcm/i );
		// PA-vip-sso-191: the encryption key decrypts only; a separate managed key signs the requests.
		const signing = xml.match( /<md:KeyDescriptor\b[^>]*use="signing"[\s\S]*?<\/md:KeyDescriptor>/g ) || [];
		expect( signing.length, 'one signing KeyDescriptor, the managed signing key' ).toBe( 1 );
		expect( signing[ 0 ].replace( /\s+/g, '' ), 'the encryption key is never published for signing' ).not.toContain( encryptionCert );
		expect( xml, 'the managed signing key signs requests' ).toContain( 'AuthnRequestsSigned="true"' );
		expect( xml, 'the covering default' ).toContain( 'WantAssertionsSigned="false"' );
		expect( block.replace( /\s+/g, '' ), 'the same key on every request, not one per request' ).toContain( encryptionCert );
	} );

	test( 'the Keycloak client is what the plan says: signs the Response, not the assertion, encrypts, transient NameID', async () => {
		const [ client ] = await ( await kc( api, 'GET', `/clients?clientId=${ encodeURIComponent( CLIENT_ID ) }` ) ).json();
		expect( client, 'the realm export made the client' ).toBeTruthy();

		expect( client.attributes[ 'saml.server.signature' ], 'sign documents on' ).toBe( 'true' );
		expect( client.attributes[ 'saml.assertion.signature' ], 'sign assertions off' ).toBe( 'false' );
		expect( client.attributes[ 'saml.encrypt' ], 'encrypt assertions on' ).toBe( 'true' );
		expect( client.attributes[ 'saml_name_id_format' ], 'transient NameID' ).toBe( 'transient' );
		expect( client.attributes[ 'saml.encryption.certificate' ].replace( /\s+/g, '' ), 'encrypting to the SP\'s managed key' ).toBe( encryptionCert );
		const names = client.protocolMappers.map( ( m ) => m.config[ 'attribute.name' ] );
		expect( names, 'eduPerson OID names and a pairwise-id attribute' ).toEqual( expect.arrayContaining( [
			'urn:oid:0.9.2342.19200300.100.1.3',
			'urn:oid:2.5.4.42',
			'urn:oid:2.5.4.4',
			'urn:oid:1.3.6.1.4.1.5923.1.5.1.1',
			PAIRWISE,
		] ) );
	} );

	test( 'record: the signing defaults Keycloak 26.0.8 gives a SAML client created with no signing attributes (plan risk 8)', async ( {}, testInfo ) => {
		const probe = `${ BASE }/kc-defaults-probe`;
		const created = await kc( api, 'POST', '/clients', { clientId: probe, protocol: 'saml' } );
		expect( created.ok(), 'create a bare SAML client' ).toBe( true );

		try {
			const [ client ] = await ( await kc( api, 'GET', `/clients?clientId=${ encodeURIComponent( probe ) }` ) ).json();
			const keys = [ 'saml.server.signature', 'saml.assertion.signature', 'saml.client.signature', 'saml.encrypt', 'saml_name_id_format', 'saml_force_name_id_format', 'saml.signature.algorithm', 'saml.force.post.binding', 'saml.authnstatement' ];
			const recorded = Object.fromEntries( keys.map( ( k ) => [ k, client.attributes[ k ] === undefined ? '(absent)' : client.attributes[ k ] ] ) );

			// A record, not a claim: verify reads it from the report. What this asserts is that Keycloak answers.
			await testInfo.attach( 'keycloak-26.0.8-saml-client-defaults', { body: JSON.stringify( recorded, null, 2 ), contentType: 'application/json' } );
			testInfo.annotations.push( { type: 'keycloak-26.0.8-defaults', description: JSON.stringify( recorded ) } );
			console.log( `keycloak 26.0.8 SAML client defaults: ${ JSON.stringify( recorded ) }` );
			expect( client.protocol ).toBe( 'saml' );
			expect( Object.keys( client.attributes ).length, 'Keycloak stored attributes for the bare client' ).toBeGreaterThan( 0 );
		} finally {
			const [ client ] = await ( await kc( api, 'GET', `/clients?clientId=${ encodeURIComponent( probe ) }` ) ).json();
			if ( client ) {
				await kc( api, 'DELETE', `/clients/${ client.id }` );
			}
		}
	} );

	test( 'a sign-in with those defaults works: unspecified NameIDPolicy, a signed Response around an encrypted assertion, the account made from OID attributes', async ( { page, context } ) => {
		const { result: seen, events } = await eventsDuring( () => expectSignedIn( page, MEMBER ) );

		// What the SP asked (PA-vip-sso-181).
		expect( seen.authnRequest, 'the AuthnRequest names this client' ).toContain( ENTITY );
		expect( seen.authnRequest, 'NameIDPolicy unspecified: the IdP chooses' ).toMatch( /<(?:\w+:)?NameIDPolicy\b[^>]*Format="urn:oasis:names:tc:SAML:1\.1:nameid-format:unspecified"/ );
		expect( seen.authnRequest, 'no RequestedAuthnContext by default' ).not.toContain( 'RequestedAuthnContext' );

		// What the IdP sent (the Shibboleth shape).
		const xml = seen.samlResponse;
		expect( xml, 'the assertion is encrypted' ).toMatch( /<(?:\w+:)?EncryptedAssertion\b/ );
		expect( xml, 'no plaintext assertion' ).not.toMatch( /<(?:\w+:)?Assertion\b/ );
		expect( ( xml.match( /<(?:\w+:)?Signature\b/g ) || [] ).length, 'one signature, on the Response' ).toBe( 1 );
		expect( xml, 'nothing readable in transit: no address' ).not.toContain( MEMBER.email );
		expect( xml, 'nothing readable in transit: no group' ).not.toContain( 'CMS-Editors' );

		// What the SP did with it.
		const ids = userIds( MEMBER.email );
		expect( ids.length, 'the sign-in created the account, matched by the mail OID attribute' ).toBe( 1 );
		expect( wpResult( CLI, `user meta get ${ ids[ 0 ] } first_name` ).out.trim().split( '\n' ).pop(), 'givenName OID alias' ).toBe( 'Zed' );
		expect( wpResult( CLI, `user meta get ${ ids[ 0 ] } last_name` ).out.trim().split( '\n' ).pop(), 'sn OID alias' ).toBe( 'Tester' );
		expect( bindingHash( ids[ 0 ] ), 'bound to something stable' ).not.toBe( '' );
		expect( events.filter( ( e ) => 'identity_bound' === e.event ).map( ( e ) => e.source ), 'bound when created' ).toEqual( [ 'created' ] );
		expect( refusals( events ), 'nothing refused' ).toEqual( [] );
		expect( events.filter( ( e ) => 'assertion_signing_disabled' === e.event ), 'the covering default is not a downgrade' ).toEqual( [] );
		expect( await loggedIn( context ) ).toBe( true );
	} );

	test( 'the second sign-in matches on the pairwise-id, not the transient NameID: same account, no duplicate, binding unchanged', async ( { page } ) => {
		const [ id ] = userIds( MEMBER.email );
		const hash = bindingHash( id );
		const total = userCount();
		expect( id, 'the account from the first sign-in' ).toBeTruthy();

		// A new browser context, so a new Keycloak session and a new transient NameID.
		const { events } = await eventsDuring( () => expectSignedIn( page, MEMBER ) );

		expect( userIds( MEMBER.email ), 'the same account, once' ).toEqual( [ id ] );
		expect( userCount(), 'no account was added' ).toBe( total );
		expect( bindingHash( id ), 'the binding is untouched' ).toBe( hash );
		expect( events.filter( ( e ) => 'identity_refused' === e.event ), 'a transient NameID alone would have been refused for a bound account' ).toEqual( [] );
		expect( refusals( events ) ).toEqual( [] );
	} );

	test( 'an administrator is bound on the pairwise-id by the operator, and then signs in, twice, to the same account', async ( { browser } ) => {
		const id = Number( wp( CLI, `user create ${ ADMIN.login } ${ ADMIN.email } --role=administrator --porcelain` ).trim().split( '\n' ).pop() );
		const bind = wpResult( CLI, `vip-sso bind ${ id } --name-id=${ ADMIN.username } --subject-attribute=${ PAIRWISE }` );
		expect( bind.code, `the operator binds the pairwise-id:\n${ bind.out }` ).toBe( 0 );
		const total = userCount();

		for ( const round of [ 1, 2 ] ) {
			const context = await browser.newContext();
			try {
				const page = await context.newPage();
				const { events } = await eventsDuring( () => expectSignedIn( page, ADMIN ) );
				expect( events.filter( ( e ) => 'identity_refused' === e.event ), `round ${ round }: not refused` ).toEqual( [] );
				expect( await loggedIn( context ), `round ${ round }: a session` ).toBe( true );
			} finally {
				await context.close();
			}
			expect( userIds( ADMIN.email ), `round ${ round }: the same account` ).toEqual( [ id ] );
			expect( userCount(), `round ${ round }: no duplicate` ).toBe( total );
		}
	} );

	test( 'a transient NameID with no usable pairwise-id refuses an administrator, and changes nothing', async ( { page, context } ) => {
		const id = Number( wp( CLI, `user create ${ NO_SUBJECT.login } ${ NO_SUBJECT.email } --role=administrator --porcelain` ).trim().split( '\n' ).pop() );
		const total = userCount();

		// The response is encrypted, so the page shows only the uniform refusal (sign_in_die_handler(), as the
		// PA-vip-sso-188 spec found in 20587df); the reason is the audit line below.
		const { events } = await eventsDuring( () => expectRefused( page, context, NO_SUBJECT, UNIFORM ) );

		const refused = events.filter( ( e ) => 'identity_refused' === e.event );
		expect( refused.length, 'exactly one identity_refused line' ).toBe( 1 );
		expect( refused[ 0 ].reason ).toBe( 'identity_unbindable' );
		expect( refused[ 0 ].detail ).toBe( 'transient' );
		expect( refused[ 0 ].user_id ).toBe( id );
		expect( userIds( NO_SUBJECT.email ), 'the account is untouched' ).toEqual( [ id ] );
		expect( userCount(), 'no account was added' ).toBe( total );
	} );

	test( 'an IdP that signs nothing is refused live: encrypted (before anything is decrypted), then plain (no signature found)', async ( { page, context, request } ) => {
		const previous = await setClientAttributes( request, CLIENT_ID, { 'saml.server.signature': 'false', 'saml.assertion.signature': 'false' } );

		try {
			const total = userCount();

			const encrypted = await eventsDuring( () => expectRefused( page, context, UNSIGNED, UNIFORM ) );
			const first = refusals( encrypted.events );
			expect( first.map( ( e ) => e.reason ), 'refused as unauthenticated ciphertext, before decrypting' ).toContain( 'unauthenticated_ciphertext' );
			expect( first.map( ( e ) => e.detail ), 'because the Response is not signed' ).toContain( 'no_response_signature' );

			await setClientAttributes( request, CLIENT_ID, { 'saml.encrypt': 'false' } );
			const plain = await eventsDuring( () => expectRefused( page, context, UNSIGNED, UNIFORM ) );
			const second = refusals( plain.events );
			expect( second.map( ( e ) => `${ e.reason }:${ e.error }` ), 'php-saml\'s code, in the audit line only' ).toContain( 'upstream_refusal:no_signature_found' );

			expect( userIds( UNSIGNED.email ), 'no account was created' ).toEqual( [] );
			expect( userCount(), 'no account was added' ).toBe( total );
		} finally {
			await setClientAttributes( request, CLIENT_ID, { ...previous, 'saml.encrypt': 'true' } );
		}
	} );

	test( 'the strict mode refuses the same Shibboleth-shaped sign-in: the assertion itself is unsigned', async ( { page, context } ) => {
		await withDashboardEnv( page, BASE, STRICT_SIGNATURE );

		const { events } = await eventsDuring( () => expectRefused( page, context, MEMBER, UNIFORM ) );

		expect( refusals( events ).map( ( e ) => e.error || '' ), 'php-saml\'s code names the unsigned assertion' ).toContain( 'no_signed_assertion' );
	} );

	test( 'restore check: the client signs the Response, not the assertion, and encrypts, after this file', async ( { request } ) => {
		// Writing the expected values returns the live previous ones, which proves every `finally` above restored the client.
		const live = await setClientAttributes( request, CLIENT_ID, { 'saml.server.signature': 'true', 'saml.assertion.signature': 'false', 'saml.encrypt': 'true' } );

		expect( live[ 'saml.server.signature' ] ).toBe( 'true' );
		expect( live[ 'saml.assertion.signature' ] ).toBe( 'false' );
		expect( live[ 'saml.encrypt' ] ).toBe( 'true' );
	} );
} );
