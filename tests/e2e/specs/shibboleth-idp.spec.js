// @ts-check
const zlib = require( 'zlib' );
const { test, expect } = require( '@playwright/test' );
const { wp, wpResult, auditEvents } = require( './helpers' );
const {
	WP, IDP, IDP_ENTITY_ID, SERVICE, WEB, PAIRWISE_ATTRIBUTE,
	mailOf, pairwiseOf, newContext, requestId, captureMessages, signInThroughIdp, loggedIn, algorithms,
} = require( './shibboleth-instance' );

/**
 * PA-vip-sso-188: "works with the identity provider's defaults", proven by a
 * real sign-in through the InCommon TAP Shibboleth IdP image on 8105, with
 * Shibboleth's out-of-the-box relying-party defaults (signed responses,
 * unsigned assertions, assertions encrypted to the SP's key, transient
 * NameID; relying-party.xml is not touched) and a release of mail, givenName,
 * sn, eduPersonPrincipalName and the pairwise ID to WordPress on 8104.
 *
 * WordPress (8104) has nothing set beyond the IdP's published metadata: no
 * IdP constants, no SP keypair, no role map, no signature or reuse setting.
 * So every default of release 0.15.0 is on trial at once: covering signature
 * mode (177), the stable subject on a transient NameID (178), the managed SP
 * encryption key the IdP needs to encrypt at all (180), the unspecified
 * NameIDPolicy and the request defaults (181), the OID attribute aliases (182)
 * and the metadata read as published (183).
 *
 * The "unverified" Shibboleth behaviors of the 0.15.0 plan (section 12: no SP
 * key, emailAddress NameID request refusal, key transport on IdP 5, replay
 * cache) are recorded as `fact` annotations on the tests that observe them, so
 * a verify run's report carries what the IdP actually did. They are never
 * assertions about Shibboleth. What is asserted is always the plugin's side.
 *
 * Needs the stack from tests/e2e/run.sh (which builds the IdP on the pinned
 * image, pulled once by tests/e2e/shibboleth/pull.sh). No outbound requests:
 * the IdP and WordPress never call each other, only the browser does.
 */

// The response is encrypted, and on an encrypted response only the uniform refusal may be shown (security.php,
// disclosable_sign_in_refusals): the reason is in the audit line, not on the page.
const UNIFORM = 'The sign-in response could not be accepted.';
const BINDING_META = '_vip_saml_name_id_hash';

const fact = ( text ) => test.info().annotations.push( { type: 'fact', description: text } );

/** Last non-empty line of wp-cli output (helpers.wp() merges stderr, which can carry notices). */
const last = ( out ) => out.trim().split( '\n' ).pop() || '';
const idOf = ( email ) => {
	const r = wpResult( SERVICE, `user get ${ email } --field=ID` );
	return 0 === r.code ? Number( last( r.out ) ) : 0;
};
const userCount = () => Number( last( wp( SERVICE, 'user list --format=count' ) ) );
const bindingOf = ( id ) => last( wpResult( SERVICE, `user meta get ${ id } ${ BINDING_META }` ).out );
const removeUser = ( email ) => {
	const id = idOf( email );
	if ( id ) {
		wp( SERVICE, `user delete ${ id } --yes` );
	}
};

test.use( { ignoreHTTPSErrors: true } ); // the IdP's own certificate (page and request fixtures)
test.describe.configure( { mode: 'serial' } );

test.describe( 'PA-188 the TAP Shibboleth IdP with its out-of-the-box defaults', () => {
	const USERS = [ 'shibuser1', 'shibuser2', 'shibuser3', 'shibadmin', 'shibreplay' ];

	test.beforeAll( () => {
		for ( const user of USERS ) {
			removeUser( mailOf( user ) );
		}
		try { wp( SERVICE, 'option delete e2e_env_overrides' ); } catch ( e ) { /* never set */ }
	} );

	test.afterAll( () => {
		for ( const user of USERS ) {
			try { removeUser( mailOf( user ) ); } catch ( e ) { /* already gone */ }
		}
		try { wp( SERVICE, 'option delete e2e_env_overrides' ); } catch ( e ) { /* already gone */ }
	} );

	test( 'S1: both sides publish metadata the other can use: a decrypt-only managed SP key and an unspecified NameID; the IdP serves its own entity', async ( { request } ) => {
		const sp = await ( await request.get( `${ WP }/sso/metadata/` ) ).text();
		expect( sp, 'the managed keypair is published as an encryption key' ).toMatch( /KeyDescriptor[^>]*use="encryption"/ );
		expect( sp, 'it names the algorithms it accepts' ).toContain( 'EncryptionMethod' );
		// PA-vip-sso-191: a separate managed signing key is published for signing; the encryption certificate never is.
		const encryptionCert = ( ( sp.match( /<md:KeyDescriptor\b[^>]*use="encryption"[\s\S]*?<\/md:KeyDescriptor>/ ) || [ '' ] )[ 0 ].match( /<ds:X509Certificate>([\s\S]*?)<\/ds:X509Certificate>/ ) || [ '', '' ] )[ 1 ].replace( /\s+/g, '' );
		const signingBlocks  = sp.match( /<md:KeyDescriptor\b[^>]*use="signing"[\s\S]*?<\/md:KeyDescriptor>/g ) || [];
		expect( encryptionCert.length, 'an encryption certificate' ).toBeGreaterThan( 200 );
		expect( signingBlocks.length, 'the managed signing key, for signing' ).toBe( 1 );
		expect( signingBlocks[ 0 ].replace( /\s+/g, '' ), 'and the encryption certificate is never published as a signing key (it decrypts and never signs)' ).not.toContain( encryptionCert );
		expect( sp, 'the SP advertises "your choice" for the NameID format' ).toContain( 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified' );
		expect( sp, 'and never asks for emailAddress' ).not.toContain( 'nameid-format:emailAddress' );

		const status = wp( SERVICE, 'vip-sso sp-key status' );
		expect( status, 'the keypair is the managed one' ).toMatch( /managed/i );

		const idp = await ( await request.get( IDP_ENTITY_ID ) ).text();
		expect( idp, 'the IdP serves its entity descriptor' ).toContain( IDP_ENTITY_ID );
	} );

	test( 'S2: a default sign-in works: the request every IdP accepts, a signed and encrypted response, the stable subject, the OID attributes', async ( { page } ) => {
		const messages = captureMessages( page );
		const seen = await signInThroughIdp( page, 'shibuser1' );
		await page.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
		expect( await loggedIn( page.context() ), 'signed in' ).toBe( true );
		fact( `IdP pages the browser saw: ${ seen.join( ', ' ) }; the attribute release consent page was ${ seen.includes( 'consent' ) ? 'shown' : 'not shown' } by default` );

		// The request (PA-vip-sso-181).
		const [ request ] = messages.requests();
		expect( request, 'one AuthnRequest reached the IdP' ).toBeTruthy();
		expect( request, 'the NameIDPolicy leaves the format to the IdP' ).toMatch( /NameIDPolicy[^>]*Format="urn:oasis:names:tc:SAML:1\.1:nameid-format:unspecified"/ );
		expect( request, 'no emailAddress format is requested' ).not.toContain( 'emailAddress' );
		expect( request, 'no RequestedAuthnContext (default: none)' ).not.toContain( 'RequestedAuthnContext' );

		// The response (PA-vip-sso-177, 180): what Shibboleth sends by default.
		const [ response ] = messages.responses();
		expect( response, 'one Response reached the ACS' ).toBeTruthy();
		expect( response, 'the Response carries its own signature (signResponses default)' ).toMatch( /<\/\w+:Issuer>\s*<ds:Signature/ );
		expect( response, 'the assertion is encrypted (to the managed SP key)' ).toContain( 'EncryptedAssertion' );
		expect( response, 'and there is no clear-text assertion beside it' ).not.toMatch( /<\w+:Assertion[\s>]/ );
		fact( `Shibboleth with no SP-published algorithm choice used these algorithms (response signature, then data and key encryption): ${ algorithms( response ).join( ' | ' ) }` );

		// The account (PA-vip-sso-178, 182): created from the OID-named attributes, bound on the stable subject.
		const id = idOf( mailOf( 'shibuser1' ) );
		expect( id, 'the account was created from the mail attribute (urn:oid:0.9.2342.19200300.100.1.3)' ).toBeGreaterThan( 0 );
		expect( last( wp( SERVICE, `user meta get ${ id } first_name` ) ), 'givenName (urn:oid:2.5.4.42)' ).toBe( 'Shib-shibuser1' );
		expect( last( wp( SERVICE, `user meta get ${ id } last_name` ) ), 'sn (urn:oid:2.5.4.4)' ).toBe( 'Tester' );
		expect( bindingOf( id ), 'bound: a SHA-256 hash, not the NameID' ).toMatch( /^[0-9a-f]{64}$/ );
	} );

	test( 'S3: the second sign-in matches the first: same account, no duplicate, same binding, though the NameID is transient', async ( { browser } ) => {
		const id = idOf( mailOf( 'shibuser1' ) );
		const binding = bindingOf( id );
		const before = userCount();

		// A fresh context: no IdP session, no WordPress session, so this is a whole new sign-in with a new transient NameID.
		const context = await newContext( browser );
		const page = await context.newPage();
		try {
			await signInThroughIdp( page, 'shibuser1' );
			await page.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
			expect( await loggedIn( context ) ).toBe( true );
		} finally {
			await context.close();
		}

		expect( userCount(), 'no second account' ).toBe( before );
		expect( idOf( mailOf( 'shibuser1' ) ), 'the same account' ).toBe( id );
		expect( bindingOf( id ), 'the binding is unchanged' ).toBe( binding );
	} );

	test( 'S4: the pairwise ID is the subject: an account bound to that value by the operator is the account that signs in', async ( { browser } ) => {
		const email = mailOf( 'shibuser3' );
		const id = Number( last( wp( SERVICE, `user create shib-local-3 ${ email } --role=subscriber --porcelain` ) ) );
		expect( id ).toBeGreaterThan( 0 );

		// The same hash the sign-in computes from the attribute, made by the CLI from the value the IdP releases.
		const bind = wpResult( SERVICE, `vip-sso bind ${ id } --name-id=${ pairwiseOf( 'shibuser3' ) } --subject-attribute=${ PAIRWISE_ATTRIBUTE }` );
		expect( bind.code, bind.out ).toBe( 0 );
		const binding = bindingOf( id );
		expect( binding ).toMatch( /^[0-9a-f]{64}$/ );
		const before = userCount();

		const context = await newContext( browser );
		const page = await context.newPage();
		try {
			await signInThroughIdp( page, 'shibuser3' );
			await page.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
			await page.goto( `${ WP }/wp-admin/profile.php` );
			await expect( page.locator( '#email' ), 'signed in as the bound account' ).toHaveValue( email );
		} finally {
			await context.close();
		}

		expect( userCount(), 'no account was created: the NameID changes every sign-in, so only the pairwise ID can have matched' ).toBe( before );
		expect( bindingOf( id ), 'the binding is unchanged' ).toBe( binding );
	} );

	test( 'S5: an existing administrator is refused until the operator binds the pairwise ID, then signs in, again and again', async ( { browser } ) => {
		const email = mailOf( 'shibadmin' );
		const id = Number( last( wp( SERVICE, `user create shib-local-admin ${ email } --role=administrator --porcelain` ) ) );
		expect( id ).toBeGreaterThan( 0 );

		const auditBefore = auditEvents( WEB ).length;
		const refused = await newContext( browser );
		const refusedPage = await refused.newPage();
		try {
			const acs = refusedPage.waitForResponse( ( r ) => r.url().startsWith( `${ WP }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 60000 } );
			await signInThroughIdp( refusedPage, 'shibadmin' );
			expect( ( await acs ).status(), 'the ACS refuses with 400' ).toBe( 400 );
			await expect( refusedPage.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
			expect( await loggedIn( refused ), 'no session' ).toBe( false );
		} finally {
			await refused.close();
		}
		await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
		const refusals = auditEvents( WEB ).slice( auditBefore ).filter( ( e ) => 'identity_refused' === e.event );
		expect( refusals, 'one identity_refused line says why' ).toHaveLength( 1 );
		expect( refusals[ 0 ] ).toMatchObject( { reason: 'unbound_privileged', user_id: id, mode: 'strict' } );
		expect( bindingOf( id ), 'nothing was bound' ).not.toMatch( /^[0-9a-f]{64}$/ );

		const bind = wpResult( SERVICE, `vip-sso bind ${ id } --name-id=${ pairwiseOf( 'shibadmin' ) } --subject-attribute=${ PAIRWISE_ATTRIBUTE }` );
		expect( bind.code, bind.out ).toBe( 0 );
		const binding = bindingOf( id );
		const before = userCount();

		for ( let attempt = 1; attempt <= 2; attempt++ ) {
			const context = await newContext( browser );
			const page = await context.newPage();
			try {
				await signInThroughIdp( page, 'shibadmin' );
				await page.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
				await page.goto( `${ WP }/wp-admin/profile.php` );
				await expect( page.locator( '#email' ), `sign-in ${ attempt } is the bound administrator` ).toHaveValue( email );
			} finally {
				await context.close();
			}
		}

		expect( userCount(), 'no second administrator' ).toBe( before );
		expect( bindingOf( id ), 'the binding is unchanged' ).toBe( binding );
	} );

	test( 'S6: the replay cache case, reuse off (the default): a second click makes a new request with a new ID, and the IdP signs in on it', async ( { browser } ) => {
		const context = await newContext( browser );
		const page = await context.newPage();
		const messages = captureMessages( page );
		try {
			await page.goto( `${ WP }/wp-login.php` );
			const start = await page.locator( '#login-via-sso' ).getAttribute( 'href' );
			expect( start, 'the SSO link on the login screen' ).toBeTruthy();
			// Two clicks, the second before anyone has signed in at the IdP: each lands on the IdP's login page.
			for ( let click = 0; click < 2; click++ ) {
				await page.goto( new URL( /** @type {string} */ ( start ), WP ).href );
			}
			const ids = messages.requests().map( requestId );
			expect( ids, 'two AuthnRequests reached the IdP' ).toHaveLength( 2 );
			expect( ids[ 0 ], 'an AuthnRequest ID' ).toBeTruthy();
			expect( ids[ 1 ], 'the second click is a new request: Shibboleth keeps a replay cache of request IDs and would refuse a repeated one' ).not.toBe( ids[ 0 ] );

			// The IdP takes the second one, and WordPress (whose browser record is the second) completes it.
			await signInThroughIdp( page, 'shibreplay', { start: false } );
			await page.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
			expect( await loggedIn( context ), 'signed in on the second request' ).toBe( true );
		} finally {
			await context.close();
		}
	} );

	test( 'S7: fact recording: what Shibboleth does with a request it has already answered, and with a request for an emailAddress NameID', async ( { browser } ) => {
		// 1. A replayed AuthnRequest. Whatever the IdP does with it, WordPress must not sign anyone in on it.
		const replayed = await newContext( browser );
		const page = await replayed.newPage();
		const messages = captureMessages( page );
		try {
			await page.goto( `${ WP }/wp-login.php` );
			await page.locator( '#login-via-sso' ).click();
			const url = messages.requestUrls()[ 0 ];
			expect( url, 'a request URL was captured' ).toBeTruthy();

			// First use: a complete sign-in. Second use of the same URL, with the WordPress session gone: the replay.
			await signInThroughIdp( page, 'shibreplay', { start: false, timeoutMs: 30000 } );
			const first = messages.responses().length;
			await page.context().clearCookies( { name: /^wordpress_/ } );
			await page.goto( url );
			await page.waitForTimeout( 3000 );
			const second = messages.responses().length;
			fact( `Replaying an AuthnRequest URL the IdP had already answered: ${ second > first ? 'the IdP answered again (a Response reached the ACS)' : `no second Response reached the ACS; the browser ended at ${ page.url().replace( /\?.*$/, '' ) }` }` );
			expect( await loggedIn( replayed ), 'a replay never creates a WordPress session on its own' ).toBe( false );
		} finally {
			await replayed.close();
		}

		// 2. A request for emailAddress, for one request, through the env override.
		wp( SERVICE, 'option update e2e_env_overrides \'{"VIP_SAML_NAMEID_FORMAT":"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"}\' --format=json' );
		const asked = await newContext( browser );
		const askedPage = await asked.newPage();
		const askedMessages = captureMessages( askedPage );
		try {
			await askedPage.goto( `${ WP }/wp-login.php` );
			await askedPage.locator( '#login-via-sso' ).click();
			await askedPage.waitForTimeout( 1500 );
			const request = askedMessages.requests()[ 0 ] || '';
			expect( request, 'the override reached the AuthnRequest' ).toContain( 'nameid-format:emailAddress' );
			await signInThroughIdp( askedPage, 'shibuser2', { start: false, timeoutMs: 20000 } ).catch( () => {} );
			const [ response ] = askedMessages.responses();
			const refusedByIdp = !! response && response.includes( 'InvalidNameIDPolicy' );
			fact( `A request for NameID format emailAddress to Shibboleth with its defaults: ${ response ? ( refusedByIdp ? 'the IdP answers with an error Response, status InvalidNameIDPolicy, and no assertion (refused)' : 'the IdP answered with a Response that is not an InvalidNameIDPolicy error (not refused)' ) : `no Response reached the ACS; the browser ended at ${ askedPage.url().replace( /\?.*$/, '' ) }` }` );
		} finally {
			await asked.close();
			wp( SERVICE, 'option delete e2e_env_overrides' );
		}
	} );
} );
