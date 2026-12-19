// @ts-check
const { test, expect } = require( '@playwright/test' );
const {
	BASE, REALM_A, IDP_META, NAMES, HAS,
	ensureClient, removeClient, createKcUser, removeKcUser, entryShib, setIdps, clearIdps,
	userId, userMeta, userCount, removeWpUser, eventsDuring, startUrl, signInToAcs, expectRefused, loggedIn,
} = require( './multi-idp' );

/**
 * 0.18.0 (plan 10.2; PA-vip-sso-219): the Shibboleth IdP as an ADDITIONAL IdP. The same InCommon TAP
 * Shibboleth container wordpress-shib uses (8105, relying-party defaults untouched: signed responses,
 * assertions encrypted to the SP's key, transient NameID) also knows wordpress-multiidp (8107) as a
 * service provider (its SP metadata is a second file in the IdP's metadata chain, shibboleth-instance.sh).
 * 8107's primary is Keycloak realm vip-e2e; Shibboleth is the option entry `shib`, offered for
 * e2e.example.test addresses.
 *
 * What is asserted is the plugin's side:
 *  - the encrypted assertion is selected by the Response's Issuer (the Assertion's is not readable) and
 *    verified against Shibboleth's certificate: the sign-in succeeds;
 *  - the transient NameID is bound through the entry's subject attribute (the pairwise ID), the binding
 *    names Shibboleth, and a second sign-in reaches the same account;
 *  - Shibboleth is held to its own domain: realm A asserting a Shibboleth-domain address is refused
 *    `idp_domain`.
 *
 * Needs the stack from tests/e2e/run.sh with the pinned Shibboleth image pulled (shibboleth/pull.sh).
 */

const IDP = 'https://localhost:8105';
const IDP_ENTITY = `${ IDP }/idp/shibboleth`;
const SHIB_PASSWORD = 'shib-e2e-pass';
const SCOPE = 'e2e.example.test';
const PAIRWISE = 'urn:oasis:names:tc:SAML:attribute:pairwise-id';
const SHIB_USER = 'shibuser1';
const SHIB_EMAIL = `${ SHIB_USER }@${ SCOPE }`;
const CLASH_USER = 'mi-shib-clash'; // realm A, an address in the Shibboleth entry's domain

test.describe.configure( { mode: 'serial' } );
test.skip( ! HAS.registry || ! HAS.pipeline || ! HAS.domain, 'the registry (PA-213), pipeline (PA-214) or identity (PA-215) work is not in src/ yet' );

/** Drive the stock Shibboleth pages (login, storage interstitials, consent) until the browser is back on 8107. */
async function signInThroughShibboleth( page, user ) {
	const deadline = Date.now() + 60000;
	let sawIdp = false;
	while ( Date.now() < deadline ) {
		const url = page.url();
		sawIdp = sawIdp || url.startsWith( IDP );
		if ( sawIdp && url.startsWith( BASE ) ) {
			break;
		}
		if ( url.startsWith( IDP ) ) {
			try {
				if ( await page.locator( '#username' ).count() ) {
					await page.locator( '#username' ).fill( user );
					await page.locator( '#password' ).fill( SHIB_PASSWORD );
				}
				if ( await page.locator( '[name="_eventId_proceed"]' ).count() ) {
					await page.locator( '[name="_eventId_proceed"]' ).first().click();
				}
			} catch ( e ) {
				// The page navigated under the locator (an auto-submitting page); look again.
			}
		}
		await page.waitForTimeout( 400 );
	}
	expect( page.url().startsWith( BASE ), `back on the site, not at ${ page.url() }` ).toBe( true );
}

test.describe( 'Multi-IdP: Shibboleth as an additional IdP', () => {
	test.beforeAll( async ( { request } ) => {
		await ensureClient( request, REALM_A, BASE );
		await createKcUser( request, REALM_A, CLASH_USER, SHIB_EMAIL );
		removeWpUser( SHIB_EMAIL );
		setIdps( [ entryShib( { subject_attribute: PAIRWISE } ) ] );
	} );

	test.afterAll( async ( { request } ) => {
		clearIdps();
		removeWpUser( SHIB_EMAIL );
		await removeKcUser( request, REALM_A, CLASH_USER );
		await removeClient( request, REALM_A, BASE );
	} );

	test( 'an encrypted, Response-signed assertion with a transient NameID signs in and binds to Shibboleth', async ( { browser } ) => {
		const ctx = await browser.newContext( { ignoreHTTPSErrors: true } );
		try {
			const page = await ctx.newPage();
			let posted = '';
			page.on( 'request', ( r ) => {
				if ( r.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === r.method() ) {
					posted = Buffer.from( new URLSearchParams( r.postData() || '' ).get( 'SAMLResponse' ) || '', 'base64' ).toString( 'utf8' );
				}
			} );

			const events = await eventsDuring( async () => {
				await page.goto( startUrl( 'shib' ) );
				await signInThroughShibboleth( page, SHIB_USER );
				await page.waitForURL( /\/wp-admin\//, { timeout: 20000 } );
			} );

			expect( posted, 'the response names Shibboleth as its Issuer' ).toContain( IDP_ENTITY );
			expect( posted, 'the assertion is encrypted (the Assertion\'s own Issuer is not readable)' ).toContain( 'EncryptedAssertion' );

			const id = userId( SHIB_EMAIL );
			expect( id, 'the account exists, from the mail attribute' ).toBeGreaterThan( 0 );
			expect( userMeta( id, IDP_META ), 'bound through Shibboleth' ).toBe( IDP_ENTITY );
			expect( events.filter( ( e ) => 'login' === e.event ).length, 'a login line was written' ).toBeGreaterThanOrEqual( 1 );
			expect( JSON.stringify( events.filter( ( e ) => e.event.startsWith( 'identity_' ) || e.event.includes( 'refused' ) ) ), 'no identity or refusal line carries the address' ).not.toContain( SHIB_EMAIL );
		} finally {
			await ctx.close();
		}
	} );

	test( 'a second sign-in, with a fresh browser, reaches the same account', async ( { browser } ) => {
		const id = userId( SHIB_EMAIL );
		const users = userCount();
		const ctx = await browser.newContext( { ignoreHTTPSErrors: true } );
		try {
			const page = await ctx.newPage();
			await page.goto( startUrl( 'shib' ) );
			await signInThroughShibboleth( page, SHIB_USER );
			await page.waitForURL( /\/wp-admin\//, { timeout: 20000 } );
			expect( userId( SHIB_EMAIL ), 'the same account' ).toBe( id );
			expect( userCount(), 'no account was added' ).toBe( users );
		} finally {
			await ctx.close();
		}
	} );

	test( 'realm A asserting an address in Shibboleth\'s domain is refused idp_domain, and the Shibboleth account is untouched', async ( { browser } ) => {
		const id = userId( SHIB_EMAIL );
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			const events = await eventsDuring( async () => {
				await expectRefused( page, await signInToAcs( page, startUrl( 'primary' ), CLASH_USER ) );
			} );
			const refused = events.filter( ( e ) => NAMES.identityRefused === e.event );
			expect( refused.length, 'one identity_refused line' ).toBe( 1 );
			expect( refused[ 0 ].reason ).toBe( NAMES.idpDomain );
			expect( userMeta( id, IDP_META ), 'still bound to Shibboleth' ).toBe( IDP_ENTITY );
			expect( await loggedIn( ctx ), 'no session' ).toBe( false );
		} finally {
			await ctx.close();
		}
	} );
} );
