// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, auditEvents, setClientAttributes } = require( './helpers' );

const BASE = 'http://localhost:8090';
const SERVICE = 'wordpress';
const SP_ENTITY_ID = `${ BASE }/`;
const ACS_URL = `${ BASE }/sso/verify`; // no trailing slash: it is php-saml's ACS URL byte for byte

/**
 * PA-vip-sso-060 (PA-038 follow-up): Audience and Recipient binding against
 * the real IdP.
 *
 * What cannot be tested here, and why. The ticket asks for a Keycloak client
 * whose assertions lack the AudienceRestriction, and one that lacks the bearer
 * Recipient, so the e2e suite could prove the uniform 400 and the
 * `missing_audience` / `missing_recipient` audit reasons, and that
 * VIP_SAML_ALLOW_MISSING_AUDIENCE accepts them. Keycloak 26.0.8 (the pinned
 * image) cannot omit either element. Its SAML2LoginResponseBuilder always
 * builds the AudienceRestriction (the client ID, plus any extra audiences the
 * "Audience" mappers add) and the SubjectConfirmationData Recipient (the
 * assertion consumer URL); the only SAML client attributes that touch the
 * Conditions are the one-time-use condition and the mappers can only add
 * audiences, never blank one. Nothing in a realm export changes that, so no
 * realm or run.sh change is made. The refusal reasons, the uniform 400 and the
 * escape hatch stay covered by tests/AudienceBindingTest.php, which signs (and
 * for some cases encrypts) genuine assertions that leave one element out and
 * runs them through real php-saml first.
 *
 * What this spec does instead. It is the e2e half of that coverage: the real
 * IdP's own response carries both elements, naming this SP and this ACS URL
 * exactly, so the binding gate (src/audience-binding.php) accepts a normal
 * sign-in with no escape hatch, no refusal and no warning in the audit log.
 * The Recipient is compared for equality, so this holds whether php-saml's
 * substring comparison or an exact one is doing the check. If a future
 * Keycloak ever stops sending either element, this spec fails and says which,
 * which is the moment to add the omitting client the ticket describes.
 */

function decodeAssertionFacts( samlResponseBase64 ) {
	const xml = Buffer.from( samlResponseBase64, 'base64' ).toString( 'utf8' );
	const audiences = [ ...xml.matchAll( /<(?:\w+:)?Audience>([^<]*)<\/(?:\w+:)?Audience>/g ) ].map( ( m ) => m[ 1 ].trim() );
	const restrictions = ( xml.match( /<(?:\w+:)?AudienceRestriction[\s>]/g ) || [] ).length;
	const recipients = [ ...xml.matchAll( /<(?:\w+:)?SubjectConfirmationData\b[^>]*\bRecipient="([^"]*)"/g ) ].map( ( m ) => m[ 1 ] );
	const encrypted = /<(?:\w+:)?EncryptedAssertion[\s>]/.test( xml );
	return { audiences, restrictions, recipients, encrypted };
}

test( 'the real IdP sends an Audience naming this SP and a Recipient equal to the ACS URL, and the sign-in is accepted with nothing refused or warned', async ( { page } ) => {
	await page.context().clearCookies();

	/** @type {string|null} */
	let samlResponse = null;
	page.on( 'request', ( request ) => {
		if ( request.method() === 'POST' && request.url().startsWith( `${ BASE }/sso/verify` ) ) {
			samlResponse = new URLSearchParams( request.postData() || '' ).get( 'SAMLResponse' );
		}
	} );

	const before = auditEvents( SERVICE ).length;

	await page.goto( `${ BASE }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( 'editor-user' );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

	expect( samlResponse, 'the ACS POST carried a SAMLResponse' ).toBeTruthy();
	const facts = decodeAssertionFacts( /** @type {string} */ ( samlResponse ) );
	expect( facts.encrypted, '8090 has no SP keypair, so the assertion is plaintext and readable here' ).toBe( false );
	expect( facts.restrictions, 'Keycloak always sends an AudienceRestriction' ).toBeGreaterThan( 0 );
	expect( facts.audiences, 'every Audience names this SP' ).not.toHaveLength( 0 );
	for ( const audience of facts.audiences ) {
		expect( audience ).toBe( SP_ENTITY_ID );
	}
	expect( facts.recipients, 'Keycloak always sends a bearer Recipient' ).not.toHaveLength( 0 );
	for ( const recipient of facts.recipients ) {
		expect( recipient ).toBe( ACS_URL );
	}

	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
	const events = auditEvents( SERVICE ).slice( before );
	expect( events.filter( ( e ) => e.event === 'sign_in_response_refused' ), 'nothing refused' ).toEqual( [] );
	expect(
		events.filter( ( e ) => e.event === 'sign_in_response_warning' ),
		'the missing-audience escape hatch is off, so nothing was accepted through it'
	).toEqual( [] );
	expect( events.some( ( e ) => e.event === 'login' ), 'the sign-in was recorded' ).toBe( true );
} );

/**
 * PA-vip-sso-152: the canonical ACS URL has no trailing slash, and that is
 * what an IdP administrator registers. The realm export registers 8090's
 * client without the slash (0.12.1); this test registers it that way
 * explicitly (and puts the export's value back), then signs in both ways on
 * the env-configured instance:
 *
 * - IdP-initiated: Keycloak has no AuthnRequest to take an ACS URL from, so
 *   it posts to the registered URL and stamps it as Destination and
 *   Recipient. This is the flow the registered form decides.
 * - SP-initiated: the AuthnRequest names the ACS URL, as before.
 *
 * Each response is posted to `/sso/verify` with a Recipient equal to it, and
 * is accepted with no refusal and no warning.
 */
test( 'with the ACS URL registered at the IdP without a trailing slash, IdP-initiated and SP-initiated sign-ins are accepted', async ( { page, request } ) => {
	const CLIENT = `${ BASE }/`;
	const previous = await setClientAttributes( request, CLIENT, { saml_assertion_consumer_url_post: ACS_URL } );

	/** @type {{ url: string, samlResponse: string|null }[]} */
	const posts = [];
	page.on( 'request', ( r ) => {
		if ( r.method() === 'POST' && r.url().startsWith( `${ BASE }/sso/verify` ) ) {
			posts.push( { url: r.url(), samlResponse: new URLSearchParams( r.postData() || '' ).get( 'SAMLResponse' ) } );
		}
	} );

	const signIn = async () => {
		if ( await page.locator( '#username' ).count() ) {
			await page.locator( '#username' ).fill( 'editor-user' );
			await page.locator( '#password' ).fill( 'editor-pass' );
			await page.locator( '#kc-login' ).click();
		}
		await page.waitForURL( /localhost:8090\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	};

	try {
		const before = auditEvents( SERVICE ).length;

		// IdP-initiated: the registered URL is the one Keycloak uses.
		await page.context().clearCookies();
		await page.goto( `${ KC }/realms/vip-e2e/protocol/saml/clients/vip-e2e-default` );
		await signIn();

		// SP-initiated, from a clean browser.
		await page.context().clearCookies();
		await page.goto( `${ BASE }/wp-login.php` );
		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		await signIn();

		expect( posts, 'one ACS POST per sign-in' ).toHaveLength( 2 );
		for ( const post of posts ) {
			expect( post.url, 'posted to the ACS URL without a trailing slash' ).toBe( ACS_URL );
			expect( post.samlResponse ).toBeTruthy();
			const facts = decodeAssertionFacts( /** @type {string} */ ( post.samlResponse ) );
			expect( facts.recipients ).not.toHaveLength( 0 );
			for ( const recipient of facts.recipients ) {
				expect( recipient, 'the Recipient is the registered ACS URL' ).toBe( ACS_URL );
			}
		}

		await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
		const events = auditEvents( SERVICE ).slice( before );
		expect( events.filter( ( e ) => e.event === 'sign_in_response_refused' ), 'nothing refused' ).toEqual( [] );
		expect( events.filter( ( e ) => e.event === 'sign_in_response_warning' ), 'nothing warned' ).toEqual( [] );
		expect( events.filter( ( e ) => e.event === 'login' ), 'both sign-ins were recorded' ).toHaveLength( 2 );
	} finally {
		await setClientAttributes( request, CLIENT, previous );
	}
} );
