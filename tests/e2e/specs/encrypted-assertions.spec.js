// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, setClientAttributes, auditEvents } = require( './helpers' );

const BASE = 'http://localhost:8096';
const CLIENT = 'http://localhost:8096/';

/**
 * Encrypted assertions on the signed-requests instance. run.sh registers the
 * SP certificate as the Keycloak client's encryption certificate and sets
 * VIP_SAML_WANT_ASSERTIONS_ENCRYPTED. php-saml decrypts with the SP key;
 * the enforcement switch refuses a plaintext assertion from the same client.
 */
async function captureResponse( page, username ) {
	const posts = [];
	page.on( 'request', ( r ) => {
		if ( r.method() === 'POST' && r.url().includes( '/sso/verify' ) ) {
			posts.push( r );
		}
	} );
	await loginViaKeycloak( page, BASE, username );
	const params = new URLSearchParams( posts[ posts.length - 1 ].postData() );
	return Buffer.from( params.get( 'SAMLResponse' ), 'base64' ).toString( 'utf8' );
}

test( 'an encrypted assertion signs the user in, and the response carries no plaintext identity', async ( { page } ) => {
	await page.context().clearCookies();
	const xml = await captureResponse( page, 'editor-user' );

	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	expect( xml ).toContain( 'EncryptedAssertion' );
	expect( xml, 'nothing readable in transit' ).not.toContain( 'editor-user@example.test' );
	expect( xml ).not.toContain( 'CMS-Editors' );
} );

test( 'with encryption required, a plaintext assertion from the same IdP is refused', async ( { browser, request } ) => {
	const previous = await setClientAttributes( request, CLIENT, { 'saml.encrypt': 'false' } );
	try {
		const ctx = await browser.newContext();
		const page = await ctx.newPage();
		const before = auditEvents( 'wordpress-signed' ).length;
		await page.goto( `${ BASE }/wp-login.php` );
		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		if ( await page.locator( '#username' ).count() ) {
			await page.locator( '#username' ).fill( 'editor-user' );
			await page.locator( '#password' ).fill( 'editor-pass' );
			await page.locator( '#kc-login' ).click();
		}
		await page.waitForURL( /localhost:8096\/sso\/verify/, { timeout: 15000 } );
		// PA-vip-sso-036: the uniform message; php-saml's code in the audit line.
		await expect( page.locator( '.wp-die-message' ) ).toContainText( 'The sign-in response could not be accepted.' );
		await expect( page.locator( 'body' ), 'no php-saml text' ).not.toContainText( /not encrypted/i );
		await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
		const refused = auditEvents( 'wordpress-signed' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refused.map( ( e ) => `${ e.reason }:${ e.error }` ), 'refused because the assertion was not encrypted' ).toContain( 'upstream_refusal:no_encrypted_assertion' );
		expect( ( await ctx.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ) ).toBe( false );
		await ctx.close();
	} finally {
		await setClientAttributes( request, CLIENT, previous );
	}
} );
