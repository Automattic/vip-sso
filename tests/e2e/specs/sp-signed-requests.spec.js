// @ts-check
const { test, expect } = require( '@playwright/test' );

const BASE = 'http://localhost:8096';

/**
 * VIP_SAML_SP_CERT/_SP_KEY set (a keypair run.sh generates per run and
 * registers with Keycloak), and the Keycloak client for this port has
 * saml.client.signature=true, so an UNSIGNED AuthnRequest is rejected at the
 * IdP. Every other instance uses unsigned requests; this is the only place
 * the SP-signing path (harden()'s security block) runs.
 */
test( 'AuthnRequests are signed, and a signed login completes against a signature-requiring IdP', async ( { page } ) => {
	await page.goto( `${ BASE }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );

	// HTTP-Redirect binding carries the signature in the query string; its
	// absence would mean harden() never engaged the SP keypair.
	const params = new URL( page.url() ).searchParams;
	expect( params.has( 'Signature' ), 'AuthnRequest carries a Signature' ).toBe( true );
	expect( params.get( 'SigAlg' ) ).toContain( 'xmldsig' );

	await page.locator( '#username' ).fill( 'editor-user' );
	await page.locator( '#password' ).fill( 'editor-pass' );
	await page.locator( '#kc-login' ).click();
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
} );
