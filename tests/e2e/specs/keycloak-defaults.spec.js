// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, kcAdminToken, wp } = require( './helpers' );

const BASE = 'http://localhost:8106';
const CLI = 'cli-defaults';
const CLIENT_ID = `${ BASE }/`;
const USER = 'editor-user';
const EMAIL = 'editor-user@example.test';
const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

/**
 * PA-vip-sso-192, for PA-vip-sso-191 (0.15.1): "works with the IdP's defaults", proven for Keycloak, the IdP the
 * suite itself uses.
 *
 * The Keycloak client for 8106 is left at Keycloak 26.0.8's defaults for a new SAML client (README, "Keycloak client
 * audit"), which includes "Client signature required" on: Keycloak refuses an AuthnRequest that is not signed by the
 * certificate registered on the client. WordPress has the IdP constants and nothing else, so the key that signs is the
 * one the plugin manages. run.sh (defaults-instance.sh) put the certificate from the SP metadata on the client, the
 * way an admin would, so a sign-in that completes proves the request was signed by that key and Keycloak checked it.
 */

/** The signing certificates (whitespace removed) the SP metadata publishes, and whether it says requests are signed. */
async function spMetadata( request ) {
	const xml = await ( await request.get( `${ BASE }/sso/metadata/` ) ).text();
	const signing = [];
	for ( const match of xml.matchAll( /<(?:\w+:)?KeyDescriptor\b[^>]*\buse="signing"[^>]*>([\s\S]*?)<\/(?:\w+:)?KeyDescriptor>/g ) ) {
		for ( const cert of match[ 1 ].matchAll( /<(?:\w+:)?X509Certificate>([\s\S]*?)<\/(?:\w+:)?X509Certificate>/g ) ) {
			signing.push( cert[ 1 ].replace( /\s+/g, '' ) );
		}
	}
	return { xml, signing, signed: /\bAuthnRequestsSigned="true"/.test( xml ) };
}

/** The Keycloak client for this instance, as the admin API returns it. */
async function keycloakClient( request ) {
	const headers = { Authorization: `Bearer ${ await kcAdminToken( request ) }` };
	const [ client ] = await ( await request.get( `${ KC }/admin/realms/vip-e2e/clients?clientId=${ encodeURIComponent( CLIENT_ID ) }`, { headers } ) ).json();
	expect( client, `Keycloak client ${ CLIENT_ID } exists` ).toBeTruthy();
	return client;
}

/** Click the SSO link and return the first request the browser makes to Keycloak's SAML endpoint. */
async function startSignIn( page ) {
	await page.goto( `${ BASE }/wp-login.php` );
	const sent = page.waitForRequest( ( r ) => r.url().startsWith( `${ KC }/realms/vip-e2e/protocol/saml` ) && r.url().includes( 'SAMLRequest=' ), { timeout: 15000 } );
	await page.locator( '#login-via-sso' ).click();
	return ( await sent ).url();
}

test.describe( 'PA-192: a Keycloak client left at its defaults', () => {
	test.describe.configure( { mode: 'serial' } );

	test( 'the client is at Keycloak\'s defaults and holds the certificate the SP metadata publishes', async ( { request } ) => {
		const metadata = await spMetadata( request );
		expect( metadata.signing.length, 'SP metadata publishes a KeyDescriptor use="signing" (the managed signing key, PA-vip-sso-191)' ).toBeGreaterThan( 0 );
		expect( metadata.signed, 'SP metadata says AuthnRequestsSigned="true"' ).toBe( true );

		const { attributes } = await keycloakClient( request );
		expect( attributes[ 'saml.client.signature' ], 'client signature required: on' ).toBe( 'true' );
		expect( attributes[ 'saml.server.signature' ], 'Keycloak signs the response: on' ).toBe( 'true' );
		expect( attributes[ 'saml.assertion.signature' ], 'the assertion is not separately signed (the default)' ).not.toBe( 'true' );
		expect( attributes[ 'saml.encrypt' ], 'the assertion is not encrypted (the default)' ).not.toBe( 'true' );
		expect( attributes[ 'saml.signature.algorithm' ] ).toBe( 'RSA_SHA256' );
		expect( ( attributes[ 'saml.signing.certificate' ] || '' ).replace( /\s+/g, '' ), 'the client trusts the SP\'s signing certificate' ).toBe( metadata.signing[ 0 ] );
	} );

	test( 'the AuthnRequest is signed, Keycloak verifies it, and an unsigned copy of it is refused', async ( { page, request } ) => {
		const url = new URL( await startSignIn( page ) );

		// HTTP-Redirect binding: the signature travels as query parameters beside SAMLRequest.
		expect( url.searchParams.has( 'Signature' ), 'AuthnRequest carries a Signature' ).toBe( true );
		expect( url.searchParams.get( 'SigAlg' ), 'RSA-SHA256' ).toBe( RSA_SHA256 );

		// Keycloak showed its login form instead of an error: with client signature required it checked the
		// signature against the certificate on the client and found it valid.
		await expect( page.locator( '#kc-login' ), 'Keycloak accepted the signed request and shows its login form' ).toBeVisible( { timeout: 15000 } );

		// The same request without its signature is not accepted: the client really does require one, so the
		// sign-in above is not passing for want of a check.
		const unsigned = new URL( url.toString() );
		unsigned.searchParams.delete( 'Signature' );
		unsigned.searchParams.delete( 'SigAlg' );
		const refused = await request.get( unsigned.toString() );
		expect( await refused.text(), 'no login form for an unsigned request' ).not.toContain( 'id="kc-login"' );
	} );

	test( 'a sign-in completes, and a second sign-in (signed again) lands on the same account', async ( { page, context } ) => {
		const first = new URL( await startSignIn( page ) );
		expect( first.searchParams.has( 'Signature' ), 'first request is signed' ).toBe( true );
		await page.locator( '#username' ).fill( USER );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
		await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wpadminbar' ), 'signed in to wp-admin' ).toBeVisible();

		const idFirst = wp( CLI, `user get ${ EMAIL } --field=ID` ).trim();
		const countFirst = wp( CLI, 'user list --field=ID' ).trim().split( '\n' ).length;
		expect( idFirst, 'the account exists and has an ID' ).toMatch( /^\d+$/ );

		// A clean second visit: no WordPress and no Keycloak session, so the whole round trip runs again.
		await context.clearCookies();
		const second = new URL( await startSignIn( page ) );
		expect( second.searchParams.has( 'Signature' ), 'second request is signed' ).toBe( true );
		expect( second.searchParams.get( 'SAMLRequest' ), 'a new request, not the first one again' ).not.toBe( first.searchParams.get( 'SAMLRequest' ) );
		await page.locator( '#username' ).fill( USER );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
		await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wpadminbar' ), 'signed in again' ).toBeVisible();

		expect( wp( CLI, `user get ${ EMAIL } --field=ID` ).trim(), 'same account' ).toBe( idFirst );
		expect( wp( CLI, 'user list --field=ID' ).trim().split( '\n' ).length, 'no second account was made' ).toBe( countFirst );
	} );
} );
