// @ts-check
const { test, expect } = require( '@playwright/test' );
const zlib = require( 'zlib' );
const { loginViaKeycloak } = require( './helpers' );

const A = 'http://localhost:8090';
const B = 'http://localhost:8092';

/**
 * IdP-initiated single logout at /sso/sls (Security\action_sls). Upstream
 * advertises that URL in SP metadata and never handled it, so an IdP-side
 * logout used to leave the WordPress session alive.
 *
 * Real flow: one Keycloak session shared by two SPs (8090 and 8092). Logging
 * out from 8092 makes Keycloak front-channel a signed LogoutRequest to
 * 8090's /sso/sls through the browser; 8090 must end its session and answer.
 */
test.describe.configure( { mode: 'serial' } );

test( 'an unsigned LogoutRequest is refused and ends nothing', async ( { page } ) => {
	await loginViaKeycloak( page, A, 'editor-user' );

	const xml = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_forged1" Version="2.0" IssueInstant="${ new Date().toISOString() }" Destination="${ A }/sso/sls"><saml:Issuer>http://localhost:8091/realms/vip-e2e</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">editor-user@example.test</saml:NameID></samlp:LogoutRequest>`;
	const encoded = zlib.deflateRawSync( Buffer.from( xml ) ).toString( 'base64' );

	const res = await page.request.get( `${ A }/sso/sls?SAMLRequest=${ encodeURIComponent( encoded ) }`, { maxRedirects: 0 } );
	expect( res.status() ).toBe( 400 );
	expect( await res.text() ).toContain( 'must be signed' );

	await page.goto( `${ A }/wp-admin/` );
	await expect( page.locator( '#wpadminbar' ), 'session untouched' ).toBeVisible();
} );

test( 'a request carrying both SAMLRequest and SAMLResponse is refused and ends nothing', async ( { page } ) => {
	await loginViaKeycloak( page, A, 'editor-user' );

	const encoded = zlib.deflateRawSync( Buffer.from( '<unsigned/>' ) ).toString( 'base64' );
	const query = `SAMLRequest=${ encodeURIComponent( encoded ) }&SAMLResponse=${ encodeURIComponent( encoded ) }`;

	for ( const extra of [ '', '&SigAlg=x&Signature=x' ] ) {
		const res = await page.request.get( `${ A }/sso/sls?${ query }${ extra }`, { maxRedirects: 0 } );
		expect( res.status() ).toBe( 400 );
		expect( await res.text() ).toContain( 'Could not process the logout message.' );
	}

	await page.goto( `${ A }/wp-admin/` );
	await expect( page.locator( '#wpadminbar' ), 'session untouched' ).toBeVisible();
} );

test( 'a logout at another SP makes the IdP end the session here too', async ( { page } ) => {
	await loginViaKeycloak( page, A, 'editor-user' );
	await loginViaKeycloak( page, B, 'editor-user' ); // same Keycloak session: no credentials asked
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

	const visited = [];
	page.on( 'request', ( r ) => visited.push( r.url() ) );

	const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
	await page.goto( href );
	await expect( page ).toHaveURL( new RegExp( `^${ B }/?$` ) );

	expect( visited.some( ( u ) => u.startsWith( `${ A }/sso/sls` ) && u.includes( 'SAMLRequest=' ) ), 'IdP front-channelled a LogoutRequest to 8090' ).toBe( true );

	await page.goto( `${ A }/wp-admin/` );
	await expect( page, '8090 session ended by the IdP' ).toHaveURL( /wp-login\.php/ );
} );
