// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, kcAdminToken, loginViaKeycloak, setUserGroups } = require( './helpers' );

const BASE = 'http://localhost:8096';

/**
 * SOAP back-channel logout (Security\action_sls_soap), against Keycloak's
 * real SOAP client. This is the case none of the browser-driven specs can
 * reach: no redirect, no cookies, no user agent at all - a server-to-server
 * call the IdP makes on its own, which is Keycloak's default for a SAML
 * client and how an administrator ending a session from the IdP console
 * reaches the SP. keycloak/realm-export.json configures the 8096 client
 * with frontchannelLogout off and a SOAP logout URL pointed at the
 * `wordpress-signed` container (the compose-internal hostname; Keycloak,
 * itself a container, cannot reach the host-mapped `localhost:8096`).
 */
async function keycloakUserId( request, username ) {
	const token = await kcAdminToken( request );
	const [ user ] = await ( await request.get( `${ KC }/admin/realms/vip-e2e/users?username=${ username }&exact=true`, {
		headers: { Authorization: `Bearer ${ token }` },
	} ) ).json();
	expect( user, `Keycloak user ${ username } exists` ).toBeTruthy();
	return { id: user.id, token };
}

test( 'an administrator ending the session at the IdP (no browser involved) ends it here too', async ( { page, request } ) => {
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
	await loginViaKeycloak( page, BASE, 'editor-user' );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

	const { id, token } = await keycloakUserId( request, 'editor-user' );

	// The realm admin API's own session-termination call: no cookies, no
	// redirect - exactly what an administrator clicking "Sign out" on a
	// user in the Keycloak console does, and the only way a back-channel
	// (SOAP) client ever gets notified of a logout at all.
	const res = await request.post( `${ KC }/admin/realms/vip-e2e/users/${ id }/logout`, {
		headers: { Authorization: `Bearer ${ token }` },
	} );
	expect( res.ok(), 'Keycloak accepted the admin logout' ).toBe( true );

	// The browser never did anything; reloading wp-admin is what proves the
	// WordPress session is actually gone, ended by Keycloak's own SOAP call.
	await page.goto( `${ BASE }/wp-admin/` );
	await expect( page, 'session ended via the SOAP back channel, not the browser' ).toHaveURL( /wp-login\.php/ );
} );

test( 'a forged, unsigned SOAP logout request is refused with a SOAP fault and ends nothing', async ( { page, request } ) => {
	await loginViaKeycloak( page, BASE, 'editor-user' );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

	const envelope = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_forged" Version="2.0" IssueInstant="${ new Date().toISOString() }"><saml:Issuer>http://localhost:8091/realms/vip-e2e</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">editor-user@example.test</saml:NameID></samlp:LogoutRequest></soap:Body></soap:Envelope>`;

	const res = await request.post( `${ BASE }/sso/sls`, {
		headers: { 'Content-Type': 'text/xml' },
		data: envelope,
	} );

	expect( res.status() ).toBe( 400 );
	const body = await res.text();
	expect( body ).toContain( 'soap:Fault' );
	expect( body ).toContain( 'signature' );

	// This browser's own session, unrelated to the forged request, is untouched.
	await page.goto( `${ BASE }/wp-admin/` );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
} );
