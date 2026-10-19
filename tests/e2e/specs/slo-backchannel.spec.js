// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, kcAdminToken, loginViaKeycloak, setUserGroups, setClientAttributes, wp, auditEvents } = require( './helpers' );

const BASE = 'http://localhost:8096';
const SERVICE = 'wordpress-signed'; // the web container behind 8096 (audit lines)
const CLI = 'cli-signed'; // its WP-CLI sidecar
const CLIENT_ID = `${ BASE }/`;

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

/**
 * PA-vip-sso-059: the SHA-1 floor on the SOAP back channel (PA-vip-sso-037),
 * against Keycloak's real SOAP client. Keycloak signs the LogoutRequest it
 * POSTs with the client's `saml.signature.algorithm`, so switching the 8096
 * client to RSA_SHA1 makes the IdP itself send an RSA-SHA1 signed request
 * (and a SHA-1 digest). The call is made by Keycloak, not by the spec, so the
 * HTTP 400 and SOAP fault Keycloak receives are not visible here; the proof
 * is the `slo_request_rejected` audit line (reason `weak_algorithm`) and a
 * WordPress session that survives. The escape hatch is switched on with the
 * env-override fixture (option `e2e_env_overrides`, applied with putenv()
 * before the plugin loads): the X-E2E-Dashboard-Env header cannot be used,
 * because Keycloak sends no such header. The client attribute and the option
 * are restored in `finally`, so a failure cannot leave later specs facing a
 * SHA-1 IdP or a standing escape hatch.
 */
async function endSessionAtIdp( request, username ) {
	const { id, token } = await keycloakUserId( request, username );
	const res = await request.post( `${ KC }/admin/realms/vip-e2e/users/${ id }/logout`, {
		headers: { Authorization: `Bearer ${ token }` },
	} );
	expect( res.ok(), 'Keycloak accepted the admin logout' ).toBe( true );
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
}

test( 'an RSA-SHA1 signed SOAP logout request from the IdP is refused and ends nothing', async ( { page, request } ) => {
	// Sign in first, with the client on its normal algorithm: the sign-in
	// response is itself refused when signed with SHA-1 (weak_algorithm).
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
	await page.context().clearCookies();
	await loginViaKeycloak( page, BASE, 'editor-user' );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

	const previous = await setClientAttributes( request, CLIENT_ID, { 'saml.signature.algorithm': 'RSA_SHA1' } );

	try {
		const before = auditEvents( SERVICE ).length;
		await endSessionAtIdp( request, 'editor-user' );

		const lines = auditEvents( SERVICE ).slice( before );
		expect(
			lines.filter( ( e ) => e.event === 'slo_request_rejected' ),
			'refused as a weak algorithm, with fixed fields only'
		).toEqual( [ expect.objectContaining( { event: 'slo_request_rejected', reason: 'weak_algorithm', detail: 'signature_method', algorithm: 'rsa_sha1', binding: 'soap' } ) ] );
		expect( lines.some( ( e ) => e.event === 'slo_request_warning' ), 'no allowed-weak warning with the hatch off' ).toBe( false );

		// The refusal ended nothing: the WordPress session is still live.
		await page.goto( `${ BASE }/wp-admin/` );
		await expect( page.locator( '#wpadminbar' ), 'session untouched by the refused request' ).toBeVisible();
	} finally {
		await setClientAttributes( request, CLIENT_ID, { 'saml.signature.algorithm': previous[ 'saml.signature.algorithm' ] || 'RSA_SHA256' } );
	}
} );

test( 'with VIP_SAML_ALLOW_SHA1 on, the same RSA-SHA1 signed SOAP logout request is accepted and audited', async ( { page, request } ) => {
	const previous = await setClientAttributes( request, CLIENT_ID, { 'saml.signature.algorithm': 'RSA_SHA1' } );

	try {
		wp( CLI, `option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_ALLOW_SHA1: 'true' } ) }' --format=json` );

		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
		await page.context().clearCookies();
		await loginViaKeycloak( page, BASE, 'editor-user' );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

		const before = auditEvents( SERVICE ).length;
		await endSessionAtIdp( request, 'editor-user' );

		const lines = auditEvents( SERVICE ).slice( before );
		expect(
			lines.filter( ( e ) => e.event === 'slo_request_warning' ),
			'audited on use'
		).toEqual( [ expect.objectContaining( { event: 'slo_request_warning', reason: 'weak_algorithm_allowed', detail: 'signature_method', algorithm: 'rsa_sha1', binding: 'soap' } ) ] );
		expect( lines.some( ( e ) => e.event === 'slo_request_rejected' ), 'not refused' ).toBe( false );

		await page.goto( `${ BASE }/wp-admin/` );
		await expect( page, 'session ended via the accepted SHA-1 SOAP request' ).toHaveURL( /wp-login\.php/ );
	} finally {
		try { wp( CLI, 'option delete e2e_env_overrides' ); } catch ( e ) { /* already absent */ }
		await setClientAttributes( request, CLIENT_ID, { 'saml.signature.algorithm': previous[ 'saml.signature.algorithm' ] || 'RSA_SHA256' } );
	}
} );
