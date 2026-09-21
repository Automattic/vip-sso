// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak } = require( './helpers' );

const BASE = 'http://localhost:8090';

/**
 * R3 hypothesis 3 (test plan): a forged LogoutResponse must not log anyone
 * out. action_sls_redirect() accepts a SAMLResponse (a logout response) and,
 * when php-saml reports the SP-initiated logout complete, tears down the
 * current browser's session. An attacker who can make a logged-in user's
 * browser hit /sso/sls?SAMLResponse=<forged> would otherwise have a
 * CSRF-style forced-logout. Strict mode + signature validation should refuse
 * a forged/unsigned response before any session is destroyed.
 *
 * This drives it through page.request so the forged request carries the same
 * authenticated cookies as the logged-in session - the only way the attack
 * would actually reach that session's teardown.
 */
test( 'a forged LogoutResponse to /sso/sls does not end the session', async ( { page } ) => {
	await loginViaKeycloak( page, BASE, 'editor-user' );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

	// A syntactically plausible but unsigned LogoutResponse, base64'd (the
	// HTTP-Redirect binding also expects deflation, which this omits - either
	// way php-saml must refuse it, not act on it).
	const xml = `<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_forged" Version="2.0" IssueInstant="${ new Date().toISOString() }" Destination="${ BASE }/sso/sls"><saml:Issuer>http://localhost:8091/realms/vip-e2e</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>`;
	const forged = Buffer.from( xml, 'utf8' ).toString( 'base64' );

	const res = await page.request.get(
		`${ BASE }/sso/sls?SAMLResponse=${ encodeURIComponent( forged ) }`,
		{ maxRedirects: 0, timeout: 10000 }
	);

	// The endpoint either refuses it (400) or, at most, treats it as a
	// completed logout and redirects home (302) - it must never render a
	// successful 200 that acted on an unsigned message. The session teardown
	// (end_sessions_named_in) only runs for a LogoutREQUEST, never a response,
	// so neither outcome ends a session; the assertion below is the proof.
	expect( res.status(), 'not silently processed as a 200 success' ).not.toBe( 200 );

	// The authoritative check: the real browser session is still alive.
	await page.goto( `${ BASE }/wp-admin/` );
	await expect(
		page.locator( '#wpadminbar' ),
		'the forged logout response did not tear down the live session'
	).toBeVisible();
} );
