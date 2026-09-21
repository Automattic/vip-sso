// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak } = require( './helpers' );

const BASE = 'http://localhost:8096';

/**
 * R1 (test plan): the SOAP SLS endpoint (Security\action_sls_soap) parses
 * unauthenticated request bodies before validating any signature. The
 * deterministic proof that entities are no longer substituted lives in the
 * unit test (tests/XxeSoapTest.php), because the SLS HTTP response is a
 * constant signature-rejection whether or not entities expanded - a blind
 * sink. What a live spec CAN prove is resilience: a hostile envelope is
 * refused cleanly and quickly, the endpoint does not hang or 5xx, and an
 * unrelated session is untouched. This is the regression guard that a future
 * reintroduction of LIBXML_NOENT (or a new unbounded parse) would trip.
 *
 * Runs against the 8096 signed instance because that is where the SOAP
 * back-channel client is wired up (see slo-backchannel.spec.js).
 */

/** A billion-laughs style body: nested internal entities referenced in NameID. */
function entityBombEnvelope() {
	return `<?xml version="1.0"?>
<!DOCTYPE soap:Envelope [
  <!ENTITY a "AAAAAAAAAA">
  <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
  <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
  <!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">
]>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_bomb" Version="2.0" IssueInstant="${ new Date().toISOString() }"><saml:Issuer>http://localhost:8091/realms/vip-e2e</saml:Issuer><saml:NameID>&d;</saml:NameID></samlp:LogoutRequest></soap:Body></soap:Envelope>`;
}

/** A file:// external-entity body aimed at a path that exists in the container. */
function fileEntityEnvelope() {
	return `<?xml version="1.0"?>
<!DOCTYPE soap:Envelope [ <!ENTITY xxe SYSTEM "file:///etc/hostname"> ]>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_xxe" Version="2.0" IssueInstant="${ new Date().toISOString() }"><saml:Issuer>http://localhost:8091/realms/vip-e2e</saml:Issuer><saml:NameID>&xxe;</saml:NameID></samlp:LogoutRequest></soap:Body></soap:Envelope>`;
}

test.describe( 'SOAP SLS rejects hostile XML without expanding entities', () => {
	test( 'an entity-bomb logout envelope is refused quickly, not hung', async ( { request } ) => {
		const started = Date.now();
		const res = await request.post( `${ BASE }/sso/sls`, {
			headers: { 'Content-Type': 'text/xml' },
			data: entityBombEnvelope(),
			timeout: 10000,
		} );
		const elapsed = Date.now() - started;

		// Refused at the signature stage (the parse succeeded without blowing
		// up), returned as a SOAP fault - never a 5xx and never a hang.
		expect( res.status(), 'clean client-side rejection, no server error' ).toBe( 400 );
		expect( await res.text() ).toContain( 'soap:Fault' );
		expect( elapsed, 'no unbounded entity expansion (would blow past this)' ).toBeLessThan( 5000 );
	} );

	test( 'a file:// external-entity logout envelope leaks no file content and is refused', async ( { request } ) => {
		const res = await request.post( `${ BASE }/sso/sls`, {
			headers: { 'Content-Type': 'text/xml' },
			data: fileEntityEnvelope(),
			timeout: 10000,
		} );

		expect( res.status() ).toBe( 400 );
		const body = await res.text();
		expect( body ).toContain( 'soap:Fault' );
		// The fault must not carry resolved file contents. /etc/hostname in
		// these images is the container id (12 hex chars); assert the fault is
		// the signature rejection, not anything that echoes file bytes.
		expect( body ).toContain( 'signature' );
		expect( body ).not.toMatch( /[0-9a-f]{12}/ );
	} );

	test( 'the endpoint and an unrelated session survive the hostile requests', async ( { page, request } ) => {
		await loginViaKeycloak( page, BASE, 'editor-user' );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

		await request.post( `${ BASE }/sso/sls`, {
			headers: { 'Content-Type': 'text/xml' },
			data: entityBombEnvelope(),
			timeout: 10000,
		} );

		// The logged-in browser, unrelated to the attack traffic, is untouched.
		await page.goto( `${ BASE }/wp-admin/` );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	} );
} );
