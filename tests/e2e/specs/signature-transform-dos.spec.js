// @ts-check
const { test, expect } = require( '@playwright/test' );

const BASE = 'http://localhost:8090';

/**
 * Security review 2026-09-28: xmlseclibs 3.1 applies a signature
 * Reference's transforms while checking the digest, which php-saml does
 * before verifying the signature, so on the two unauthenticated SAML
 * endpoints the transforms are attacker input. An XPath filter transform is
 * quadratic in the document size: measured before the fix, an 81 KB SOAP
 * logout cost 20 s of CPU and a 41 KB sign-in response 3.5 s, both refused
 * only afterwards. Security\has_unsafe_signature_transform() refuses them
 * up front.
 */
const XPATH = 'http://www.w3.org/TR/1999/REC-xpath-19991116';

function signature( ref ) {
	return '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>'
		+ '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
		+ '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
		+ `<ds:Reference URI="#${ ref }"><ds:Transforms>`
		+ '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
		+ `<ds:Transform Algorithm="${ XPATH }"><ds:XPath>count(//node()) &gt; 0</ds:XPath></ds:Transform>`
		+ '</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>'
		+ '</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>';
}

const filler = ( n ) => '<a/>'.repeat( n );
const now = () => new Date().toISOString().replace( /\.\d+Z$/, 'Z' );

test( 'a SOAP logout with an XPath transform is refused before it can burn CPU', async ( { request } ) => {
	const body = '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>'
		+ `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_x" Version="2.0" IssueInstant="${ now() }">`
		+ '<saml:Issuer>attacker</saml:Issuer>' + signature( '_x' )
		+ `<saml:NameID>anyone@example.com</saml:NameID><samlp:Extensions>${ filler( 20000 ) }</samlp:Extensions></samlp:LogoutRequest>`
		+ '</soap:Body></soap:Envelope>';

	const start = Date.now();
	const res = await request.post( `${ BASE }/sso/sls`, { data: body, headers: { 'Content-Type': 'text/xml' } } );

	expect( res.status() ).toBe( 400 );
	expect( await res.text() ).toContain( 'The logout request was refused. It must be a SAML LogoutRequest carrying a valid identity provider signature.' );
	expect( Date.now() - start, 'refused in well under the 20 s it cost unguarded' ).toBeLessThan( 3000 );
} );

test( 'a sign-in response with an XPath transform is refused before php-saml runs it', async ( { request } ) => {
	const xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" IssueInstant="${ now() }" Destination="${ BASE }/sso/verify">`
		+ '<saml:Issuer>attacker</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
		+ `<saml:Assertion ID="_a" Version="2.0" IssueInstant="${ now() }"><saml:Issuer>attacker</saml:Issuer>` + signature( '_a' )
		+ `<saml:Subject><saml:NameID>anyone@example.com</saml:NameID></saml:Subject><saml:AttributeStatement><saml:Attribute Name="f"><saml:AttributeValue>${ filler( 20000 ) }</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`;

	const start = Date.now();
	const res = await request.post( `${ BASE }/sso/verify`, { form: { SAMLResponse: Buffer.from( xml ).toString( 'base64' ) }, maxRedirects: 0 } );

	expect( res.status() ).toBe( 400 );
	expect( await res.text() ).toContain( 'The sign-in response could not be accepted.' );
	expect( Date.now() - start ).toBeLessThan( 3000 );
} );
