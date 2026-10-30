// @ts-check
// An IdP descriptor built from state-file values, so a per-site instance can be
// given its IdP as pasted metadata (option sso_idp_metadata) without any
// request to Okta.
const esc = ( s ) => String( s ).replace( /&/g, '&amp;' ).replace( /</g, '&lt;' ).replace( />/g, '&gt;' ).replace( /"/g, '&quot;' );

/**
 * @param {{ issuer: string, ssoUrl: string, ssoUrlRedirect?: string, sloUrl?: string, certs: string[] }} idp
 */
function buildIdpMetadata( idp ) {
	const redirect = idp.ssoUrlRedirect || idp.ssoUrl;
	const keys = idp.certs.map( ( cert ) => `<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>${ esc( cert ) }</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` ).join( '' );
	const slo = idp.sloUrl ? `<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${ esc( idp.sloUrl ) }"/>` : '';
	return [
		'<?xml version="1.0" encoding="UTF-8"?>',
		`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${ esc( idp.issuer ) }">`,
		'<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">',
		keys,
		'<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>',
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${ esc( redirect ) }"/>`,
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${ esc( idp.ssoUrl ) }"/>`,
		slo,
		'</md:IDPSSODescriptor>',
		'</md:EntityDescriptor>',
	].join( '' );
}

module.exports = { buildIdpMetadata };
