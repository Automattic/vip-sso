<?php
/**
 * The AD FS-like single logout endpoint (PA-vip-sso-186). AD FS percent-encodes
 * HTTP-Redirect messages with lowercase hex (%2f, not %2F) and signs that exact
 * string; a receiver that re-encodes before verifying rejects every message. Three uses:
 *
 *   ?SAMLRequest=...   an SP-initiated logout: answer with a signed LogoutResponse,
 *                      Issuer = the IdP entity ID, Destination = the SP's SLS URL,
 *                      lowercase hex.
 *   ?initiate=1&nameid=<value>&format=<NameID format>&sessionindex=<id>
 *                      an IdP-initiated logout: send the AD FS-like test relying party a
 *                      signed LogoutRequest for that NameID, lowercase hex. The format is
 *                      one of the three the look-alike can send (default emailAddress).
 *   ?SAMLResponse=...  the SP's answer to the request above: acknowledge it.
 *
 * Test fixture only: 404 unless VIP_SSO_E2E=1.
 */
if ( '1' !== getenv( 'VIP_SSO_E2E' ) ) {
	http_response_code( 404 );
	exit;
}

require_once __DIR__ . '/slo-lib.php';

$key    = '/var/simplesaml/cert/adfs.key';
$entity = LOOKALIKE_IDPS['adfs']['entity_id'];
$sp     = 'http://localhost:' . LOOKALIKE_SPS['adfs'] . '/';

if ( isset( $_GET['SAMLRequest'] ) ) {
	$request = lookalike_parse_message( (string) $_GET['SAMLRequest'] )->documentElement;
	$issuer  = (string) $request->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:assertion', 'Issuer' )->item( 0 )?->textContent;
	$sls     = lookalike_sls_for( $issuer, 'adfs' );
	$xml     = lookalike_logout_response( $entity, $request->getAttribute( 'ID' ), $sls );

	lookalike_go( $sls . '?' . lookalike_redirect_query( 'SAMLResponse', $xml, $_GET['RelayState'] ?? null, $key, true ) );
}

if ( isset( $_GET['initiate'] ) ) {
	$sls     = $sp . 'sso/sls';
	$formats = array( LOOKALIKE_EMAIL, LOOKALIKE_UNSPEC, LOOKALIKE_TRANS );
	$format  = in_array( $_GET['format'] ?? '', $formats, true ) ? $_GET['format'] : LOOKALIKE_EMAIL;
	$xml = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
		. ' ID="_' . bin2hex( random_bytes( 16 ) ) . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"'
		. ' NotOnOrAfter="' . gmdate( 'Y-m-d\TH:i:s\Z', time() + 300 ) . '" Destination="' . lookalike_x( $sls ) . '">'
		. '<saml:Issuer>' . lookalike_x( $entity ) . '</saml:Issuer>'
		. '<saml:NameID Format="' . lookalike_x( $format ) . '">' . lookalike_x( $_GET['nameid'] ?? '' ) . '</saml:NameID>'
		. '<samlp:SessionIndex>' . lookalike_x( $_GET['sessionindex'] ?? '' ) . '</samlp:SessionIndex>'
		. '</samlp:LogoutRequest>';

	lookalike_go( $sls . '?' . lookalike_redirect_query( 'SAMLRequest', $xml, null, $key, true ) );
}

if ( isset( $_GET['SAMLResponse'] ) ) {
	header( 'Content-Type: text/plain' );
	echo 'LogoutResponse received';
	exit;
}

http_response_code( 400 );
echo 'nothing to do';
