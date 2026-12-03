<?php
/**
 * The Entra-like single logout endpoint (PA-vip-sso-186; shape for PA-vip-sso-187).
 *
 * The SP's LogoutRequest arrives over HTTP-Redirect; the answer is a LogoutResponse
 * over HTTP-Redirect whose Issuer is https://login.microsoftonline.com/<tenant>/ (not
 * the sign-in issuer https://sts.windows.net/<tenant>/) and which has no Destination.
 * That is the shape the Entra plan records from Microsoft's SAML protocol page
 * ("Single sign-out", sample response) and flags as unverified against a live tenant.
 * The mode switch `slo` makes the answer signed (default) or unsigned, because whether
 * Entra signs it is the open question (Entra plan, D4).
 *
 * Test fixture only: 404 unless VIP_SSO_E2E=1.
 */
if ( '1' !== getenv( 'VIP_SSO_E2E' ) ) {
	http_response_code( 404 );
	exit;
}

require_once __DIR__ . '/slo-lib.php';

if ( ! isset( $_GET['SAMLRequest'] ) ) {
	http_response_code( 400 );
	echo 'a LogoutRequest is expected';
	exit;
}

$request = lookalike_parse_message( (string) $_GET['SAMLRequest'] )->documentElement;
$issuer  = (string) $request->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:assertion', 'Issuer' )->item( 0 )?->textContent;
$sls     = lookalike_sls_for( $issuer, 'entra' );
$signed  = 'unsigned' !== ( lookalike_mode( 'entra' )['slo'] ?? 'signed' );

$xml = lookalike_logout_response(
	'https://login.microsoftonline.com/' . LOOKALIKE_ENTRA_TENANT . '/',
	$request->getAttribute( 'ID' ),
	null
);

lookalike_go( $sls . '?' . lookalike_redirect_query( 'SAMLResponse', $xml, $_GET['RelayState'] ?? null, $signed ? '/var/simplesaml/cert/entra.key' : null, false ) );
