<?php
/**
 * Look-alike IdP: single logout messages the vendor's IdP sends (PA-vip-sso-186),
 * hand-built because SimpleSAMLphp cannot be told to send them wrong in the exact
 * ways Entra and AD FS do. Test fixture only: 404 unless VIP_SSO_E2E=1.
 *
 * Every message is a genuine, correctly signed HTTP-Redirect message from the
 * look-alike IdP's own key. What differs from a plain one is only what the vendor
 * differs in: the issuer string, a missing Destination, lowercase percent-encoding.
 */
if ( '1' !== getenv( 'VIP_SSO_E2E' ) ) {
	http_response_code( 404 );
	exit;
}

require_once '/var/lookalike/lib/lookalike.php';

const LOOKALIKE_SIG_ALG = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

/**
 * The SLS URL of a known test relying party, from the Issuer of its LogoutRequest.
 * Never taken from the request's own Destination: an unknown issuer is a 400, so the
 * script cannot be used to bounce a browser anywhere.
 *
 * @param string $issuer The relying party's entity ID.
 * @param string $idp    IdP short name; the issuer must be that IdP's own instance.
 * @return string
 */
function lookalike_sls_for( $issuer, $idp ) {
	$base = 'http://localhost:' . ( LOOKALIKE_SPS[ $idp ] ?? 0 ) . '/';
	if ( $issuer !== $base ) {
		http_response_code( 400 );
		echo 'unknown relying party';
		exit;
	}

	return $base . 'sso/sls';
}

/**
 * Inflate a Redirect-binding message the way a receiver does.
 *
 * @param string $encoded The raw SAMLRequest query value, already URL-decoded by PHP.
 * @return DOMDocument
 */
function lookalike_parse_message( $encoded ) {
	$xml = gzinflate( (string) base64_decode( $encoded, true ) );
	$dom = new DOMDocument();
	if ( false === $xml || ! $dom->loadXML( $xml, LIBXML_NONET ) ) {
		http_response_code( 400 );
		echo 'unreadable message';
		exit;
	}

	return $dom;
}

/** XML text and attribute escaping. */
function lookalike_x( $value ) {
	return htmlspecialchars( (string) $value, ENT_XML1 | ENT_QUOTES, 'UTF-8' );
}

/**
 * Build the query string of a Redirect-binding message.
 *
 * @param string      $param     SAMLRequest or SAMLResponse.
 * @param string      $xml       The message.
 * @param string|null $relay     RelayState to echo.
 * @param string|null $key_file  Signing key, or null for an unsigned message.
 * @param bool        $lowercase Percent-encode with lowercase hex, as AD FS does; the
 *                               signature is computed over that exact string.
 * @return string
 */
function lookalike_redirect_query( $param, $xml, $relay, $key_file, $lowercase ) {
	$enc = static function ( $value ) use ( $lowercase ) {
		$out = rawurlencode( $value );

		return $lowercase ? preg_replace_callback( '/%[0-9A-F]{2}/', static fn( $m ) => strtolower( $m[0] ), $out ) : $out;
	};

	$query = $param . '=' . $enc( base64_encode( gzdeflate( $xml ) ) );
	if ( null !== $relay && '' !== $relay ) {
		$query .= '&RelayState=' . $enc( $relay );
	}

	if ( null === $key_file ) {
		return $query;
	}

	$query .= '&SigAlg=' . $enc( LOOKALIKE_SIG_ALG );
	$key    = openssl_pkey_get_private( (string) file_get_contents( $key_file ) );
	openssl_sign( $query, $signature, $key, OPENSSL_ALGO_SHA256 );

	return $query . '&Signature=' . $enc( base64_encode( $signature ) );
}

/**
 * A LogoutResponse.
 *
 * @param string      $issuer         Issuer element.
 * @param string      $in_response_to The request's ID.
 * @param string|null $destination    Destination attribute, or null to leave it out (Entra).
 * @return string
 */
function lookalike_logout_response( $issuer, $in_response_to, $destination ) {
	return '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
		. ' ID="_' . bin2hex( random_bytes( 16 ) ) . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"'
		. ( null === $destination ? '' : ' Destination="' . lookalike_x( $destination ) . '"' )
		. ' InResponseTo="' . lookalike_x( $in_response_to ) . '">'
		. '<saml:Issuer>' . lookalike_x( $issuer ) . '</saml:Issuer>'
		. '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
		. '</samlp:LogoutResponse>';
}

/**
 * Redirect the browser and stop.
 *
 * @param string $url Location.
 */
function lookalike_go( $url ) {
	header( 'Location: ' . $url, true, 302 );
	exit;
}
