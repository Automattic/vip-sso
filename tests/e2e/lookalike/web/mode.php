<?php
/**
 * Look-alike IdP: switch what one IdP does on the next sign-in (PA-vip-sso-186).
 *
 *   POST /lookalike/mode.php?idp=adfs   body {"set":{"sign":"both"}}   merge into the mode
 *   POST /lookalike/mode.php?idp=adfs   body {"reset":true}            back to the vendor's defaults
 *   GET  /lookalike/mode.php?idp=adfs                                  the current mode
 *
 * Keys and values are a closed list (LOOKALIKE_MODE_KEYS); anything else is a 400.
 * Test fixture only: answers 404 unless the container was started with VIP_SSO_E2E=1.
 */
if ( '1' !== getenv( 'VIP_SSO_E2E' ) ) {
	http_response_code( 404 );
	exit;
}

require_once '/var/lookalike/lib/lookalike.php';

header( 'Content-Type: application/json' );

$idp = (string) ( $_GET['idp'] ?? '' );
if ( ! isset( LOOKALIKE_SPS[ $idp ] ) ) {
	http_response_code( 400 );
	echo lookalike_json( array( 'error' => 'unknown idp' ) );
	exit;
}

/** json_encode without WordPress. */
function lookalike_json( $value ) {
	return json_encode( $value );
}

$file = '/var/lookalike/modes/' . $idp . '.json';

if ( 'POST' === $_SERVER['REQUEST_METHOD'] ) {
	$body = json_decode( (string) file_get_contents( 'php://input' ), true );
	if ( ! is_array( $body ) ) {
		http_response_code( 400 );
		echo lookalike_json( array( 'error' => 'body must be JSON' ) );
		exit;
	}

	if ( ! empty( $body['reset'] ) ) {
		if ( is_file( $file ) ) {
			unlink( $file );
		}
	} else {
		$mode = lookalike_mode( $idp );
		foreach ( (array) ( $body['set'] ?? array() ) as $key => $value ) {
			if ( ! isset( LOOKALIKE_MODE_KEYS[ $key ] ) || ! in_array( $value, LOOKALIKE_MODE_KEYS[ $key ], true ) ) {
				http_response_code( 400 );
				echo lookalike_json( array( 'error' => 'not a mode: ' . (string) $key ) );
				exit;
			}
			$mode[ $key ] = $value;
		}
		file_put_contents( $file, lookalike_json( $mode ), LOCK_EX );
	}
}

echo lookalike_json( lookalike_mode( $idp ) + array( '_idp' => $idp ) );
