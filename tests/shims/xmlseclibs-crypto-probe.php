<?php
/**
 * Test-only probe that counts every decryption xmlseclibs performs.
 *
 * xmlseclibs calls openssl_private_decrypt() (XMLSecurityKey::decryptPrivate(),
 * the key transport) and openssl_decrypt() (XMLSecurityKey::decryptSymmetric(),
 * the content) unqualified from inside namespace RobRichards\XMLSecLibs, so
 * PHP looks for a function of that name in the namespace before falling back
 * to the global one. Defining them here, before the first call, puts a
 * counter in front of every decryption: XMLSecEnc::decryptNode(),
 * XMLSecEnc::decryptKey(), php-saml's Utils::decryptElement() and
 * Response::decryptAssertion(), and the sign-in screen's own decrypt all end
 * at one of these two calls. Each one counts, then delegates to the real
 * OpenSSL function with the same arguments, so behavior is unchanged.
 *
 * Loaded from tests/bootstrap.php only; never shipped. If a future
 * xmlseclibs qualifies the calls (\openssl_decrypt), the probe goes blind:
 * CiphertextProbeTest's canary fails loudly in that case.
 *
 * Read and reset with vip_sso_crypto_calls() / vip_sso_reset_crypto_calls().
 */

namespace RobRichards\XMLSecLibs {

	if ( ! function_exists( __NAMESPACE__ . '\\openssl_private_decrypt' ) ) {
		function openssl_private_decrypt( $data, &$decrypted_data, $private_key, $padding = OPENSSL_PKCS1_PADDING ) {
			$GLOBALS['__xmlseclibs_crypto_calls']['openssl_private_decrypt'] = ( $GLOBALS['__xmlseclibs_crypto_calls']['openssl_private_decrypt'] ?? 0 ) + 1;
			return \openssl_private_decrypt( $data, $decrypted_data, $private_key, $padding );
		}
	}

	if ( ! function_exists( __NAMESPACE__ . '\\openssl_decrypt' ) ) {
		function openssl_decrypt( $data, $cipher_algo, $passphrase, $options = 0, $iv = '', $tag = null, $aad = '' ) {
			$GLOBALS['__xmlseclibs_crypto_calls']['openssl_decrypt'] = ( $GLOBALS['__xmlseclibs_crypto_calls']['openssl_decrypt'] ?? 0 ) + 1;
			return \openssl_decrypt( $data, $cipher_algo, $passphrase, $options, $iv, $tag, $aad );
		}
	}
}

/*
 * The managed SP key module (src/sp-key.php) is counted too, under the same
 * key: through 0.15.0 b9d0b57 its live_pem() tried RSA-OAEP on the posted
 * EncryptedKey before the screen (verify 0.15.0 r1 F-03). A private-key
 * operation it ever makes again shows up in the same count.
 */
namespace WPVIP\SSO\SpKey {

	if ( ! function_exists( __NAMESPACE__ . '\\openssl_private_decrypt' ) ) {
		function openssl_private_decrypt( $data, &$decrypted_data, $private_key, $padding = OPENSSL_PKCS1_PADDING ) {
			$GLOBALS['__xmlseclibs_crypto_calls']['openssl_private_decrypt'] = ( $GLOBALS['__xmlseclibs_crypto_calls']['openssl_private_decrypt'] ?? 0 ) + 1;
			return \openssl_private_decrypt( $data, $decrypted_data, $private_key, $padding );
		}
	}
}

namespace {
	/**
	 * Decryption calls xmlseclibs has made since the last reset.
	 *
	 * @return array{openssl_private_decrypt: int, openssl_decrypt: int}
	 */
	function vip_sso_crypto_calls() {
		return [
			'openssl_private_decrypt' => (int) ( $GLOBALS['__xmlseclibs_crypto_calls']['openssl_private_decrypt'] ?? 0 ),
			'openssl_decrypt'         => (int) ( $GLOBALS['__xmlseclibs_crypto_calls']['openssl_decrypt'] ?? 0 ),
		];
	}

	function vip_sso_reset_crypto_calls() {
		$GLOBALS['__xmlseclibs_crypto_calls'] = [];
	}
}
