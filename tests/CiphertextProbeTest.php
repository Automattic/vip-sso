<?php
/**
 * The decryption counter behind PA-vip-sso-004's structural proof
 * (tests/shims/xmlseclibs-crypto-probe.php) must actually see decryptions.
 *
 * CiphertextAuthenticationTest asserts zero decryptions on every refused
 * sign-in. A zero only means something if the counter would have counted:
 * these tests fail if xmlseclibs ever qualifies its OpenSSL calls
 * (`\openssl_decrypt`), which would blind the probe, or if a different copy
 * of xmlseclibs (upstream's bundled one) is the one that loads.
 */

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class CiphertextProbeTest extends TestCase {

	/**
	 * Canary: one real encrypt and decrypt round trip through xmlseclibs,
	 * the same calls php-saml's Response constructor makes, is counted.
	 *
	 * @dataProvider content_algorithms
	 */
	public function test_the_probe_counts_a_real_decryption( string $algorithm ): void {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'probe' ], $pkey ), null, $pkey, 1 );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );

		$doc = new DOMDocument();
		$doc->loadXML( '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_p"><saml:Issuer>probe</saml:Issuer></saml:Assertion>' );

		$session = new XMLSecurityKey( $algorithm );
		$session->generateSessionKey();
		$transport = new XMLSecurityKey( XMLSecurityKey::RSA_OAEP_MGF1P, [ 'type' => 'public' ] );
		$transport->loadKey( $cert, false, true );
		$enc = new XMLSecEnc();
		$enc->setNode( $doc->documentElement );
		$enc->type = XMLSecEnc::Element;
		$enc->encryptKey( $transport, $session );
		$data = $enc->encryptNode( $session, false );

		vip_sso_reset_crypto_calls();
		$this->assertSame( [ 'openssl_private_decrypt' => 0, 'openssl_decrypt' => 0 ], vip_sso_crypto_calls() );

		$dec      = new XMLSecEnc();
		$located  = $dec->locateEncryptedData( $data->ownerDocument );
		$dec->setNode( $located );
		$dec->type = $located->getAttribute( 'Type' );
		$sym      = $dec->locateKey();
		$info     = $dec->locateKeyInfo( $sym );
		$info->loadKey( $key, false, false );
		$sym->loadKey( $info->encryptedCtx->decryptKey( $info ) );
		$plain = $dec->decryptNode( $sym, false );

		$this->assertStringContainsString( '<saml:Issuer>probe</saml:Issuer>', $plain, 'the round trip worked' );
		$this->assertSame( [ 'openssl_private_decrypt' => 1, 'openssl_decrypt' => 1 ], vip_sso_crypto_calls(), 'key transport and content decryption were both counted' );
	}

	public function content_algorithms(): array {
		return [
			'AES-128-CBC' => [ XMLSecurityKey::AES128_CBC ],
			'AES-256-CBC' => [ XMLSecurityKey::AES256_CBC ],
			'AES-256-GCM' => [ XMLSecurityKey::AES256_GCM ],
		];
	}

	/**
	 * The probe only sees the root vendor/ copy of xmlseclibs. Upstream
	 * wp-simple-saml bundles an older one; if that copy ever loaded first,
	 * the counter would go blind.
	 */
	public function test_xmlseclibs_loads_from_the_root_vendor_directory(): void {
		$root = realpath( dirname( __DIR__ ) . '/vendor/robrichards/xmlseclibs/src' );

		foreach ( [ XMLSecEnc::class, XMLSecurityKey::class ] as $class ) {
			$this->assertSame( $root, dirname( ( new ReflectionClass( $class ) )->getFileName() ), $class );
		}
	}

	public function test_the_probe_is_not_shipped(): void {
		$this->assertStringContainsString( '/tests/shims/', str_replace( '\\', '/', ( new ReflectionFunction( 'RobRichards\\XMLSecLibs\\openssl_decrypt' ) )->getFileName() ) );
		$this->assertFileDoesNotExist( dirname( __DIR__ ) . '/src/xmlseclibs-crypto-probe.php' );
	}
}
