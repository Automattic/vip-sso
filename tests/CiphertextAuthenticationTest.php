<?php
/**
 * PA-vip-sso-004: decrypt only authenticated ciphertext (policy D).
 *
 * xmlseclibs 3.1 strips AES-CBC padding without checking it, and php-saml
 * decrypts before it verifies any signature, so how long a refusal of
 * altered CBC ciphertext takes could hint whether the altered plaintext was
 * well-formed XML (Jager and Somorovsky, 2011). An encrypted sign-in
 * response is now decrypted only when the IdP signature on the samlp:Response
 * root verifies and covers the ciphertext and key that will be decrypted, or
 * when every encrypted part is AES-GCM.
 *
 * The proof is structural: on every refused input, the decryption probe
 * (tests/shims/xmlseclibs-crypto-probe.php, canary in CiphertextProbeTest)
 * counts zero private-key and zero symmetric decryptions, so no plaintext
 * ever exists and no timing can depend on it. Refused inputs are genuine
 * encryptions without a covering signature (unsigned, signed over other
 * content, signed by an unknown key, the ciphertext or its key moved
 * outside what the signature covers); no test alters ciphertext bytes.
 */

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Security\ciphertext_authentication;
use function WPVIP\SSO\Security\verified_root_signature;

class CiphertextAuthenticationTest extends TestCase {

	private const NONE = [ 'openssl_private_decrypt' => 0, 'openssl_decrypt' => 0 ];

	/** @var array<string, array{0: string, 1: string}> Keypairs, generated once per run. */
	private static $keys = [];

	protected function setUp(): void {
		vip_sso_reset_crypto_calls();
	}

	// --- Fixtures ---

	/** A throwaway self-signed RSA keypair, by name, cached for the run. */
	protected static function keypair( string $name ): array {
		if ( ! isset( self::$keys[ $name ] ) ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-' . $name ], $pkey ), null, $pkey, 1 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$keys[ $name ] = [ $key, $cert ];
		}

		return self::$keys[ $name ];
	}

	protected static function assertion( string $subject = '<saml:NameID>jane@example.com</saml:NameID>' ): string {
		return '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a" Version="2.0" IssueInstant="2026-10-03T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject>' . $subject . '</saml:Subject></saml:Assertion>';
	}

	/** Genuinely encrypt an element to the SP certificate, RSA-OAEP key transport; the xenc:EncryptedData XML. */
	protected static function encrypt( string $element_xml, string $data_alg = XMLSecurityKey::AES128_CBC ): string {
		$doc = new DOMDocument();
		$doc->loadXML( $element_xml );
		$session = new XMLSecurityKey( $data_alg );
		$session->generateSessionKey();
		$transport = new XMLSecurityKey( XMLSecurityKey::RSA_OAEP_MGF1P, [ 'type' => 'public' ] );
		$transport->loadKey( self::keypair( 'sp' )[1], false, true );
		$enc = new XMLSecEnc();
		$enc->setNode( $doc->documentElement );
		$enc->type = XMLSecEnc::Element;
		$enc->encryptKey( $transport, $session );
		$node = $enc->encryptNode( $session, false );
		return $node->ownerDocument->saveXML( $node );
	}

	protected static function encrypted_assertion( string $data_alg = XMLSecurityKey::AES128_CBC, ?string $assertion = null ): string {
		return '<saml:EncryptedAssertion>' . self::encrypt( $assertion ?? self::assertion(), $data_alg ) . '</saml:EncryptedAssertion>';
	}

	/** A samlp:Response document around $inner (unsigned), as XML. */
	protected static function response( string $inner ): string {
		return '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" Destination="https://sp.example.com/sso/verify/"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>' . $inner . '</samlp:Response>';
	}

	/** Sign the Response root (enveloped, after Issuer), the way an IdP's "sign documents" does. */
	protected static function sign( string $xml, string $signer = 'idp' ): string {
		[ $key, $cert ] = self::keypair( $signer );
		return \OneLogin\Saml2\Utils::addSign( $xml, $key, $cert );
	}

	protected static function dom( string $xml ): DOMDocument {
		return \OneLogin\Saml2\Utils::loadXML( new DOMDocument(), $xml );
	}

	protected static function idp_data( array $extra = [] ): array {
		return array_merge( [ 'entityId' => 'https://idp.example.com', 'x509cert' => self::keypair( 'idp' )[1] ], $extra );
	}

	/** The root ds:Signature of a signed document. */
	protected static function root_signature( DOMDocument $dom ): DOMElement {
		foreach ( $dom->documentElement->childNodes as $child ) {
			if ( $child instanceof DOMElement && 'Signature' === $child->localName ) {
				return $child;
			}
		}
		throw new RuntimeException( 'no root signature' );
	}

	protected static function element( DOMDocument $dom, string $local_name ): DOMElement {
		return $dom->getElementsByTagNameNS( '*', $local_name )->item( 0 );
	}

	/** Gate verdict and detail for a response XML, asserting it decrypted nothing. */
	private function gate( string $xml, ?array $idp_data = null ): array {
		vip_sso_reset_crypto_calls();
		$mode = ciphertext_authentication( self::dom( $xml ), $idp_data ?? self::idp_data(), $detail );
		$this->assertSame( self::NONE, vip_sso_crypto_calls(), 'the gate itself never decrypts' );
		return [ $mode, $detail ];
	}

	// --- The gate ---

	/** @dataProvider content_algorithms */
	public function test_a_response_signed_over_its_ciphertext_is_authenticated_by_signature( string $alg ): void {
		$this->assertSame( [ 'signature', null ], $this->gate( self::sign( self::response( self::encrypted_assertion( $alg ) ) ) ) );
	}

	public function content_algorithms(): array {
		return [
			'AES-128-CBC' => [ XMLSecurityKey::AES128_CBC ],
			'AES-256-CBC' => [ XMLSecurityKey::AES256_CBC ],
			'AES-128-GCM' => [ XMLSecurityKey::AES128_GCM ],
			'AES-256-GCM' => [ XMLSecurityKey::AES256_GCM ],
		];
	}

	/** @dataProvider cbc_algorithms */
	public function test_unsigned_cbc_is_not_authenticated( string $alg ): void {
		$this->assertSame( [ null, 'no_response_signature' ], $this->gate( self::response( self::encrypted_assertion( $alg ) ) ) );
	}

	public function cbc_algorithms(): array {
		return [
			'AES-128-CBC' => [ XMLSecurityKey::AES128_CBC ],
			'AES-256-CBC' => [ XMLSecurityKey::AES256_CBC ],
		];
	}

	/** An IdP that signs only the assertion inside the ciphertext: the signature can't be checked before decrypting. */
	public function test_cbc_signed_only_inside_the_ciphertext_is_not_authenticated(): void {
		[ $key, $cert ] = self::keypair( 'idp' );
		$signed_inner   = \OneLogin\Saml2\Utils::addSign( self::assertion(), $key, $cert );
		$inner          = self::dom( $signed_inner );

		$this->assertSame( [ null, 'no_response_signature' ], $this->gate( self::response( self::encrypted_assertion( XMLSecurityKey::AES128_CBC, $inner->saveXML( $inner->documentElement ) ) ) ) );
	}

	public function test_cbc_signed_by_an_unknown_key_is_not_authenticated(): void {
		$this->assertSame( [ null, 'response_signature_invalid' ], $this->gate( self::sign( self::response( self::encrypted_assertion() ), 'stranger' ) ) );
	}

	/**
	 * The IdP's genuine signature, over a different genuine encryption: what
	 * an attacker holding a captured signed response has after swapping in
	 * ciphertext of their own. Refused as an invalid signature, so it never
	 * reaches decryption.
	 */
	public function test_cbc_under_a_signature_over_other_content_is_not_authenticated(): void {
		$signed  = self::dom( self::sign( self::response( self::encrypted_assertion() ) ) );
		$other   = self::dom( self::response( self::encrypted_assertion() ) );
		$swapped = $signed->importNode( self::element( $other, 'EncryptedAssertion' ), true );
		$old     = self::element( $signed, 'EncryptedAssertion' );
		$old->parentNode->replaceChild( $swapped, $old );

		$this->assertSame( [ null, 'response_signature_invalid' ], $this->gate( $signed->saveXML() ) );
	}

	/** @dataProvider gcm_algorithms */
	public function test_unsigned_gcm_is_authenticated_by_its_tag( string $alg ): void {
		$this->assertSame( [ 'aead', null ], $this->gate( self::response( self::encrypted_assertion( $alg ) ) ) );
	}

	public function gcm_algorithms(): array {
		return [
			'AES-128-GCM' => [ XMLSecurityKey::AES128_GCM ],
			'AES-256-GCM' => [ XMLSecurityKey::AES256_GCM ],
		];
	}

	/** One CBC part among GCM parts is enough to fail the AEAD branch. */
	public function test_gcm_alongside_cbc_is_not_authenticated(): void {
		$this->assertSame( [ null, 'no_response_signature' ], $this->gate( self::response( self::encrypted_assertion( XMLSecurityKey::AES128_GCM ) . self::encrypted_assertion( XMLSecurityKey::AES128_CBC ) ) ) );
	}

	public function test_a_signature_by_the_rotation_certificate_is_accepted(): void {
		$idp = self::idp_data( [ 'x509certMulti' => [ 'signing' => [ self::keypair( 'idp' )[1], self::keypair( 'idp-next' )[1] ] ] ] );

		$this->assertSame( [ 'signature', null ], $this->gate( self::sign( self::response( self::encrypted_assertion() ), 'idp-next' ), $idp ) );
		$this->assertSame( [ null, 'response_signature_invalid' ], $this->gate( self::sign( self::response( self::encrypted_assertion() ), 'stranger' ), $idp ) );
	}

	// --- Wrapping: valid IdP signature, ciphertext or key outside what it covers ---

	/**
	 * ds:Object is not covered by SignedInfo, so anything put in it keeps the
	 * signature valid. xmlseclibs decrypts the first xenc:EncryptedData in
	 * document order, which this puts inside the signature, ahead of the
	 * covered one.
	 */
	public function test_encrypted_data_hidden_in_the_signature_object_is_refused(): void {
		$dom    = self::dom( self::sign( self::response( self::encrypted_assertion() ) ) );
		$object = $dom->createElementNS( 'http://www.w3.org/2000/09/xmldsig#', 'ds:Object' );
		$object->appendChild( $dom->importNode( self::dom( self::encrypt( self::assertion() ) )->documentElement, true ) );
		self::root_signature( $dom )->appendChild( $object );

		$this->assertSame( [ null, 'encrypted_data_outside_signature' ], $this->gate( $dom->saveXML() ) );
	}

	public function test_a_second_encrypted_assertion_inside_the_signature_is_refused(): void {
		$dom    = self::dom( self::sign( self::response( self::encrypted_assertion() ) ) );
		$object = $dom->createElementNS( 'http://www.w3.org/2000/09/xmldsig#', 'ds:Object' );
		$object->appendChild( $dom->importNode( self::element( self::dom( self::response( self::encrypted_assertion() ) ), 'EncryptedAssertion' ), true ) );
		self::root_signature( $dom )->appendChild( $object );

		$this->assertSame( [ null, 'encrypted_data_outside_signature' ], $this->gate( $dom->saveXML() ) );
	}

	/**
	 * The covered EncryptedData names its key by RetrievalMethod, and the
	 * EncryptedKey it resolves to (xmlseclibs looks it up document-wide by
	 * Id) sits in the signature's own KeyInfo, which nothing covers.
	 */
	public function test_an_encrypted_key_reached_by_retrieval_method_inside_the_signature_is_refused(): void {
		$data = self::dom( self::encrypt( self::assertion() ) );
		$key  = self::element( $data, 'EncryptedKey' );
		$key->setAttribute( 'Id', 'k1' );
		$key_info = $key->parentNode;
		$key_info->removeChild( $key );
		$retrieval = $data->createElementNS( 'http://www.w3.org/2000/09/xmldsig#', 'dsig:RetrievalMethod' );
		$retrieval->setAttribute( 'URI', '#k1' );
		$retrieval->setAttribute( 'Type', 'http://www.w3.org/2001/04/xmlenc#EncryptedKey' );
		$key_info->appendChild( $retrieval );

		$dom = self::dom( self::sign( self::response( '<saml:EncryptedAssertion>' . $data->saveXML( $data->documentElement ) . '</saml:EncryptedAssertion>' ) ) );
		self::element( $dom, 'Signature' )->getElementsByTagNameNS( 'http://www.w3.org/2000/09/xmldsig#', 'KeyInfo' )->item( 0 )->appendChild( $dom->importNode( $key, true ) );

		$this->assertSame( [ null, 'encrypted_data_outside_signature' ], $this->gate( $dom->saveXML() ) );
	}

	/** The located EncryptedData must be the root EncryptedAssertion's, even when covered. */
	public function test_encrypted_data_outside_the_root_encrypted_assertion_is_refused(): void {
		$xml = self::sign( self::response( '<samlp:Extensions>' . self::encrypt( self::assertion() ) . '</samlp:Extensions>' ) );

		$this->assertSame( [ null, 'encrypted_data_outside_signature' ], $this->gate( $xml ) );
	}

	/** @dataProvider not_root_bound */
	public function test_signatures_not_bound_to_the_root_are_refused( string $shape, string $detail ): void {
		$dom       = self::dom( self::sign( self::response( self::encrypted_assertion() ) ) );
		$signature = self::root_signature( $dom );

		switch ( $shape ) {
			case 'reference to another element':
				$signature->getElementsByTagNameNS( 'http://www.w3.org/2000/09/xmldsig#', 'Reference' )->item( 0 )->setAttribute( 'URI', '#_a' );
				break;
			case 'duplicate root ID':
				$extensions = $dom->createElementNS( 'urn:oasis:names:tc:SAML:2.0:protocol', 'samlp:Extensions' );
				$extensions->appendChild( $dom->createElementNS( 'urn:evil', 'x:Twin' ) )->setAttribute( 'ID', $dom->documentElement->getAttribute( 'ID' ) ); // addSign() gives the root a fresh ID
				$dom->documentElement->insertBefore( $extensions, self::element( $dom, 'Status' ) );
				break;
			case 'signature not a direct child of the root':
				self::element( $dom, 'Status' )->appendChild( $signature );
				break;
			case 'two root signatures':
				$dom->documentElement->insertBefore( $signature->cloneNode( true ), $signature );
				break;
			case 'two references':
				$reference = $signature->getElementsByTagNameNS( 'http://www.w3.org/2000/09/xmldsig#', 'Reference' )->item( 0 );
				$reference->parentNode->appendChild( $reference->cloneNode( true ) );
				break;
			case 'unsafe transform':
				$signature->getElementsByTagNameNS( 'http://www.w3.org/2000/09/xmldsig#', 'Transform' )->item( 1 )->setAttribute( 'Algorithm', 'http://www.w3.org/TR/1999/REC-xpath-19991116' );
				break;
		}

		$this->assertSame( [ null, $detail ], $this->gate( $dom->saveXML() ), $shape );
	}

	public function not_root_bound(): array {
		return [
			'reference to another element'             => [ 'reference to another element', 'signature_not_root_bound' ],
			'duplicate root ID'                         => [ 'duplicate root ID', 'signature_not_root_bound' ],
			'signature not a direct child of the root'  => [ 'signature not a direct child of the root', 'no_response_signature' ],
			'two root signatures'                       => [ 'two root signatures', 'signature_not_root_bound' ],
			'two references'                            => [ 'two references', 'signature_not_root_bound' ],
			'unsafe transform'                          => [ 'unsafe transform', 'signature_not_root_bound' ],
		];
	}

	// --- verified_root_signature(): the REV-3 precondition, now in the helper ---

	/**
	 * validateSign() applies the Reference transforms before it checks the
	 * signature. The helper used to assume its caller had refused unsafe
	 * ones; it now refuses them itself, before any signature work.
	 */
	public function test_the_root_signature_helper_refuses_unsafe_transforms_itself(): void {
		$dom = self::dom( self::sign( self::response( '' ) ) );
		$this->assertNotNull( verified_root_signature( $dom, '/samlp:Response/ds:Signature', self::idp_data(), $failure ), 'control: a clean signature verifies' );
		$this->assertNull( $failure );

		self::root_signature( $dom )->getElementsByTagNameNS( 'http://www.w3.org/2000/09/xmldsig#', 'Transform' )->item( 1 )->setAttribute( 'Algorithm', 'http://www.w3.org/2002/06/xmldsig-filter2' );

		$this->assertNull( verified_root_signature( $dom, '/samlp:Response/ds:Signature', self::idp_data(), $failure ) );
		$this->assertSame( 'unsafe_transform', $failure );
	}
}
