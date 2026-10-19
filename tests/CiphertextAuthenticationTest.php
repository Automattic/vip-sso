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

// Loaded here so the file runs alone (PA-vip-sso-067); the full suite has it already.
require_once dirname( __DIR__ ) . '/src/delegation.php';

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Security\allows_unauthenticated_cbc;
use function WPVIP\SSO\Security\ciphertext_authentication;
use function WPVIP\SSO\Security\refused_sign_in_message;
use function WPVIP\SSO\Security\screen_sign_in_response;
use function WPVIP\SSO\Security\verified_root_signature;

class CiphertextAuthenticationTest extends TestCase {

	private const NONE = [ 'openssl_private_decrypt' => 0, 'openssl_decrypt' => 0 ];

	/** @var array<string, array{0: string, 1: string}> Keypairs, generated once per run. */
	private static $keys = [];

	protected function setUp(): void {
		vip_sso_reset_crypto_calls();
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC' );
		putenv( 'VIP_SAML_REQUIRE_AES_GCM' );
		$GLOBALS['__vip_env']       = [];
		$GLOBALS['__saml_instance'] = false;
		unset( $GLOBALS['__wp_filters']['vip_simple_saml_config_source'] );
		unset( $GLOBALS['vip_sso_encrypted_sign_in'], $GLOBALS['vip_sso_sign_in_verify'], $GLOBALS['__saml_target_blog'], $GLOBALS['__saml_redirect_url'], $_POST['SAMLResponse'] );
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
	// --- The sign-in screen: refused before any decryption ---

	/** A sign-in instance whose settings carry the test IdP and SP keys. */
	private static function auth( array $idp_extra = [] ) {
		$settings = new \OneLogin\Saml2\Settings( [
			'strict' => false,
			'sp'     => [
				'entityId'                 => 'https://sp.example.com/',
				'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
				'x509cert'                 => self::keypair( 'sp' )[1],
				'privateKey'               => self::keypair( 'sp' )[0],
			],
			'idp'    => array_merge( [
				'entityId'            => 'https://idp.example.com',
				'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
				'x509cert'            => self::keypair( 'idp' )[1],
			], $idp_extra ),
		], false );

		return new class( $settings ) {
			public function __construct( private $settings ) {}
			public function getSettings() { return $this->settings; }
		};
	}

	/**
	 * Run the sign-in screen on a response XML.
	 *
	 * @return array{0: bool, 1: string, 2: array<int, array>, 3: array} [ refused?, message, audit events, decryptions ]
	 */
	private function screen( string $xml, array $idp_extra = [] ): array {
		$GLOBALS['__saml_instance'] = self::auth( $idp_extra );
		$_POST['SAMLResponse']      = base64_encode( $xml );
		$log                        = tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous                   = ini_set( 'error_log', $log );
		$refused                    = false;
		$message                    = '';

		vip_sso_reset_crypto_calls();

		try {
			screen_sign_in_response();
		} catch ( RuntimeException $e ) {
			$refused = 400 === $e->getCode();
			$message = $e->getMessage();
		} finally {
			ini_set( 'error_log', $previous );
			unset( $_POST['SAMLResponse'] );
		}

		$calls  = vip_sso_crypto_calls();
		$events = [];

		foreach ( file( $log ) ?: [] as $line ) {
			if ( preg_match( '/vip-sso audit (\{.*\})/', $line, $m ) ) {
				$events[] = json_decode( $m[1], true );
			}
		}
		unlink( $log );

		return [ $refused, $message, $events, $calls ];
	}

	private function assert_refused_before_decrypting( string $xml, string $detail, string $label = '' ): void {
		[ $refused, $message, $events, $calls ] = $this->screen( $xml );

		$this->assertTrue( $refused, $label );
		$this->assertSame( esc_html( refused_sign_in_message() ), $message, $label );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'unauthenticated_ciphertext', 'detail' => $detail ] ], $events, $label );
		$this->assertSame( self::NONE, $calls, $label . ': zero decryptions' );
	}

	/** A genuine encryption of raw bytes (well-formed or not) as an EncryptedData, AES-CBC, RSA-OAEP. */
	private static function encrypt_bytes( string $plaintext, string $data_alg = XMLSecurityKey::AES128_CBC ): string {
		$doc = new DOMDocument();
		$doc->loadXML( '<placeholder/>' );
		$session = new XMLSecurityKey( $data_alg );
		$session->generateSessionKey();
		$transport = new XMLSecurityKey( XMLSecurityKey::RSA_OAEP_MGF1P, [ 'type' => 'public' ] );
		$transport->loadKey( self::keypair( 'sp' )[1], false, true );
		$enc = new XMLSecEnc();
		$enc->setNode( $doc->documentElement );
		$enc->type = XMLSecEnc::Element;
		$enc->encryptKey( $transport, $session );
		$data = $enc->encryptNode( $session, false );
		// The content's CipherValue is the EncryptedData's own child, after
		// the EncryptedKey's in KeyInfo: set it to the session key's
		// encryption of $plaintext (xmlseclibs prepends the fresh IV).
		$cipher_data = $data->getElementsByTagNameNS( XMLSecEnc::XMLENCNS, 'CipherData' );
		$cipher_data->item( $cipher_data->length - 1 )->getElementsByTagNameNS( XMLSecEnc::XMLENCNS, 'CipherValue' )->item( 0 )->nodeValue = base64_encode( $session->encryptData( $plaintext ) );
		return $data->ownerDocument->saveXML( $data );
	}

	/**
	 * Class W and class M, structurally: a well-formed and a malformed
	 * plaintext, each genuinely encrypted, under the IdP's genuine signature
	 * over other content (what an attacker holding a captured signed
	 * response has after putting ciphertext of their own in it).
	 */
	private static function under_a_borrowed_signature( string $encrypted_data ): string {
		$signed = self::dom( self::sign( self::response( self::encrypted_assertion() ) ) );
		$old    = self::element( $signed, 'EncryptedAssertion' );
		$new    = $signed->createElementNS( 'urn:oasis:names:tc:SAML:2.0:assertion', 'saml:EncryptedAssertion' );
		$new->appendChild( $signed->importNode( self::dom( $encrypted_data )->documentElement, true ) );
		$old->parentNode->replaceChild( $new, $old );
		return $signed->saveXML();
	}

	public function well_formed_and_malformed(): array {
		$cases = [];
		foreach ( [ 'AES-128-CBC' => XMLSecurityKey::AES128_CBC, 'AES-256-CBC' => XMLSecurityKey::AES256_CBC ] as $name => $alg ) {
			$cases[ "W, $name" ] = [ 'W', $alg ];
			$cases[ "M, $name" ] = [ 'M', $alg ];
		}
		return $cases;
	}

	private static function class_plaintext( string $class ): string {
		return 'W' === $class ? self::assertion() : str_replace( '<saml:Subject>', '<saml:Subject><', self::assertion() );
	}

	/**
	 * The ticket's classes W and M: both refused, same 400, same message,
	 * same audit reason and detail, and nothing decrypted, so the refusal
	 * cannot take a plaintext-dependent path.
	 *
	 * @dataProvider well_formed_and_malformed
	 */
	public function test_well_formed_and_malformed_plaintexts_are_refused_identically_before_decrypting( string $class, string $alg ): void {
		$this->assert_refused_before_decrypting( self::under_a_borrowed_signature( self::encrypt_bytes( self::class_plaintext( $class ), $alg ) ), 'response_signature_invalid', "borrowed signature, $class" );
		$this->assert_refused_before_decrypting( self::response( '<saml:EncryptedAssertion>' . self::encrypt_bytes( self::class_plaintext( $class ), $alg ) . '</saml:EncryptedAssertion>' ), 'no_response_signature', "unsigned, $class" );
	}

	/**
	 * Positive control for the zero above: the same W and M inputs, with the
	 * escape hatch on, really are decrypted (the probe sees it), and really
	 * differ: M is refused as undecryptable, W passes the screen.
	 *
	 * @dataProvider well_formed_and_malformed
	 */
	public function test_positive_control_the_same_inputs_decrypt_under_the_escape_hatch( string $class, string $alg ): void {
		putenv( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC=true' );

		[ $refused, $message, $events, $calls ] = $this->screen( self::under_a_borrowed_signature( self::encrypt_bytes( self::class_plaintext( $class ), $alg ) ) );

		$this->assertSame( [ 'openssl_private_decrypt' => 1, 'openssl_decrypt' => 1 ], $calls, 'decrypted once' );
		$this->assertSame( [ 'event' => 'sign_in_response_warning', 'reason' => 'unauthenticated_ciphertext_allowed', 'detail' => 'response_signature_invalid' ], $events[0] );

		if ( 'W' === $class ) {
			$this->assertFalse( $refused, 'W decrypts to a well-formed assertion and passes the screen' );
			$this->assertCount( 1, $events );
		} else {
			$this->assertTrue( $refused );
			$this->assertSame( esc_html( refused_sign_in_message() ), $message );
			$this->assertSame( [ 'event' => 'sign_in_response_refused', 'reason' => 'decryption_failed' ], $events[1] );
		}
	}

	/** @dataProvider refused_inputs */
	public function test_unauthenticated_ciphertext_is_refused_before_any_decryption( callable $build, string $detail ): void {
		$this->assert_refused_before_decrypting( $build(), $detail );
	}

	public function refused_inputs(): array {
		return [
			'unsigned AES-128-CBC'          => [ static fn() => self::response( self::encrypted_assertion( XMLSecurityKey::AES128_CBC ) ), 'no_response_signature' ],
			'unsigned AES-256-CBC'          => [ static fn() => self::response( self::encrypted_assertion( XMLSecurityKey::AES256_CBC ) ), 'no_response_signature' ],
			'assertion-only signature'      => [
				static function () {
					[ $key, $cert ] = self::keypair( 'idp' );
					$inner          = self::dom( \OneLogin\Saml2\Utils::addSign( self::assertion(), $key, $cert ) );
					return self::response( self::encrypted_assertion( XMLSecurityKey::AES128_CBC, $inner->saveXML( $inner->documentElement ) ) );
				},
				'no_response_signature',
			],
			'signed by an unknown key'      => [ static fn() => self::sign( self::response( self::encrypted_assertion() ), 'stranger' ), 'response_signature_invalid' ],
			'signature over other content'  => [ static fn() => self::under_a_borrowed_signature( self::encrypt( self::assertion() ) ), 'response_signature_invalid' ],
			'GCM next to CBC, unsigned'     => [ static fn() => self::response( self::encrypted_assertion( XMLSecurityKey::AES128_GCM ) . self::encrypted_assertion() ), 'no_response_signature' ],
			'GCM ciphertext labeled CBC'    => [ static fn() => str_replace( XMLSecurityKey::AES256_GCM, XMLSecurityKey::AES256_CBC, self::response( self::encrypted_assertion( XMLSecurityKey::AES256_GCM ) ) ), 'no_response_signature' ],
			'EncryptedData in ds:Object'    => [
				static function () {
					$dom    = self::dom( self::sign( self::response( self::encrypted_assertion() ) ) );
					$object = $dom->createElementNS( 'http://www.w3.org/2000/09/xmldsig#', 'ds:Object' );
					$object->appendChild( $dom->importNode( self::dom( self::encrypt( self::assertion() ) )->documentElement, true ) );
					self::root_signature( $dom )->appendChild( $object );
					return $dom->saveXML();
				},
				'encrypted_data_outside_signature',
			],
			'signature moved off the root'  => [
				static function () {
					$dom = self::dom( self::sign( self::response( self::encrypted_assertion() ) ) );
					self::element( $dom, 'Status' )->appendChild( self::root_signature( $dom ) );
					return $dom->saveXML();
				},
				'no_response_signature',
			],
		];
	}

	/** Response-signed CBC and GCM: decrypted exactly once by the screen, and passed on. */
	public function test_a_response_signed_over_its_ciphertext_decrypts_once_and_passes(): void {
		foreach ( [ XMLSecurityKey::AES128_CBC, XMLSecurityKey::AES256_CBC, XMLSecurityKey::AES256_GCM ] as $alg ) {
			[ $refused, , $events, $calls ] = $this->screen( self::sign( self::response( self::encrypted_assertion( $alg ) ) ) );

			$this->assertFalse( $refused, $alg );
			$this->assertSame( [], $events, $alg );
			$this->assertSame( [ 'openssl_private_decrypt' => 1, 'openssl_decrypt' => 1 ], $calls, $alg );
		}
	}

	public function test_unsigned_gcm_decrypts_once_and_passes(): void {
		[ $refused, , $events, $calls ] = $this->screen( self::response( self::encrypted_assertion( XMLSecurityKey::AES128_GCM ) ) );

		$this->assertFalse( $refused );
		$this->assertSame( [], $events );
		$this->assertSame( [ 'openssl_private_decrypt' => 1, 'openssl_decrypt' => 1 ], $calls );
	}

	/** Under GCM alone, an EncryptedID inside must be GCM too: php-saml decrypts it next. */
	public function test_unsigned_gcm_with_a_cbc_encrypted_id_inside_is_refused(): void {
		$nameid = '<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">jane@example.com</saml:NameID>';

		[ $refused, , $events, $calls ] = $this->screen( self::response( self::encrypted_assertion( XMLSecurityKey::AES256_GCM, self::assertion( '<saml:EncryptedID>' . self::encrypt( $nameid ) . '</saml:EncryptedID>' ) ) ) );

		$this->assertTrue( $refused );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'unauthenticated_ciphertext', 'detail' => 'inner_encryption_not_aead' ] ], $events );
		$this->assertSame( [ 'openssl_private_decrypt' => 1, 'openssl_decrypt' => 1 ], $calls, 'only the authenticated GCM layer was decrypted' );

		[ $refused, , $events ] = $this->screen( self::response( self::encrypted_assertion( XMLSecurityKey::AES256_GCM, self::assertion( '<saml:EncryptedID>' . self::encrypt( $nameid, XMLSecurityKey::AES128_GCM ) . '</saml:EncryptedID>' ) ) ) );
		$this->assertFalse( $refused, 'a GCM EncryptedID inside passes' );
		$this->assertSame( [], $events );

		[ $refused, , $events ] = $this->screen( self::sign( self::response( self::encrypted_assertion( XMLSecurityKey::AES256_GCM, self::assertion( '<saml:EncryptedID>' . self::encrypt( $nameid ) . '</saml:EncryptedID>' ) ) ) ) );
		$this->assertFalse( $refused, 'under a covering Response signature, a CBC EncryptedID inside is authenticated' );
		$this->assertSame( [], $events );
	}

	/** CBC ciphertext labeled GCM: the GCM tag check fails, and no plaintext is released. */
	public function test_cbc_ciphertext_labeled_gcm_fails_its_tag(): void {
		[ $refused, , $events ] = $this->screen( str_replace( XMLSecurityKey::AES256_CBC, XMLSecurityKey::AES256_GCM, self::response( self::encrypted_assertion( XMLSecurityKey::AES256_CBC ) ) ) );

		$this->assertTrue( $refused );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'decryption_failed' ] ], $events );
	}

	/** php-saml's anti key-oracle rule: an unwrapped session key of the wrong size is refused, never used. */
	public function test_a_session_key_of_the_wrong_size_is_refused_without_decrypting_content(): void {
		$xml = self::sign( self::response( str_replace( XMLSecurityKey::AES128_CBC, XMLSecurityKey::AES256_CBC, self::encrypted_assertion( XMLSecurityKey::AES128_CBC ) ) ) );

		[ $refused, , $events, $calls ] = $this->screen( $xml );

		$this->assertTrue( $refused );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'decryption_failed' ] ], $events );
		$this->assertSame( [ 'openssl_private_decrypt' => 1, 'openssl_decrypt' => 0 ], $calls );
	}

	public function test_a_rotation_certificate_signature_passes_the_screen(): void {
		[ $refused, , $events ] = $this->screen( self::sign( self::response( self::encrypted_assertion() ), 'idp-next' ), [ 'x509certMulti' => [ 'signing' => [ self::keypair( 'idp' )[1], self::keypair( 'idp-next' )[1] ] ] ] );

		$this->assertFalse( $refused );
		$this->assertSame( [], $events );
	}

	// --- The escape hatch ---

	/** @dataProvider escape_hatch_values */
	public function test_the_escape_hatch_turns_on_only_for_an_explicit_true( string $value, bool $on ): void {
		putenv( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC=' . $value );
		$this->assertSame( $on, allows_unauthenticated_cbc(), var_export( $value, true ) );

		[ $refused, , $events, $calls ] = $this->screen( self::response( self::encrypted_assertion() ) );

		if ( $on ) {
			$this->assertFalse( $refused );
			$this->assertSame( [ [ 'event' => 'sign_in_response_warning', 'reason' => 'unauthenticated_ciphertext_allowed', 'detail' => 'no_response_signature' ] ], $events, 'audited on every use' );
			$this->assertSame( [ 'openssl_private_decrypt' => 1, 'openssl_decrypt' => 1 ], $calls );
		} else {
			$this->assertTrue( $refused );
			$this->assertSame( 'unauthenticated_ciphertext', $events[0]['reason'] );
			$this->assertSame( self::NONE, $calls );
		}
	}

	public function escape_hatch_values(): array {
		return [
			'true'        => [ 'true', true ],
			'TRUE'        => [ 'TRUE', true ],
			'padded true' => [ ' true ', true ],
			'1'           => [ '1', true ],
			'ture'        => [ 'ture', false ],
			'yes'         => [ 'yes', false ],
			'on'          => [ 'on', false ],
			'yes please'  => [ 'yes please', false ],
			'empty'       => [ '', false ],
			'false'       => [ 'false', false ],
			'0'           => [ '0', false ],
		];
	}

	public function test_the_escape_hatch_is_off_by_default_and_reads_the_vip_twin(): void {
		$this->assertFalse( allows_unauthenticated_cbc() );

		$GLOBALS['__vip_env']['WPVIP_SSO_ALLOW_UNAUTHENTICATED_CBC'] = 'true';
		$this->assertTrue( allows_unauthenticated_cbc(), 'WPVIP_SSO_ALLOW_UNAUTHENTICATED_CBC on VIP' );
	}

	/** A config source (code) cannot turn the escape hatch on; the gate stays on and refuses. */
	public function test_a_config_source_filter_cannot_turn_the_escape_hatch_on(): void {
		$asked = [];
		add_filter( 'vip_simple_saml_config_source', function ( $value, $name ) use ( &$asked ) {
			$asked[] = $name;
			return 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC' === $name ? true : $value;
		}, 10 );

		$this->assertFalse( allows_unauthenticated_cbc() );
		$this->assertNotContains( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC', $asked, 'the filter is never asked for it' );

		[ $refused, , $events, $calls ] = $this->screen( self::response( self::encrypted_assertion() ) );

		$this->assertTrue( $refused );
		$this->assertSame( 'unauthenticated_ciphertext', $events[0]['reason'] );
		$this->assertSame( self::NONE, $calls );
	}

	/**
	 * The constant still turns it on, with the same filter registered.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_constant_turns_the_escape_hatch_on(): void {
		add_filter( 'vip_simple_saml_config_source', function ( $value, $name ) {
			return 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC' === $name ? false : $value;
		}, 10 );
		define( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC', true );

		$this->assertTrue( allows_unauthenticated_cbc() );
	}

	/** VIP_SAML_REQUIRE_AES_GCM wins over the escape hatch, and still refuses signed CBC. */
	public function test_require_aes_gcm_wins_over_the_escape_hatch(): void {
		putenv( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC=true' );
		putenv( 'VIP_SAML_REQUIRE_AES_GCM=true' );

		foreach ( [ 'unsigned' => self::response( self::encrypted_assertion() ), 'signed' => self::sign( self::response( self::encrypted_assertion() ) ) ] as $label => $xml ) {
			[ $refused, , $events, $calls ] = $this->screen( $xml );

			$this->assertTrue( $refused, $label );
			$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'non_aead_content_encryption' ] ], $events, $label );
			$this->assertSame( self::NONE, $calls, $label );
		}
	}

	// --- Delegation ---

	/** The gate runs before forwarding: signed passes through untouched, unsigned CBC is refused, neither decrypted here. */
	public function test_the_gate_runs_before_forwarding_and_nothing_is_decrypted_here(): void {
		$GLOBALS['__saml_target_blog']  = 2;
		$GLOBALS['__saml_redirect_url'] = 'https://sub.example.com/wp-admin/';

		[ $refused, , $events, $calls ] = $this->screen( self::sign( self::response( self::encrypted_assertion() ) ) );
		$this->assertFalse( $refused, 'forwarded to the target site, which screens it' );
		$this->assertSame( [], $events );
		$this->assertSame( self::NONE, $calls );

		$this->assert_refused_before_decrypting( self::response( self::encrypted_assertion() ), 'no_response_signature', 'forwarding, unsigned' );
	}
}

