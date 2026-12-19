<?php
/**
 * Test-only: builders for the identity provider registry (src/idps.php), shared
 * by every test of the multi-IdP tickets so none of them hand-builds an entry,
 * a certificate or a posted response.
 *
 * - entry(): a valid raw entry, any field overridden.
 * - cert(): a distinct self-signed test certificate per index (a real X.509,
 *   so the registry's parse check passes; never a secret, never signed
 *   assertion material).
 * - store(): put a list in the option the registry reads (the site option in
 *   network mode, the site's option otherwise).
 * - request(): shape one request the way the selection reads it: the `sso`
 *   action, the query string, a posted response, the `pagenow`.
 * - saml_response(): a posted SAMLResponse body carrying only the Issuers
 *   asked for, unsigned. For the selection, which reads Issuers and nothing
 *   else; a signed fixture for a verify test comes from the existing keys.
 * - reset_request(): everything request() set, called after every test by
 *   tests/shims/reset-between-tests.php.
 */
final class VIP_SSO_Test_Idps {

	/** @var array<int,string> */
	private static $certs = array();

	public static function cert( int $index = 0 ): string {
		if ( ! isset( self::$certs[ $index ] ) ) {
			$pkey = openssl_pkey_new( array( 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ) );
			$x509 = openssl_csr_sign( openssl_csr_new( array( 'CN' => 'unit-test-idp-' . $index ), $pkey ), null, $pkey, 3650 );

			openssl_x509_export( $x509, $pem );

			self::$certs[ $index ] = $pem;
		}

		return self::$certs[ $index ];
	}

	/**
	 * A self-signed certificate with a key of a given kind, generated in the
	 * test (no private key is committed or returned): `rsa1024`, `rsa2048`,
	 * `ec256`, `ec224` or `dsa`.
	 */
	public static function cert_with_key( string $kind ): string {
		static $made = array();

		if ( ! isset( $made[ $kind ] ) ) {
			$options = array(
				'rsa1024' => array( 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 1024 ),
				'rsa2048' => array( 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048 ),
				'ec256'   => array( 'private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1' ),
				'ec224'   => array( 'private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp224r1' ),
				'dsa'     => array( 'private_key_type' => OPENSSL_KEYTYPE_DSA, 'private_key_bits' => 2048 ),
			)[ $kind ];
			$pkey    = openssl_pkey_new( $options );
			$x509    = openssl_csr_sign( openssl_csr_new( array( 'CN' => 'unit-test-' . $kind ), $pkey, array_intersect_key( $options, array( 'private_key_bits' => 1 ) ) ), null, $pkey, 3650, array( 'digest_alg' => 'sha256' ) );

			openssl_x509_export( $x509, $pem );

			$made[ $kind ] = $pem;
		}

		return $made[ $kind ];
	}

	public static function entity_id( string $key ): string {
		return 'https://idp-' . $key . '.example.test/entity';
	}

	public static function entry( string $key = 'brand-b', array $over = array() ): array {
		return array_merge(
			array(
				'key'           => $key,
				'label'         => 'Brand ' . strtoupper( $key ),
				'entity_id'     => self::entity_id( $key ),
				'sso_url'       => 'https://idp-' . $key . '.example.test/sso',
				'certs'         => array( self::cert( 1 ) ),
				'email_domains' => array( $key . '.example.test' ),
			),
			$over
		);
	}

	/**
	 * @param array $entries Raw entries, or a ready option value when it has an `idps` key.
	 * @param bool  $network Store as a network option and turn network mode on.
	 */
	public static function store( array $entries, bool $network = false ): void {
		$value = isset( $entries['idps'] ) ? $entries : array( 'version' => 1, 'idps' => $entries );

		if ( $network ) {
			$GLOBALS['__wp_is_multisite']           = true;
			$GLOBALS['__wp_site_options']['vip_sso_idps'] = $value;
			add_filter( 'wpsimplesaml_network_activated', '__return_true' );
			return;
		}

		$GLOBALS['__wp_options']['vip_sso_idps'] = $value;
	}

	/**
	 * Shape the request the selection reads.
	 *
	 * @param string      $action   The `sso` action ('login', 'verify', 'sls', 'metadata'), '' for none.
	 * @param array       $get      Query arguments.
	 * @param string|null $response Posted SAMLResponse (makes the request a POST), or null.
	 * @param string      $pagenow  `$pagenow`, such as 'wp-login.php'.
	 */
	public static function request( string $action = '', array $get = array(), ?string $response = null, string $pagenow = '' ): void {
		self::reset_request();

		$GLOBALS['wp_query'] = (object) array( 'query_vars' => '' === $action ? array() : array( 'sso' => $action ) );
		$_GET                = $get;

		if ( null !== $response ) {
			$_SERVER['REQUEST_METHOD'] = 'POST';
			$_POST['SAMLResponse']     = $response;
		}

		if ( '' !== $pagenow ) {
			$GLOBALS['pagenow'] = $pagenow;
		}
	}

	/**
	 * A posted SAMLResponse (base64) with the given Issuers.
	 *
	 * @param string[] $response_issuers  `saml:Issuer` elements directly under the Response.
	 * @param string[] $assertion_issuers `saml:Issuer` of one unencrypted Assertion (none: no Assertion).
	 * @param bool     $encrypted         Add an EncryptedAssertion element, which carries no visible Issuer.
	 */
	public static function saml_response( array $response_issuers, array $assertion_issuers = array(), bool $encrypted = false ): string {
		$issuer = static fn( $id ) => '<saml:Issuer>' . htmlspecialchars( $id, ENT_XML1 ) . '</saml:Issuer>';
		$xml    = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0">'
			. implode( '', array_map( $issuer, $response_issuers ) )
			. ( array() !== $assertion_issuers ? '<saml:Assertion ID="_a1" Version="2.0">' . implode( '', array_map( $issuer, $assertion_issuers ) ) . '</saml:Assertion>' : '' )
			. ( $encrypted ? '<saml:EncryptedAssertion/>' : '' )
			. '</samlp:Response>';

		return base64_encode( $xml );
	}

	public static function reset_request(): void {
		unset( $GLOBALS['wp_query'], $GLOBALS['pagenow'], $_POST['SAMLResponse'], $_SERVER['REQUEST_METHOD'] );
		$_GET = array();
	}
}
