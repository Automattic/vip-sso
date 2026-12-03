<?php
/**
 * PA-vip-sso-002 acceptance tests: the signature policy is the same on every
 * install, with or without an SP keypair.
 *
 * PA-vip-sso-177 (0.15.0) changed the default from "the assertion itself must
 * be signed" to the `covering` mode (a signature on the Response or the
 * Assertion that covers the one assertion). The strict mode is now
 * VIP_SAML_WANT_ASSERTIONS_SIGNED=true or `assertion`; the tests below that
 * were about the default's strictness now assert the new default, and the
 * ones about refusing a Response-only signature set the strict mode.
 *
 * Written by PresAux QA from the ticket's Expected Output and Acceptance
 * Criteria only (not from the implementation). Test names quote the
 * criterion they cover; the traceability table is in the vault at
 * Projects/vip-sso/reports/qa-plan-PA-vip-sso-002.md.
 *
 * Config is driven through the same surfaces production uses: process env
 * (VIP_SAML_*), the shimmed VIP Dashboard env var store ($GLOBALS['__vip_env'],
 * WPVIP_SSO_*), and, in separate processes because constants cannot be
 * undefined, VIP_SSO_CONFIG and the VIP_SAML_* constant.
 */

use OneLogin\Saml2\Response as SamlResponse;
use OneLogin\Saml2\Settings as SamlSettings;
use OneLogin\Saml2\Utils as SamlUtils;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Config\finalize;

class PA002SignedAssertionDefaultTest extends TestCase {

	private const IDP_ENTITY = 'https://idp.example.gov/metadata';
	private const IDP_SSO    = 'https://idp.example.gov/sso';
	private const ACS        = 'https://example.com/sso/verify/';
	private const SP_ENTITY  = 'https://example.com/';

	/** Every env name a test here may set. */
	private const ENV_NAMES = [
		'VIP_SAML_KILL_SWITCH',
		'VIP_SAML_IDP_ENTITY_ID',
		'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT',
		'VIP_SAML_IDP_CERT_NEW',
		'VIP_SAML_IDP_SLO_URL',
		'VIP_SAML_SP_ENTITY_ID',
		'VIP_SAML_SP_CERT',
		'VIP_SAML_SP_KEY',
		'VIP_SAML_SIGN_REQUESTS',
		'VIP_SAML_WANT_ASSERTIONS_SIGNED',
		'VIP_SAML_WANT_MESSAGES_SIGNED',
		'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED',
		'WPVIP_SSO_WANT_ASSERTIONS_SIGNED',
		'WPVIP_SSO_WANT_MESSAGES_SIGNED',
	];

	/** Keys that need the SP private key and must stay behind the keypair. */
	private const KEYPAIR_ONLY = [ 'authnRequestsSigned', 'logoutRequestSigned', 'logoutResponseSigned', 'wantAssertionsEncrypted' ];

	private ?string $log      = null;
	private $previous_log     = null;
	private array $server_bak = [];

	protected function setUp(): void {
		$this->reset_state();
		$this->server_bak = $_SERVER;
		// Audit lines (config_value_ignored, assertion_signing_disabled) go to a
		// file, never to stderr: a separate-process test treats child stderr as
		// an error.
		$this->capture_log();
	}

	protected function tearDown(): void {
		$this->reset_state();
		$_SERVER = $this->server_bak;

		if ( null !== $this->log ) {
			ini_set( 'error_log', (string) $this->previous_log );
			@unlink( $this->log );
			$this->log = null;
		}
	}

	private function reset_state(): void {
		// php-saml's Response constructor calls the static Utils::setBaseURL()
		// from settings['baseurl'] (https://example.com/sso/ here). Clear it so
		// the self host does not leak into tests that run after this class.
		// Only when already loaded: autoloading php-saml prints PHP 8.4
		// deprecations, which corrupt a separate-process test's result.
		if ( class_exists( SamlUtils::class, false ) ) {
			SamlUtils::setBaseURL( null );
		}
		foreach ( self::ENV_NAMES as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}
		$GLOBALS['__vip_env']         = [];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = [];
	}

	// ------------------------------------------------------------------
	// Fixtures
	// ------------------------------------------------------------------

	/** Self-signed keypair: [ private key PEM, cert PEM ]. */
	private static function keypair( string $cn = 'unit-test' ): array {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$csr  = openssl_csr_new( [ 'CN' => $cn ], $pkey, [ 'digest_alg' => 'sha256' ] );
		$x509 = openssl_csr_sign( $csr, null, $pkey, 2, [ 'digest_alg' => 'sha256' ] );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );
		return [ $key, $cert ];
	}

	/** PEM body without armor or newlines, the way env vars deliver it. */
	private static function body( string $pem ): string {
		return implode( '', array_filter( explode( "\n", $pem ), fn( $l ) => false === strpos( $l, '-----' ) ) );
	}

	/** IdP from process env (VIP_SAML_ server env layer), with a real cert. Returns the IdP [ key, cert ]. */
	private function configure_idp_env(): array {
		[ $key, $cert ] = self::keypair( 'idp.example.gov' );
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::IDP_ENTITY );
		putenv( 'VIP_SAML_IDP_SSO_URL=' . self::IDP_SSO );
		putenv( 'VIP_SAML_IDP_CERT=' . self::body( $cert ) );
		return [ $key, $cert ];
	}

	private function configure_sp_keypair(): void {
		[ $key, $cert ] = self::keypair( 'unit-test-sp' );
		putenv( 'VIP_SAML_SP_CERT=' . self::body( $cert ) );
		putenv( 'VIP_SAML_SP_KEY=' . self::body( $key ) );
	}

	/** A UI-built config as upstream's admin get_config() produces it. */
	private function ui_config(): array {
		[ , $cert ] = self::keypair( 'ui-idp.example.org' );
		return [
			'sp'  => [
				'entityId'                 => self::SP_ENTITY,
				'assertionConsumerService' => [ 'url' => self::ACS ],
			],
			'idp' => [
				'entityId'            => 'https://ui-idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://ui-idp.example.org/sso' ],
				'x509cert'            => self::body( $cert ),
			],
		];
	}

	/** The filter chain as bootstrap() wires it: upstream at 10 (optional), finalize at 20. */
	private function built_config( ?callable $upstream = null ): array {
		if ( $upstream ) {
			add_filter( 'wpsimplesaml_config', $upstream, 10 );
		}
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );

		$config = apply_filters( 'wpsimplesaml_config', [] );
		$this->assertIsArray( $config, 'config builds' );
		$this->assertNotEmpty( $config, 'config is not inert' );

		return $config;
	}

	private function capture_log(): void {
		if ( null !== $this->log ) {
			file_put_contents( $this->log, '' ); // "since capture_log()"
			return;
		}
		$this->log          = tempnam( sys_get_temp_dir(), 'pa002' );
		$this->previous_log = ini_set( 'error_log', $this->log );
	}

	/** Parsed `vip-sso audit {...}` events written since capture_log(). */
	private function audit_events(): array {
		$events = [];
		preg_match_all( '/vip-sso audit (\{.*\})\s*$/m', (string) file_get_contents( (string) $this->log ), $m );
		foreach ( $m[1] as $json ) {
			$events[] = json_decode( $json, true );
		}
		return $events;
	}

	private function ignored_events_for( string $name ): array {
		return array_values(
			array_filter(
				$this->audit_events(),
				fn( $e ) => 'config_value_ignored' === ( $e['event'] ?? null ) && $name === ( $e['name'] ?? null )
			)
		);
	}

	private function disabled_events(): array {
		return array_values(
			array_filter(
				$this->audit_events(),
				fn( $e ) => 'assertion_signing_disabled' === ( $e['event'] ?? null )
			)
		);
	}

	private function assert_keypair_less_shape( array $security ): void {
		foreach ( self::KEYPAIR_ONLY as $key ) {
			$this->assertArrayNotHasKey( $key, $security, "$key needs the SP private key and must not be set without a keypair" );
		}
	}

	// ------------------------------------------------------------------
	// EO1 / AC1: keypair-less default, every IdP source
	// ------------------------------------------------------------------

	public function test_eo1_env_idp_without_sp_keypair_defaults_to_the_covering_mode(): void {
		$this->configure_idp_env();

		$config = $this->built_config();

		$this->assertArrayHasKey( 'security', $config, 'a security array is set without an SP keypair' );
		$this->assertFalse( $config['security']['wantAssertionsSigned'] ?? null, 'covering: php-saml does not require the assertion itself to be signed' );
		$this->assertFalse( $config['security']['wantMessagesSigned'] ?? null );
		$this->assert_keypair_less_shape( $config['security'] );
	}

	public function test_eo1_settings_screen_idp_without_sp_keypair_defaults_to_the_covering_mode(): void {
		$ui = $this->ui_config();

		$config = $this->built_config( fn() => $ui );

		$this->assertSame( 'https://ui-idp.example.org/metadata', $config['idp']['entityId'], 'sanity: the UI config is the one built' );
		$this->assertFalse( $config['security']['wantAssertionsSigned'] ?? null, 'covering: php-saml does not require the assertion itself to be signed' );
		$this->assertFalse( $config['security']['wantMessagesSigned'] ?? null );
		$this->assert_keypair_less_shape( $config['security'] );
	}

	public function test_eo1_config_source_idp_without_sp_keypair_defaults_to_the_covering_mode(): void {
		[ , $cert ] = self::keypair( 'dash-idp.example.net' );
		$sourced    = [
			'VIP_SAML_IDP_ENTITY_ID' => 'https://dash-idp.example.net/metadata',
			'VIP_SAML_IDP_SSO_URL'   => 'https://dash-idp.example.net/sso',
			'VIP_SAML_IDP_CERT'      => self::body( $cert ),
		];
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name = '' ) => $sourced[ $name ] ?? $value, 10 );

		$config = $this->built_config();

		$this->assertSame( 'https://dash-idp.example.net/metadata', $config['idp']['entityId'], 'sanity: a config source supplied the IdP' );
		$this->assertFalse( $config['security']['wantAssertionsSigned'] ?? null, 'covering: php-saml does not require the assertion itself to be signed' );
		$this->assertFalse( $config['security']['wantMessagesSigned'] ?? null );
		$this->assert_keypair_less_shape( $config['security'] );
	}

	public function test_eo1_half_a_keypair_cert_only_is_treated_as_keypair_less(): void {
		$this->configure_idp_env();
		[ , $cert ] = self::keypair( 'unit-test-sp' );
		putenv( 'VIP_SAML_SP_CERT=' . self::body( $cert ) );

		$security = $this->built_config()['security'] ?? [];

		$this->assertFalse( $security['wantAssertionsSigned'] ?? null );
		$this->assert_keypair_less_shape( $security );
	}

	public function test_kill_switch_still_beats_the_new_default(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$this->assertSame( [], finalize( [] ), 'kill switch returns an inert config, no security array' );
	}

	public function test_nothing_configured_stays_inert(): void {
		$this->assertSame( [], finalize( [] ), 'no IdP anywhere: no security array is invented' );
	}

	// ------------------------------------------------------------------
	// EO2 (unit level): SP metadata advertises the requirement
	// ------------------------------------------------------------------

	public function test_eo2_sp_metadata_advertises_want_assertions_signed_true_in_the_strict_mode(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=assertion' );

		$settings = new SamlSettings( $this->built_config(), true );
		$metadata = $settings->getSPMetadata();

		$this->assertStringContainsString( 'WantAssertionsSigned="true"', $metadata );
		$this->assertTrue( $settings->getSecurityData()['wantAssertionsSigned'] );
	}

	public function test_eo2_sp_metadata_advertises_false_in_the_default_covering_mode(): void {
		$this->configure_idp_env();

		$metadata = ( new SamlSettings( $this->built_config(), true ) )->getSPMetadata();

		$this->assertStringContainsString( 'WantAssertionsSigned="false"', $metadata );
	}

	// ------------------------------------------------------------------
	// EO3 / EO4 / EO5 (unit level): php-saml with the built config
	// ------------------------------------------------------------------

	/** The current request as php-saml sees it: a POST to the ACS URL. */
	private function at_acs(): void {
		$_SERVER['HTTP_HOST']      = 'example.com';
		$_SERVER['SERVER_NAME']    = 'example.com';
		$_SERVER['HTTPS']          = 'on';
		$_SERVER['SERVER_PORT']    = '443';
		$_SERVER['REQUEST_URI']    = '/sso/verify/';
		$_SERVER['REQUEST_METHOD'] = 'POST';
	}

	/**
	 * A schema-valid SAML Response for this SP, signed by the IdP key on the
	 * Response, the Assertion, or both.
	 */
	private static function saml_response( string $idp_key, string $idp_cert, bool $sign_response, bool $sign_assertion ): string {
		$now   = gmdate( 'Y-m-d\TH:i:s\Z' );
		$later = gmdate( 'Y-m-d\TH:i:s\Z', time() + 300 );
		$past  = gmdate( 'Y-m-d\TH:i:s\Z', time() - 60 );
		$xml   = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r' . bin2hex( random_bytes( 8 ) ) . '" Version="2.0" IssueInstant="' . $now . '" Destination="' . self::ACS . '">'
			. '<saml:Issuer>' . self::IDP_ENTITY . '</saml:Issuer>'
			. '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
			. '<saml:Assertion ID="_a' . bin2hex( random_bytes( 8 ) ) . '" Version="2.0" IssueInstant="' . $now . '">'
			. '<saml:Issuer>' . self::IDP_ENTITY . '</saml:Issuer>'
			. '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">jane@example.com</saml:NameID>'
			. '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="' . $later . '" Recipient="' . self::ACS . '"/></saml:SubjectConfirmation></saml:Subject>'
			. '<saml:Conditions NotBefore="' . $past . '" NotOnOrAfter="' . $later . '"><saml:AudienceRestriction><saml:Audience>' . self::SP_ENTITY . '</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
			. '<saml:AuthnStatement AuthnInstant="' . $now . '" SessionIndex="_s1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>'
			. '</saml:Assertion></samlp:Response>';

		$doc = new DOMDocument();
		$doc->loadXML( $xml );

		$sign = static function ( DOMElement $node, ?DOMNode $before ) use ( $idp_key, $idp_cert ) {
			$dsig = new XMLSecurityDSig();
			$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
			$dsig->addReference(
				$node,
				XMLSecurityDSig::SHA256,
				[ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ],
				[ 'id_name' => 'ID', 'overwrite' => false ]
			);
			$key = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
			$key->loadKey( $idp_key, false, false );
			$dsig->sign( $key );
			$dsig->add509Cert( $idp_cert, true );
			$dsig->insertSignature( $node, $before );
		};

		// Assertion first: the Response signature must cover the signed assertion.
		if ( $sign_assertion ) {
			$assertion = $doc->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:assertion', 'Assertion' )->item( 0 );
			$sign( $assertion, $assertion->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:assertion', 'Subject' )->item( 0 ) );
		}
		if ( $sign_response ) {
			$root = $doc->documentElement;
			$sign( $root, $root->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:protocol', 'Status' )->item( 0 ) );
		}

		return base64_encode( $doc->saveXML() );
	}

	/** [ valid?, php-saml error ] for a response validated with the plugin-built config. */
	private function validate( string $b64 ): array {
		$this->at_acs();
		$response = new SamlResponse( new SamlSettings( $this->built_config() ), $b64 );
		$valid    = $response->isValid();
		return [ $valid, (string) $response->getError() ];
	}

	public function test_eo3_control_response_and_assertion_both_signed_is_accepted_without_keypair(): void {
		[ $key, $cert ] = $this->configure_idp_env();

		[ $valid, $error ] = $this->validate( self::saml_response( $key, $cert, true, true ) );

		$this->assertTrue( $valid, "a fully signed response must keep working; php-saml said: $error" );
	}

	public function test_eo4_response_only_signed_is_refused_in_the_strict_mode_without_keypair(): void {
		[ $key, $cert ] = $this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );

		[ $valid, $error ] = $this->validate( self::saml_response( $key, $cert, true, false ) );

		$this->assertFalse( $valid, 'a response whose assertion is unsigned must be refused when the strict mode is chosen' );
		$this->assertStringContainsString( 'The Assertion of the Response is not signed and the SP requires it', $error );
	}

	public function test_eo4_response_only_signed_is_accepted_by_default(): void {
		[ $key, $cert ] = $this->configure_idp_env();

		[ $valid, $error ] = $this->validate( self::saml_response( $key, $cert, true, false ) );

		$this->assertTrue( $valid, "the covering default accepts a Response signature; php-saml said: $error" );
	}

	public function test_eo5_response_only_signed_is_accepted_under_the_explicit_override(): void {
		[ $key, $cert ] = $this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );

		[ $valid, $error ] = $this->validate( self::saml_response( $key, $cert, true, false ) );

		$this->assertTrue( $valid, "explicit override false must restore the old behavior; php-saml said: $error" );
	}

	public function test_no_signature_anywhere_is_still_refused_even_with_the_override(): void {
		[ $key, $cert ] = $this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );

		[ $valid ] = $this->validate( self::saml_response( $key, $cert, false, false ) );

		$this->assertFalse( $valid, 'the override must never mean "accept unsigned responses"' );
	}

	// ------------------------------------------------------------------
	// EO5 / AC3: override false from each layer (no keypair)
	// ------------------------------------------------------------------

	public function test_eo5_override_false_from_vip_saml_server_env(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );

		$this->assertFalse( $this->built_config()['security']['wantAssertionsSigned'] ?? null );
	}

	public function test_eo5_override_false_from_wpvip_sso_dashboard_env_var(): void {
		$this->configure_idp_env();
		$GLOBALS['__vip_env']['WPVIP_SSO_WANT_ASSERTIONS_SIGNED'] = 'false';

		$this->assertFalse( $this->built_config()['security']['wantAssertionsSigned'] ?? null );
	}

	public function test_eo5_override_false_from_wpvip_sso_process_env_off_vip(): void {
		// Off VIP (local dev, other hosts) the WPVIP_SSO_* name is read with getenv().
		$this->configure_idp_env();
		putenv( 'WPVIP_SSO_WANT_ASSERTIONS_SIGNED=false' );

		$this->assertFalse( $this->built_config()['security']['wantAssertionsSigned'] ?? null );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo5_override_false_from_vip_sso_config_array(): void {
		define( 'VIP_SSO_CONFIG', [ 'want_assertions_signed' => false ] );
		$this->configure_idp_env();

		$this->assertFalse( $this->built_config()['security']['wantAssertionsSigned'] ?? null );
		$this->assertSame( [], $this->disabled_events(), 'PA-vip-sso-177: false is the covering mode, not a downgrade, so no line' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo5_override_false_from_vip_saml_constant(): void {
		define( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', false );
		$this->configure_idp_env();

		$this->assertFalse( $this->built_config()['security']['wantAssertionsSigned'] ?? null );
		$this->assertSame( [], $this->disabled_events(), 'PA-vip-sso-177: false is the covering mode, not a downgrade, so no line' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo5_vip_sso_config_false_beats_a_dashboard_true(): void {
		define( 'VIP_SSO_CONFIG', [ 'want_assertions_signed' => false ] );
		$GLOBALS['__vip_env']['WPVIP_SSO_WANT_ASSERTIONS_SIGNED'] = 'true';
		$this->configure_idp_env();

		$this->assertFalse( $this->built_config()['security']['wantAssertionsSigned'] ?? null, 'precedence: VIP_SSO_CONFIG > constant > Dashboard > env' );
		$this->assertSame( [], $this->disabled_events(), 'PA-vip-sso-177: false is the covering mode, not a downgrade, so no line' );
	}

	/**
	 * @dataProvider explicit_false_values
	 */
	public function test_ac2_every_listed_false_spelling_turns_it_off( string $value ): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $value );

		$this->assertFalse( $this->built_config()['security']['wantAssertionsSigned'] ?? null, "'$value' is a listed explicit false" );
	}

	public function explicit_false_values(): array {
		return [
			'0'           => [ '0' ],
			'false'       => [ 'false' ],
			'FALSE'       => [ 'FALSE' ],
			'False'       => [ 'False' ],
			'no'          => [ 'no' ],
			'NO'          => [ 'NO' ],
			'off'         => [ 'off' ],
			'Off'         => [ 'Off' ],
			'covering'    => [ 'covering' ],
			'Covering'    => [ 'Covering' ],
		];
	}

	/**
	 * @dataProvider explicit_true_values
	 */
	public function test_explicit_true_spellings_keep_it_on( string $value ): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $value );

		$this->assertTrue( $this->built_config()['security']['wantAssertionsSigned'] ?? null );
	}

	public function explicit_true_values(): array {
		return [ [ '1' ], [ 'true' ], [ 'TRUE' ], [ 'yes' ], [ 'on' ], [ 'assertion' ], [ 'Assertion' ] ];
	}

	// ------------------------------------------------------------------
	// EO6 / AC2: unrecognized values fail closed and are logged once
	// ------------------------------------------------------------------

	/**
	 * @dataProvider unrecognized_values
	 */
	public function test_eo6_unrecognized_value_keeps_signed_assertions_required( string $value ): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $value );

		$this->assertTrue( $this->built_config()['security']['wantAssertionsSigned'] ?? null, "'$value' is not an explicit false; must fail closed" );
	}

	public function unrecognized_values(): array {
		return [
			'typo flase'      => [ 'flase' ],
			'nope'            => [ 'nope' ],
			'disabled'        => [ 'disabled' ],
			'negative number' => [ '-1' ],
			'unicode lookalike fulllwidth false' => [ "\u{FF46}alse" ],
			'nul suffix'      => [ "false\x01" ],
		];
	}

	public function test_eo6_unrecognized_dashboard_value_keeps_it_on(): void {
		$this->configure_idp_env();
		$GLOBALS['__vip_env']['WPVIP_SSO_WANT_ASSERTIONS_SIGNED'] = 'nope';

		$this->assertTrue( $this->built_config()['security']['wantAssertionsSigned'] ?? null );
	}

	public function test_eo6_unrecognized_value_keeps_it_on_with_a_keypair_too(): void {
		// Regression the strict parse closes: env_bool() reads 'flase' as false.
		$this->configure_idp_env();
		$this->configure_sp_keypair();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=flase' );

		$this->assertTrue( $this->built_config()['security']['wantAssertionsSigned'] ?? null );
	}

	/**
	 * Separate process: "at most one line per request" implies a static guard,
	 * which would otherwise carry over from earlier tests in this process.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo6_unrecognized_value_writes_exactly_one_config_value_ignored_line_per_request(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=flase' );
		$this->capture_log();

		// harden() can run more than once per request (several apply_filters calls).
		$this->built_config();
		finalize( [] );
		finalize( [] );

		$events = $this->ignored_events_for( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );
		$this->assertCount( 1, $events, 'one config_value_ignored line with name=VIP_SAML_WANT_ASSERTIONS_SIGNED, no more' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo6_the_ignored_value_itself_is_never_logged(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=nope-sentinel-7c1f' );
		$this->capture_log();

		$this->built_config();

		$this->assertCount( 1, $this->ignored_events_for( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ) );
		$this->assertStringNotContainsString( 'nope-sentinel-7c1f', (string) file_get_contents( (string) $this->log ), 'NFR: the setting name only, never its value' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo6_explicit_false_and_unset_write_no_config_value_ignored_line(): void {
		$this->configure_idp_env();
		$this->capture_log();

		$this->built_config(); // unset
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$this->built_config(); // recognized false
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$this->built_config(); // recognized true

		$this->assertCount( 0, $this->ignored_events_for( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ) );
	}

	// ------------------------------------------------------------------
	// EO7: wantMessagesSigned override honored without a keypair
	// ------------------------------------------------------------------

	public function test_eo7_want_messages_signed_true_is_honored_without_keypair(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED=true' );

		$security = $this->built_config()['security'] ?? [];

		$this->assertTrue( $security['wantMessagesSigned'] ?? null, 'the override is no longer silently ignored' );
		$this->assertFalse( $security['wantAssertionsSigned'] ?? null, 'covering default (PA-vip-sso-177); the message signature covers the assertion' );
		$this->assert_keypair_less_shape( $security );
	}

	public function test_eo7_want_messages_signed_from_dashboard_env_var_without_keypair(): void {
		$this->configure_idp_env();
		$GLOBALS['__vip_env']['WPVIP_SSO_WANT_MESSAGES_SIGNED'] = 'true';

		$this->assertTrue( $this->built_config()['security']['wantMessagesSigned'] ?? null );
	}

	public function test_eo7_want_messages_signed_default_stays_false(): void {
		$this->configure_idp_env();

		$this->assertFalse( $this->built_config()['security']['wantMessagesSigned'] ?? null, 'out of scope: default stays false' );
	}

	public function test_eo7_message_signature_requirement_is_enforced_without_keypair(): void {
		[ $key, $cert ] = $this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED=true' );

		[ $valid, $error ] = $this->validate( self::saml_response( $key, $cert, false, true ) );

		$this->assertFalse( $valid );
		$this->assertStringContainsString( 'The Message of the Response is not signed and the SP requires it', $error );
	}

	// ------------------------------------------------------------------
	// EO9 / AC3: keypair path unchanged
	// ------------------------------------------------------------------

	public function test_eo9_keypair_site_defaults_are_unchanged(): void {
		$this->configure_idp_env();
		$this->configure_sp_keypair();

		$security = $this->built_config()['security'];

		$this->assertTrue( $security['authnRequestsSigned'] );
		$this->assertTrue( $security['logoutRequestSigned'] );
		$this->assertTrue( $security['logoutResponseSigned'] );
		$this->assertFalse( $security['wantAssertionsEncrypted'] );
		$this->assertFalse( $security['wantAssertionsSigned'], 'covering is the default (PA-vip-sso-177)' );
		$this->assertFalse( $security['wantMessagesSigned'] );
	}

	public function test_eo9_keypair_site_overrides_are_unchanged(): void {
		$this->configure_idp_env();
		$this->configure_sp_keypair();
		putenv( 'VIP_SAML_SIGN_REQUESTS=false' );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED=true' );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED=true' );

		$security = $this->built_config()['security'];

		$this->assertFalse( $security['authnRequestsSigned'] );
		$this->assertFalse( $security['logoutRequestSigned'] );
		$this->assertFalse( $security['logoutResponseSigned'] );
		$this->assertTrue( $security['wantAssertionsEncrypted'] );
		$this->assertFalse( $security['wantAssertionsSigned'] );
		$this->assertTrue( $security['wantMessagesSigned'] );
	}

	public function test_eo9_keypair_settings_still_reach_the_sp_section(): void {
		$this->configure_idp_env();
		$this->configure_sp_keypair();

		$config = $this->built_config();

		$this->assertNotEmpty( $config['sp']['x509cert'] ?? '' );
		$this->assertNotEmpty( $config['sp']['privateKey'] ?? '' );
	}

	// ------------------------------------------------------------------
	// EO10: precedence of an incoming security array is unchanged
	// ------------------------------------------------------------------

	public function test_eo10_incoming_explicit_security_keys_win_over_the_defaults(): void {
		$ui                                     = $this->ui_config();
		$ui['security']['wantAssertionsSigned'] = false;

		$config = $this->built_config( fn() => $ui );

		$this->assertFalse( $config['security']['wantAssertionsSigned'], 'array_merge( defaults, incoming ): incoming explicit key wins' );
	}

	public function test_eo10_incoming_security_array_is_merged_not_replaced(): void {
		$ui             = $this->ui_config();
		$ui['security'] = [ 'wantNameId' => false ];

		$security = $this->built_config( fn() => $ui )['security'];

		$this->assertFalse( $security['wantNameId'], 'unrelated incoming key preserved' );
		$this->assertFalse( $security['wantAssertionsSigned'] ?? null, 'default filled in around it' );
		$this->assertFalse( $security['wantMessagesSigned'] ?? null );
	}

	public function test_eo10_vip_simple_saml_settings_filter_runs_after_harden_and_has_the_last_word(): void {
		$this->configure_idp_env();
		add_filter(
			'vip_simple_saml_settings',
			function ( $config ) {
				$config['security']['wantAssertionsSigned'] = false;
				return $config;
			}
		);

		$this->assertFalse( $this->built_config()['security']['wantAssertionsSigned'] );
	}

	// ------------------------------------------------------------------
	// AC6: integration.json text
	// ------------------------------------------------------------------

	public function test_ac6_integration_json_descriptions_no_longer_tie_signature_policy_to_sp_certs(): void {
		$manifest = json_decode( (string) file_get_contents( dirname( __DIR__, 2 ) . '/integration.json' ), true );
		$by_key   = array_column( $manifest['config']['keys'], null, 'key' );

		foreach ( [ 'want_assertions_signed', 'want_messages_signed' ] as $key ) {
			$this->assertArrayHasKey( $key, $by_key );
			$this->assertStringNotContainsStringIgnoringCase( 'when SP certs are configured', $by_key[ $key ]['description'], "$key description" );
			$this->assertFalse( $by_key[ $key ]['secret'], "$key is not a secret" );
		}
		$this->assertSame( 'string', $by_key['want_assertions_signed']['type'], 'a mode, not a boolean' );
		$this->assertSame( 'boolean', $by_key['want_messages_signed']['type'] );
		$this->assertStringContainsString( 'Default `covering`', $by_key['want_assertions_signed']['description'] );
	}

	public function test_scope_no_settings_screen_control_for_signature_policy(): void {
		// Chris, 2026-10-01: no wp-admin checkbox. The setting stays
		// env / constant / VIP_SSO_CONFIG only.
		$admin = (string) file_get_contents( dirname( __DIR__, 2 ) . '/src/admin.php' );

		$this->assertDoesNotMatchRegularExpression( '/name=["\'][^"\']*want_assertions_signed/i', $admin, 'no form field for want_assertions_signed' );
		$this->assertDoesNotMatchRegularExpression( '/add_settings_field\(\s*[\'"][^\'"]*want_assertions_signed/i', $admin );
	}
}
