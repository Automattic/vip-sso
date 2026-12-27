<?php
/**
 * An account's binding records the SHA-256 fingerprint of the
 * IdP signing certificate that verified the sign-in, and a sign-in verified by
 * a different certificate under the same entityId is refused
 * `idp_cert_mismatch`, unless it is the rotation certificate
 * (VIP_SAML_IDP_CERT_NEW), when the binding moves to it.
 *
 * Certificates A and B are throwaway keypairs. A sign-in is the state php-saml
 * leaves after it verified a response: the NameID it read, the Settings it
 * verified with, the posted SAMLResponse and getLastResponseXML(). The
 * responses are genuinely signed by A's or B's key, never forged or altered.
 * Nothing here calls out of the process. Every NameID, address and entityId is
 * a literal string.
 */

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Identity\approve_next_sign_in;
use function WPVIP\SSO\Identity\bind_created_account;
use function WPVIP\SSO\Identity\bound_cert;
use function WPVIP\SSO\Identity\bound_certs;
use const WPVIP\SSO\Identity\CERT_SET_MAX;
use const WPVIP\SSO\Identity\CERT_SOURCES;
use function WPVIP\SSO\Identity\bound_idp;
use function WPVIP\SSO\Identity\cert_source;
use function WPVIP\SSO\Identity\clear_binding;
use function WPVIP\SSO\Identity\enforce_binding;
use function WPVIP\SSO\Identity\refresh_decision;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\stored_binding;
use function WPVIP\SSO\Identity\verified_certs;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\configured_signing_certs;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\signing_cert_fingerprint;

require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';

class IdentityIdpCertTest extends TestCase {

	private const EMAIL_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const TRANSIENT    = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';
	private const IDP          = 'https://idp.corp.example/realm';
	private const IDP_MOVED    = 'https://idp-new.corp.example/realm';
	private const SP           = 'https://sp.corp.example/';
	private const ACS          = 'https://sp.corp.example/sso/verify/';
	private const CERT_META    = '_vip_saml_name_id_cert';
	private const USER         = 'person@corp.example';
	private const ADMIN        = 'root@corp.example';
	private const MESSAGE      = 'This sign-in could not be matched to an account.';
	private const NS           = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';

	/** @var array<string, array{0: string, 1: string}> Keypair [ private key, certificate ] per label. */
	private static array $keys = [];

	/** @var array The harness's default role definitions. */
	private static array $default_roles = [];

	public static function setUpBeforeClass(): void {
		self::$default_roles = $GLOBALS['__wp_roles'];

		foreach ( [ 'a', 'b', 'c', 'd', 'e' ] as $label ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-idp-' . $label ], $pkey ), null, $pkey, 1 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$keys[ $label ] = [ $key, $cert ];
		}
	}

	protected function setUp(): void {
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
	}

	private function reset_state(): void {
		$GLOBALS['wpdb']->reset(); // NameID claims start empty.
		putenv( 'VIP_SAML_IDENTITY_BINDING' );
		putenv( 'VIP_SAML_IDP_CERT_NEW' );
		unset( $_ENV['VIP_SAML_IDENTITY_BINDING'], $_ENV['VIP_SAML_IDP_CERT_NEW'], $GLOBALS['__meta_race'], $GLOBALS['__after_add_user_meta'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['__wp_cookie_cleared'] );
		$_POST                            = [];
		$GLOBALS['__vip_env']             = [];
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_current_user_id']  = 0;
		$GLOBALS['__wp_session_token']    = '';
		$GLOBALS['__wp_sessions']         = [];
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_super_admins']     = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__wp_meta_value_scans'] = 0;
		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];
		$GLOBALS['__wp_option_rows']      = [];
		$GLOBALS['__wp_site_transients']  = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_roles']            = self::$default_roles ?: $GLOBALS['__wp_roles'];
		$GLOBALS['__saml_instance']       = false;
		$GLOBALS['__wp_cli_output']       = [];
		reset_request_state();
	}

	// --- harness ------------------------------------------------------------------

	/** The expected stored form of a keypair label's certificate. */
	private static function fp( string $label ): string {
		return (string) openssl_x509_fingerprint( self::$keys[ $label ][1], 'sha256' );
	}

	/** A multisite whose sites each have their own SSO config (VIP_SAML_NETWORK_MODE=false). */
	private function per_site_network(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__vip_env']         = [ 'WPVIP_SSO_NETWORK_MODE' => 'false' ];
		add_filter( 'wpsimplesaml_network_activated', '\\WPVIP\\SSO\\network_mode', 10 );
	}

	/**
	 * A real php-saml Settings for the IdP: its entityId and the configured
	 * certificates, the first as `x509cert` and, with more than one, all of
	 * them as `x509certMulti.signing` (what idp_from_env() builds from
	 * VIP_SAML_IDP_CERT and VIP_SAML_IDP_CERT_NEW).
	 *
	 * @param string[] $labels Keypair labels, primary first.
	 */
	private static function settings( array $labels, string $entity = self::IDP ): \OneLogin\Saml2\Settings {
		$idp = [
			'entityId'            => $entity,
			'singleSignOnService' => [ 'url' => $entity . '/sso' ],
			'x509cert'            => self::$keys[ $labels[0] ][1],
		];

		if ( count( $labels ) > 1 ) {
			$idp['x509certMulti'] = [ 'signing' => array_map( static fn( $label ) => self::$keys[ $label ][1], $labels ) ];
		}

		return new \OneLogin\Saml2\Settings( [
			'strict' => false,
			'sp'     => [
				'entityId'                 => self::SP,
				'assertionConsumerService' => [ 'url' => self::ACS ],
				'singleLogoutService'      => [ 'url' => 'https://sp.corp.example/sso/sls' ],
			],
			'idp'    => $idp,
		], false );
	}

	private static function assertion( string $name_id ): string {
		$now   = gmdate( 'Y-m-d\TH:i:s\Z' );
		$later = gmdate( 'Y-m-d\TH:i:s\Z', time() + 300 );

		return '<saml:Assertion ' . self::NS . ' ID="_a' . bin2hex( random_bytes( 6 ) ) . '" Version="2.0" IssueInstant="' . $now . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<saml:Subject><saml:NameID Format="' . self::EMAIL_FORMAT . '">' . $name_id . '</saml:NameID>'
			. '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="' . $later . '" Recipient="' . self::ACS . '"/></saml:SubjectConfirmation></saml:Subject>'
			. '<saml:Conditions NotBefore="' . $now . '" NotOnOrAfter="' . $later . '"><saml:AudienceRestriction><saml:Audience>' . self::SP . '</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
			. '</saml:Assertion>';
	}

	/** Sign an assertion the way an IdP does: its ID kept, ds:Signature right after saml:Issuer. */
	private static function signed_assertion( string $label, string $name_id ): string {
		$doc = new DOMDocument();
		$doc->loadXML( self::assertion( $name_id ) );
		$root = $doc->documentElement;

		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		$dsig->addReference(
			$root,
			XMLSecurityDSig::SHA256,
			[ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ],
			[ 'id_name' => 'ID', 'overwrite' => false ]
		);

		$key = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
		$key->loadKey( self::$keys[ $label ][0] );
		$dsig->sign( $key );
		$dsig->add509Cert( self::$keys[ $label ][1], true );
		$dsig->insertSignature( $root, $root->firstChild->nextSibling );

		return $doc->saveXML( $root );
	}

	private static function response( string $inner ): string {
		return '<samlp:Response ' . self::NS . ' ID="_resp' . bin2hex( random_bytes( 6 ) ) . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" Destination="' . self::ACS . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>' . $inner . '</samlp:Response>';
	}

	/** A response whose assertion is signed by keypair $label. */
	private static function assertion_signed_by( string $label, string $name_id ): string {
		return self::response( self::signed_assertion( $label, $name_id ) );
	}

	/** A response whose envelope (root) is signed by keypair $label, the assertion unsigned. */
	private static function root_signed_by( string $label, string $name_id ): string {
		return \OneLogin\Saml2\Utils::addSign( self::response( self::assertion( $name_id ) ), self::$keys[ $label ][0], self::$keys[ $label ][1] );
	}

	/**
	 * The state php-saml leaves after it verified $xml with the configuration
	 * holding $configured certificates: the Auth, the posted SAMLResponse.
	 *
	 * @param string[] $configured Keypair labels configured on the site, primary first.
	 */
	private function verified_by( array $configured, string $xml, string $value = self::USER, ?string $format = self::EMAIL_FORMAT, string $entity = self::IDP, bool $operator_new = true ) {
		$this->set_operator_new( $configured, $operator_new );
		$_POST['SAMLResponse']      = base64_encode( $xml );
		$GLOBALS['__saml_instance'] = new class( self::settings( $configured, $entity ), $value, $format, $xml ) {
			public function __construct( private $settings, private $value, private $format, private $xml ) {}
			public function getNameId() { return $this->value; }
			public function getNameIdFormat() { return $this->format; }
			public function getSettings() { return $this->settings; }
			public function getLastRequestXML() { return ''; }
			public function getLastResponseXML() { return $this->xml; }
		};

		return $GLOBALS['__saml_instance'];
	}

	/**
	 * VIP_SAML_IDP_CERT_NEW as the operator sets it: the second configured
	 * certificate. With $operator_new false the second certificate is a
	 * metadata extra (pasted IdP metadata), and no operator source names it.
	 */
	private function set_operator_new( array $configured, bool $operator_new ): void {
		putenv( 'VIP_SAML_IDP_CERT_NEW' );

		if ( $operator_new && count( $configured ) > 1 ) {
			putenv( 'VIP_SAML_IDP_CERT_NEW=' . self::$keys[ $configured[1] ][1] );
		}
	}

	/** A sign-in with no response document to inspect (the Auth only reports its Settings and NameID). */
	private function verified_without_document( array $configured, string $value = self::USER, string $entity = self::IDP ) {
		$this->set_operator_new( $configured, true );
		$GLOBALS['__saml_instance'] = new class( self::settings( $configured, $entity ), $value ) {
			public function __construct( private $settings, private $value ) {}
			public function getNameId() { return $this->value; }
			public function getNameIdFormat() { return 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'; }
			public function getSettings() { return $this->settings; }
			public function getLastRequestXML() { return ''; }
			public function getLastResponseXML() { return ''; }
		};
	}

	private function user( int $id, string $email, array $roles = [], bool $super = false ): WP_User {
		$user                            = new WP_User( $id, $email );
		$user->roles                     = $roles;
		// The capabilities row WordPress keeps for these roles: the census reads it (0.14.0).
		if ( $roles ) {
			$GLOBALS['__wp_user_meta'][ $id ][ \WPVIP\SSO\Store\capabilities_key( get_current_blog_id() ) ] = array_fill_keys( $roles, true );
		}
		$user->user_login                = 'login' . $id;
		$GLOBALS['__wp_users'][ $email ] = $user;

		if ( $super ) {
			$GLOBALS['__wp_super_admins'][ $id ] = true;
		}

		return $user;
	}

	/** An ordinary account bound (first login) under IdP $entity and certificate $label. */
	private function bound_user( int $id = 7, string $label = 'a', string $email = self::USER, string $entity = self::IDP ): WP_User {
		$user = $this->user( $id, $email );
		$this->assertTrue( write_binding( $id, name_id_hash( $email, self::EMAIL_FORMAT ), 'first_login', false, $entity, self::fp( $label ) ) );
		$GLOBALS['__wp_write_calls'] = [];

		return $user;
	}

	/** The takeover mark, without a recorded write: an account the plugin has already seen sign in. These tests pin a sign-in's exact writes; the one-time reset is FirstLoginCredentialResetTest's subject. */
	private function settled( int $user_id ): void {
		$GLOBALS['__wp_user_meta'][ $user_id ]['_vip_sso_takeover'] = time();
	}

	private function writes(): array {
		return array_values( array_filter(
			$GLOBALS['__wp_write_calls'],
			static fn( $call ) => in_array( $call, [ 'add_user_meta', 'update_user_meta', 'delete_user_meta' ], true )
		) );
	}

	private static function audit_log_of( callable $fn ): string {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous = ini_set( 'error_log', $log );

		try {
			$fn();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$text = (string) file_get_contents( $log );
		unlink( $log );

		return $text;
	}

	private static function events( string $log, string $event ): array {
		$found = [];

		foreach ( explode( "\n", $log ) as $line ) {
			$at = strpos( $line, 'vip-sso audit ' );

			if ( false !== $at ) {
				$data = json_decode( substr( $line, $at + strlen( 'vip-sso audit ' ) ), true );

				if ( is_array( $data ) && ( $data['event'] ?? '' ) === $event ) {
					$found[] = $data;
				}
			}
		}

		return $found;
	}

	/** Run the sign-in check; return [ refusal code or 0, audit log ]. */
	private function sign_in( string $email = self::USER ): array {
		reset_request_state();
		$code = 0;
		$log  = self::audit_log_of( function () use ( $email, &$code ) {
			try {
				enforce_binding( null, $email, [], $email );
			} catch ( RuntimeException $e ) {
				$this->assertSame( self::MESSAGE, $e->getMessage(), 'the one message every identity refusal shares' );
				$code = $e->getCode();
			}
		} );

		return [ $code, $log ];
	}

	private function assert_refused_for_cert( int $code, string $log, int $user_id = 7 ): void {
		$this->assertSame( 400, $code );
		$this->assertSame(
			[ [ 'event' => 'identity_refused', 'reason' => 'idp_cert_mismatch', 'user_id' => $user_id, 'mode' => 'strict' ] ],
			self::events( $log, 'identity_refused' )
		);
		$this->assertStringNotContainsString( self::fp( 'a' ), $log, 'no fingerprint in the audit log' );
		$this->assertStringNotContainsString( self::fp( 'b' ), $log, 'no fingerprint in the audit log' );
	}

	// --- fingerprint and signer derivation -----------------------------------------

	public function test_fingerprint_is_sha256_of_the_der_for_a_pem_and_for_a_bare_body(): void {
		$pem  = self::$keys['a'][1];
		$body = trim( (string) preg_replace( '/-----(BEGIN|END) CERTIFICATE-----/', '', $pem ) );

		$this->assertSame( self::fp( 'a' ), signing_cert_fingerprint( $pem ) );
		$this->assertSame( self::fp( 'a' ), signing_cert_fingerprint( $body ) );
		$this->assertSame( self::fp( 'a' ), signing_cert_fingerprint( str_replace( "\n", "\r\n", $pem ) ) );
		$this->assertSame( '', signing_cert_fingerprint( 'not a certificate !!' ) );
		$this->assertSame( '', signing_cert_fingerprint( '' ) );
		$this->assertSame( '', signing_cert_fingerprint( [ 'x' ] ) );
		$this->assertNotSame( self::fp( 'a' ), self::fp( 'b' ) );
	}

	public function test_configured_certs_are_primary_first_without_duplicates(): void {
		$idp = [
			'x509cert'      => self::$keys['a'][1],
			'x509certMulti' => [ 'signing' => [ self::$keys['a'][1], self::$keys['b'][1] ] ],
		];

		$this->assertSame( [ self::fp( 'a' ), self::fp( 'b' ) ], array_keys( configured_signing_certs( $idp ) ) );
	}

	public function test_the_verifying_cert_is_found_for_an_assertion_signature_and_for_a_response_signature(): void {
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ) );
		$this->assertSame( [ self::fp( 'b' ) ], verified_certs()['signers'], 'assertion signed by the second configured cert' );
		$this->assertSame( [ self::fp( 'b' ) ], verified_certs()['rotation'] );

		$this->verified_by( [ 'a', 'b' ], self::root_signed_by( 'a', self::USER ) );
		$this->assertSame( [ self::fp( 'a' ) ], verified_certs()['signers'], 'response signed by the primary cert' );
	}

	public function test_a_cert_that_did_not_sign_is_not_a_signer(): void {
		// Configured A only; the response is signed by C. php-saml would have refused it; nothing is claimed here either.
		$this->verified_by( [ 'a' ], self::assertion_signed_by( 'c', self::USER ) );

		$this->assertSame( [], verified_certs()['signers'] );
	}

	public function test_no_response_document_means_no_signer(): void {
		$this->verified_without_document( [ 'a', 'b' ] );

		$this->assertSame( [ 'signers' => [], 'rotation' => [ self::fp( 'b' ) ], 'configured' => [ self::fp( 'a' ), self::fp( 'b' ) ] ], verified_certs() );
		$this->assertSame( [ 'signers' => [], 'rotation' => [], 'configured' => [] ], verified_certs( new stdClass() ) );
	}

	// --- recording ------------------------------------------------------------------

	public function test_first_login_records_the_fingerprint_of_the_cert_that_verified_alongside_the_entity_id(): void {
		$this->user( 7, self::USER );
		$this->verified_by( [ 'a' ], self::assertion_signed_by( 'a', self::USER ) );

		[ $code ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( self::fp( 'a' ), bound_cert( 7 ) );
		$this->assertSame( self::IDP, bound_idp( 7 ) );
		$this->assertSame( self::fp( 'a' ), stored_binding( 7 )['cert'] );
		$this->assertSame( self::fp( 'a' ), $GLOBALS['__wp_user_meta'][7][ self::CERT_META ] );
	}

	public function test_with_two_certs_configured_both_are_recorded_and_the_one_that_signed_is_the_newest(): void {
		$this->user( 7, self::USER );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ) );

		[ $code ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'a' ), self::fp( 'b' ) ], bound_certs( 7 ) );
		$this->assertSame( self::fp( 'b' ), bound_cert( 7 ), 'the newest is the one that verified' );
	}

	public function test_an_account_created_by_sso_is_bound_with_its_cert(): void {
		$user = $this->user( 9, 'new@corp.example' );
		$this->verified_by( [ 'a' ], self::assertion_signed_by( 'a', 'new@corp.example' ), 'new@corp.example' );

		reset_request_state();
		bind_created_account( $user );

		$this->assertSame( 'created', stored_binding( 9 )['source'] );
		$this->assertSame( self::fp( 'a' ), bound_cert( 9 ) );
	}

	public function test_an_approved_sign_in_replaces_the_binding_and_its_fingerprint(): void {
		$this->bound_user( 7, 'a' );
		approve_next_sign_in( 7, 15, self::IDP );
		// The IdP now signs with B (the operator approved a rebind after a mismatch).
		$this->verified_by( [ 'b' ], self::assertion_signed_by( 'b', self::USER ) );

		[ $code ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( 'approved', stored_binding( 7 )['source'] );
		$this->assertSame( self::fp( 'b' ), bound_cert( 7 ) );
	}

	// --- the mismatch ----------------------------------------------------------------

	public function test_a_response_verified_by_another_cert_under_the_same_entity_id_is_refused(): void {
		$this->bound_user( 7, 'a' );
		// A site config that copies the entityId and brings its own certificate.
		$this->verified_by( [ 'b' ], self::assertion_signed_by( 'b', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assert_refused_for_cert( $code, $log );
		$this->assertSame( [], $this->writes(), 'a refusal writes nothing' );
		$this->assertSame( self::fp( 'a' ), bound_cert( 7 ), 'the binding is unchanged' );
		$this->assertSame( [], self::events( $log, 'identity_binding_rotated' ) );
	}

	public function test_the_same_refusal_in_per_site_mode_with_the_entity_id_copied(): void {
		$this->per_site_network();
		$this->bound_user( 7, 'a' );
		$GLOBALS['__wp_current_blog'] = 2;
		$this->verified_by( [ 'b' ], self::assertion_signed_by( 'b', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assert_refused_for_cert( $code, $log );
		$this->assertSame( self::fp( 'a' ), bound_cert( 7 ) );
	}

	public function test_the_same_cert_still_signs_in_and_writes_nothing(): void {
		$this->bound_user( 7, 'a' );
		$this->settled( 7 );
		$this->verified_by( [ 'a' ], self::assertion_signed_by( 'a', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [], $this->writes() );
		$this->assertSame( [], self::events( $log, 'identity_refused' ) );
	}

	public function test_a_privileged_account_is_held_to_its_cert_too(): void {
		$this->user( 8, self::ADMIN, [ 'administrator' ] );
		$this->assertTrue( write_binding( 8, name_id_hash( self::ADMIN, self::EMAIL_FORMAT ), 'operator', false, self::IDP, self::fp( 'a' ) ) );
		$this->verified_by( [ 'b' ], self::assertion_signed_by( 'b', self::ADMIN ), self::ADMIN );

		[ $code, $log ] = $this->sign_in( self::ADMIN );

		$this->assert_refused_for_cert( $code, $log, 8 );
	}

	public function test_a_wrong_nameid_is_still_identity_mismatch_not_a_cert_refusal(): void {
		$this->bound_user( 7, 'a' );
		$this->verified_by( [ 'a' ], self::assertion_signed_by( 'a', 'other@corp.example' ), 'other@corp.example' );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 400, $code );
		$this->assertSame( 'identity_mismatch', self::events( $log, 'identity_refused' )[0]['reason'] );
	}

	/**
	 * (red team VAL-01). This test used to pin that a transient NameID on a bound account was held
	 * to the binding's certificate only: refused `idp_cert_mismatch` under another certificate, accepted under its
	 * own with no NameID comparison. That acceptance is the finding. A bound account is now refused for a transient
	 * NameID whatever certificate verified it, before the certificate is looked at, and still nothing is written.
	 */
	public function test_a_transient_nameid_on_a_bound_account_is_refused_whatever_certificate_verified_it(): void {
		$this->bound_user( 7, 'a' );

		foreach ( [ 'b', 'a' ] as $signed_by ) {
			$this->verified_by( [ $signed_by ], self::assertion_signed_by( $signed_by, 'x' ), 'x', self::TRANSIENT );

			[ $code, $log ] = $this->sign_in();

			$this->assertSame( 400, $code, "signed by $signed_by" );
			$this->assertSame(
				[
					[
						'event'   => 'identity_refused',
						'reason'  => 'identity_mismatch',
						'user_id' => 7,
						'mode'    => 'strict',
						'detail'  => 'name_id_format',
					],
				],
				self::events( $log, 'identity_refused' ),
				"signed by $signed_by"
			);
			$this->assertSame( [], $this->writes(), 'and a transient sign-in still writes nothing' );
		}
	}

	public function test_a_bound_cert_with_no_determinable_signer_is_refused(): void {
		$this->bound_user( 7, 'a' );
		$this->verified_without_document( [ 'a' ] );

		[ $code, $log ] = $this->sign_in();

		$this->assert_refused_for_cert( $code, $log );
		$this->assertSame( [], $this->writes() );
	}

	// --- rotation --------------------------------------------------------------------

	public function test_the_rotation_cert_is_accepted_and_the_binding_moves_to_it(): void {
		$this->bound_user( 7, 'a' );
		// VIP_SAML_IDP_CERT = A, VIP_SAML_IDP_CERT_NEW = B; the IdP now signs with B.
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( self::fp( 'b' ), bound_cert( 7 ) );
		$this->assertSame( [ [ 'event' => 'identity_binding_rotated', 'user_id' => 7, 'cert_source' => 'rotation' ] ], self::events( $log, 'identity_binding_rotated' ) );
		$this->assertSame( [], self::events( $log, 'identity_refused' ) );
		$this->assertStringNotContainsString( self::fp( 'b' ), $log );
	}

	public function test_during_the_window_the_old_cert_still_signs_in_and_the_set_gains_the_rotation_cert(): void {
		$this->bound_user( 7, 'a' );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'a', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'a' ), self::fp( 'b' ) ], bound_certs( 7 ) );
		$this->assertSame( [ [ 'event' => 'identity_binding_rotated', 'user_id' => 7, 'cert_source' => 'primary' ] ], self::events( $log, 'identity_binding_rotated' ) );
	}

	public function test_a_second_sign_in_with_an_unchanged_set_writes_and_audits_nothing(): void {
		$this->bound_user( 7, 'a' );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'a', self::USER ) );
		$this->sign_in();
		$GLOBALS['__wp_write_calls'] = [];

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [], $this->writes() );
		$this->assertSame( [], self::events( $log, 'identity_binding_rotated' ) );
	}

	// --- rollback (F-03) ---------------------------------------------------------------

	public function test_a_rollback_to_the_primary_cert_after_the_binding_moved_is_accepted(): void {
		$this->bound_user( 7, 'a' );
		// The window: A primary, B rotation; the IdP signs with B and the binding takes B.
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ) );
		$this->sign_in();
		$this->assertSame( self::fp( 'b' ), bound_cert( 7 ) );

		// The IdP rolls back: the site still configures A and B, and A signs.
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'a', self::USER ) );
		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code, 'the site still trusts the cert that signed' );
		$this->assertSame( [], self::events( $log, 'identity_refused' ) );
		$this->assertSame( [], self::events( $log, 'identity_binding_rotated' ), 'the set did not change' );
	}

	public function test_a_rollback_after_the_rotation_cert_was_dropped_is_accepted_when_the_site_configured_it_at_a_sign_in(): void {
		$this->bound_user( 7, 'a' );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ) );
		$this->sign_in();

		// The operator removed VIP_SAML_IDP_CERT_NEW; the IdP rolled back to A.
		$this->verified_by( [ 'a' ], self::assertion_signed_by( 'a', self::USER ) );
		[ $code ] = $this->sign_in();

		$this->assertSame( 0, $code );
	}

	public function test_a_never_configured_cert_is_still_refused_after_a_rollback(): void {
		$this->bound_user( 7, 'a' );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ) );
		$this->sign_in();

		// A copied entityId with a certificate this binding never saw.
		$this->verified_by( [ 'c' ], self::assertion_signed_by( 'c', self::USER ) );
		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 400, $code );
		$this->assertSame( 'idp_cert_mismatch', self::events( $log, 'identity_refused' )[0]['reason'] );
		$this->assertSame( [ self::fp( 'a' ), self::fp( 'b' ) ], bound_certs( 7 ), 'a refusal writes nothing' );
	}

	// --- metadata extras (verify r2 G-03) ---------------------------------------------

	public function test_a_copied_entity_id_with_the_real_cert_and_its_own_in_pasted_metadata_is_refused(): void {
		$this->per_site_network();
		$this->bound_user( 7, 'a' );
		// A sibling site's pasted metadata copies the entityId and lists [real cert A, own cert B]; B signs.
		// VIP_SAML_IDP_CERT_NEW is not set: B comes only from the metadata.
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP, false );

		[ $code, $log ] = $this->sign_in();

		$this->assert_refused_for_cert( $code, $log );
		$this->assertSame( [ self::fp( 'a' ) ], bound_certs( 7 ), 'the set is unchanged' );
		$this->assertSame( [], self::events( $log, 'identity_binding_rotated' ) );
	}

	public function test_a_metadata_extra_cert_is_not_recorded_when_the_primary_cert_signs(): void {
		$this->bound_user( 7, 'a' );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'a', self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP, false );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'a' ) ], bound_certs( 7 ) );
		$this->assertSame( [], self::events( $log, 'identity_binding_rotated' ) );
	}

	public function test_the_set_to_record_holds_only_the_primary_cert_when_no_operator_cert_is_set(): void {
		$this->user( 7, self::USER );
		$this->verified_by( [ 'a', 'b', 'c' ], self::assertion_signed_by( 'a', self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP, false );

		$certs = verified_certs();

		$this->assertSame( [ self::fp( 'a' ) ], $certs['configured'] );
		$this->assertSame( [], $certs['rotation'] );
	}

	public function test_the_operator_cert_is_the_only_rotation_cert_when_metadata_lists_more(): void {
		$this->verified_by( [ 'a', 'b', 'c' ], self::assertion_signed_by( 'b', self::USER ) );

		$certs = verified_certs();

		$this->assertSame( [ self::fp( 'b' ) ], $certs['rotation'] );
		$this->assertSame( [ self::fp( 'a' ), self::fp( 'b' ) ], $certs['configured'], 'the third cert is a metadata extra' );
	}

	// --- (plan 0.13.0 section 3.4, decision D8): a metadata extra is recorded alone ---

	/** The three shapes a site has: one IdP (single site, network mode) or one per site. */
	public static function site_modes(): array {
		return [
			'single site'  => [ 'single' ],
			'network mode' => [ 'network' ],
			'per-site'     => [ 'per_site' ],
		];
	}

	/** The two shapes with one IdP, where an entityId change is a migration and not another IdP. */
	public static function one_idp_modes(): array {
		return [
			'single site'  => [ 'single' ],
			'network mode' => [ 'network' ],
		];
	}

	private function site_mode( string $mode ): void {
		if ( 'network' === $mode ) {
			$GLOBALS['__wp_is_multisite'] = true;
			add_filter( 'wpsimplesaml_network_activated', '__return_true', 10 );
		} elseif ( 'per_site' === $mode ) {
			$this->per_site_network();
		}

		$this->assertSame( 'per_site' === $mode, \WPVIP\SSO\Identity\idp_scoped() );
	}

	/** The one `identity_bound` line of a log, after asserting it carries no fingerprint. */
	private function bound_line( string $log ): array {
		$bound = self::events( $log, 'identity_bound' );

		$this->assertCount( 1, $bound );

		foreach ( array_keys( self::$keys ) as $label ) {
			$this->assertStringNotContainsString( self::fp( $label ), $log, 'no fingerprint in the audit log' );
		}

		return $bound[0];
	}

	// Rule 1: the primary or VIP_SAML_IDP_CERT_NEW signs: the configured set, signer last, as before.

	public function test_rule_1_a_first_bind_signed_by_the_primary_records_the_configured_set_labeled_primary(): void {
		$this->user( 7, self::USER );
		// VIP_SAML_IDP_CERT_NEW is B; C is a metadata extra that signs nothing.
		$this->verified_by( [ 'a', 'b', 'c' ], self::assertion_signed_by( 'a', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'b' ), self::fp( 'a' ) ], bound_certs( 7 ), 'primary and operator rotation certificate, the signer last' );
		$this->assertSame( 'primary', $this->bound_line( $log )['cert_source'] ?? null );
	}

	public function test_rule_1_a_first_bind_signed_by_the_operator_rotation_cert_records_the_configured_set_labeled_rotation(): void {
		$this->user( 7, self::USER );
		$this->verified_by( [ 'a', 'b', 'c' ], self::assertion_signed_by( 'b', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'a' ), self::fp( 'b' ) ], bound_certs( 7 ) );
		$this->assertSame( 'rotation', $this->bound_line( $log )['cert_source'] ?? null );
	}

	public function test_rule_1_an_operator_bind_has_no_certificate_and_no_cert_source(): void {
		$this->user( 7, self::USER );

		$log = self::audit_log_of( function () {
			$this->assertTrue( write_binding( 7, name_id_hash( self::USER, self::EMAIL_FORMAT ), 'operator', false, self::IDP ) );
		} );

		$this->assertArrayNotHasKey( 'cert_source', $this->bound_line( $log ) );
	}

	// Rule 2: a metadata extra signs a set written from nothing: the set is the signer alone.

	/** @dataProvider site_modes */
	public function test_rule_2_a_first_bind_signed_by_a_metadata_extra_records_it_alone( string $mode ): void {
		$this->site_mode( $mode );
		$this->user( 7, self::USER );
		// Pasted metadata lists [A, B]; no operator rotation certificate; the extra B signs the first bind.
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP, false );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'b' ) ], bound_certs( 7 ), '0.12.1 records [A, B]' );
		$this->assertSame( 'metadata_extra', $this->bound_line( $log )['cert_source'] ?? null );
	}

	public function test_rule_2_a_metadata_signer_is_recorded_alone_even_with_an_operator_rotation_cert_configured(): void {
		$this->user( 7, self::USER );
		// VIP_SAML_IDP_CERT_NEW is B; C is a metadata extra and signs.
		$this->verified_by( [ 'a', 'b', 'c' ], self::assertion_signed_by( 'c', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'c' ) ], bound_certs( 7 ), '0.12.1 records [A, B, C]' );
		$this->assertSame( 'metadata_extra', $this->bound_line( $log )['cert_source'] ?? null );
	}

	public function test_rule_2_an_account_created_by_sso_under_a_metadata_extra_records_it_alone(): void {
		$user = $this->user( 9, 'new@corp.example' );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', 'new@corp.example' ), 'new@corp.example', self::EMAIL_FORMAT, self::IDP, false );

		reset_request_state();
		$log = self::audit_log_of( static fn() => bind_created_account( $user ) );

		$this->assertSame( [ self::fp( 'b' ) ], bound_certs( 9 ), '0.12.1 records [A, B]' );
		$line = $this->bound_line( $log );
		$this->assertSame( 'created', $line['source'] );
		$this->assertSame( 'metadata_extra', $line['cert_source'] ?? null );
	}

	public function test_rule_2_an_approved_sign_in_under_a_metadata_extra_records_it_alone(): void {
		$this->bound_user( 7, 'a' );
		approve_next_sign_in( 7, 15, self::IDP );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP, false );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( 'approved', stored_binding( 7 )['source'] );
		$this->assertSame( [ self::fp( 'b' ) ], bound_certs( 7 ), '0.12.1 records [A, B]' );
		$this->assertSame( 'metadata_extra', $this->bound_line( $log )['cert_source'] ?? null );
	}

	public function test_rule_2_an_operator_bound_account_first_signed_by_a_metadata_extra_records_it_alone(): void {
		$this->user( 8, self::ADMIN, [ 'administrator' ] );
		write_binding( 8, name_id_hash( self::ADMIN, self::EMAIL_FORMAT ), 'operator', false, self::IDP );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::ADMIN ), self::ADMIN, self::EMAIL_FORMAT, self::IDP, false );

		[ $code ] = $this->sign_in( self::ADMIN );

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'b' ) ], bound_certs( 8 ), '0.12.1 records [A, B]' );
	}

	public function test_a_first_bind_never_records_an_unused_metadata_extra_when_the_primary_signs(): void {
		$this->user( 7, self::USER );
		$this->verified_by( [ 'a', 'b', 'c' ], self::assertion_signed_by( 'a', self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP, false );

		[ $code ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'a' ) ], bound_certs( 7 ) );
	}

	/** @dataProvider one_idp_modes */
	public function test_rule_2_an_entity_id_change_signed_by_a_metadata_extra_records_it_alone( string $mode ): void {
		$this->site_mode( $mode );
		$this->bound_user( 7, 'a', self::USER, self::IDP );
		// The new IdP's pasted metadata lists [A, B, C] and no operator cert; C signs.
		$this->verified_by( [ 'a', 'b', 'c' ], self::assertion_signed_by( 'c', self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP_MOVED, false );

		[ $code ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( self::IDP_MOVED, bound_idp( 7 ) );
		$this->assertSame( [ self::fp( 'c' ) ], bound_certs( 7 ), '0.12.1 records [A, C]' );
	}

	// Rule 3: same entity, the signer is an extra already in the set: accepted, the set unchanged.

	/** @dataProvider site_modes */
	public function test_rule_3_a_second_sign_in_by_the_extra_leaves_the_set_alone_and_the_primary_is_then_refused( string $mode ): void {
		$this->site_mode( $mode );
		$this->bound_user( 7, 'b' );
		$this->settled( 7 );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP, false );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'b' ) ], bound_certs( 7 ), '0.12.1 unions the primary in: [B, A]' );
		$this->assertSame( [], $this->writes(), 'nothing to write' );
		$this->assertSame( [], self::events( $log, 'identity_binding_rotated' ) );

		// The IdP now signs with the primary A, which the binding never recorded.
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'a', self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP, false );

		[ $code, $log ] = $this->sign_in();

		$this->assert_refused_for_cert( $code, $log );
		$this->assertSame( [ self::fp( 'b' ) ], bound_certs( 7 ), 'a refusal writes nothing' );
		$this->assertSame( [], $this->writes() );
	}

	public function test_rule_3_the_whole_d8_sequence_from_the_first_bind(): void {
		$this->user( 7, self::USER );
		$sign = function ( string $label ): array {
			$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( $label, self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP, false );

			return $this->sign_in();
		};

		$this->assertSame( 0, $sign( 'b' )[0], 'first bind under the extra' );
		$this->assertSame( [ self::fp( 'b' ) ], bound_certs( 7 ) );
		$this->assertSame( 0, $sign( 'b' )[0], 'the extra again' );
		$this->assertSame( [ self::fp( 'b' ) ], bound_certs( 7 ) );

		[ $code, $log ] = $sign( 'a' );

		$this->assert_refused_for_cert( $code, $log );
		$this->assertSame( [ self::fp( 'b' ) ], bound_certs( 7 ) );
	}

	public function test_rule_3_the_decision_for_an_extra_in_the_set_writes_nothing(): void {
		$certs = [ 'signers' => [ self::fp( 'b' ) ], 'rotation' => [], 'configured' => [ self::fp( 'a' ) ] ];

		$decision = refresh_decision( [ 'certs' => [ self::fp( 'b' ) ], 'idp' => self::IDP, 'indexed' => true ], self::IDP, $certs );

		$this->assertSame( '', $decision['refuse'] );
		$this->assertSame( [ self::fp( 'b' ) ], $decision['certs'] );
		$this->assertFalse( $decision['rotated'] );
		$this->assertFalse( $decision['write'] );
	}

	// Rule 4: an entityId change with no determinable signer is refused, the set untouched.

	/** @dataProvider one_idp_modes */
	public function test_rule_4_an_entity_id_change_with_no_determinable_signer_is_refused_and_the_set_is_intact( string $mode ): void {
		$this->site_mode( $mode );
		$this->bound_user( 7, 'a', self::USER, self::IDP );
		$this->verified_without_document( [ 'a' ], self::USER, self::IDP_MOVED );

		[ $code, $log ] = $this->sign_in();

		$this->assert_refused_for_cert( $code, $log );
		$this->assertSame( [ self::fp( 'a' ) ], bound_certs( 7 ), '0.12.1 deletes the set and accepts' );
		$this->assertSame( self::IDP, bound_idp( 7 ), 'the recorded IdP does not move either' );
		$this->assertSame( [], $this->writes(), 'a refusal writes nothing' );
		$this->assertSame( [], self::events( $log, 'identity_binding_rotated' ) );
	}

	public function test_rule_4_the_decision_refuses_before_any_write(): void {
		$none = [ 'signers' => [], 'rotation' => [], 'configured' => [ self::fp( 'a' ) ] ];

		$decision = refresh_decision( [ 'certs' => [ self::fp( 'a' ) ], 'idp' => self::IDP, 'indexed' => true ], self::IDP_MOVED, $none );

		$this->assertSame( 'idp_cert_mismatch', $decision['refuse'] );
		$this->assertSame( [], $decision['extra'] );
		$this->assertFalse( $decision['write'] );
		$this->assertSame( '', $decision['idp'] );
	}

	// Rule 5: `cert_source` on identity_binding_rotated, a fixed label.

	public function test_rule_5_a_rotation_line_says_which_kind_of_certificate_verified(): void {
		$this->bound_user( 7, 'a' );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame(
			[ [ 'event' => 'identity_binding_rotated', 'user_id' => 7, 'cert_source' => 'rotation' ] ],
			self::events( $log, 'identity_binding_rotated' )
		);

		$this->bound_user( 8, 'a', self::ADMIN );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'a', self::ADMIN ), self::ADMIN );

		[ $code, $log ] = $this->sign_in( self::ADMIN );

		$this->assertSame( 0, $code );
		$this->assertSame(
			[ [ 'event' => 'identity_binding_rotated', 'user_id' => 8, 'cert_source' => 'primary' ] ],
			self::events( $log, 'identity_binding_rotated' )
		);
		$this->assertStringNotContainsString( self::fp( 'a' ), $log );
		$this->assertStringNotContainsString( self::fp( 'b' ), $log );
	}

	public function test_rule_5_the_label_is_one_of_three_and_never_taken_from_the_caller(): void {
		$this->assertSame( [ 'primary', 'rotation', 'metadata_extra' ], CERT_SOURCES );

		$certs = [ 'signers' => [ self::fp( 'c' ) ], 'rotation' => [ self::fp( 'b' ) ], 'configured' => [ self::fp( 'a' ), self::fp( 'b' ) ] ];

		$this->assertSame( 'metadata_extra', cert_source( $certs ) );
		$this->assertSame( 'primary', cert_source( $certs, self::fp( 'a' ) ) );
		$this->assertSame( 'rotation', cert_source( $certs, self::fp( 'b' ) ) );
		$this->assertSame( '', cert_source( [ 'signers' => [], 'rotation' => [], 'configured' => [ self::fp( 'a' ) ] ] ), 'no signer, no label' );

		$this->user( 7, self::USER );
		$log = self::audit_log_of( function () {
			$this->assertTrue( write_binding( 7, name_id_hash( self::USER, self::EMAIL_FORMAT ), 'first_login', false, self::IDP, self::fp( 'a' ), self::fp( 'a' ) ) );
		} );

		$this->assertArrayNotHasKey( 'cert_source', self::events( $log, 'identity_bound' )[0], 'a value outside the list is dropped' );
	}

	public function test_an_entity_id_change_keeps_the_operator_rotation_cert_and_no_metadata_extra(): void {
		$this->bound_user( 7, 'a', self::USER, self::IDP );
		$this->verified_by( [ 'a', 'b', 'c' ], self::assertion_signed_by( 'b', self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP_MOVED );

		[ $code ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'a' ), self::fp( 'b' ) ], bound_certs( 7 ), 'primary and operator cert; the metadata extra C is not recorded' );
	}

	public function test_the_set_is_capped_at_four_and_the_oldest_is_dropped(): void {
		$this->bound_user( 7, 'a' );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ) );
		$this->sign_in();
		$this->verified_by( [ 'b', 'c' ], self::assertion_signed_by( 'c', self::USER ) );
		$this->sign_in();
		$this->assertSame( [ self::fp( 'a' ), self::fp( 'b' ), self::fp( 'c' ) ], bound_certs( 7 ) );

		$this->verified_by( [ 'c', 'd' ], self::assertion_signed_by( 'd', self::USER ) );
		$this->sign_in();
		$this->verified_by( [ 'd', 'e' ], self::assertion_signed_by( 'e', self::USER ) );
		[ $code ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( CERT_SET_MAX, count( bound_certs( 7 ) ) );
		$this->assertSame( [ self::fp( 'b' ), self::fp( 'c' ), self::fp( 'd' ), self::fp( 'e' ) ], bound_certs( 7 ), 'A, the oldest, is gone' );
	}

	public function test_a_0_9_0_single_fingerprint_reads_as_a_set_of_one_and_grows_at_the_next_sign_in(): void {
		$this->user( 7, self::USER );
		write_binding( 7, name_id_hash( self::USER, self::EMAIL_FORMAT ), 'first_login', false, self::IDP );
		$GLOBALS['__wp_user_meta'][7][ self::CERT_META ] = self::fp( 'a' );
		$this->assertSame( [ self::fp( 'a' ) ], stored_binding( 7 )['certs'] );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'a', self::USER ) );

		[ $code ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [ self::fp( 'a' ), self::fp( 'b' ) ], bound_certs( 7 ) );
	}

	public function test_after_the_window_a_rotated_account_signs_in_with_the_new_cert_alone(): void {
		$this->bound_user( 7, 'a' );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::USER ) );
		$this->sign_in();

		// The operator makes B the VIP_SAML_IDP_CERT and drops VIP_SAML_IDP_CERT_NEW.
		$this->verified_by( [ 'b' ], self::assertion_signed_by( 'b', self::USER ) );
		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( [], self::events( $log, 'identity_refused' ) );
	}

	public function test_swapping_the_primary_cert_without_the_rotation_window_is_refused(): void {
		$this->bound_user( 7, 'a' );
		$this->verified_by( [ 'b' ], self::assertion_signed_by( 'b', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assert_refused_for_cert( $code, $log );
	}

	public function test_the_primary_cert_is_never_a_rotation_target(): void {
		// Bound under C. The site's primary cert is A and its rotation cert is B; a response signed by A alone is not a rotation.
		$this->bound_user( 7, 'c' );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'a', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 400, $code );
		$this->assertSame( 'idp_cert_mismatch', self::events( $log, 'identity_refused' )[0]['reason'] );
		$this->assertSame( [], self::events( $log, 'identity_binding_rotated' ) );
		$this->assertSame( self::fp( 'c' ), bound_cert( 7 ) );
	}

	// --- legacy and migration ---------------------------------------------------------

	public function test_a_binding_with_no_fingerprint_records_it_at_the_next_sign_in_without_a_lockout(): void {
		$this->user( 7, self::USER );
		write_binding( 7, name_id_hash( self::USER, self::EMAIL_FORMAT ), 'first_login', false, self::IDP );
		$this->assertSame( '', bound_cert( 7 ), 'as 0.8.0 left it' );
		$this->verified_by( [ 'a' ], self::assertion_signed_by( 'a', self::USER ) );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( self::fp( 'a' ), bound_cert( 7 ) );
		$this->assertSame( [], self::events( $log, 'identity_refused' ) );
		$this->assertSame( [], self::events( $log, 'identity_binding_rotated' ), 'recording is not a rotation' );
	}

	public function test_an_operator_bound_administrator_with_no_fingerprint_records_it_at_its_next_sign_in(): void {
		$this->user( 8, self::ADMIN, [ 'administrator' ] );
		write_binding( 8, name_id_hash( self::ADMIN, self::EMAIL_FORMAT ), 'operator', false, self::IDP );
		$this->verified_by( [ 'a', 'b' ], self::assertion_signed_by( 'b', self::ADMIN ), self::ADMIN );

		[ $code ] = $this->sign_in( self::ADMIN );

		$this->assertSame( 0, $code );
		$this->assertSame( self::fp( 'b' ), bound_cert( 8 ), 'whatever configured cert verified this first sign-in' );
	}

	public function test_a_binding_with_no_fingerprint_and_no_determinable_signer_passes_and_records_nothing(): void {
		$this->user( 7, self::USER );
		write_binding( 7, name_id_hash( self::USER, self::EMAIL_FORMAT ), 'first_login', false, self::IDP );
		$this->verified_without_document( [ 'a' ] );

		[ $code ] = $this->sign_in();

		$this->assertSame( 0, $code, 'no lockout' );
		$this->assertSame( '', bound_cert( 7 ) );
	}

	public function test_an_idp_migration_on_a_single_site_moves_the_fingerprint_with_the_entity_id(): void {
		$this->bound_user( 7, 'a', self::USER, self::IDP );
		$this->verified_by( [ 'b' ], self::assertion_signed_by( 'b', self::USER ), self::USER, self::EMAIL_FORMAT, self::IDP_MOVED );

		[ $code, $log ] = $this->sign_in();

		$this->assertSame( 0, $code, 'one IdP, its entityId changed: the migration 0.8.0 already accepts' );
		$this->assertSame( self::IDP_MOVED, bound_idp( 7 ) );
		$this->assertSame( self::fp( 'b' ), bound_cert( 7 ) );
		$this->assertSame( [], self::events( $log, 'identity_refused' ) );
	}

	public function test_off_mode_checks_nothing(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$this->bound_user( 7, 'a' );
		$this->verified_by( [ 'b' ], self::assertion_signed_by( 'b', self::USER ) );

		[ $code ] = $this->sign_in();

		$this->assertSame( 0, $code );
		$this->assertSame( self::fp( 'a' ), bound_cert( 7 ) );
	}

	// --- races -------------------------------------------------------------------------

	public function test_a_request_that_loses_the_cert_row_to_one_verified_by_another_cert_is_refused(): void {
		$this->user( 7, self::USER );
		$this->verified_by( [ 'a' ], self::assertion_signed_by( 'a', self::USER ) );
		// Another request, verified by B, records its fingerprint right after this one added the hash.
		$GLOBALS['__after_add_user_meta'] = [
			'_vip_saml_name_id_hash',
			static function () {
				$GLOBALS['__wp_user_meta'][7]['_vip_saml_name_id_cert'] = (string) openssl_x509_fingerprint( IdentityIdpCertTest::cert_of( 'b' ), 'sha256' );
			},
		];

		[ $code, $log ] = $this->sign_in();

		$this->assert_refused_for_cert( $code, $log );
		$this->assertSame( self::fp( 'b' ), bound_cert( 7 ), 'the winner of the row keeps it' );
	}

	/** The certificate of a keypair label (for the race closure above). */
	public static function cert_of( string $label ): string {
		return self::$keys[ $label ][1];
	}

	/**
	 * A lost race for the certificate row fails the write. changed how the foreign row gets there:
	 * it used to be planted on the unbound account before the write, and a certificate row on an account with no
	 * binding is now removed before a binding is written (the next test; red team VAL-04). So the other request's
	 * row lands where a race puts it, after this request's binding row.
	 */
	public function test_write_binding_fails_when_the_cert_row_is_taken_by_another_value(): void {
		$this->user( 7, self::USER );
		$GLOBALS['__after_add_user_meta'] = [
			'_vip_saml_name_id_hash',
			static function () {
				$GLOBALS['__wp_user_meta'][7]['_vip_saml_name_id_cert'] = (string) openssl_x509_fingerprint( IdentityIdpCertTest::cert_of( 'b' ), 'sha256' );
			},
		];

		$this->assertFalse( write_binding( 7, name_id_hash( self::USER, self::EMAIL_FORMAT ), 'first_login', false, self::IDP, self::fp( 'a' ) ) );
		$this->assertSame( self::fp( 'b' ), bound_cert( 7 ), 'the winner of the row keeps it' );
	}

	/** (red team VAL-04, V-05b): a certificate or IdP row left on an account with no binding joins no binding. */
	public function test_a_certificate_row_left_on_an_unbound_account_is_removed_before_a_binding_is_written(): void {
		$this->user( 7, self::USER );
		$GLOBALS['__wp_user_meta'][7][ self::CERT_META ]         = self::fp( 'b' );
		$GLOBALS['__wp_user_meta'][7]['_vip_saml_name_id_idp'] = 'https://other-idp.example/realm';

		$this->assertTrue( write_binding( 7, name_id_hash( self::USER, self::EMAIL_FORMAT ), 'first_login', false, self::IDP, self::fp( 'a' ) ) );
		$this->assertSame( [ self::fp( 'a' ) ], bound_certs( 7 ), 'the set is this binding\'s own' );
		$this->assertSame( [ self::IDP ], vip_sso_test_meta_values( 7, '_vip_saml_name_id_idp' ), 'and so is the IdP' );
	}

	// --- clearing --------------------------------------------------------------------

	public function test_replace_clears_the_fingerprint_with_the_binding_and_an_operator_bind_records_none(): void {
		$this->bound_user( 7, 'a' );

		$this->assertTrue( write_binding( 7, name_id_hash( self::USER, self::EMAIL_FORMAT ), 'operator', true, self::IDP ) );
		$this->assertSame( '', bound_cert( 7 ), 'the old fingerprint is gone and the operator write has no response to read one from' );
		$this->assertArrayNotHasKey( self::CERT_META, $GLOBALS['__wp_user_meta'][7] );
	}

	public function test_clear_binding_removes_the_fingerprint(): void {
		$this->bound_user( 7, 'a' );

		clear_binding( 7 );

		$this->assertSame( '', bound_cert( 7 ) );
		$this->assertSame( 'none', stored_binding( 7 )['state'] );
	}

	public function test_a_stored_value_that_is_not_a_fingerprint_reads_as_none(): void {
		$this->bound_user( 7, 'a' );
		$GLOBALS['__wp_user_meta'][7][ self::CERT_META ] = "\x1b[31mnot a hash";

		$this->assertSame( '', bound_cert( 7 ) );
	}

	// --- CLI -------------------------------------------------------------------------

	private function run_command( callable $command ): array {
		$GLOBALS['__wp_cli_output'] = [];
		$error                      = null;

		self::audit_log_of( function () use ( $command, &$error ) {
			try {
				$command();
			} catch ( WP_CLI_Recorder_Exit $e ) {
				$error = $e->getMessage();
			}
		} );

		return [ 'out' => $GLOBALS['__wp_cli_output'], 'error' => $error, 'text' => (string) json_encode( $GLOBALS['__wp_cli_output'] ) ];
	}

	public function test_cli_bindings_shows_the_short_fingerprint_and_a_dash_when_none(): void {
		$this->user( 10, 'a1@corp.example', [ 'administrator' ] );
		$this->user( 11, 'a2@corp.example', [ 'administrator' ] );
		$this->user( 12, 'a3@corp.example', [ 'administrator' ] );
		write_binding( 10, name_id_hash( 'a1@corp.example', self::EMAIL_FORMAT ), 'operator', false, self::IDP, self::fp( 'a' ) );
		write_binding( 11, name_id_hash( 'a2@corp.example', self::EMAIL_FORMAT ), 'operator', false, self::IDP );
		write_binding( 12, name_id_hash( 'a3@corp.example', self::EMAIL_FORMAT ), 'operator', false, self::IDP, self::fp( 'b' ) );
		// A value that is not a fingerprint (hand-edited meta) never reaches the terminal.
		$GLOBALS['__wp_user_meta'][12][ self::CERT_META ] = "\x1b]0;owned\x07";

		$run = $this->run_command( static function () {
			( new \WPVIP\SSO\CLI() )->bindings( [], [ 'status' => 'all', 'format' => 'json' ] );
		} );

		$this->assertSame( [ 'ID', 'roles', 'status', 'source', 'bound_at', 'pending_until', 'idp', 'entity_id', 'cert' ], $run['out'][0][3] );
		$rows = array_column( $run['out'][0][2], null, 'ID' );
		$this->assertSame( substr( self::fp( 'a' ), 0, 12 ), $rows[10]['cert'] );
		$this->assertSame( 12, strlen( $rows[10]['cert'] ) );
		$this->assertSame( '-', $rows[11]['cert'], 'none recorded yet' );
		$this->assertSame( '-', $rows[12]['cert'], 'a malformed stored value reads as none' );
		$this->assertStringNotContainsString( self::fp( 'a' ), $run['text'], 'the short form only' );
		$this->assertStringNotContainsString( "\x1b", $run['text'] );
	}

	public function test_cli_bindings_shows_the_newest_short_fingerprint_and_the_number_of_others(): void {
		$this->user( 10, 'a1@corp.example', [ 'administrator' ] );
		write_binding( 10, name_id_hash( 'a1@corp.example', self::EMAIL_FORMAT ), 'operator', false, self::IDP, [ self::fp( 'a' ), self::fp( 'b' ) ] );

		$run  = $this->run_command( static function () {
			( new \WPVIP\SSO\CLI() )->bindings( [], [ 'status' => 'all', 'format' => 'json' ] );
		} );
		$rows = array_column( $run['out'][0][2], null, 'ID' );

		$this->assertSame( substr( self::fp( 'b' ), 0, 12 ) . ' (+1)', $rows[10]['cert'] );
		$this->assertStringNotContainsString( self::fp( 'b' ), $run['text'] );
	}

	public function test_cli_bind_replace_clears_the_fingerprint_and_unbind_clears_it(): void {
		$this->user( 12, 'admin@corp.example', [ 'administrator' ] );
		write_binding( 12, name_id_hash( 'admin@corp.example', self::EMAIL_FORMAT ), 'operator', false, self::IDP, self::fp( 'a' ) );

		$run = $this->run_command( static function () {
			( new \WPVIP\SSO\CLI() )->bind( [ '12' ], [ 'name-id' => 'admin@corp.example', 'replace' => true ] );
		} );

		$this->assertNull( $run['error'] );
		$this->assertSame( '', bound_cert( 12 ) );

		$GLOBALS['__wp_user_meta'][12][ self::CERT_META ] = self::fp( 'a' );
		$this->run_command( static function () {
			( new \WPVIP\SSO\CLI() )->unbind( [ '12' ], [ 'yes' => true ] );
		} );
		$this->assertSame( '', bound_cert( 12 ) );
	}
}
