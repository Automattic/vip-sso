<?php
/**
 * PA-vip-sso-183 (plan 0.15.0 section 3.6, decisions D-M1 and D-M2): IdP
 * metadata accepted as published.
 *
 *   1. Every signing certificate in operator-supplied metadata (the
 *      settings-screen paste, the file VIP_SAML_IDP_METADATA_XML_PATH names)
 *      joins the configured set for verification and binding records, up to
 *      CERT_SET_MAX. Filter-supplied metadata stays `metadata_extra`, recorded
 *      alone (0.13.0, PA-vip-sso-164).
 *   2. An EntitiesDescriptor holding exactly one IdP entity is read like a
 *      single EntityDescriptor, with its extensions ignored. One holding
 *      several is refused with the count, unless VIP_SAML_IDP_ENTITY_ID names
 *      one.
 *   3. No remote fetch (D-M2): nothing here calls out; the documents are
 *      literals and the keypairs are throwaway.
 *
 * Sign-ins are the state php-saml leaves after it verified a response: the
 * Settings it was built with from the metadata (IdPMetadataParser, as
 * upstream builds them), the posted SAMLResponse, getLastResponseXML().
 * Responses are genuinely signed by a keypair's key, never forged.
 *
 * Red on af8d148: the extras never join, an aggregate with several IdPs is
 * read for its first, and the helpers do not exist.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/shims/upstream-paste-box.php';

use function WPVIP\SSO\Admin\idp_metadata_problem;
use function WPVIP\SSO\Config\idp_metadata_xml_path;
use function WPVIP\SSO\Config\metadata_ambiguous;
use function WPVIP\SSO\Config\metadata_idp_entities;
use function WPVIP\SSO\Config\operator_metadata_signing_certs;
use function WPVIP\SSO\Config\select_idp_entity;
use function WPVIP\SSO\Identity\cert_source;
use function WPVIP\SSO\Identity\certs_to_record;
use function WPVIP\SSO\Identity\refresh_decision;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\verified_certs;
use const WPVIP\SSO\Identity\CERT_SET_MAX;

class IdpMetadataPublishedTest extends TestCase {

	private const HOOK     = 'wpsimplesaml_idp_metadata_xml';
	private const PATH     = 'wpsimplesaml_idp_metadata_xml_path';
	private const UPSTREAM = 'HumanMade\\SimpleSaml\\Admin\\get_config_from_db';
	private const IDP      = 'https://idp.example.edu/idp/shibboleth';
	private const IDP_TWO  = 'https://idp.other.example.edu/idp/shibboleth';
	private const SP       = 'https://sp.corp.example/';
	private const ACS      = 'https://sp.corp.example/sso/verify/';
	private const NS       = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';

	private const MD_NS = 'xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:shibmd="urn:mace:shibboleth:metadata:1.0" xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui" xmlns:mdrpi="urn:oasis:names:tc:SAML:metadata:rpi" xmlns:fed="http://docs.oasis-open.org/wsfed/federation/200706" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"';

	private const ENV_KEYS = [
		'VIP_SAML_IDP_ENTITY_ID',
		'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT',
		'VIP_SAML_IDP_CERT_NEW',
		'VIP_SAML_IDP_METADATA_XML_PATH',
	];

	/** @var array<string, array{0: string, 1: string}> Keypair [ private key, certificate ] per label. */
	private static array $keys = [];

	private string $log   = '';
	private $previous_log = false;

	/** @var string[] */
	private array $tmp = [];

	public static function setUpBeforeClass(): void {
		foreach ( [ 'a', 'b', 'c', 'd', 'e', 'f' ] as $label ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-idp-' . $label ], $pkey ), null, $pkey, 1 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$keys[ $label ] = [ $key, $cert ];
		}
	}

	protected function setUp(): void {
		error_reporting( error_reporting() & ~E_DEPRECATED );

		$this->log          = (string) tempnam( sys_get_temp_dir(), 'vip-sso-183-log' );
		$this->previous_log = ini_set( 'error_log', $this->log );
		$this->reset_state();
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );

		foreach ( array_merge( [ $this->log ], $this->tmp ) as $path ) {
			if ( $path && file_exists( $path ) ) {
				unlink( $path );
			}
		}

		$this->tmp = [];
		$this->reset_state();
	}

	private function reset_state(): void {
		foreach ( self::ENV_KEYS as $name ) {
			foreach ( [ $name, \WPVIP\SSO\env_var_name( $name ) ] as $var ) {
				putenv( $var );
				unset( $_ENV[ $var ] );
			}
		}

		$_POST                                    = [];
		$GLOBALS['__vip_env']                     = [];
		$GLOBALS['__wp_options']                  = [];
		$GLOBALS['__wp_site_options']             = [];
		$GLOBALS['__wp_option_rows']              = [];
		$GLOBALS['__wp_object_cache']             = [];
		$GLOBALS['__wp_filters']                  = [];
		$GLOBALS['__wp_is_multisite']             = false;
		$GLOBALS['__wp_current_blog']             = 1;
		$GLOBALS['__saml_instance']               = false;
		$GLOBALS['vip_sso_config_audit_logged']   = [];
		$GLOBALS['vip_sso_metadata_ambiguous']    = [];
		$GLOBALS['vip_sso_metadata_set_aside']    = [];
		unset( $GLOBALS['wp_filter'] );
		reset_request_state();
	}

	// --- harness ------------------------------------------------------------------

	private static function fp( string $label ): string {
		return (string) openssl_x509_fingerprint( self::$keys[ $label ][1], 'sha256' );
	}

	/** The certificate as an IdP publishes it: the base64 body wrapped over lines. */
	private static function body( string $label ): string {
		return "\n" . chunk_split( (string) preg_replace( '/-----(?:BEGIN|END) CERTIFICATE-----|\s+/', '', self::$keys[ $label ][1] ), 64, "\n" );
	}

	private static function key_descriptor( string $label, string $use = 'signing' ): string {
		return '<md:KeyDescriptor' . ( '' === $use ? '' : ' use="' . $use . '"' ) . '><ds:KeyInfo><ds:X509Data><ds:X509Certificate>' . self::body( $label ) . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>';
	}

	/**
	 * One IdP entity as an institution publishes it: extensions (scope, UI,
	 * registration info), signing keys, one encryption key, a WS-Federation
	 * role carrying another key, two sign-in bindings, an organization.
	 *
	 * @param string[] $signing Keypair labels, one KeyDescriptor use="signing" each.
	 */
	private static function entity( string $entity_id, array $signing, bool $own_ns = true, string $no_use = '' ): string {
		$keys = '';

		foreach ( $signing as $label ) {
			$keys .= self::key_descriptor( $label );
		}

		if ( '' !== $no_use ) {
			$keys .= self::key_descriptor( $no_use, '' );
		}

		return '<md:EntityDescriptor ' . ( $own_ns ? self::MD_NS . ' ' : '' ) . 'entityID="' . $entity_id . '">'
			. '<md:Extensions><mdrpi:RegistrationInfo registrationAuthority="https://registrar.example.edu"/><mdui:UIInfo><mdui:DisplayName xml:lang="en">Example University</mdui:DisplayName></mdui:UIInfo></md:Extensions>'
			. '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol urn:oasis:names:tc:SAML:1.1:protocol">'
			. '<md:Extensions><shibmd:Scope regexp="false">example.edu</shibmd:Scope></md:Extensions>'
			. $keys
			. self::key_descriptor( 'e', 'encryption' )
			. '<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="' . $entity_id . '/slo"/>'
			. '<md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</md:NameIDFormat>'
			. '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="' . $entity_id . '/sso-post"/>'
			. '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="' . $entity_id . '/sso"/>'
			. '</md:IDPSSODescriptor>'
			. '<md:RoleDescriptor xsi:type="fed:SecurityTokenServiceType" protocolSupportEnumeration="http://docs.oasis-open.org/wsfed/federation/200706">' . self::key_descriptor( 'f' ) . '</md:RoleDescriptor>'
			. '<md:Organization><md:OrganizationName xml:lang="en">Example University</md:OrganizationName></md:Organization>'
			. '</md:EntityDescriptor>';
	}

	/** A service provider entity: part of an aggregate, no IdP role. */
	private static function sp_entity( string $entity_id ): string {
		return '<md:EntityDescriptor entityID="' . $entity_id . '"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
			. '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="' . $entity_id . '/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>';
	}

	/** @param string[] $entities Entity XML, each written without its own namespace declarations. */
	private static function aggregate( array $entities ): string {
		return '<?xml version="1.0" encoding="UTF-8"?><md:EntitiesDescriptor ' . self::MD_NS . ' Name="urn:example:federation">'
			. '<md:Extensions><mdrpi:PublicationInfo publisher="https://registrar.example.edu" creationInstant="2026-12-01T00:00:00Z"/></md:Extensions>'
			. implode( '', $entities ) . '</md:EntitiesDescriptor>';
	}

	/** The chain as bootstrap() and upstream hook it: paste box, the plugin's carrier, the last look. */
	private function hook_the_chain(): void {
		$GLOBALS['__wp_filters'] = [];
		add_filter( self::HOOK, self::UPSTREAM, 10 );
		add_filter( self::HOOK, 'WPVIP\\SSO\\Config\\idp_metadata_xml', \WPVIP\SSO\Config\IDP_METADATA_XML_PRIORITY );
		add_filter( self::HOOK, 'WPVIP\\SSO\\Config\\idp_metadata_xml_last', \WPVIP\SSO\Config\IDP_METADATA_XML_LAST_PRIORITY );
		add_filter( self::PATH, 'WPVIP\\SSO\\Config\\idp_metadata_xml_path', 10 );
	}

	/** Metadata pasted on the settings screen. */
	private function paste( string $xml ): void {
		$GLOBALS['__wp_options']['sso_idp_metadata'] = $xml;
		$this->hook_the_chain();
	}

	private function metadata_file( string $xml ): string {
		$path        = (string) tempnam( sys_get_temp_dir(), 'vip-sso-183-md' );
		$this->tmp[] = $path;
		file_put_contents( $path, $xml );
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $path );

		return $path;
	}

	/** Settings built from a document the way upstream builds them: IdPMetadataParser, the IdP section. */
	private static function settings_from( string $xml ): \OneLogin\Saml2\Settings {
		$parsed = \OneLogin\Saml2\IdPMetadataParser::parseXML( trim( $xml ) );

		return new \OneLogin\Saml2\Settings( [
			'strict' => false,
			'sp'     => [
				'entityId'                 => self::SP,
				'assertionConsumerService' => [ 'url' => self::ACS ],
				'singleLogoutService'      => [ 'url' => 'https://sp.corp.example/sso/sls' ],
			],
			'idp'    => $parsed['idp'],
		], false );
	}

	private static function response_signed_by( string $label ): string {
		$now   = gmdate( 'Y-m-d\TH:i:s\Z' );
		$later = gmdate( 'Y-m-d\TH:i:s\Z', time() + 300 );
		$xml   = '<samlp:Response ' . self::NS . ' ID="_resp' . bin2hex( random_bytes( 6 ) ) . '" Version="2.0" IssueInstant="' . $now . '" Destination="' . self::ACS . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<saml:Assertion ID="_a' . bin2hex( random_bytes( 6 ) ) . '" Version="2.0" IssueInstant="' . $now . '"><saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">person-1</saml:NameID></saml:Subject>'
			. '<saml:Conditions NotBefore="' . $now . '" NotOnOrAfter="' . $later . '"/></saml:Assertion></samlp:Response>';

		return \OneLogin\Saml2\Utils::addSign( $xml, self::$keys[ $label ][0], self::$keys[ $label ][1] );
	}

	/** The state php-saml leaves after it verified a response signed by $label with the Settings built from $metadata. */
	private function verified_by( string $label, string $metadata ): void {
		$xml                        = self::response_signed_by( $label );
		$_POST['SAMLResponse']      = base64_encode( $xml );
		$GLOBALS['__saml_instance'] = new class( self::settings_from( $metadata ), $xml ) {
			public function __construct( private $settings, private $xml ) {}
			public function getNameId() { return 'person-1'; }
			public function getNameIdFormat() { return 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'; }
			public function getSettings() { return $this->settings; }
			public function getLastRequestXML() { return ''; }
			public function getLastResponseXML() { return $this->xml; }
		};
		reset_request_state();
	}

	private function fps( string ...$labels ): array {
		return array_map( [ self::class, 'fp' ], $labels );
	}

	private function audit_lines(): array {
		$found = [];

		foreach ( explode( "\n", (string) file_get_contents( $this->log ) ) as $line ) {
			$at = strpos( $line, 'vip-sso audit ' );

			if ( false !== $at ) {
				$data = json_decode( substr( $line, $at + strlen( 'vip-sso audit ' ) ), true );

				if ( is_array( $data ) ) {
					$found[] = $data;
				}
			}
		}

		return $found;
	}

	// --- 1. certificates: operator-supplied metadata joins the set ------------------

	public function test_every_signing_cert_in_pasted_metadata_joins_the_configured_set_in_order(): void {
		$xml = self::entity( self::IDP, [ 'a', 'b', 'c' ] );
		$this->paste( $xml );
		$this->verified_by( 'b', $xml );

		$certs = verified_certs();

		$this->assertSame( $this->fps( 'a', 'b', 'c' ), $certs['configured'], 'primary first, then the metadata certificates' );
		$this->assertSame( $this->fps( 'b', 'c' ), $certs['rotation'] );
		$this->assertSame( $this->fps( 'b' ), $certs['signers'] );
		$this->assertSame( 'rotation', cert_source( $certs ), 'a named certificate after the primary is labeled rotation, a label already in CERT_SOURCES' );
		$this->assertSame( $this->fps( 'a', 'c', 'b' ), certs_to_record( $certs ), 'the whole set is recorded, the signer last' );
	}

	public function test_the_encryption_key_and_the_ws_federation_role_key_never_join(): void {
		$xml = self::entity( self::IDP, [ 'a', 'b' ], true, 'd' );
		$this->paste( $xml );

		$this->assertSame( $this->fps( 'a', 'b', 'd' ), operator_metadata_signing_certs(), 'a KeyDescriptor with no use signs too; encryption and RoleDescriptor keys are not read' );

		$this->verified_by( 'a', $xml );

		$this->assertSame( $this->fps( 'a', 'b', 'd' ), verified_certs()['configured'] );
	}

	public function test_an_account_bound_under_one_metadata_cert_accepts_another_the_idp_rotates_to(): void {
		$xml = self::entity( self::IDP, [ 'a', 'b', 'c' ] );
		$this->paste( $xml );

		$this->verified_by( 'a', $xml );
		$recorded = certs_to_record( verified_certs() );
		$this->assertEqualsCanonicalizing( $this->fps( 'a', 'b', 'c' ), $recorded );

		// Entra and Shibboleth rotation: the IdP signs with the next published key.
		$this->verified_by( 'c', $xml );
		$stored   = [ 'hash' => 'h', 'certs' => $recorded, 'idp' => self::IDP, 'indexed' => true ];
		$decision = refresh_decision( $stored, self::IDP, verified_certs() );

		$this->assertSame( '', $decision['refuse'] );
		$this->assertSame( 'rotation', $decision['cert_source'] );
		$this->assertFalse( $decision['write'], 'the set already holds every configured certificate' );
	}

	public function test_a_binding_recorded_before_the_metadata_gained_a_cert_accepts_it_and_grows_the_set(): void {
		$xml = self::entity( self::IDP, [ 'a', 'b' ] );
		$this->paste( $xml );
		$this->verified_by( 'b', $xml );

		$stored   = [ 'hash' => 'h', 'certs' => $this->fps( 'a' ), 'idp' => self::IDP, 'indexed' => true ];
		$decision = refresh_decision( $stored, self::IDP, verified_certs() );

		$this->assertSame( '', $decision['refuse'], 'main refuses this as idp_cert_mismatch' );
		$this->assertSame( $this->fps( 'a', 'b' ), $decision['certs'] );
	}

	/**
	 * Red team 0.15.0 V-02: per-site SSO configs on a multisite. Site 2's paste
	 * copies IdP A's entity ID and lists A's public certificate ahead of its
	 * own; a response its own key signs must not open the set an account
	 * bound under A recorded, and nothing is added to it.
	 */
	public function test_per_site_mode_a_pasted_extra_never_opens_a_set_another_paste_recorded(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;
		$xml                          = self::entity( self::IDP, [ 'a', 'b' ] );
		$this->paste( $xml );
		$this->verified_by( 'b', $xml );

		$certs = verified_certs();

		$this->assertSame( [], $certs['rotation'], 'per-site: pasted certificates after the first are never named' );
		$this->assertSame( $this->fps( 'a' ), $certs['configured'] );
		$this->assertSame( 'metadata_extra', cert_source( $certs ) );
		$this->assertSame( $this->fps( 'b' ), certs_to_record( $certs ), 'an extra writes a set from nothing alone' );

		$stored   = [ 'hash' => 'h', 'certs' => $this->fps( 'a' ), 'idp' => self::IDP, 'indexed' => true ];
		$decision = refresh_decision( $stored, self::IDP, $certs );

		$this->assertSame( 'idp_cert_mismatch', $decision['refuse'], '0.15.0 b9d0b57 accepted this as rotation and added b' );
		$this->assertFalse( $decision['write'] );
	}

	public function test_per_site_mode_the_operator_rotation_cert_still_opens_the_set(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$xml                          = self::entity( self::IDP, [ 'a', 'b' ] );
		putenv( 'VIP_SAML_IDP_CERT_NEW=' . self::$keys['b'][1] );
		$this->paste( $xml );
		$this->verified_by( 'b', $xml );

		$stored   = [ 'hash' => 'h', 'certs' => $this->fps( 'a' ), 'idp' => self::IDP, 'indexed' => true ];
		$decision = refresh_decision( $stored, self::IDP, verified_certs() );

		$this->assertSame( '', $decision['refuse'], 'VIP_SAML_IDP_CERT_NEW is an environment value, not a paste' );
		$this->assertSame( 'rotation', $decision['cert_source'] );
	}

	public function test_network_mode_rotation_from_pasted_metadata_still_works(): void {
		$GLOBALS['__wp_is_multisite']                     = true;
		$xml                                              = self::entity( self::IDP, [ 'a', 'b' ] );
		$GLOBALS['__wp_site_options']['sso_idp_metadata'] = $xml;
		$this->paste( $xml );
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$this->verified_by( 'b', $xml );

		$stored   = [ 'hash' => 'h', 'certs' => $this->fps( 'a' ), 'idp' => self::IDP, 'indexed' => true ];
		$decision = refresh_decision( $stored, self::IDP, verified_certs() );

		$this->assertSame( '', $decision['refuse'], 'network mode has one IdP: the PA-vip-sso-183 rotation case' );
		$this->assertSame( 'rotation', $decision['cert_source'] );
		$this->assertSame( $this->fps( 'a', 'b' ), $decision['certs'] );
	}

	public function test_a_cert_the_metadata_does_not_list_is_still_refused(): void {
		$xml = self::entity( self::IDP, [ 'a', 'b' ] );
		$this->paste( $xml );
		$this->verified_by( 'c', $xml ); // c signed, but the configuration does not hold it: php-saml would have refused first.

		$certs = verified_certs();

		$this->assertSame( [], $certs['signers'], 'only configured certificates can be signers' );
		$stored = [ 'hash' => 'h', 'certs' => $this->fps( 'a', 'b' ), 'idp' => self::IDP, 'indexed' => true ];

		$this->assertSame( 'idp_cert_mismatch', refresh_decision( $stored, self::IDP, $certs )['refuse'] );
	}

	public function test_the_set_is_capped_and_a_cert_past_the_cap_is_an_extra_recorded_alone(): void {
		$this->assertSame( 4, CERT_SET_MAX );

		$xml = self::entity( self::IDP, [ 'a', 'b', 'c', 'd', 'f' ] );
		$this->paste( $xml );
		$this->verified_by( 'f', $xml );

		$certs = verified_certs();

		$this->assertSame( $this->fps( 'a', 'b', 'c', 'd' ), $certs['configured'], 'the first four join' );
		$this->assertSame( 'metadata_extra', cert_source( $certs ) );
		$this->assertSame( $this->fps( 'f' ), certs_to_record( $certs ), 'recorded alone, the 0.13.0 rule' );
	}

	public function test_metadata_a_filter_supplies_keeps_its_extras_extra_and_recorded_alone(): void {
		$xml = self::entity( self::IDP, [ 'a', 'b', 'c' ] );
		$this->hook_the_chain();
		// Customer code: the XML comes from a callback, not the operator's paste.
		add_filter( self::HOOK, static fn() => $xml, 9 );

		$this->verified_by( 'b', $xml );
		$certs = verified_certs();

		$this->assertSame( $this->fps( 'a' ), $certs['configured'] );
		$this->assertSame( [], $certs['rotation'] );
		$this->assertSame( 'metadata_extra', cert_source( $certs ) );
		$this->assertSame( $this->fps( 'b' ), certs_to_record( $certs ), 'PA-vip-sso-164 rule 2 still holds' );
		$this->assertSame( [], operator_metadata_signing_certs() );
	}

	public function test_a_callback_that_alters_the_pasted_metadata_makes_it_filter_supplied(): void {
		$xml = self::entity( self::IDP, [ 'a', 'b' ] );
		$this->paste( $xml );
		add_filter( self::HOOK, static fn( $value ) => $value . '<!-- site tweak -->', 12 );

		$this->assertSame( [], operator_metadata_signing_certs(), 'not the operator\'s text any more: named sources only (Lessons 0.9.x)' );
	}

	public function test_a_metadata_file_named_by_the_operator_joins_its_certs(): void {
		$xml = self::entity( self::IDP, [ 'a', 'b' ] );
		$this->hook_the_chain();
		$this->metadata_file( $xml );

		$this->verified_by( 'b', $xml );

		$this->assertSame( $this->fps( 'a', 'b' ), verified_certs()['configured'] );
	}

	public function test_a_metadata_path_a_filter_offers_is_filter_supplied(): void {
		$xml = self::entity( self::IDP, [ 'a', 'b' ] );
		$this->hook_the_chain();
		$path        = (string) tempnam( sys_get_temp_dir(), 'vip-sso-183-md' );
		$this->tmp[] = $path;
		file_put_contents( $path, $xml );
		add_filter( self::PATH, static fn() => $path, 11 );

		$this->verified_by( 'b', $xml );

		$this->assertSame( $this->fps( 'a' ), verified_certs()['configured'] );
	}

	public function test_complete_idp_settings_outrank_the_document_and_no_metadata_cert_joins(): void {
		$xml = self::entity( self::IDP, [ 'a', 'b' ] );
		$this->paste( $xml );
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::IDP );
		putenv( 'VIP_SAML_IDP_SSO_URL=' . self::IDP . '/sso' );
		putenv( 'VIP_SAML_IDP_CERT=' . self::$keys['a'][1] );

		// What idp_from_env() builds: the one certificate, never the document's second.
		$only_a = self::entity( self::IDP, [ 'a' ] );
		$this->verified_by( 'a', $only_a );

		$certs = verified_certs();

		$this->assertSame( $this->fps( 'a' ), $certs['configured'] );
		$this->assertSame( [], $certs['rotation'] );
	}

	public function test_the_operator_rotation_cert_still_comes_before_the_metadata_certs(): void {
		$xml = self::entity( self::IDP, [ 'a', 'b', 'c' ] );
		$this->paste( $xml );
		putenv( 'VIP_SAML_IDP_CERT_NEW=' . self::$keys['c'][1] );
		$this->verified_by( 'c', $xml );

		$certs = verified_certs();

		$this->assertSame( $this->fps( 'a', 'c', 'b' ), $certs['configured'] );
		$this->assertSame( $this->fps( 'c', 'b' ), $certs['rotation'] );
	}

	public function test_preflight_counts_no_extra_for_operator_metadata_and_counts_them_for_a_filter(): void {
		$xml    = self::entity( self::IDP, [ 'a', 'b', 'c' ] );
		$config = self::settings_from( $xml )->getIdPData();

		$this->paste( $xml );
		$this->assertSame( 0, \WPVIP\SSO\Preflight\extra_signing_certs( $config ) );

		$GLOBALS['__wp_options'] = [];
		$this->hook_the_chain();
		add_filter( self::HOOK, static fn() => $xml, 9 );
		$this->assertSame( 2, \WPVIP\SSO\Preflight\extra_signing_certs( $config ), 'the 0.13.0 warning still counts them' );
	}

	// --- 2. aggregates and extensions ------------------------------------------------

	public function test_a_single_entity_document_with_extensions_reads_as_one_idp_and_is_usable(): void {
		$xml = self::entity( self::IDP, [ 'a' ] );

		$this->assertSame( [ self::IDP ], metadata_idp_entities( $xml ) );
		$this->assertSame( '', idp_metadata_problem( $xml ) );
		$this->assertSame( self::IDP . '/sso', \OneLogin\Saml2\IdPMetadataParser::parseXML( $xml )['idp']['singleSignOnService']['url'], 'the HTTP-Redirect service, not the first listed' );
	}

	public function test_an_aggregate_with_exactly_one_idp_entity_is_accepted_service_providers_are_not_counted(): void {
		$xml = self::aggregate( [ self::sp_entity( 'https://sp.one.example.edu' ), self::entity( self::IDP, [ 'a', 'b' ], false ), self::sp_entity( 'https://sp.two.example.edu' ) ] );

		$this->assertSame( [ self::IDP ], metadata_idp_entities( $xml ) );
		$this->assertSame( '', idp_metadata_problem( $xml ) );
		$this->assertSame( $xml, select_idp_entity( $xml ), 'nothing to select: untouched' );

		$this->paste( $xml );
		$this->verified_by( 'b', $xml );

		$this->assertSame( $this->fps( 'a', 'b' ), verified_certs()['configured'], 'the aggregate\'s one IdP joins like a single entity' );
		$this->assertSame( self::IDP, \OneLogin\Saml2\IdPMetadataParser::parseXML( apply_filters( self::HOOK, '' ) )['idp']['entityId'] );
	}

	public function test_a_nested_aggregate_and_a_signed_root_are_read_the_same_way(): void {
		$inner = '<md:EntitiesDescriptor Name="inner">' . self::entity( self::IDP, [ 'a' ], false ) . '</md:EntitiesDescriptor>';
		$xml   = '<md:EntitiesDescriptor ' . self::MD_NS . '><ds:Signature><ds:SignedInfo/><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>' . $inner . '</md:EntitiesDescriptor>';

		$this->assertSame( [ self::IDP ], metadata_idp_entities( $xml ) );
		$this->assertSame( '', idp_metadata_problem( $xml ), 'the document\'s own signature is not verified or required (D-M1)' );
	}

	public function test_an_aggregate_with_several_idp_entities_is_refused_naming_the_count(): void {
		$xml = self::aggregate( [ self::entity( self::IDP, [ 'a' ], false ), self::entity( self::IDP_TWO, [ 'b' ], false ), self::sp_entity( 'https://sp.one.example.edu' ) ] );

		$this->assertCount( 2, (array) metadata_idp_entities( $xml ) );
		$this->assertSame( '', select_idp_entity( $xml ) );

		$problem = idp_metadata_problem( $xml );

		$this->assertStringContainsString( '2 identity providers', $problem );
		$this->assertStringContainsString( 'VIP_SAML_IDP_ENTITY_ID', $problem );
		$this->assertStringNotContainsString( self::IDP, $problem, 'a count, not entity IDs' );
	}

	public function test_the_chain_gives_upstream_nothing_to_read_for_an_ambiguous_paste_and_says_so_once(): void {
		$xml = self::aggregate( [ self::entity( self::IDP, [ 'a' ], false ), self::entity( self::IDP_TWO, [ 'b' ], false ) ] );
		$this->paste( $xml );

		$this->assertSame( '', apply_filters( self::HOOK, '' ), 'upstream parses an empty string: invalid-idp-metadata, no first-IdP guess' );
		$this->assertSame( [ 'name' => 'sso_idp_metadata', 'count' => 2 ], metadata_ambiguous() );

		apply_filters( self::HOOK, '' );
		$lines = array_values( array_filter( $this->audit_lines(), static fn( $l ) => 'config_value_ignored' === ( $l['event'] ?? '' ) ) );

		$this->assertCount( 1, $lines );
		$this->assertSame( 'sso_idp_metadata', $lines[0]['name'] );
		$this->assertSame( 2, $lines[0]['idp_entities'] );
		$this->assertStringNotContainsString( 'idp.example.edu', (string) file_get_contents( $this->log ), 'no entity ID in the log' );
	}

	public function test_naming_the_entity_id_selects_that_idp_and_its_certs_alone(): void {
		$xml = self::aggregate( [ self::entity( self::IDP, [ 'a', 'b' ], false ), self::entity( self::IDP_TWO, [ 'c' ], false ) ] );
		$this->paste( $xml );
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::IDP_TWO );

		$single = apply_filters( self::HOOK, '' );

		$this->assertSame( [ self::IDP_TWO ], metadata_idp_entities( $single ) );
		$this->assertSame( self::IDP_TWO, \OneLogin\Saml2\IdPMetadataParser::parseXML( $single )['idp']['entityId'] );
		$this->assertSame( '', idp_metadata_problem( $xml ), 'the save notice is quiet when the setting names one' );
		$this->assertNull( metadata_ambiguous() );
		$this->assertSame( $this->fps( 'c' ), operator_metadata_signing_certs() );
	}

	public function test_a_named_entity_that_matches_none_is_still_refused(): void {
		$xml = self::aggregate( [ self::entity( self::IDP, [ 'a' ], false ), self::entity( self::IDP_TWO, [ 'b' ], false ) ] );
		$this->paste( $xml );
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.third.example.edu/idp' );

		$this->assertSame( '', apply_filters( self::HOOK, '' ) );
		$this->assertSame( 2, metadata_ambiguous()['count'] );
	}

	public function test_complete_idp_settings_leave_an_aggregate_alone_they_outrank_it(): void {
		$xml = self::aggregate( [ self::entity( self::IDP, [ 'a' ], false ), self::entity( self::IDP_TWO, [ 'b' ], false ) ] );
		$this->paste( $xml );
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::IDP );
		putenv( 'VIP_SAML_IDP_SSO_URL=' . self::IDP . '/sso' );
		putenv( 'VIP_SAML_IDP_CERT=' . self::$keys['a'][1] );

		$this->assertSame( $xml, apply_filters( self::HOOK, '' ), 'untouched: idp_metadata() replaces the parsed IdP with the settings' );
		$this->assertNull( metadata_ambiguous() );
		$this->assertSame( '', idp_metadata_problem( $xml ) );
	}

	public function test_a_metadata_file_naming_several_idps_is_not_offered_to_upstream(): void {
		$two = self::aggregate( [ self::entity( self::IDP, [ 'a' ], false ), self::entity( self::IDP_TWO, [ 'b' ], false ) ] );
		$path = $this->metadata_file( $two );

		$this->assertSame( '', idp_metadata_xml_path( '' ) );
		$this->assertSame( [ 'name' => 'VIP_SAML_IDP_METADATA_XML_PATH', 'count' => 2 ], metadata_ambiguous() );

		file_put_contents( $path, self::aggregate( [ self::sp_entity( 'https://sp.one.example.edu' ), self::entity( self::IDP, [ 'a' ], false ) ] ) );
		clearstatcache();
		$GLOBALS['vip_sso_metadata_ambiguous'] = [];

		$this->assertSame( $path, idp_metadata_xml_path( '' ), 'one IdP in the aggregate: offered as before' );
		$this->assertNull( metadata_ambiguous() );
	}

	public function test_a_doctype_in_metadata_is_not_read_and_trusts_nothing(): void {
		$xml = '<?xml version="1.0"?><!DOCTYPE md [<!ENTITY x "y">]>' . self::entity( self::IDP, [ 'a' ] );

		$this->assertNull( metadata_idp_entities( $xml ) );

		$this->paste( $xml );

		$this->assertSame( [], operator_metadata_signing_certs() );
	}

	public function test_unreadable_text_has_no_entities_and_leaves_the_existing_message(): void {
		$this->assertNull( metadata_idp_entities( 'this is not <metadata' ) );
		$this->assertSame( 'It is not well-formed XML.', idp_metadata_problem( 'this is not <metadata' ) );
	}

	// --- 3. no remote fetch (D-M2) ----------------------------------------------------

	public function test_the_metadata_code_has_no_remote_fetch(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/config.php' ) . (string) file_get_contents( dirname( __DIR__ ) . '/src/identity.php' );

		$this->assertDoesNotMatchRegularExpression( '/wp_remote_|wp_safe_remote_|curl_init|fsockopen/', $source );
	}
}
