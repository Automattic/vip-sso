<?php
/**
 * PA-vip-sso-182: attribute names recognized automatically (plan 0.15.0
 * section 3.4), the NameID standing in for a missing email (D-E1), the login
 * following the email attribute (G4), and the matched names preflight shows.
 *
 * Every test here fails on af8d148, where none of this exists. Attribute
 * names and addresses are literal strings; no network, no real IdP.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Identity\asserted_attributes;
use function WPVIP\SSO\Identity\match_name_id_email_account;
use function WPVIP\SSO\Identity\name_id_email;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Preflight\with_attributes_matched;
use function WPVIP\SSO\Users\attribute_mapping;
use function WPVIP\SSO\Users\complete_new_user_data;
use function WPVIP\SSO\Users\map_roles;
use function WPVIP\SSO\Users\record_attributes_matched;
use function WPVIP\SSO\Users\role_attribute_name;

use const WPVIP\SSO\Users\ATTRIBUTE_ALIASES;
use const WPVIP\SSO\Users\ATTRIBUTES_MATCHED_OPTION;

class AttributeAliasesTest extends TestCase {

	private const UNSPECIFIED = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';
	private const EMAIL       = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const PERSISTENT  = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
	private const TRANSIENT   = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';
	private const SETTINGS    = 'vip_simple_saml_settings';

	/** @var array The harness's default role definitions. */
	private static array $default_roles = [];

	public static function setUpBeforeClass(): void {
		self::$default_roles = $GLOBALS['__wp_roles'];
	}

	/** @var mixed The `$wpdb` before the test; the store's stand-in is installed for its length. */
	private $saved_wpdb;

	protected function setUp(): void {
		$this->saved_wpdb = $GLOBALS['wpdb'] ?? null;
		$GLOBALS['wpdb']  = new VIP_SSO_Test_Store_Wpdb();
		$this->reset();
	}

	protected function tearDown(): void {
		$this->reset();
		$GLOBALS['wpdb'] = $this->saved_wpdb;
	}

	private function reset(): void {
		foreach ( [ 'VIP_SAML_ATTRIBUTE_MAP', 'VIP_SAML_ROLE_ATTRIBUTE', 'VIP_SAML_ROLE_MAP', 'VIP_SAML_DEFAULT_ROLE', 'VIP_SAML_IDENTITY_BINDING' ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		$GLOBALS['__vip_env']            = [];
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_options']         = [];
		$GLOBALS['__wp_site_options']    = [];
		$GLOBALS['__wp_option_writes']   = [];
		$GLOBALS['__wp_option_autoload'] = [];
		$GLOBALS['__wp_users']           = [];
		$GLOBALS['__wp_user_meta']       = [];
		$GLOBALS['__wp_super_admins']    = [];
		$GLOBALS['__wp_write_calls']     = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_roles']           = self::$default_roles ?: $GLOBALS['__wp_roles'];
		$GLOBALS['__saml_instance']      = false;
		reset_request_state();
	}

	/** Google Workspace's entity ID: the IdP whose unspecified NameID is the primary email (V-04). */
	private const GOOGLE_IDP = 'https://accounts.google.com/o/saml2?idpid=C0abc123';

	/**
	 * php-saml's instance after a response: attributes, NameID and Format, and
	 * the configured IdP that verified it. The D-E1 cases below model Google's
	 * unspecified primary-email NameID, so the default IdP is Google's; since
	 * red team 0.15.0 V-04 only that IdP's unspecified NameID is read as an address.
	 */
	private function respond( array $attributes, ?string $name_id = null, ?string $format = null, string $idp = self::GOOGLE_IDP ): void {
		$GLOBALS['__saml_instance'] = new class( $attributes, $name_id, $format, $idp ) {
			public function __construct( private $attributes, private $value, private $format, private $idp ) {}
			public function getAttributes() { return $this->attributes; }
			public function getNameId() { return $this->value; }
			public function getNameIdFormat() { return $this->format; }
			public function getSettings() {
				return new class( $this->idp ) {
					public function __construct( private $idp ) {}
					public function getIdPData() { return '' === $this->idp ? array() : array( 'entityId' => $this->idp, 'singleSignOnService' => array( 'url' => '' ) ); }
				};
			}
		};
	}

	/** The attribute map a sign-in builds, VIP SSO's filter registered as bootstrap() does. */
	private function map(): array {
		$GLOBALS['__wp_filters']['wpsimplesaml_attribute_mapping'] = [ 20 => [ 'WPVIP\\SSO\\Users\\attribute_mapping' ] ];

		return \HumanMade\SimpleSaml\get_attribute_map();
	}

	/** One bootstrap() hook registry, to prove priorities and arguments the way the plugin registers them. */
	private static function registered( string $hook ): array {
		$filters                 = $GLOBALS['__wp_filters'];
		$removed                 = $GLOBALS['__wp_removed_actions'];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$registered = $GLOBALS['__wp_filters'][ $hook ] ?? [];
		} finally {
			$GLOBALS['__wp_filters']         = $filters;
			$GLOBALS['__wp_removed_actions'] = $removed;
		}

		ksort( $registered );

		return $registered;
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

	// --- the alias table, as built --------------------------------------------

	public function test_the_alias_table_is_the_one_in_the_plan(): void {
		$this->assertSame(
			[
				'user_email'   => [ 'email', 'mail', 'urn:oid:0.9.2342.19200300.100.1.3', 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress', 'urn:oid:1.2.840.113549.1.9.1' ],
				'first_name'   => [ 'firstName', 'givenName', 'given_name', 'urn:oid:2.5.4.42', 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname' ],
				'last_name'    => [ 'lastName', 'sn', 'surname', 'family_name', 'urn:oid:2.5.4.4', 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname' ],
				'display_name' => [ 'displayName', 'urn:oid:2.16.840.1.113730.3.1.241', 'http://schemas.microsoft.com/identity/claims/displayname', 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name' ],
				'groups'       => [ 'groups', 'urn:oid:1.3.6.1.4.1.5923.1.5.1.1', 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups', 'http://schemas.microsoft.com/ws/2008/06/identity/claims/role', 'urn:oid:1.3.6.1.4.1.5923.1.1.1.7', 'memberOf', 'Role' ],
			],
			ATTRIBUTE_ALIASES
		);
	}

	public function test_the_name_claim_maps_to_the_display_name_and_nothing_else(): void {
		$name = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name';

		foreach ( [ 'user_email', 'first_name', 'last_name', 'groups' ] as $field ) {
			$this->assertNotContains( $name, ATTRIBUTE_ALIASES[ $field ], 'a UPN-shaped claim is never an email, a first name or a group' );
		}

		$this->respond( [ $name => [ 'ada@corp.example' ] ] );
		$map = $this->map();

		$this->assertSame( $name, $map['display_name'] );
		$this->assertSame( 'email', $map['user_email'] );
	}

	// --- one alias at a time, every row ---------------------------------------

	public static function every_alias(): array {
		$cases = [];

		foreach ( [ 'user_email', 'first_name', 'last_name', 'display_name' ] as $field ) {
			foreach ( ATTRIBUTE_ALIASES[ $field ] as $alias ) {
				$cases[ $field . ' <- ' . $alias ] = [ $field, $alias ];
			}
		}

		return $cases;
	}

	/** @dataProvider every_alias */
	public function test_each_alias_is_recognized_when_the_operator_named_nothing( string $field, string $alias ): void {
		$this->respond( [ $alias => [ 'value-1' ] ] );

		$this->assertSame( $alias, $this->map()[ $field ] );
	}

	public function test_the_first_alias_in_table_order_wins_whatever_order_the_idp_lists_them(): void {
		$this->respond(
			[
				'urn:oid:2.5.4.4' => [ 'Lovelace' ],
				'surname'         => [ 'Lovelace' ],
				'sn'              => [ 'Lovelace' ],
			]
		);

		$this->assertSame( 'sn', $this->map()['last_name'] );

		$this->respond( [ 'sn' => [ 'Lovelace' ], 'surname' => [ 'Lovelace' ], 'urn:oid:2.5.4.4' => [ 'Lovelace' ] ] );

		$this->assertSame( 'sn', $this->map()['last_name'], 'the same answer in the other order' );
	}

	public function test_an_alias_with_no_value_is_not_present_and_the_next_one_is_taken(): void {
		$this->respond( [ 'email' => [ '' ], 'mail' => [ 'ada@corp.example' ] ] );

		$this->assertSame( 'mail', $this->map()['user_email'] );
	}

	public function test_names_are_compared_exactly(): void {
		$this->respond( [ 'Mail' => [ 'ada@corp.example' ], 'EMAIL' => [ 'ada@corp.example' ], 'givenname' => [ 'Ada' ] ] );
		$map = $this->map();

		$this->assertSame( 'email', $map['user_email'], 'a differently cased name is another attribute' );
		$this->assertSame( 'firstName', $map['first_name'] );
	}

	public function test_nothing_matched_leaves_upstreams_defaults_and_no_display_name(): void {
		$this->respond( [ 'unrelated' => [ 'x' ] ] );
		$map = $this->map();

		$this->assertSame( 'email', $map['user_email'] );
		$this->assertSame( 'email', $map['user_login'] );
		$this->assertSame( 'firstName', $map['first_name'] );
		$this->assertSame( 'lastName', $map['last_name'] );
		$this->assertArrayNotHasKey( 'display_name', $map );
	}

	public function test_with_no_response_the_map_is_exactly_what_it_was(): void {
		$GLOBALS['__saml_instance'] = false;

		$this->assertSame(
			[ 'user_login' => 'email', 'user_email' => 'email', 'first_name' => 'firstName', 'last_name' => 'lastName' ],
			$this->map(),
			'admin screens and preflight have no response to read'
		);
	}

	// --- the operator's map always wins ---------------------------------------

	public function test_the_env_map_wins_and_an_absent_configured_name_gets_no_alias(): void {
		putenv( 'VIP_SAML_ATTRIBUTE_MAP=' . json_encode( [ 'user_email' => 'corp_mail', 'first_name' => 'gn', 'last_name' => 'ln' ] ) );
		$this->respond( [ 'mail' => [ 'ada@corp.example' ], 'givenName' => [ 'Ada' ], 'sn' => [ 'Lovelace' ] ] );
		$map = $this->map();

		$this->assertSame( 'corp_mail', $map['user_email'], 'absent from the response, and still the operator\'s choice (fails as today)' );
		$this->assertSame( 'gn', $map['first_name'] );
		$this->assertSame( 'ln', $map['last_name'] );
	}

	public function test_the_settings_screen_wins_too(): void {
		$GLOBALS['__wp_options'][ self::SETTINGS ] = [ 'attr_email' => 'corp_mail', 'attr_first_name' => 'gn', 'attr_last_name' => 'ln' ];
		$this->respond( [ 'mail' => [ 'ada@corp.example' ], 'givenName' => [ 'Ada' ], 'sn' => [ 'Lovelace' ] ] );
		$map = $this->map();

		$this->assertSame( 'corp_mail', $map['user_email'] );
		$this->assertSame( 'gn', $map['first_name'] );
		$this->assertSame( 'ln', $map['last_name'] );
	}

	public function test_a_name_the_operator_set_equal_to_the_default_is_still_a_choice(): void {
		$GLOBALS['__wp_options'][ self::SETTINGS ] = [ 'attr_email' => 'email' ];
		$this->respond( [ 'mail' => [ 'ada@corp.example' ] ] );

		$this->assertSame( 'email', $this->map()['user_email'], 'absent, and no alias behind an explicit choice' );
	}

	public function test_a_blank_screen_field_is_not_a_choice(): void {
		$GLOBALS['__wp_options'][ self::SETTINGS ] = [ 'attr_email' => '', 'attr_first_name' => '', 'attr_last_name' => '' ];
		$this->respond( [ 'mail' => [ 'ada@corp.example' ], 'givenName' => [ 'Ada' ] ] );
		$map = $this->map();

		$this->assertSame( 'mail', $map['user_email'] );
		$this->assertSame( 'givenName', $map['first_name'] );
	}

	public function test_a_site_filter_that_changed_a_name_is_a_choice(): void {
		$this->respond( [ 'mail' => [ 'ada@corp.example' ] ] );
		$GLOBALS['__wp_filters']['wpsimplesaml_attribute_mapping'] = [
			10 => [ static fn( $map ) => array_merge( $map, [ 'user_email' => 'site_mail' ] ) ],
			20 => [ 'WPVIP\\SSO\\Users\\attribute_mapping' ],
		];

		$this->assertSame( 'site_mail', \HumanMade\SimpleSaml\get_attribute_map()['user_email'] );
	}

	public function test_an_operator_display_name_wins_and_an_alias_fills_it_otherwise(): void {
		putenv( 'VIP_SAML_ATTRIBUTE_MAP=' . json_encode( [ 'display_name' => 'cn' ] ) );
		$this->respond( [ 'displayName' => [ 'Ada L' ], 'cn' => [ 'Ada Lovelace' ] ] );

		$this->assertSame( 'cn', $this->map()['display_name'] );

		putenv( 'VIP_SAML_ATTRIBUTE_MAP' );
		$this->assertSame( 'displayName', $this->map()['display_name'] );
	}

	// --- G4: user_login follows the email -------------------------------------

	public function test_user_login_follows_the_email_attribute_this_response_carries(): void {
		$this->respond( [ 'mail' => [ 'ada@corp.example' ] ] );
		$map = $this->map();

		$this->assertSame( 'mail', $map['user_email'] );
		$this->assertSame( 'mail', $map['user_login'] );
	}

	public function test_user_login_follows_an_operator_chosen_email_attribute_that_is_present(): void {
		$GLOBALS['__wp_options'][ self::SETTINGS ] = [ 'attr_email' => 'corp_mail' ];
		$this->respond( [ 'corp_mail' => [ 'ada@corp.example' ] ] );

		$this->assertSame( 'corp_mail', $this->map()['user_login'] );
	}

	public function test_an_operator_login_attribute_is_left_alone(): void {
		putenv( 'VIP_SAML_ATTRIBUTE_MAP=' . json_encode( [ 'user_login' => 'uid' ] ) );
		$this->respond( [ 'mail' => [ 'ada@corp.example' ], 'uid' => [ 'ada' ] ] );
		$map = $this->map();

		$this->assertSame( 'uid', $map['user_login'] );
		$this->assertSame( 'mail', $map['user_email'] );
	}

	public function test_user_login_stays_default_when_no_email_attribute_is_present(): void {
		$GLOBALS['__wp_options'][ self::SETTINGS ] = [ 'attr_email' => 'corp_mail' ];
		$this->respond( [ 'mail' => [ 'ada@corp.example' ] ] );

		$this->assertSame( 'email', $this->map()['user_login'], 'the operator\'s name is absent: nothing follows it' );
	}

	public function test_the_created_account_takes_its_login_from_the_alias_not_the_nameid(): void {
		// What upstream's get_or_create_wp_user() reads for user_login.
		$attributes = [ 'mail' => [ 'ada@corp.example' ] ];
		$this->respond( $attributes, 'opaque-handle', self::TRANSIENT );
		$map = $this->map();

		$login = isset( $map['user_login'], $attributes[ $map['user_login'] ] ) ? $attributes[ $map['user_login'] ][0] : 'opaque-handle';

		$this->assertSame( 'ada@corp.example', $login );
	}

	// --- the group attribute --------------------------------------------------

	public function test_the_group_attribute_is_the_first_group_alias_present(): void {
		$this->assertSame( 'groups', role_attribute_name( [] ), 'nothing sent: the default' );
		$this->assertSame( 'memberOf', role_attribute_name( [ 'memberOf' => [ 'g' ] ] ) );
		$this->assertSame( 'urn:oid:1.3.6.1.4.1.5923.1.5.1.1', role_attribute_name( [ 'memberOf' => [ 'g' ], 'urn:oid:1.3.6.1.4.1.5923.1.5.1.1' => [ 'g' ] ] ) );
		$this->assertSame( 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups', role_attribute_name( [ 'Role' => [ 'r' ], 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups' => [ 'g' ] ] ) );
		$this->assertSame( 'groups', role_attribute_name( [ 'memberOf' => [ 'g' ], 'groups' => [ 'g' ] ] ), 'groups first in table order' );
		$this->assertSame( 'groups', role_attribute_name( [ 'memberOf' => [ 'g' ], 'groups' => [] ] ), 'an explicit empty list is still the group attribute' );
	}

	public function test_a_group_attribute_the_operator_chose_wins_even_when_absent(): void {
		putenv( 'VIP_SAML_ROLE_ATTRIBUTE=idp-roles' );
		$this->assertSame( 'idp-roles', role_attribute_name( [ 'memberOf' => [ 'g' ] ] ) );
		putenv( 'VIP_SAML_ROLE_ATTRIBUTE' );

		$GLOBALS['__wp_options'][ self::SETTINGS ] = [ 'role_attribute' => 'roles' ];
		$this->assertSame( 'roles', role_attribute_name( [ 'memberOf' => [ 'g' ] ] ) );
	}

	public function test_the_screens_default_groups_is_not_a_choice(): void {
		$GLOBALS['__wp_options'][ self::SETTINGS ] = [ 'role_attribute' => 'groups' ];

		$this->assertSame( 'memberOf', role_attribute_name( [ 'memberOf' => [ 'g' ] ] ), 'the screen always saves groups' );
	}

	public function test_the_role_map_reads_the_aliased_group_attribute(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Editors' => 'editor' ] ) );

		$this->assertSame( [ 'editor' ], map_roles( 'subscriber', [ 'memberOf' => [ 'Editors' ] ] ) );
		$this->assertSame( [ 'editor' ], map_roles( 'subscriber', [ 'urn:oid:1.3.6.1.4.1.5923.1.5.1.1' => [ 'Editors' ] ] ) );

		putenv( 'VIP_SAML_ROLE_ATTRIBUTE=idp-roles' );
		$this->assertSame( 'subscriber', map_roles( 'subscriber', [ 'memberOf' => [ 'Editors' ] ] ), 'a chosen attribute: no alias behind it' );
	}

	// --- the NameID as the email (D-E1) ---------------------------------------

	public static function nameid_email_formats(): array {
		return [
			'unspecified'              => [ self::UNSPECIFIED ],
			'absent format'            => [ null ],
			'empty format'             => [ '' ],
			'emailAddress'             => [ self::EMAIL ],
			'a differently cased URI'  => [ 'urn:oasis:names:tc:SAML:1.1:nameid-format:EmailAddress' ],
		];
	}

	/** @dataProvider nameid_email_formats */
	public function test_an_address_nameid_in_an_allowed_format_stands_in_for_the_email( ?string $format ): void {
		$this->respond( [ 'sn' => [ 'Lovelace' ] ], '  ada@corp.example ', $format );

		$this->assertSame( 'ada@corp.example', name_id_email() );
	}

	public static function nameid_email_refused_formats(): array {
		return [
			'transient'  => [ self::TRANSIENT ],
			'persistent' => [ self::PERSISTENT ],
			'entity'     => [ 'urn:oasis:names:tc:SAML:2.0:nameid-format:entity' ],
			'kerberos'   => [ 'urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos' ],
			'x509'       => [ 'urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName' ],
			'a lookalike suffix' => [ 'urn:example:not-nameid-format:unspecified-ish' ],
		];
	}

	/** @dataProvider nameid_email_refused_formats */
	public function test_a_nameid_in_any_other_format_is_never_an_email( string $format ): void {
		$this->respond( [], 'ada@corp.example', $format );

		$this->assertSame( '', name_id_email() );
	}

	public static function not_email_idps(): array {
		return [
			'keycloak'   => [ 'https://sso.corp.example/realms/corp' ],
			'shibboleth' => [ 'https://idp.example.edu/idp/shibboleth' ],
			'none'       => [ '' ],
		];
	}

	/**
	 * Red team 0.15.0 V-04: an unspecified or Format-less NameID from an IdP that
	 * may put a self-chosen login name there is not an address; an
	 * emailAddress-format NameID still is, from any IdP.
	 *
	 * @dataProvider not_email_idps
	 */
	public function test_only_googles_unspecified_nameid_stands_in_for_the_email( string $idp ): void {
		foreach ( [ self::UNSPECIFIED, null, '' ] as $format ) {
			$this->respond( [], 'ada@corp.example', $format, $idp );
			$this->assertSame( '', name_id_email(), var_export( $format, true ) );
		}

		$this->respond( [], 'ada@corp.example', self::EMAIL, $idp );
		$this->assertSame( 'ada@corp.example', name_id_email(), 'emailAddress format keeps the fallback' );
	}

	public function test_a_keycloak_style_username_shaped_like_an_address_resolves_no_account(): void {
		$this->account( 42, 'victim@corp.example', [ 'editor' ] );
		$this->respond( [], 'victim@corp.example', self::UNSPECIFIED, 'https://sso.corp.example/realms/corp' );

		$this->assertNull( match_name_id_email_account( null, false, [], 'victim@corp.example' ), 'PoC promises/poc-03 matched user 42' );
	}

	public static function okta_idps(): array {
		return [
			'okta.com entity'      => [ 'http://www.okta.com/exk1a2b3c4d5e6f7g8h9', '' ],
			'oktapreview sso url'  => [ 'urn:corp:okta-app', 'https://corp.oktapreview.com/app/corp_vipsso_1/exk1/sso/saml' ],
			'okta-emea entity'     => [ 'https://corp.okta-emea.com/app/exk1', '' ],
			'okta.mil sso url'     => [ 'urn:corp:okta-mil', 'https://agency.okta.mil/app/x/exk1/sso/saml' ],
		];
	}

	/**
	 * SecUnit decision on V-04: Okta's default app sends the Okta username
	 * (email-shaped, admin-managed) as an unspecified NameID, so Okta is read
	 * like Google; a look-alike host is not.
	 *
	 * @dataProvider okta_idps
	 */
	public function test_oktas_unspecified_nameid_stands_in_for_the_email( string $entity, string $sso ): void {
		$GLOBALS['__saml_instance'] = new class( $entity, $sso ) {
			public function __construct( private $entity, private $sso ) {}
			public function getAttributes() { return array(); }
			public function getNameId() { return 'ada@corp.example'; }
			public function getNameIdFormat() { return 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified'; }
			public function getSettings() {
				return new class( $this->entity, $this->sso ) {
					public function __construct( private $entity, private $sso ) {}
					public function getIdPData() { return array( 'entityId' => $this->entity, 'singleSignOnService' => array( 'url' => $this->sso ) ); }
				};
			}
		};

		$this->assertSame( 'ada@corp.example', name_id_email() );
	}

	public function test_a_host_that_only_contains_okta_is_not_okta(): void {
		$this->respond( [], 'ada@corp.example', self::UNSPECIFIED, 'https://okta.com.attacker.example/idp' );

		$this->assertSame( '', name_id_email() );
	}

	public function test_google_is_recognized_by_its_sign_in_url_too(): void {
		$this->respond( [], 'ada@corp.example', self::UNSPECIFIED, 'urn:corp:google-app' );
		$this->assertSame( '', name_id_email() );

		$GLOBALS['__saml_instance'] = new class() {
			public function getAttributes() { return array(); }
			public function getNameId() { return 'ada@corp.example'; }
			public function getNameIdFormat() { return null; }
			public function getSettings() {
				return new class() {
					public function getIdPData() { return array( 'entityId' => 'urn:corp:google-app', 'singleSignOnService' => array( 'url' => 'https://accounts.google.com/o/saml2/idp?idpid=C0abc123' ) ); }
				};
			}
		};
		$this->assertSame( 'ada@corp.example', name_id_email() );
	}

	public static function not_addresses(): array {
		return [
			'no at sign'        => [ 'ada' ],
			'opaque handle'     => [ '3f2b8c1e-9d4a-4c1b-8f6e-2a7d5b9c0e11' ],
			'a space inside'    => [ 'ada lovelace@corp.example' ],
			'no domain dot'     => [ 'ada@corp' ],
			'a control byte'    => [ "ada@corp.example\x00" ],
			'a newline'         => [ "ada@corp.example\nbcc@evil.example" ],
			'too long'          => [ str_repeat( 'a', 250 ) . '@b.example' ],
			'empty'             => [ '' ],
		];
	}

	/** @dataProvider not_addresses */
	public function test_a_nameid_that_is_not_a_valid_address_is_never_an_email( string $value ): void {
		$this->respond( [], $value, self::UNSPECIFIED );

		$this->assertSame( '', name_id_email() );
	}

	public function test_an_email_attribute_name_the_operator_chose_leaves_no_nameid_fallback(): void {
		$this->respond( [ 'mail' => [ 'ada@corp.example' ] ], 'ada@corp.example', self::UNSPECIFIED );

		$GLOBALS['__wp_options'][ self::SETTINGS ] = [ 'attr_email' => 'corp_mail' ];
		$this->assertSame( '', name_id_email(), 'screen' );

		$GLOBALS['__wp_options'] = [];
		putenv( 'VIP_SAML_ATTRIBUTE_MAP=' . json_encode( [ 'user_email' => 'corp_mail' ] ) );
		$this->assertSame( '', name_id_email(), 'env map' );
	}

	// --- finding the account by that address ----------------------------------

	private function account( int $id, string $email, array $roles = [] ): WP_User {
		$user                            = new WP_User( $id, $email );
		$user->roles                     = $roles;
		$GLOBALS['__wp_users'][ $email ] = $user;

		return $user;
	}

	public function test_the_account_the_nameid_address_names_is_the_one_returned(): void {
		$ada = $this->account( 7, 'ada@corp.example', [ 'editor' ] );
		$this->respond( [], 'Ada@Corp.Example', self::UNSPECIFIED );

		$this->assertSame( $ada, match_name_id_email_account( null, false, [], 'Ada@Corp.Example' ), 'case folds, as upstream\'s lookup and the 0.6.1 rule do' );
	}

	public function test_no_account_for_the_address_is_the_new_user_flow(): void {
		$this->respond( [], 'new@corp.example', self::UNSPECIFIED );

		$this->assertNull( match_name_id_email_account( null, false, [], 'new@corp.example' ) );
	}

	public function test_a_lookalike_address_is_refused_as_email_mismatch_like_any_other(): void {
		$this->account( 3, 'admin@corp.example', [ 'administrator' ] );
		$this->respond( [], 'admín@corp.example', self::UNSPECIFIED );

		$error = null;
		$log   = self::audit_log_of(
			static function () use ( &$error ) {
				try {
					match_name_id_email_account( null, false, [], 'admín@corp.example' );
				} catch ( RuntimeException $e ) {
					$error = $e;
				}
			}
		);

		$this->assertInstanceOf( RuntimeException::class, $error, 'the collation lookalike ends the sign-in' );
		$this->assertSame( 400, $error->getCode() );
		$this->assertStringContainsString( '"event":"identity_refused","reason":"email_mismatch","user_id":3', $log );
		$this->assertStringNotContainsString( 'corp.example', $log, 'never the address' );
	}

	public function test_an_attribute_email_or_an_earlier_matcher_is_never_overridden(): void {
		$ada = $this->account( 7, 'ada@corp.example' );
		$bob = $this->account( 8, 'bob@corp.example' );
		$this->respond( [], 'ada@corp.example', self::UNSPECIFIED );

		$this->assertNull( match_name_id_email_account( null, 'bob@corp.example', [], 'ada@corp.example' ), 'upstream found an email attribute: untouched' );
		$this->assertSame( $bob, match_name_id_email_account( $bob, false, [], 'ada@corp.example' ), 'an earlier matcher\'s account stands' );
		$this->assertNotSame( $ada, match_name_id_email_account( $bob, '', [], 'ada@corp.example' ) );
	}

	public function test_a_transient_nameid_finds_no_account(): void {
		$this->account( 7, 'ada@corp.example' );
		$this->respond( [], 'ada@corp.example', self::TRANSIENT );

		$this->assertNull( match_name_id_email_account( null, false, [], 'ada@corp.example' ) );
	}

	public function test_a_new_account_gets_the_nameid_address_and_a_display_name(): void {
		$attributes = [ 'displayName' => [ 'Ada <b>Lovelace</b>' ], 'sn' => [ 'Lovelace' ] ];
		$this->respond( $attributes, 'ada@corp.example', self::UNSPECIFIED );
		$GLOBALS['__wp_filters']['wpsimplesaml_attribute_mapping'] = [ 20 => [ 'WPVIP\\SSO\\Users\\attribute_mapping' ] ];

		$data = complete_new_user_data( [ 'user_login' => 'ada@corp.example', 'user_email' => false ], $attributes );

		$this->assertSame( 'ada@corp.example', $data['user_email'] );
		$this->assertSame( 'Ada Lovelace', $data['display_name'], 'tags stripped, as core sanitizes a name' );
	}

	public function test_new_user_data_never_replaces_what_is_already_there(): void {
		$attributes = [ 'displayName' => [ 'Ada L' ] ];
		$this->respond( $attributes, 'nameid@corp.example', self::UNSPECIFIED );
		$GLOBALS['__wp_filters']['wpsimplesaml_attribute_mapping'] = [ 20 => [ 'WPVIP\\SSO\\Users\\attribute_mapping' ] ];

		$data = complete_new_user_data( [ 'user_email' => 'attr@corp.example', 'display_name' => 'Already' ], $attributes );

		$this->assertSame( 'attr@corp.example', $data['user_email'] );
		$this->assertSame( 'Already', $data['display_name'] );

		$this->respond( [], 'handle', self::TRANSIENT );
		$this->assertSame( [ 'x' => 1 ], complete_new_user_data( [ 'x' => 1 ], [] ), 'no usable NameID, no display name: unchanged' );
	}

	// --- hooks, as bootstrap() registers them ---------------------------------

	public function test_the_callbacks_are_registered_where_the_plan_puts_them(): void {
		$match = self::registered( 'wpsimplesaml_match_user' );

		$this->assertContains( 'WPVIP\\SSO\\Identity\\match_name_id_email_account', $match[4] ?? [], 'after the answer claim (3), before replay (5), the support guard (6) and the collation check (7)' );
		$this->assertContains( 'WPVIP\\SSO\\Users\\record_attributes_matched', $match[21] ?? [], 'after every identity check (19) and writer (20)' );

		$data = self::registered( 'wpsimplesaml_user_data' );

		$this->assertContains( 'WPVIP\\SSO\\Users\\complete_new_user_data', $data[20] ?? [] );
		$this->assertArrayHasKey( PHP_INT_MAX, $data, 'the creation window still opens last' );
	}

	/** The whole chain as bootstrap() builds it, run the way upstream applies it. */
	private function chain( ?WP_User $match, $email, string $name_id ) {
		// The account-selecting part of the chain, as bootstrap() registers it (4 is new; 6 to 19 are 0.6.x to 0.14.0).
		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = array_intersect_key( self::registered( 'wpsimplesaml_match_user' ), array_flip( [ 4, 6, 7, 8, 18, 19 ] ) );

		return apply_filters( 'wpsimplesaml_match_user', $match, $email, asserted_attributes(), $name_id );
	}

	public function test_an_unbound_administrator_still_needs_binding_when_the_address_came_from_the_nameid(): void {
		$this->account( 3, 'admin@corp.example', [ 'administrator' ] );
		$this->respond( [], 'admin@corp.example', self::UNSPECIFIED );
		reset_request_state();

		$error = null;
		$log   = self::audit_log_of(
			function () use ( &$error ) {
				try {
					$this->chain( null, false, 'admin@corp.example' );
				} catch ( RuntimeException $e ) {
					$error = $e;
				}
			}
		);

		$this->assertInstanceOf( RuntimeException::class, $error );
		$this->assertStringContainsString( '"event":"identity_refused","reason":"unbound_privileged","user_id":3', $log );
		$this->assertArrayNotHasKey( 3, $GLOBALS['__wp_user_meta'], 'nothing bound by the refusal' );
	}

	public function test_a_support_account_is_refused_when_the_address_came_from_the_nameid(): void {
		$this->account( 11, 'vip-support+u11@automattic.com' );
		$GLOBALS['__wp_user_meta'][11]['_vip_support_user'] = time();
		$this->respond( [], 'vip-support+u11@automattic.com', self::UNSPECIFIED );
		reset_request_state();

		$error = null;
		$log   = self::audit_log_of(
			function () use ( &$error ) {
				try {
					$this->chain( null, false, 'vip-support+u11@automattic.com' );
				} catch ( RuntimeException $e ) {
					$error = $e;
				}
			}
		);

		$this->assertInstanceOf( RuntimeException::class, $error );
		$this->assertSame( 403, $error->getCode() );
		$this->assertStringContainsString( '"event":"saml_into_support_refused"', $log );
	}

	// --- the matched names preflight shows ------------------------------------

	public function test_the_matched_names_are_recorded_without_any_value_and_only_when_they_change(): void {
		$attributes = [
			'mail'      => [ 'ada@corp.example' ],
			'givenName' => [ 'Ada' ],
			'sn'        => [ 'Lovelace' ],
			'memberOf'  => [ 'Editors' ],
		];
		$this->respond( $attributes, 'handle-1', self::TRANSIENT );
		$GLOBALS['__wp_filters']['wpsimplesaml_attribute_mapping'] = [ 20 => [ 'WPVIP\\SSO\\Users\\attribute_mapping' ] ];

		$user = new WP_User( 7, 'ada@corp.example' );

		$this->assertSame( $user, record_attributes_matched( $user, 'ada@corp.example', $attributes ), 'passes the account through' );

		$stored = $GLOBALS['__wp_options'][ ATTRIBUTES_MATCHED_OPTION ];
		$this->assertSame(
			[ 'mail', 'attribute', 'givenName', 'sn', '', 'memberOf' ],
			[ $stored['email'], $stored['email_source'], $stored['first_name'], $stored['last_name'], $stored['display_name'], $stored['groups'] ]
		);
		$this->assertIsInt( $stored['at'] );

		$flat = json_encode( $stored );
		foreach ( [ 'ada@corp.example', 'Ada', 'Lovelace', 'Editors', 'handle-1' ] as $value ) {
			$this->assertStringNotContainsString( $value, $flat, 'a name, never a value' );
		}

		$this->assertTrue( $GLOBALS['__wp_option_autoload'][ ATTRIBUTES_MATCHED_OPTION ] ?? false, 'autoloaded: preflight adds no query' );

		$writes = count( array_keys( $GLOBALS['__wp_option_writes'], ATTRIBUTES_MATCHED_OPTION, true ) );
		$this->assertSame( 1, $writes );

		record_attributes_matched( $user, 'ada@corp.example', $attributes );
		$this->assertSame( $writes, count( array_keys( $GLOBALS['__wp_option_writes'], ATTRIBUTES_MATCHED_OPTION, true ) ), 'the same names again: no write' );

		$changed = [ 'email' => [ 'ada@corp.example' ], 'firstName' => [ 'Ada' ], 'lastName' => [ 'Lovelace' ] ];
		$this->respond( $changed, 'ada@corp.example', self::UNSPECIFIED );
		record_attributes_matched( $user, 'ada@corp.example', $changed );

		$this->assertSame( $writes + 1, count( array_keys( $GLOBALS['__wp_option_writes'], ATTRIBUTES_MATCHED_OPTION, true ) ), 'other names: one write' );
		$this->assertSame( 'email', $GLOBALS['__wp_options'][ ATTRIBUTES_MATCHED_OPTION ]['email'] );
		$this->assertSame( '', $GLOBALS['__wp_options'][ ATTRIBUTES_MATCHED_OPTION ]['groups'] );
	}

	public function test_the_summary_says_when_the_email_came_from_the_nameid(): void {
		$attributes = [ 'sn' => [ 'Lovelace' ] ];
		$this->respond( $attributes, 'ada@corp.example', self::UNSPECIFIED );
		$GLOBALS['__wp_filters']['wpsimplesaml_attribute_mapping'] = [ 20 => [ 'WPVIP\\SSO\\Users\\attribute_mapping' ] ];

		record_attributes_matched( null, false, $attributes );

		$stored = $GLOBALS['__wp_options'][ ATTRIBUTES_MATCHED_OPTION ];
		$this->assertSame( '', $stored['email'] );
		$this->assertSame( 'name_id', $stored['email_source'] );
		$this->assertSame( 'sn', $stored['last_name'] );
	}

	public function test_a_response_with_nothing_recognized_records_none(): void {
		$attributes = [ 'unrelated' => [ 'x' ] ];
		$this->respond( $attributes, 'handle', self::TRANSIENT );
		$GLOBALS['__wp_filters']['wpsimplesaml_attribute_mapping'] = [ 20 => [ 'WPVIP\\SSO\\Users\\attribute_mapping' ] ];

		record_attributes_matched( null, false, $attributes );

		$stored = $GLOBALS['__wp_options'][ ATTRIBUTES_MATCHED_OPTION ];
		$this->assertSame( 'none', $stored['email_source'] );
		$this->assertSame( [ '', '', '', '', '' ], [ $stored['email'], $stored['first_name'], $stored['last_name'], $stored['display_name'], $stored['groups'] ] );
	}

	public function test_preflight_shows_the_names_and_nothing_when_no_sign_in_was_recorded(): void {
		$result = [ 'id' => 'config', 'status' => 'pass', 'message' => 'ok' ];

		$this->assertSame( $result, with_attributes_matched( $result ), 'no record: the report is unchanged' );

		$GLOBALS['__wp_options'][ ATTRIBUTES_MATCHED_OPTION ] = [
			'email'        => 'mail',
			'email_source' => 'attribute',
			'first_name'   => 'givenName',
			'last_name'    => 'sn',
			'display_name' => '',
			'groups'       => 'memberOf',
			'at'           => 1790000000,
		];

		$shown = with_attributes_matched( $result );

		$this->assertSame( 'pass', $shown['status'], 'a note, never a verdict' );
		$this->assertSame(
			[ 'email' => 'mail', 'first_name' => 'givenName', 'last_name' => 'sn', 'display_name' => '', 'groups' => 'memberOf', 'email_source' => 'attribute', 'at' => 1790000000 ],
			$shown['detail']['attributes_matched']
		);
	}

	public function test_preflight_keeps_existing_detail_and_cleans_a_hostile_record(): void {
		$GLOBALS['__wp_options'][ ATTRIBUTES_MATCHED_OPTION ] = [
			'email'        => "mail\x1b[31m\n",
			'email_source' => 'something-else',
			'first_name'   => [ 'array' ],
			'last_name'    => 5,
			'at'           => 'yesterday',
		];

		$shown = with_attributes_matched( [ 'id' => 'config', 'status' => 'warn', 'message' => 'm', 'detail' => [ 'kept' => true ] ] );
		$matched = $shown['detail']['attributes_matched'];

		$this->assertTrue( $shown['detail']['kept'] );
		$this->assertSame( 'mail[31m ', $matched['email'], 'control bytes stripped, as every preflight string' );
		$this->assertSame( 'none', $matched['email_source'] );
		$this->assertSame( '', $matched['first_name'] );
		$this->assertSame( '', $matched['last_name'] );
		$this->assertSame( 0, $matched['at'] );
	}

	public function test_uninstall_removes_the_record_and_names_it_as_src_does(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' );

		$this->assertStringContainsString( "const UNINSTALL_ATTRIBUTES_MATCHED_OPTION = '" . ATTRIBUTES_MATCHED_OPTION . "';", $source );
		$this->assertStringContainsString( 'delete_option( UNINSTALL_ATTRIBUTES_MATCHED_OPTION );', $source );
	}

	/** Reading names and the NameID address writes nothing: only the recorder at 21 writes, and only one option. */
	public function test_the_read_functions_write_nothing_and_the_recorder_writes_one_option(): void {
		$writes = '/\b(add|update|delete)_(user_)?meta(data)?(_by_mid)?\s*\(|\$wpdb|\b(set_row|add_binding_row|delete_rows_read|take_back_rows|write_binding(_locked)?|claim_name_id|lock_account|update_option|add_option|set_transient|update_site_option)\s*\(/';

		foreach ( [
			'WPVIP\\SSO\\Identity\\asserted_attributes',
			'WPVIP\\SSO\\Identity\\attribute_values',
			'WPVIP\\SSO\\Identity\\name_id_email',
			'WPVIP\\SSO\\Identity\\match_name_id_email_account',
			'WPVIP\\SSO\\Users\\operator_attribute_name',
			'WPVIP\\SSO\\Users\\first_alias_present',
			'WPVIP\\SSO\\Users\\attribute_mapping',
			'WPVIP\\SSO\\Users\\role_attribute_name',
			'WPVIP\\SSO\\Users\\complete_new_user_data',
			'WPVIP\\SSO\\Preflight\\with_attributes_matched',
		] as $name ) {
			$this->assertTrue( function_exists( $name ), "$name exists" );

			$function = new ReflectionFunction( $name );
			$lines    = array_slice( (array) file( (string) $function->getFileName() ), $function->getStartLine() - 1, $function->getEndLine() - $function->getStartLine() + 1 );
			$code     = '';

			foreach ( token_get_all( '<?php ' . implode( '', $lines ) ) as $token ) {
				if ( is_array( $token ) && in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
					continue;
				}
				$code .= is_array( $token ) ? $token[1] : $token;
			}

			$this->assertSame( 0, preg_match( $writes, $code ), "$name is read-only" );
		}

		$recorder = new ReflectionFunction( 'WPVIP\\SSO\\Users\\record_attributes_matched' );
		$source   = implode( '', array_slice( (array) file( (string) $recorder->getFileName() ), $recorder->getStartLine() - 1, $recorder->getEndLine() - $recorder->getStartLine() + 1 ) );

		$this->assertSame( 1, preg_match_all( '/\bupdate_option\s*\(/', $source ), 'one write' );
		$this->assertSame( 0, preg_match( '/\b(add|update|delete)_(user_)?meta|\$wpdb|set_transient|update_site_option/', $source ), 'and no other kind' );
	}

	// --- one attribute read ---------------------------------------------------

	public function test_the_binding_subject_and_the_aliases_read_the_attributes_once_each_way(): void {
		$this->respond( [ 'urn:oasis:names:tc:SAML:attribute:pairwise-id' => [ 'u1@corp.example' ], 'mail' => [ 'ada@corp.example' ] ], 'handle', self::TRANSIENT );

		$this->assertSame( 'u1@corp.example', \WPVIP\SSO\Identity\asserted_subject()['value'], 'the 0.15.0 subject read still works on the shared reader' );
		$this->assertArrayHasKey( 'mail', asserted_attributes() );

		$GLOBALS['__saml_instance'] = false;
		$this->assertSame( [], asserted_attributes() );
	}
}
