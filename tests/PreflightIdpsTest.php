<?php
/**
 * The three identity provider checks of `wp vip-sso preflight` (plan 0.17.0
 * sections 6.4, 7 and 10.1 "Preflight"; PA-vip-sso-218): `idps` (the list as a
 * whole), `idp_credentials` (each loaded IdP's certificates) and `idp_roles`
 * (each loaded IdP's own role map, D8).
 *
 * They skip with one line when no additional IdP is configured, which is how
 * a single-IdP site's report stays what it was (the golden report takes them
 * out and asserts the skip). They read the registry's parsed entries, so they
 * add no query and no blog switch to a run: the last test proves it on a
 * network with the maximum list.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Idps;

use function WPVIP\SSO\Preflight\run;

use const WPVIP\SSO\Preflight\CHECK_IDS;

class PreflightIdpsTest extends TestCase {

	private const PRIMARY_ENTITY = 'https://primary.example.test/entity';
	private const SSO            = 'https://primary.example.test/sso';

	protected function setUp(): void {
		foreach ( array( 'VIP_SAML_ROLE_MAP', 'VIP_SAML_MANAGE_ROLES', 'VIP_SAML_IDENTITY_BINDING', 'VIP_SAML_ALLOW_SHA1', 'VIP_SAML_ALLOW_MISSING_AUDIENCE', 'VIP_SAML_REJECT_UNSOLICITED' ) as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		// On by default here, so a test that is not about unsolicited responses sees the pass it always did (PA-vip-sso-225).
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=true' );

		\WPVIP\SSO\Config\set_signing_override( null );

		$GLOBALS['__wp_options']          = array();
		$GLOBALS['__wp_site_options']     = array();
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_filters']          = array();
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_switch_count']     = 0;
		$GLOBALS['__vip_env']             = array();
		$GLOBALS['__upstream_config']     = array();
		$GLOBALS['__wp_environment_type'] = 'production';
		$GLOBALS['__wp_users']            = array();
		$GLOBALS['__wp_user_meta']        = array();
		$GLOBALS['wpdb']->reset();
		unset( $GLOBALS['wp_filter'] );

		add_filter( 'wpsimplesaml_config', static fn() => $GLOBALS['__upstream_config'], 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\open_build', PHP_INT_MIN );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\observe_final', PHP_INT_MAX );
		add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );

		$bare = implode( '', array_filter( explode( "\n", VIP_SSO_Test_Idps::cert( 0 ) ), static fn( $l ) => '' !== $l && false === strpos( $l, '-----' ) ) );

		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::PRIMARY_ENTITY );
		putenv( 'VIP_SAML_IDP_SSO_URL=' . self::SSO );
		putenv( 'VIP_SAML_IDP_CERT=' . $bare );

		Idps\reset_request_state();
	}

	protected function tearDown(): void {
		foreach ( array( 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT', 'VIP_SAML_ROLE_MAP', 'VIP_SAML_MANAGE_ROLES', 'VIP_SAML_IDENTITY_BINDING', 'VIP_SAML_ALLOW_SHA1', 'VIP_SAML_REJECT_UNSOLICITED' ) as $name ) {
			putenv( $name );
		}

		$GLOBALS['__wp_options']      = array();
		$GLOBALS['__wp_site_options'] = array();
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = array();
		$GLOBALS['__wp_sites']        = array();
		unset( $GLOBALS['wp_filter'] );
	}

	private function check( array $report, string $id ): array {
		foreach ( $report['checks'] as $check ) {
			if ( $id === $check['id'] ) {
				return $check;
			}
		}

		$this->fail( "no check with id {$id}" );
	}

	private function store( array $entries ): void {
		VIP_SSO_Test_Idps::store( $entries );
		Idps\reset_request_state();
	}

	public function test_an_entry_that_reuses_a_metadata_only_primarys_entity_id_is_named_and_fails_as_not_loaded(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		$entity                                      = 'https://meta-primary.example.test/entity';
		$GLOBALS['__wp_options']['sso_idp_metadata'] = '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="' . $entity . '"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>';
		$this->store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => $entity ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c', array( 'entity_id' => $entity, 'enabled' => false, 'email_domains' => array( 'c.example.test' ) ) ),
			)
		);

		$check = $this->check( run(), 'idps' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'entity_id_duplicate', $check['detail']['rejected']['brand-b'] );
		$this->assertStringContainsString( 'Identity provider brand-b was not loaded', $check['message'] );

		$text = json_encode( $check );
		$this->assertStringContainsString( 'Identity provider brand-b uses the same entity ID as the primary identity provider', (string) $text );
		$this->assertStringContainsString( 'Identity provider brand-c uses the same entity ID as the primary identity provider (it is disabled', (string) $text );
	}

	// --- one IdP: the checks skip ---------------------------------------------------

	public function test_the_three_checks_follow_two_factor_in_order_and_skip_with_no_additional_idp(): void {
		$report = run();
		$ids    = array_column( $report['checks'], 'id' );

		$this->assertSame( CHECK_IDS, $ids );
		$this->assertSame( array( 'idps', 'idp_credentials', 'idp_roles' ), array_slice( $ids, array_search( 'two_factor', $ids, true ) + 1, 3 ) );

		$this->assertSame( 'skip', $this->check( $report, 'idps' )['status'] );
		$this->assertSame( 'No additional identity providers are configured.', $this->check( $report, 'idps' )['message'] );
		$this->assertSame( 'skip', $this->check( $report, 'idp_credentials' )['status'] );
		$this->assertSame( 'skip', $this->check( $report, 'idp_roles' )['status'] );
		$this->assertSame( 0, $report['summary']['fail'], 'a skip never fails the report' );
	}

	public function test_the_kill_switch_skips_them_with_the_rest(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$report = run();

		putenv( 'VIP_SAML_KILL_SWITCH' );

		foreach ( array( 'idps', 'idp_credentials', 'idp_roles' ) as $id ) {
			$this->assertSame( 'skip', $this->check( $report, $id )['status'] );
		}
	}

	// --- idps -----------------------------------------------------------------------

	public function test_a_loaded_idp_passes_and_is_named(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		$check = $this->check( run(), 'idps' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertStringContainsString( '1 additional identity provider(s) loaded: brand-b', $check['message'] );
		$this->assertSame( array( 'brand-b' ), $check['detail']['loaded'] );
		$this->assertSame( 'option', $check['detail']['source'] );
	}

	public function test_an_entry_the_registry_did_not_load_fails_with_its_reason_and_the_others_still_load(): void {
		$this->store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'email_domains' => array( 'shared.example.test' ) ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c', array( 'email_domains' => array( 'shared.example.test' ) ) ),
				VIP_SSO_Test_Idps::entry( 'brand-d' ),
				array( 'key' => 'BAD KEY' ),
			)
		);

		$check = $this->check( run(), 'idps' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'Identity provider brand-b was not loaded: an email domain it lists is also listed by another identity provider.', $check['message'] );
		$this->assertStringContainsString( 'Identity provider brand-c was not loaded', $check['message'] );
		$this->assertStringContainsString( 'Identity provider #3 was not loaded: its key is not 1 to 32 lowercase letters', $check['message'] );
		$this->assertSame( array( 'brand-d' ), $check['detail']['loaded'], 'an invalid or conflicting entry never takes the others down' );
		$this->assertSame( 'domain_overlap', $check['detail']['rejected']['brand-b'] );
	}

	public function test_binding_off_fails_the_check_with_the_reason(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		$check = $this->check( run(), 'idps' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'Identity provider brand-b was not loaded: identity binding is off', $check['message'] );
		$this->assertSame( array(), $check['detail']['loaded'] );
	}

	public function test_a_site_wide_downgrade_is_called_out_once_several_idps_are_trusted(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		putenv( 'VIP_SAML_ALLOW_SHA1=1' );

		$check = $this->check( run(), 'idps' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'VIP_SAML_ALLOW_SHA1 is on, and a security downgrade applies to every identity provider', $check['message'] );
	}

	public function test_a_disabled_entry_is_listed_not_failed(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ), VIP_SSO_Test_Idps::entry( 'brand-c', array( 'enabled' => false ) ) ) );

		$check = $this->check( run(), 'idps' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( array( 'brand-c' ), $check['detail']['disabled'] );
	}

	// --- idp_credentials ------------------------------------------------------------

	public function test_valid_certificates_pass_and_the_detail_has_no_secret_or_certificate_body(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		$check = $this->check( run(), 'idp_credentials' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'local', $check['detail']['idps']['brand-b']['logout'] );
		$this->assertSame( VIP_SSO_Test_Idps::entity_id( 'brand-b' ), $check['detail']['idps']['brand-b']['entity_id'] );
		$json = (string) json_encode( $check, JSON_UNESCAPED_SLASHES );

		$this->assertStringNotContainsString( 'BEGIN CERTIFICATE', $json );
		$this->assertStringNotContainsString( substr( implode( '', array_slice( explode( "\n", VIP_SSO_Test_Idps::cert( 1 ) ), 1, 3 ) ), 0, 40 ), $json, 'no certificate body' );
	}

	public function test_an_expired_certificate_fails_naming_the_idp_and_one_near_expiry_warns(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$expires = (int) openssl_x509_parse( VIP_SSO_Test_Idps::cert( 1 ) )['validTo_time_t'];

		$expired = $this->check( run( array( 'now' => $expires + 86400 ) ), 'idp_credentials' );

		$this->assertSame( 'fail', $expired['status'] );
		$this->assertStringContainsString( 'Identity provider brand-b: signing certificate 1 of 1 expired on', $expired['message'] );

		$soon = $this->check( run( array( 'now' => $expires - 5 * 86400 ) ), 'idp_credentials' );

		$this->assertSame( 'warn', $soon['status'] );
		$this->assertStringContainsString( 'Identity provider brand-b: signing certificate 1 of 1 expires on', $soon['message'] );
	}

	// --- idp_roles ------------------------------------------------------------------

	public function test_an_empty_role_map_is_default_role_only_and_the_primarys_map_is_not_its_own(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( array( 'ops' => 'administrator' ) ) );
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		$report = run();
		$check  = $this->check( $report, 'idp_roles' );

		$this->assertSame( 'pass', $check['status'], 'the primary\'s administrator group is not brand-b\'s' );
		$this->assertTrue( $check['detail']['idps']['brand-b']['default_role_only'] );
		$this->assertSame( 0, $check['detail']['idps']['brand-b']['groups'] );
		$this->assertSame( 'warn', $this->check( $report, 'role_map' )['status'], 'the primary\'s own check still judges its map' );
	}

	public function test_a_map_that_grants_an_administrator_level_role_warns_by_idp_and_group(): void {
		$this->store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'role_map' => array( 'Newsroom' => 'author', 'Ops' => array( 'editor', 'administrator' ) ) ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c', array( 'role_map' => array( 'Writers' => 'author' ) ) ),
			)
		);

		$check = $this->check( run(), 'idp_roles' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'Identity provider brand-b: groups mapped to an administrator-level role', $check['message'] );
		$this->assertStringContainsString( ': Ops.', $check['message'] );
		$this->assertStringNotContainsString( 'Identity provider brand-c: groups mapped', $check['message'] );
		$this->assertSame( array( 'Ops' ), $check['detail']['idps']['brand-b']['privileged_groups'] );
		$this->assertSame( array(), $check['detail']['idps']['brand-c']['privileged_groups'] );
	}

	public function test_super_admin_in_a_map_warns_in_network_mode_and_is_called_ignored_elsewhere(): void {
		$map = array( 'Root' => array( 'network' => array( 'superadmin' ) ) );
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'role_map' => $map ) ) ) );

		$single = $this->check( run(), 'idp_roles' );

		$this->assertStringContainsString( 'groups mapped to superadmin are ignored outside network mode: Root', $single['message'] );

		$GLOBALS['__wp_is_multisite'] = true;
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'role_map' => $map ) ) ), true );
		Idps\reset_request_state();

		$network = $this->check( run(), 'idp_roles' );

		$this->assertStringContainsString( 'groups mapped to an administrator-level role', $network['message'] );
		$this->assertSame( array( 'Root' ), $network['detail']['idps']['brand-b']['privileged_groups'] );
	}

	public function test_a_role_that_does_not_exist_fails_and_a_value_that_changes_no_role_warns(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'role_map' => array( 'A' => 'no-such-role', 'B' => array( 'oops' => 'editor' ) ) ) ) ) );

		$check = $this->check( run(), 'idp_roles' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'Identity provider brand-b: the role map names roles that do not exist on this site: no-such-role.', $check['message'] );
		// A fail carries the warnings found alongside it in detail.warnings
		// (Preflight\resolve()), not in the message.
		$this->assertStringNotContainsString( 'changes no role', $check['message'] );
		$this->assertStringContainsString( 'changes no role: B', implode( ' ', $check['detail']['warnings'] ?? array() ) );
	}

	public function test_a_group_attribute_with_no_map_and_a_map_with_role_management_off_warn(): void {
		$this->store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'role_attribute' => 'departments' ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c', array( 'role_map' => array( 'Writers' => 'author' ) ) ),
			)
		);
		putenv( 'VIP_SAML_MANAGE_ROLES=false' );

		$check = $this->check( run(), 'idp_roles' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'Identity provider brand-b: a group attribute (departments) is set but the role map is empty', $check['message'] );
		$this->assertStringContainsString( 'Identity provider brand-c: VIP_SAML_MANAGE_ROLES is off, so its role map is not applied.', $check['message'] );
	}

	// --- PA-vip-sso-225: unsolicited responses, role-map help, a changed primary entity ID ---

	public function test_two_or_more_idps_with_unsolicited_responses_accepted_warns_and_names_the_constant(): void {
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=false' );
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		$check = $this->check( run(), 'idps' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'VIP_SAML_REJECT_UNSOLICITED is off and 2 identity providers are loaded', $check['message'] );
	}

	public function test_unsolicited_rejection_on_or_a_single_idp_does_not_warn(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$this->assertSame( 'pass', $this->check( run(), 'idps' )['status'], 'on: no warn' );

		// One identity provider: a stored entry that is disabled is not loaded, so only the primary answers.
		putenv( 'VIP_SAML_REJECT_UNSOLICITED' );
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'enabled' => false ) ) ) );
		$check = $this->check( run(), 'idps' );

		$this->assertStringNotContainsString( 'VIP_SAML_REJECT_UNSOLICITED', $check['message'], 'one identity provider loaded: no warn' );
		$this->assertSame( 'skip', $this->check( run(), 'idp_roles' )['status'] );
	}

	public function test_an_empty_map_with_role_management_off_says_roles_are_not_managed_and_with_it_on_keeps_the_current_text(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'role_attribute' => 'departments' ) ) ) );

		putenv( 'VIP_SAML_MANAGE_ROLES=false' );
		$off = $this->check( run(), 'idp_roles' );

		$this->assertSame( 'warn', $off['status'] );
		$this->assertStringContainsString( 'VIP_SAML_MANAGE_ROLES is off, so roles are not managed and an empty map changes no role of an existing account', $off['message'] );
		$this->assertStringNotContainsString( 'so every user gets the default role', $off['message'] );
		$this->assertFalse( $off['detail']['idps']['brand-b']['roles_managed'] );

		putenv( 'VIP_SAML_MANAGE_ROLES=true' );
		$on = $this->check( run(), 'idp_roles' );

		$this->assertStringContainsString( 'a group attribute (departments) is set but the role map is empty, so every user gets the default role.', $on['message'] );
		$this->assertTrue( $on['detail']['idps']['brand-b']['roles_managed'] );
	}

	public function test_the_role_map_help_says_roles_are_not_managed_when_the_switch_is_off_and_keeps_the_text_when_it_is_on(): void {
		$GLOBALS['__wp_is_multisite'] = false;

		require_once dirname( __DIR__ ) . '/src/admin-idps.php';

		// The form's core helpers, as AdminIdpsTest stands them in (same dispatch, so either file may load first).
		foreach ( array(
			'wp_nonce_field' => static function ( $action ) {
				echo '<input type="hidden" name="_wpnonce" value="good-' . htmlspecialchars( $action, ENT_QUOTES ) . '" />';
			},
			'submit_button'  => static function ( $text ) {
				echo '<p class="submit"><button type="submit" class="button button-primary">' . htmlspecialchars( $text, ENT_QUOTES ) . '</button></p>';
			},
			'checked'        => static function ( $checked, $current = true, $display = true ) {
				return (string) $checked === (string) $current ? " checked='checked'" : '';
			},
			'admin_url'      => static fn( $path = '' ) => 'https://example.test/wp-admin/' . $path,
			'esc_textarea'   => static fn( $text ) => htmlspecialchars( (string) $text, ENT_QUOTES ),
		) as $name => $body ) {
			if ( ! function_exists( $name ) ) {
				eval( 'function ' . $name . '( ...$args ) { return ( $GLOBALS["__test_fn"]["' . $name . '"] )( ...$args ); }' ); // phpcs:ignore Squiz.PHP.Eval.Discouraged -- test-only stand-ins for core functions the harness lacks.
			}

			$GLOBALS['__test_fn'][ $name ] = $body;
		}

		$render = static function (): string {
			ob_start();
			\WPVIP\SSO\AdminIdps\render_form( array(), null, 0 );

			return (string) ob_get_clean();
		};

		putenv( 'VIP_SAML_MANAGE_ROLES=false' );
		$off = $render();
		$this->assertStringContainsString( 'VIP_SAML_MANAGE_ROLES is off, so roles are not managed: this map is not applied, and an empty map changes no role of an existing account.', $off );
		$this->assertStringNotContainsString( 'Empty means the default role only.', $off );

		putenv( 'VIP_SAML_MANAGE_ROLES=true' );
		$this->assertStringContainsString( 'Empty means the default role only.', $render() );

		putenv( 'VIP_SAML_MANAGE_ROLES' );
		$unset = $render();
		$this->assertStringNotContainsString( 'Empty means the default role only.', $unset, 'not set is not the same as on' );
		$this->assertStringContainsString( 'VIP_SAML_MANAGE_ROLES is not set, so roles are managed only while this map has entries: an empty map changes no role of an existing account, and a new account gets the default role.', $unset );
	}

	public function test_an_elliptic_curve_certificate_warns_in_idp_credentials_and_an_rsa_one_does_not(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert_with_key( 'ec256' ) ) ) ) ) );

		$check = $this->check( run(), 'idp_credentials' );

		$this->assertSame( 'warn', $check['status'], 'warn, not fail: the key passes the floor' );
		$this->assertStringContainsString( 'Identity provider brand-b: signing certificate 1 of 1 has an elliptic curve (EC) key. VIP SSO cannot verify ECDSA signatures, so every sign-in through this identity provider will fail.', $check['message'] );
		$this->assertArrayHasKey( 'brand-b', $check['detail']['idps'], 'the entry still loads' );

		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert_with_key( 'rsa2048' ) ) ) ) ) );

		$this->assertSame( 'pass', $this->check( run(), 'idp_credentials' )['status'] );
	}

	public function test_an_elliptic_curve_primary_certificate_warns_in_idp_certificate(): void {
		putenv( 'VIP_SAML_IDP_CERT=' . VIP_SSO_Test_Idps::cert_with_key( 'ec256' ) );
		Idps\reset_request_state();

		$check = $this->check( run(), 'idp_certificate' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'has an elliptic curve (EC) key', $check['message'] );
		$this->assertSame( 1, $check['detail']['ec_key_certs'] );
	}

	private function bind_to( int $user_id, string $entity ): void {
		$GLOBALS['__wp_user_meta'][ $user_id ][ \WPVIP\SSO\Security\NAME_ID_IDP_META_KEY ] = $entity;
	}

	public function test_an_account_bound_under_an_entity_id_nothing_has_warns_with_the_count_and_the_recovery_command(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$b = Idps\all()['brand-b']['entity_id'];

		$this->bind_to( 11, self::PRIMARY_ENTITY );
		$this->bind_to( 12, $b );
		$this->bind_to( 13, 'https://old-primary.example.test/entity' );
		$this->bind_to( 14, 'https://older-primary.example.test/entity' );

		$check = $this->check( run(), 'idps' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( '2 account(s) are bound under an entity ID that is not the primary identity provider\'s now', $check['message'] );
		$this->assertStringContainsString( 'wp vip-sso bind <user> --replace --next-sign-in', $check['message'] );
	}

	public function test_no_stale_binding_no_warn_and_the_statement_is_one_capped_indexed_read(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$this->bind_to( 11, self::PRIMARY_ENTITY );
		$this->bind_to( 12, Idps\all()['brand-b']['entity_id'] );
		$GLOBALS['wpdb']->queries = array();

		$check = $this->check( run(), 'idps' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertStringNotContainsString( 'bound under an entity ID', $check['message'] );

		$statements = array_values( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => str_contains( $sql, \WPVIP\SSO\Security\NAME_ID_IDP_META_KEY ) ) );

		$this->assertCount( 1, $statements, 'one statement, not one per account or per IdP' );
		$this->assertStringContainsString( 'FORCE INDEX (meta_key)', $statements[0] );
		$this->assertStringEndsWith( ' LIMIT ' . \WPVIP\SSO\Preflight\STALE_BINDING_SCAN . ' ) AS t', $statements[0], 'the rows examined are bounded inside the derived table, not only the rows returned' );
		$this->assertSame( 2, $check['detail']['stale_bindings_scanned'] );
		$this->assertArrayNotHasKey( 'stale_bindings_truncated', $check['detail'] );
	}

	public function test_the_sql_bounds_the_rows_examined_with_an_inner_limit(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$this->bind_to( 11, self::PRIMARY_ENTITY );
		$GLOBALS['wpdb']->queries = array();

		run();

		$statements = array_values( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => str_contains( $sql, 'INSTR(' ) ) );

		$this->assertCount( 1, $statements );
		$this->assertMatchesRegularExpression( '/FROM \( SELECT meta_value FROM `wp_usermeta` FORCE INDEX \(meta_key\) WHERE meta_key = \'[^\']+\' LIMIT 5000 \) AS t$/', $statements[0] );
		$this->assertSame( 5000, \WPVIP\SSO\Preflight\STALE_BINDING_SCAN );
	}

	public function test_the_truncated_flag_is_set_when_the_scan_limit_is_reached_and_a_clean_scan_makes_no_all_clear_claim(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		for ( $i = 1; $i <= \WPVIP\SSO\Preflight\STALE_BINDING_SCAN; $i++ ) {
			$this->bind_to( $i, self::PRIMARY_ENTITY );
		}

		$check = $this->check( run(), 'idps' );

		$this->assertSame( 'pass', $check['status'], 'nothing found: no warn' );
		$this->assertTrue( $check['detail']['stale_bindings_truncated'] );
		$this->assertSame( \WPVIP\SSO\Preflight\STALE_BINDING_SCAN, $check['detail']['stale_bindings_scanned'] );
		$this->assertStringContainsString( 'The first 5000 identity bindings were checked', $check['message'] );
		$this->assertStringNotContainsString( 'bound under an entity ID', $check['message'] );
	}

	public function test_stale_bindings_are_counted_up_to_the_cap(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		for ( $i = 1; $i <= 40; $i++ ) {
			$this->bind_to( 100 + $i, 'https://gone-' . $i . '.example.test/entity' );
		}

		$check = $this->check( run(), 'idps' );

		$this->assertStringContainsString( '25 or more account(s) are bound under an entity ID', $check['message'] );
	}

	public function test_a_registry_remembered_idp_and_a_stored_disabled_one_are_not_stale(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ), VIP_SSO_Test_Idps::entry( 'brand-c', array( 'enabled' => false ) ) ) );
		$c = '';

		foreach ( \WPVIP\SSO\Idps\stored() as $entry ) {
			if ( 'brand-c' === $entry['key'] ) {
				$c = $entry['entity_id'];
			}
		}

		$this->bind_to( 21, $c );
		$this->bind_to( 22, 'https://removed.example.test/entity' );
		$GLOBALS['__wp_options']['vip_sso_idp_bound'] = array( 'https://removed.example.test/entity' => array( 'key' => 'removed', 'at' => time() ) );

		$check = $this->check( run(), 'idps' );

		$this->assertStringNotContainsString( 'bound under an entity ID', $check['message'], 'a disabled entry and a remembered removed IdP are the identity_binding check\'s to name' );
	}

	public function test_the_stale_binding_read_never_runs_with_no_additional_idp_loaded_or_with_per_site_configs(): void {
		$this->bind_to( 31, 'https://old-primary.example.test/entity' );
		$GLOBALS['wpdb']->queries = array();

		run();
		$this->assertSame( array(), array_values( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => str_contains( $sql, 'INSTR(' ) ) ), 'no additional IdP: no statement' );

		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_filters']      = array();
		Idps\reset_request_state();
		$GLOBALS['wpdb']->queries = array();

		$check = $this->check( run(), 'idps' );

		$this->assertSame( array(), array_values( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => str_contains( $sql, 'INSTR(' ) ) ), 'per-site configs: each site has its own primary, nothing to compare' );
		$this->assertStringNotContainsString( 'bound under an entity ID', $check['message'] );
	}

	// --- budget ---------------------------------------------------------------------

	public function test_nine_additional_idps_add_no_blog_switch_and_one_capped_query_to_a_network_run(): void {
		$cost = static function ( array $entries ) {
			$GLOBALS['__wp_is_multisite']       = true;
			$GLOBALS['__wp_current_blog']       = 2;
			$GLOBALS['__wp_sites']              = array( 1, 2, 3 );
			$GLOBALS['__wp_filters']            = array();
			$GLOBALS['__wp_site_options']       = array();
			$GLOBALS['__wp_get_home_url_calls'] = array();
			$GLOBALS['__wp_switch_count']       = 0;
			$GLOBALS['wpdb']->reset();

			add_filter( 'wpsimplesaml_config', static fn() => array(), 10 );
			add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
			add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );
			add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );

			if ( array() !== $entries ) {
				$GLOBALS['__wp_site_options']['vip_sso_idps'] = array( 'version' => 1, 'idps' => $entries );
			}

			Idps\reset_request_state();
			\WPVIP\SSO\Config\slo_own_keys( true );

			$report = run();

			return array(
				'switches' => $GLOBALS['__wp_switch_count'],
				'home_url' => count( $GLOBALS['__wp_get_home_url_calls'] ),
				'queries'  => count( $GLOBALS['wpdb']->queries ),
				'primed'   => $GLOBALS['__wp_prime_network_calls'] ?? array(),
				'report'   => $report,
			);
		};

		$GLOBALS['__wp_prime_network_calls'] = array();
		$none                                = $cost( array() );

		$entries = array();

		for ( $i = 1; $i <= 9; $i++ ) {
			$entries[] = VIP_SSO_Test_Idps::entry( sprintf( 'idp-%02d', $i ), array( 'role_map' => array( 'g' => 'author' ) ) );
		}

		$GLOBALS['__wp_prime_network_calls'] = array();
		$nine                                = $cost( $entries );

		$this->assertSame( 'pass', $this->check( $nine['report'], 'idps' )['status'], 'all nine loaded' );
		$this->assertSame( $none['switches'], $nine['switches'], 'no blog switch for nine IdPs' );
		$this->assertSame( $none['home_url'], $nine['home_url'], 'no main-site URL lookup for them either' );
		$this->assertSame( $none['queries'] + 1, $nine['queries'], 'one query more: the capped stale-binding count (PA-vip-sso-225), nothing per IdP' );
		$this->assertSame( 1, count( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => str_contains( $sql, 'INSTR(' ) ) ), 'and it is the one statement' );
		$this->assertSame( 1, count( $nine['primed'] ), 'the options are still primed once' );
		$this->assertContains( 'vip_sso_idps', $nine['primed'][0][1], 'the list rides the same priming read' );
	}

	public function test_an_entry_refused_for_a_weak_key_fails_idp_credentials_with_its_key_and_reason(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert_with_key( 'rsa1024' ) ) ) ) ) );

		$check = $this->check( run(), 'idp_credentials' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'Identity provider brand-b was not loaded', $check['message'] );
		$this->assertStringContainsString( 'RSA 2048 bits', $check['message'] );
	}

	public function test_a_weak_entry_does_not_hide_a_loaded_one_in_idp_credentials(): void {
		$this->store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert_with_key( 'dsa' ) ) ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c' ),
			)
		);

		$check = $this->check( run(), 'idp_credentials' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertArrayHasKey( 'brand-c', $check['detail']['idps'] );
		$this->assertArrayNotHasKey( 'brand-b', $check['detail']['idps'] );
	}
}
