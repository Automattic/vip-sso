<?php
/**
 * Role and attribute maps per identity provider (plan 0.17.0 D8, section
 * 10.1 "Preflight and mapping"; PA-vip-sso-218).
 *
 * An additional IdP answers from its own registry entry and from nothing the
 * primary configured: its role map, its group attribute, its attribute-name
 * map. An empty map is the default role only. The fallback role of an
 * additional IdP is read as the primary's is (the main site's in network mode,
 * red team 0.15.3 CH-01) and is never Super Admin.
 *
 * The additional IdP is made the active one with Idps\with_idp(), the seam
 * preflight uses, so no test depends on how a request selects it.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Idps;

use function WPVIP\SSO\Users\attribute_mapping;
use function WPVIP\SSO\Users\default_role_start;
use function WPVIP\SSO\Users\effective_role_map;
use function WPVIP\SSO\Users\fallback_role;
use function WPVIP\SSO\Users\manage_roles;
use function WPVIP\SSO\Users\map_roles;
use function WPVIP\SSO\Users\record_attributes_matched;
use function WPVIP\SSO\Users\refuse_group_overage;
use function WPVIP\SSO\Users\role_attribute_chosen;
use function WPVIP\SSO\Users\role_attribute_name;

use const WPVIP\SSO\Users\ATTRIBUTES_MATCHED_OPTION;

class IdpRoleMapsTest extends TestCase {

	private const PRIMARY_MAP = array( 'staff' => 'editor', 'ops' => 'administrator' );

	protected function setUp(): void {
		foreach ( array( 'VIP_SAML_ROLE_MAP', 'VIP_SAML_ROLE_ATTRIBUTE', 'VIP_SAML_DEFAULT_ROLE', 'VIP_SAML_MANAGE_ROLES', 'VIP_SAML_ATTRIBUTE_MAP' ) as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		$GLOBALS['__wp_filters']       = array();
		$GLOBALS['__wp_options']       = array();
		$GLOBALS['__wp_site_options']  = array();
		$GLOBALS['__wp_option_rows']   = array();
		$GLOBALS['__wp_is_multisite']  = false;
		$GLOBALS['__wp_current_blog']  = 1;
		$GLOBALS['__wp_blog_stack']    = array();

		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://primary.example.test/entity' );
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( self::PRIMARY_MAP ) );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = array(
			'role_attribute' => 'screen-groups',
			'attr_email'     => 'screen-mail',
			'default_role'   => 'subscriber',
		);

		Idps\reset_request_state();
	}

	/** Load one additional IdP, `brand-b`, with fields overridden. */
	private function brand_b( array $over = array() ): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', $over ) ) );
		Idps\reset_request_state();
	}

	private function as_b( callable $callback ) {
		return Idps\with_idp( 'brand-b', $callback );
	}

	// --- the role map -----------------------------------------------------------------

	public function test_the_primary_keeps_its_own_role_map_and_an_additional_idp_never_reads_it(): void {
		$this->brand_b( array( 'role_map' => array( 'brand-b-editors' => 'author' ) ) );

		$this->assertSame( self::PRIMARY_MAP, effective_role_map(), 'the primary: the environment map, as today' );
		$this->assertSame( array( 'brand-b-editors' => 'author' ), $this->as_b( 'WPVIP\\SSO\\Users\\effective_role_map' ) );
		$this->assertSame( self::PRIMARY_MAP, effective_role_map(), 'with_idp() leaves the request alone' );
	}

	public function test_an_additional_idp_with_no_role_map_has_an_empty_one_whatever_the_primary_maps(): void {
		$this->brand_b();

		$this->assertSame( array(), $this->as_b( 'WPVIP\\SSO\\Users\\effective_role_map' ) );

		// The screen's role map is the primary's too.
		putenv( 'VIP_SAML_ROLE_MAP' );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ]['role_map'] = array( 'staff' => 'administrator' );
		Idps\reset_request_state();

		$this->assertSame( array(), $this->as_b( 'WPVIP\\SSO\\Users\\effective_role_map' ) );
		$this->assertSame( array( 'staff' => 'administrator' ), effective_role_map() );
	}

	public function test_a_group_the_primary_maps_gets_an_additional_idps_user_the_default_role_only(): void {
		$this->brand_b();

		$roles = $this->as_b( static fn() => map_roles( 'subscriber', array( 'groups' => array( 'ops' ) ) ) );

		$this->assertSame( 'subscriber', $roles, 'the primary maps "ops" to administrator; brand-b does not' );
	}

	public function test_an_additional_idps_own_map_and_group_attribute_map_its_groups(): void {
		$this->brand_b(
			array(
				'role_attribute' => 'departments',
				'role_map'       => array( 'Newsroom' => array( 'author', 'contributor' ) ),
			)
		);

		$attributes = array(
			'departments' => array( 'Newsroom' ),
			'groups'      => array( 'ops' ),
		);

		$this->assertSame( array( 'author', 'contributor' ), $this->as_b( static fn() => map_roles( 'subscriber', $attributes ) ) );
		$this->assertSame( array( 'editor' ), map_roles( 'subscriber', array( 'screen-groups' => array( 'staff' ) ) ), 'the primary still reads the screen attribute and its map' );
	}

	// --- the group attribute ----------------------------------------------------------

	public function test_the_group_attribute_is_the_entrys_and_never_the_primarys_setting(): void {
		putenv( 'VIP_SAML_ROLE_ATTRIBUTE=primary-attr' );
		$this->brand_b( array( 'role_attribute' => 'departments' ) );

		$this->assertTrue( $this->as_b( 'WPVIP\\SSO\\Users\\role_attribute_chosen' ) );
		$this->assertSame( 'departments', $this->as_b( static fn() => role_attribute_name( array() ) ) );
		$this->assertTrue( role_attribute_chosen() );
		$this->assertSame( 'primary-attr', role_attribute_name( array() ), 'the primary is unchanged' );
	}

	public function test_an_additional_idp_that_names_no_group_attribute_falls_back_to_the_alias_not_the_primarys(): void {
		putenv( 'VIP_SAML_ROLE_ATTRIBUTE=primary-attr' );
		$this->brand_b();

		$this->assertFalse( $this->as_b( 'WPVIP\\SSO\\Users\\role_attribute_chosen' ) );
		$this->assertSame( 'memberOf', $this->as_b( static fn() => role_attribute_name( array( 'memberOf' => array( 'x' ) ) ) ) );
		$this->assertSame( 'groups', $this->as_b( static fn() => role_attribute_name( array() ) ) );
	}

	public function test_group_overage_follows_the_entrys_group_attribute(): void {
		$this->brand_b( array( 'role_attribute' => 'departments', 'role_map' => array( 'Newsroom' => 'author' ) ) );
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );

		$overage = array( 'http://schemas.microsoft.com/claims/groups.link' => array( 'x' ) );

		// The IdP sent the group list it was configured with: nothing to refuse.
		$this->assertSame( 'u', $this->as_b( static fn() => refuse_group_overage( 'u', '', $overage + array( 'departments' => array( 'Newsroom' ) ), '' ) ) );

		// A "groups" attribute is not brand-b's group list: its own was dropped, so the sign-in is refused.
		$refused = null;

		try {
			$this->as_b( static fn() => refuse_group_overage( 'u', '', $overage + array( 'groups' => array( 'ops' ) ), '' ) );
		} catch ( \RuntimeException $e ) {
			$refused = $e;
		}

		$this->assertNotNull( $refused, 'overage refuses when the entry\'s own group attribute is absent' );
		$this->assertSame( 400, $refused->getCode() );
	}

	// --- the attribute-name map -------------------------------------------------------

	public function test_the_settings_screens_attribute_names_belong_to_the_primary(): void {
		$this->brand_b( array( 'attribute_map' => array( 'user_email' => 'upn', 'first_name' => 'given' ) ) );

		$primary = attribute_mapping( array( 'user_email' => 'email' ) );
		$other   = $this->as_b( static fn() => attribute_mapping( array( 'user_email' => 'email' ) ) );

		$this->assertSame( 'screen-mail', $primary['user_email'] );
		$this->assertSame( 'upn', $other['user_email'], 'the entry\'s own name, not the screen\'s' );
		$this->assertSame( 'given', $other['first_name'] );
	}

	public function test_an_additional_idp_with_no_attribute_map_keeps_upstreams_names(): void {
		$this->brand_b();
		putenv( 'VIP_SAML_ATTRIBUTE_MAP=' . json_encode( array( 'user_email' => 'primary-env-mail' ) ) );

		$other = $this->as_b( static fn() => attribute_mapping( array( 'user_email' => 'email' ) ) );

		$this->assertSame( 'email', $other['user_email'], 'neither the screen nor VIP_SAML_ATTRIBUTE_MAP leaks across' );
		$this->assertSame( 'primary-env-mail', attribute_mapping( array( 'user_email' => 'email' ) )['user_email'] );
	}

	public function test_the_matched_names_summary_is_the_primarys_alone(): void {
		$this->brand_b();

		$this->as_b( static fn() => record_attributes_matched( 'u', '', array( 'email' => array( 'a@brand-b.example.test' ), 'groups' => array( 'x' ) ) ) );

		$this->assertArrayNotHasKey( ATTRIBUTES_MATCHED_OPTION, $GLOBALS['__wp_options'], 'an additional IdP\'s sign-in writes no site-wide summary' );

		record_attributes_matched( 'u', '', array( 'email' => array( 'a@example.test' ), 'screen-groups' => array( 'x' ) ) );

		$this->assertArrayHasKey( ATTRIBUTES_MATCHED_OPTION, $GLOBALS['__wp_options'], 'the primary still records it' );
	}

	// --- role management --------------------------------------------------------------

	public function test_role_management_is_on_for_an_additional_idp_only_with_a_map_of_its_own(): void {
		$this->brand_b();

		$this->assertFalse( $this->as_b( static fn() => manage_roles( true ) ), 'the upstream screen\'s "on" is the primary\'s' );
		$this->assertTrue( manage_roles( true ), 'the primary: unchanged' );

		$this->brand_b( array( 'role_map' => array( 'Newsroom' => 'author' ) ) );

		$this->assertTrue( $this->as_b( static fn() => manage_roles( false ) ) );
	}

	public function test_the_explicit_role_management_flag_still_decides_for_every_idp(): void {
		$this->brand_b( array( 'role_map' => array( 'Newsroom' => 'author' ) ) );
		putenv( 'VIP_SAML_MANAGE_ROLES=false' );

		$this->assertFalse( $this->as_b( static fn() => manage_roles( true ) ) );
	}

	// --- the fallback role: never Super Admin, read from the network's main site --------

	public function test_an_operator_default_role_of_superadmin_is_not_inherited_by_an_additional_idp(): void {
		$this->brand_b();
		putenv( 'VIP_SAML_DEFAULT_ROLE=superadmin' );

		$this->assertSame( 'superadmin', fallback_role( 'subscriber' ), 'the primary: the operator\'s own setting, as before' );
		$this->assertSame( '', $this->as_b( static fn() => fallback_role( 'subscriber' ) ) );

		putenv( 'VIP_SAML_DEFAULT_ROLE= SuperAdmin ' );

		$this->assertSame( '', $this->as_b( static fn() => fallback_role( 'subscriber' ) ), 'not matched by case or padding' );
	}

	public function test_the_keyword_is_stripped_at_any_depth_of_a_role_value(): void {
		$value = array(
			'network' => array( 'SuperAdmin', 'editor' ),
			'sites'   => array( 2 => array( 'superadmin', 'author' ) ),
		);

		$this->assertSame(
			array( 'network' => array( 'editor' ), 'sites' => array( 2 => array( 'author' ) ) ),
			\WPVIP\SSO\Users\without_superadmin_deep( $value )
		);
		$this->assertSame( array( 'editor' ), \WPVIP\SSO\Users\without_superadmin_deep( array( 'superadmin', 'editor' ) ) );
		$this->assertSame( 'editor', \WPVIP\SSO\Users\without_superadmin_deep( 'editor' ) );
	}

	public function test_in_network_mode_an_additional_idp_gets_the_main_sites_default_role_from_any_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$GLOBALS['__wp_site_options'][ \WPVIP\SSO\OPTION_NAME ] = array( 'default_role' => '' );
		unset( $GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ), true );
		Idps\reset_request_state();

		$GLOBALS['__wp_site_options'][ \WPVIP\SSO\Users\MAIN_DEFAULT_ROLE_OPTION ] = 'subscriber';
		$GLOBALS['__wp_option_rows'][1]['default_role']['value']                 = 'subscriber';
		$GLOBALS['__wp_option_rows'][9]['default_role']['value']                 = 'administrator';
		$GLOBALS['__wp_current_blog']                                            = 9;

		$role = $this->as_b( static fn() => fallback_role( default_role_start() ) );

		$this->assertSame( 'subscriber', $role, 'the main site\'s, never the completing sub-site\'s administrator' );
	}
}
