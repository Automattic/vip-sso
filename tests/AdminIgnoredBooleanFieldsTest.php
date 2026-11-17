<?php
/**
 * The settings screen shows what the site does when a boolean setting holds
 * an empty or unrecognized value (PA-vip-sso-157, after the strict parse of
 * red-team 0.12.1 PR-03 and V-08).
 *
 * Before this the screen showed every such field as "Locked: managed by ..."
 * and off. For the two settings whose reader now ignores such a value
 * (VIP_SAML_MANAGE_ROLES, VIP_SAML_ADD_USERS_TO_SITE, and since the 0.12.1
 * fix batch 2 reconcile VIP_SAML_HIDE_LOGIN_LINK) that was false: the role
 * map and the checkbox apply, so the field is not locked and a warning names
 * the setting. For the one whose reader still lets any value decide and
 * reads it as off (VIP_SAML_ALLOW_VIP_SUPPORT: a typo keeps VIP Support out,
 * the safe side) the field stays locked and unchecked, which is what
 * happens, and the warning says the value is not recognized.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\field_add_users_to_site;
use function WPVIP\SSO\Admin\field_login_link;
use function WPVIP\SSO\Admin\field_vip_support;
use function WPVIP\SSO\Admin\is_field_locked;
use function WPVIP\SSO\Admin\role_map_description;
use function WPVIP\SSO\Admin\sanitize_settings;

// Core's echoing translation helper, which the field renderers use.
if ( ! function_exists( 'esc_html_e' ) ) {
	function esc_html_e( $text, $domain = 'default' ) {
		echo esc_html( $text ); // phpcs:ignore WordPress.Security.EscapeOutput
	}
}

// Shares the function stubs these declare; load order is free.
require_once __DIR__ . '/AdminSanitizeTest.php';
require_once __DIR__ . '/AdminSsoDebugFieldTest.php';

class AdminIgnoredBooleanFieldsTest extends TestCase {

	private const NAMES = [ 'VIP_SAML_MANAGE_ROLES', 'VIP_SAML_ADD_USERS_TO_SITE', 'VIP_SAML_HIDE_LOGIN_LINK', 'VIP_SAML_ALLOW_VIP_SUPPORT', 'VIP_SAML_ROLE_MAP' ];

	private const WORDING = ' is empty or not a recognized value (use true or false) and is ignored.';

	private string $log_file = '';

	/** @var string|false */
	private $previous_log = false;

	protected function setUp(): void {
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-admin' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
		ini_set( 'error_log', (string) $this->previous_log );
		unlink( $this->log_file );
	}

	private function reset_state(): void {
		foreach ( self::NAMES as $name ) {
			putenv( $name );
		}

		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__vip_env']         = [];
	}

	private function render( callable $field ): string {
		ob_start();
		$field();

		return (string) ob_get_clean();
	}

	public static function unreadable_values(): array {
		return [ 'empty' => [ '' ], 'blank' => [ ' ' ], 'enabled' => [ 'enabled' ], 'ture' => [ 'ture' ] ];
	}

	// --- VIP_SAML_MANAGE_ROLES (role map description) --------------------------

	/** @dataProvider unreadable_values */
	public function test_the_role_map_help_says_the_mappings_apply_and_warns( string $raw ): void {
		putenv( 'VIP_SAML_MANAGE_ROLES=' . $raw );

		$text = role_map_description();

		$this->assertStringStartsWith( 'VIP_SAML_MANAGE_ROLES' . self::WORDING, $text, 'the preflight wording, naming the setting' );
		$this->assertStringContainsString( 'every SSO sign-in', $text, 'the mappings are applied, and the help still says how' );
		$this->assertStringNotContainsString( 'turned off by VIP_SAML_MANAGE_ROLES', $text, 'not "off": that is no longer what happens' );

		// And that is what sign-in does.
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor"}' );
		$this->assertTrue( \WPVIP\SSO\Users\manage_roles( false ) );
	}

	public function test_a_recognized_manage_roles_reads_as_before(): void {
		putenv( 'VIP_SAML_MANAGE_ROLES=false' );
		$this->assertStringContainsString( 'turned off by VIP_SAML_MANAGE_ROLES', role_map_description() );

		putenv( 'VIP_SAML_MANAGE_ROLES=true' );
		$this->assertStringNotContainsString( 'not a recognized value', role_map_description() );
	}

	// --- VIP_SAML_ADD_USERS_TO_SITE: not locked, the checkbox applies ---------

	/** @dataProvider unreadable_values */
	public function test_add_users_to_site_is_not_locked_shows_the_saved_value_and_warns( string $raw ): void {
		putenv( 'VIP_SAML_ADD_USERS_TO_SITE=' . $raw );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'add_users_to_site' => true ];

		$html = $this->render( 'WPVIP\\SSO\\Admin\\field_add_users_to_site' );

		$this->assertFalse( is_field_locked( 'add_users_to_site' ) );
		$this->assertStringNotContainsString( 'disabled', $html );
		$this->assertStringNotContainsString( 'Locked: managed by', $html );
		$this->assertStringContainsString( 'checked', $html, 'the saved value, which is what applies' );
		$this->assertStringContainsString( '<p class="description" id="vip-sso-add-users-to-site-ignored"><strong>Warning:</strong> VIP_SAML_ADD_USERS_TO_SITE' . self::WORDING . ' The checkbox above applies.</p>', $html );
		$this->assertStringContainsString( 'aria-describedby="vip-sso-add-users-to-site-description vip-sso-add-users-to-site-ignored"', $html, 'the warning is read with the control' );

		if ( '' !== trim( $raw ) ) {
			$this->assertStringNotContainsString( $raw, $html, 'never the value' );
		}

		$this->assertTrue( \WPVIP\SSO\Users\add_users_to_site( false ), 'and sign-in uses the saved value' );
	}

	public function test_an_unlocked_add_users_to_site_is_stored_from_a_save(): void {
		putenv( 'VIP_SAML_ADD_USERS_TO_SITE=enabled' );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'add_users_to_site' => true ];

		$this->assertFalse( sanitize_settings( [] )['add_users_to_site'], 'an unchecked box is stored: the field is live' );
	}

	public function test_a_recognized_add_users_to_site_is_locked_as_before(): void {
		putenv( 'VIP_SAML_ADD_USERS_TO_SITE=false' );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'add_users_to_site' => true ];

		$html = $this->render( 'WPVIP\\SSO\\Admin\\field_add_users_to_site' );

		$this->assertTrue( is_field_locked( 'add_users_to_site' ) );
		$this->assertStringContainsString( 'disabled', $html );
		$this->assertStringContainsString( 'Locked: managed by', $html );
		$this->assertStringNotContainsString( 'not a recognized value', $html );
		$this->assertStringNotContainsString( '-ignored', $html );
	}

	// --- VIP_SAML_HIDE_LOGIN_LINK: not locked, the checkbox applies ----------

	/** @dataProvider unreadable_values */
	public function test_hide_login_link_is_not_locked_shows_the_saved_value_and_warns( string $raw ): void {
		foreach ( [ true, false ] as $saved ) {
			putenv( 'VIP_SAML_HIDE_LOGIN_LINK=' . $raw );
			$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'hide_login_link' => $saved ];

			$html = $this->render( 'WPVIP\\SSO\\Admin\\field_login_link' );

			$this->assertFalse( is_field_locked( 'hide_login_link' ) );
			$this->assertStringNotContainsString( 'disabled', $html );
			$this->assertStringNotContainsString( 'Locked: managed by', $html );
			$this->assertSame( $saved, false !== strpos( $html, ' checked' ), 'the saved value, which is what applies' );
			$this->assertStringContainsString( '<p class="description" id="vip-sso-hide-login-link-ignored"><strong>Warning:</strong> VIP_SAML_HIDE_LOGIN_LINK' . self::WORDING . ' The checkbox above applies.</p>', $html );
			$this->assertStringContainsString( 'aria-describedby="vip-sso-hide-login-link-description vip-sso-hide-login-link-ignored"', $html, 'the warning is read with the control' );

			if ( '' !== trim( $raw ) ) {
				$this->assertStringNotContainsString( $raw, $html, 'never the value' );
			}

			$this->assertSame( ! $saved, \WPVIP\SSO\Security\show_login_link( true ), 'and the login screen uses the saved value' );
		}
	}

	/** @dataProvider unreadable_values */
	public function test_an_unreadable_hide_login_link_leaves_an_earlier_filters_value_when_nothing_is_saved( string $raw ): void {
		putenv( 'VIP_SAML_HIDE_LOGIN_LINK=' . $raw );

		$this->assertTrue( \WPVIP\SSO\Security\show_login_link( true ) );
		$this->assertFalse( \WPVIP\SSO\Security\show_login_link( false ), 'the value decides nothing' );
	}

	public function test_an_unreadable_hide_login_link_is_audited_by_name_only(): void {
		putenv( 'VIP_SAML_HIDE_LOGIN_LINK=ture' );
		$GLOBALS['vip_sso_config_audit_logged'] = [];
		$GLOBALS['__wp_object_cache']           = [];

		\WPVIP\SSO\Security\show_login_link( true );

		$log = (string) file_get_contents( $this->log_file );
		$this->assertStringContainsString( '"event":"config_value_ignored","name":"VIP_SAML_HIDE_LOGIN_LINK"', $log );
		$this->assertStringNotContainsString( 'ture', $log );
	}

	public function test_an_unlocked_hide_login_link_is_stored_from_a_save(): void {
		putenv( 'VIP_SAML_HIDE_LOGIN_LINK=enabled' );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'hide_login_link' => false ];

		$this->assertTrue( sanitize_settings( [ 'hide_login_link' => '1' ] )['hide_login_link'], 'a checked box is stored: the field is live' );
	}

	/**
	 * @testWith ["true", false]
	 *           ["false", true]
	 */
	public function test_a_recognized_hide_login_link_decides_and_locks_as_before( string $raw, bool $shown ): void {
		putenv( 'VIP_SAML_HIDE_LOGIN_LINK=' . $raw );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'hide_login_link' => $shown ];

		$this->assertSame( $shown, \WPVIP\SSO\Security\show_login_link( ! $shown ) );
		$this->assertTrue( is_field_locked( 'hide_login_link' ) );
		$this->assertStringContainsString( 'Locked: managed by', $this->render( 'WPVIP\\SSO\\Admin\\field_login_link' ) );
	}

	// --- the one whose reader still reads the value as off ---------------------

	/** @dataProvider unreadable_values */
	public function test_vip_support_stays_locked_and_off_as_the_site_behaves_and_warns( string $raw ): void {
		putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=' . $raw );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'allow_vip_support' => true ];

		$html = $this->render( 'WPVIP\\SSO\\Admin\\field_vip_support' );

		$this->assertFalse( \WPVIP\SSO\Support\is_enabled(), 'the site keeps VIP Support out, whatever the checkbox says' );
		$this->assertStringContainsString( 'disabled', $html );
		$this->assertStringNotContainsString( ' checked', $html );
		$this->assertStringContainsString( '<p class="description" id="vip-sso-allow-vip-support-ignored"><strong>Warning:</strong> VIP_SAML_ALLOW_VIP_SUPPORT' . self::WORDING . ' VIP Support access is off, whatever this checkbox says.', $html );
		$this->assertStringContainsString( 'aria-describedby="vip-sso-allow-vip-support-description vip-sso-allow-vip-support-locked vip-sso-allow-vip-support-ignored"', $html );
	}

	public function test_recognized_values_and_unset_settings_render_no_warning(): void {
		foreach ( [ null, 'true', 'false' ] as $raw ) {
			foreach ( [ 'VIP_SAML_HIDE_LOGIN_LINK' => 'field_login_link', 'VIP_SAML_ALLOW_VIP_SUPPORT' => 'field_vip_support', 'VIP_SAML_ADD_USERS_TO_SITE' => 'field_add_users_to_site' ] as $name => $field ) {
				putenv( null === $raw ? $name : $name . '=' . $raw );

				$html = $this->render( 'WPVIP\\SSO\\Admin\\' . $field );

				$this->assertStringNotContainsString( 'not a recognized value', $html, $name . ' ' . var_export( $raw, true ) );
				$this->assertStringNotContainsString( '-ignored', $html );
				$this->assertSame( null !== $raw, false !== strpos( $html, 'Locked: managed by' ), 'locked exactly when a recognized value is set' );
			}
		}
	}
}
