<?php
/**
 * Identity provider trust is a network decision in per-site mode
 * (red-team 0.8.0 V-01, PA-vip-sso-047).
 *
 * Saves are driven through save_option() and add_option_like(), which call
 * the hooks in core's order (update_option(): `sanitize_option_{$option}`,
 * read the stored value, `pre_update_option_{$option}`, no write when the
 * value is unchanged, add_option() when there is no row; add_option():
 * `sanitize_option_{$option}`, then the insert). options.php and the REST
 * settings route both save through update_option(), so this is the path
 * they take. Hooks are registered by IdpTrust\bootstrap() as vip-sso.php
 * calls it; on a branch without the module nothing refuses and the tests
 * fail on their assertions.
 *
 * Every test runs in its own process: WP_CLI, once another test file defines
 * it, would stay defined and turn the gate off.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */

use PHPUnit\Framework\TestCase;

class IdpTrustTest extends TestCase {

	private const SITE      = 2;
	private const SUB_ADMIN = 7;
	private const NET_ADMIN = 1;
	private const META      = 'sso_idp_metadata';
	private const SP_BASE   = 'sso_sp_base';
	private const SETTINGS  = 'vip_simple_saml_settings';
	private const MESSAGE   = 'Only a network administrator can change the identity provider for this site.';
	private const MATCH_MSG = 'Only a network administrator can change the identity provider or account-matching settings for this site.';

	/** The trust fields of the settings option, as the ticket lists them. */
	private const TRUST_FIELDS = [
		'idp_metadata_xml_path',
		'idp_entity_id',
		'idp_sso_url',
		'idp_cert',
		'idp_cert_new',
		'idp_slo_url',
		'attr_email', // decides which account a sign-in matches (verify 0.8.0 r2 V-03)
		'attr_first_name', // copied into the account's network-wide profile at every sign-in (red-team 0.12.1 PR-01)
		'attr_last_name',
	];

	private const NAMES_MSG = 'Only a network administrator can change the identity provider or name attribute settings for this site.';

	private const MATCH_AND_NAMES_MSG = 'Only a network administrator can change the identity provider, account-matching or name attribute settings for this site.';

	/**
	 * Settings-option keys src/ reads with setting() that are not trust:
	 * they shape the account on this site only (per-site mode takes the
	 * single-site role branch), or the site's own login screen.
	 */
	private const SETTINGS_NOT_TRUST = [
		'add_users_to_site',
		'allow_vip_support',
		'default_role',
		'hide_login_link',
		'role_attribute',
		'role_map',
	];

	/** Upstream settings that are not part of the trust relationship. */
	private const UPSTREAM_NOT_TRUST = [ 'sso_enabled', 'sso_role_management', 'sso_whitelisted_hosts', 'sso_debug' ];

	/** Upstream's rendered default for a site that never stored sso_sp_base: home_url( '/' ) in per-site mode. */
	private const DEFAULT_BASE = 'https://sub.example.test/';

	/** @var string */
	private $log_file = '';

	protected function setUp(): void {
		if ( ! function_exists( 'current_user_can' ) ) {
			// Same global as tests/shims/abilities-recorder.php.
			function current_user_can( $cap ) {
				return in_array( $cap, $GLOBALS['__wp_user_caps'] ?? [], true );
			}
		}

		if ( ! function_exists( 'add_settings_error' ) ) {
			function add_settings_error( $setting, $code, $message, $type = 'error' ) {
				$GLOBALS['__settings_errors'][] = compact( 'setting', 'code', 'message', 'type' );
			}
		}

		if ( ! function_exists( 'esc_url_raw' ) ) {
			function esc_url_raw( $url ) {
				return trim( (string) $url );
			}
		}

		$GLOBALS['__wp_home_url']       = 'https://sub.example.test';
		$GLOBALS['__wp_filters']        = [];
		$GLOBALS['__settings_errors']   = [];
		$GLOBALS['__wp_options']        = [];
		$GLOBALS['__wp_is_multisite']   = true;
		$GLOBALS['__wp_current_blog']   = self::SITE;
		$GLOBALS['__wp_current_user_id'] = self::SUB_ADMIN;
		$this->as_sub_admin();

		$this->log_file = (string) tempnam( sys_get_temp_dir(), 'vip-sso-idp-trust' );
		ini_set( 'error_log', $this->log_file );

		$module = dirname( __DIR__ ) . '/src/idp-trust.php';
		if ( file_exists( $module ) ) {
			require_once $module;
			\WPVIP\SSO\IdpTrust\bootstrap();
		}

		// Per-site mode: what WPVIP\SSO\network_mode() answers for VIP_SAML_NETWORK_MODE=false.
		$this->network_mode( false );

		// A settings sanitizer like the one register_setting() adds at 10:
		// it builds every known field from the input, '' when absent.
		add_filter( 'sanitize_option_' . self::SETTINGS, static function ( $value ) {
			$value = is_array( $value ) ? $value : [];
			$value['idp_slo_url'] = $value['idp_slo_url'] ?? '';
			$value['role_map']    = $value['role_map'] ?? [];
			return $value;
		}, 10 );
	}

	protected function tearDown(): void {
		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}
	}

	private function as_sub_admin(): void {
		$GLOBALS['__wp_current_user_id'] = self::SUB_ADMIN;
		$GLOBALS['__wp_user_caps']       = [ 'manage_options' ];
		$GLOBALS['__pa011_caps']         = [ 'manage_options' ];
	}

	private function as_network_admin(): void {
		$GLOBALS['__wp_current_user_id'] = self::NET_ADMIN;
		$GLOBALS['__wp_user_caps']       = [ 'manage_options', 'manage_network_options' ];
		$GLOBALS['__pa011_caps']         = [ 'manage_options', 'manage_network_options' ];
	}

	private function network_mode( bool $on ): void {
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );
		add_filter( 'wpsimplesaml_network_activated', $on ? '__return_true' : '__return_false', 10 );
	}

	/** update_option(), in core's order of hooks. */
	private function save_option( string $option, $value ): bool {
		$value = apply_filters( "sanitize_option_{$option}", $value, $option, $value );
		$old   = get_option( $option );
		$value = apply_filters( "pre_update_option_{$option}", $value, $old, $option );

		if ( $value === $old || maybe_serialize( $value ) === maybe_serialize( $old ) ) {
			return false;
		}

		if ( false === $old ) {
			return $this->insert( $option, $value );
		}

		$GLOBALS['__wp_options'][ $option ] = $value;
		return true;
	}

	/** add_option(), in core's order of hooks. */
	private function add_option_like( string $option, $value ): bool {
		if ( false !== get_option( $option ) ) {
			return false;
		}

		return $this->insert( $option, apply_filters( "sanitize_option_{$option}", $value, $option, $value ) );
	}

	private function insert( string $option, $value ): bool {
		$GLOBALS['__wp_options'][ $option ] = $value;
		return true;
	}

	private function stored( string $option ) {
		return $GLOBALS['__wp_options'][ $option ] ?? false;
	}

	private function store( string $option, $value ): void {
		$GLOBALS['__wp_options'][ $option ] = $value;
	}

	/** @return array<int, array> Parsed `vip-sso audit` lines. */
	private function audit(): array {
		$lines = [];
		foreach ( file( $this->log_file ) ?: [] as $line ) {
			if ( preg_match( '/vip-sso audit (\{.*\})/', $line, $m ) ) {
				$lines[] = json_decode( $m[1], true );
			}
		}
		return $lines;
	}

	private function settings( array $trust = [] ): array {
		return array_merge( [ 'role_map' => [ 'CMS-Editors' => 'editor' ], 'idp_slo_url' => 'https://idp-a.example.test/slo' ], $trust );
	}

	public function test_the_trust_field_list_is_pinned_against_the_config_key_map(): void {
		$this->assertTrue( function_exists( 'WPVIP\\SSO\\IdpTrust\\trust_fields' ), 'src/idp-trust.php defines trust_fields()' );

		$this->assertSame( self::TRUST_FIELDS, \WPVIP\SSO\IdpTrust\trust_fields() );

		// Read the map from src/namespace.php as text too: every key naming
		// the identity provider (in the key or its constant) must be guarded.
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' );
		preg_match_all( "/'(VIP_SAML_[A-Z0-9_]+)'\\s*=>\\s*'([a-z0-9_]+)'/", $source, $m, PREG_SET_ORDER );
		$this->assertGreaterThan( 30, count( $m ), 'the key map was parsed' );

		foreach ( $m as $pair ) {
			if ( false !== stripos( $pair[1], 'IDP' ) || false !== strpos( $pair[2], 'idp' ) ) {
				$this->assertContains( $pair[2], self::TRUST_FIELDS, "{$pair[1]} names the identity provider and must be guarded" );
			}
		}
	}

	public function test_every_settings_key_src_reads_is_either_guarded_or_known_not_trust(): void {
		$read = [];
		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			if ( 'admin.php' === basename( $file ) ) {
				continue; // The screen renders every field; the readers that decide behavior are elsewhere.
			}
			preg_match_all( "/\\bsetting\\(\\s*'([a-z_]+)'/", (string) file_get_contents( $file ), $m );
			$read = array_merge( $read, $m[1] );
		}
		$read = array_values( array_unique( $read ) );
		sort( $read );

		$this->assertContains( 'attr_email', $read, 'the scan found the email attribute reader' );
		$this->assertSame(
			[],
			array_values( array_diff( $read, self::TRUST_FIELDS, self::SETTINGS_NOT_TRUST ) ),
			'a settings key src/ reads is neither guarded by src/idp-trust.php nor listed as not trust'
		);
		$this->assertSame( [], array_values( array_intersect( self::TRUST_FIELDS, self::SETTINGS_NOT_TRUST ) ) );
	}

	public function test_the_email_attribute_is_what_upstream_matches_accounts_by(): void {
		// Users\attribute_mapping() takes user_email from attr_email, and upstream
		// looks the account up by that attribute's value, network-wide.
		$users = (string) file_get_contents( dirname( __DIR__ ) . '/src/users.php' );
		$this->assertMatchesRegularExpression( "/'user_email'\\s*=>\\s*setting\\(\\s*'attr_email'/", $users );
		$upstream = (string) file_get_contents( dirname( __DIR__ ) . '/vendor/humanmade/wp-simple-saml/inc/namespace.php' );
		$this->assertStringContainsString( "get_user_by( 'email', \$email )", $upstream );
	}

	public function test_the_upstream_trust_options_are_pinned_against_upstream_settings(): void {
		$this->assertTrue( function_exists( 'WPVIP\\SSO\\IdpTrust\\trust_options' ), 'src/idp-trust.php defines trust_options()' );

		$this->assertSame( [ self::META, self::SP_BASE ], \WPVIP\SSO\IdpTrust\trust_options() );

		// Every setting upstream registers is either guarded or known not to
		// be trust, so an upstream bump that adds one fails here.
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/vendor/humanmade/wp-simple-saml/inc/admin/namespace.php' );
		preg_match_all( "/register_setting\\(\\s*\\\$settings_section,\\s*'([a-z_]+)'/", $source, $m );
		$this->assertContains( self::SP_BASE, $m[1], 'upstream registers sso_sp_base' );
		$this->assertEqualsCanonicalizing( array_merge( [ self::META, self::SP_BASE ], self::UPSTREAM_NOT_TRUST ), $m[1] );
	}

	public function test_the_gate_runs_before_check_idp_metadata_and_the_settings_sanitizer(): void {
		foreach ( [ 'pre_update_option_' . self::SP_BASE, 'sanitize_option_' . self::SP_BASE, 'pre_update_option_' . self::META, 'sanitize_option_' . self::META, 'pre_update_option_' . self::SETTINGS, 'sanitize_option_' . self::SETTINGS ] as $hook ) {
			$priorities = array_keys( array_filter( $GLOBALS['__wp_filters'][ $hook ] ?? [], static function ( $group ) {
				foreach ( $group as $callback ) {
					if ( is_string( $callback ) && 0 === strpos( $callback, 'WPVIP\\SSO\\IdpTrust\\' ) ) {
						return true;
					}
				}
				return false;
			} ) );

			$this->assertNotEmpty( $priorities, "$hook is hooked" );
			$this->assertLessThan( 10, max( $priorities ), "$hook runs before priority 10" );
		}
	}

	public function test_a_sub_site_admin_cannot_change_the_metadata(): void {
		$this->store( self::META, '<md:EntityDescriptor entityID="https://idp-a.example.test/"/>' );

		$this->save_option( self::META, '<md:EntityDescriptor entityID="https://idp-b.example.test/"/>' );

		$this->assertSame( '<md:EntityDescriptor entityID="https://idp-a.example.test/"/>', $this->stored( self::META ), 'the stored metadata is unchanged' );
		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$this->assertSame( 'error', $GLOBALS['__settings_errors'][0]['type'] );
		$this->assertSame( self::MESSAGE, $GLOBALS['__settings_errors'][0]['message'] );
		$this->assertSame(
			[ [ 'event' => 'idp_trust_change_refused', 'site_id' => self::SITE, 'user_id' => self::SUB_ADMIN, 'option' => self::META, 'fields' => self::META ] ],
			$this->audit(),
			'one refusal line with the site and user, and no metadata'
		);
	}

	/**
	 * PA-vip-sso-058, from the never-saved state (verify 0.8.0 r3 V-01): the
	 * option is absent, upstream renders home_url('/') in the field, and a
	 * save of Settings > General posts it back. Red on the base commit, where the option is not gated and the default gets stored.
	 */
	public function test_a_never_stored_sso_base_url_posted_as_the_default_is_no_change_and_writes_nothing(): void {
		$this->assertFalse( $this->stored( self::SP_BASE ), 'the option starts absent' );

		$written = $this->save_option( self::SP_BASE, self::DEFAULT_BASE );

		$this->assertFalse( $written, 'update path: nothing is written' );
		$this->assertFalse( $this->stored( self::SP_BASE ), 'still absent, never an empty string' );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_never_stored_sso_base_url_posted_as_the_default_with_other_spelling_is_no_change(): void {
		foreach ( [ 'https://sub.example.test', "  https://sub.example.test/ \r\n" ] as $posted ) {
			$this->assertFalse( $this->save_option( self::SP_BASE, $posted ), 'nothing written' );
		}

		$this->assertFalse( $this->stored( self::SP_BASE ) );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_sub_site_admin_cannot_change_a_never_stored_sso_base_url(): void {
		$this->save_option( self::SP_BASE, 'https://main.example.test/' );

		$this->assertFalse( $this->stored( self::SP_BASE ), 'nothing stored on a refused first save' );
		$this->assertNotSame( '', $this->stored( self::SP_BASE ) );
		$this->assertSame( [ self::MESSAGE ], array_column( $GLOBALS['__settings_errors'], 'message' ) );
		$this->assertSame(
			[ [ 'event' => 'idp_trust_change_refused', 'site_id' => self::SITE, 'user_id' => self::SUB_ADMIN, 'option' => self::SP_BASE, 'fields' => self::SP_BASE ] ],
			$this->audit()
		);
	}

	public function test_a_direct_add_option_by_a_sub_site_admin_stores_the_effective_default_never_blank(): void {
		$this->add_option_like( self::SP_BASE, 'https://main.example.test/' );

		$this->assertSame( self::DEFAULT_BASE, $this->stored( self::SP_BASE ) );
		$this->assertSame( [ 'idp_trust_change_refused' ], array_column( $this->audit(), 'event' ) );
	}

	public function test_a_sub_site_admin_cannot_change_a_stored_sso_base_url(): void {
		$this->store( self::SP_BASE, 'https://custom.example.test/' );

		$this->save_option( self::SP_BASE, 'https://main.example.test/' );

		$this->assertSame( 'https://custom.example.test/', $this->stored( self::SP_BASE ), 'the stored base URL is unchanged' );
		$this->assertSame( [ self::MESSAGE ], array_column( $GLOBALS['__settings_errors'], 'message' ) );
		$this->assertSame(
			[ [ 'event' => 'idp_trust_change_refused', 'site_id' => self::SITE, 'user_id' => self::SUB_ADMIN, 'option' => self::SP_BASE, 'fields' => self::SP_BASE ] ],
			$this->audit()
		);
	}

	public function test_a_sub_site_admin_cannot_blank_or_reset_a_stored_sso_base_url(): void {
		$this->store( self::SP_BASE, 'https://custom.example.test/' );

		$this->save_option( self::SP_BASE, '' );
		$this->save_option( self::SP_BASE, self::DEFAULT_BASE );

		$this->assertSame( 'https://custom.example.test/', $this->stored( self::SP_BASE ), 'neither blank nor the default replaces it (A3 Q4)' );
		$this->assertSame( [ 'idp_trust_change_refused' ], array_column( $this->audit(), 'event' ), 'one line per request' );
	}

	public function test_resubmitting_the_stored_sso_base_url_with_a_slash_or_white_space_difference_is_no_change(): void {
		$this->store( self::SP_BASE, 'https://custom.example.test/base/' );

		foreach ( [ 'https://custom.example.test/base', "  https://custom.example.test/base/ \r\n", 'https://custom.example.test/base/' ] as $posted ) {
			$this->assertFalse( $this->save_option( self::SP_BASE, $posted ), 'nothing written' );
		}

		$this->assertSame( 'https://custom.example.test/base/', $this->stored( self::SP_BASE ) );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_stored_blank_sso_base_url_counts_as_absent_and_is_never_rewritten_by_a_sub_site_admin(): void {
		$this->store( self::SP_BASE, '' );

		$this->assertFalse( $this->save_option( self::SP_BASE, self::DEFAULT_BASE ), 'the posted default is no change' );
		$this->save_option( self::SP_BASE, 'https://main.example.test/' );

		$this->assertSame( '', $this->stored( self::SP_BASE ), 'left as it was, not repaired here' );
		$this->assertSame( [ 'idp_trust_change_refused' ], array_column( $this->audit(), 'event' ) );
	}

	public function test_an_sso_base_url_that_was_not_submitted_is_kept_silently(): void {
		$this->store( self::SP_BASE, 'https://custom.example.test/' );

		$this->save_option( self::SP_BASE, null );

		$this->assertSame( 'https://custom.example.test/', $this->stored( self::SP_BASE ) );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_network_admin_saves_a_never_stored_sso_base_url_unchanged_with_no_audit_line(): void {
		$this->as_network_admin();

		$this->save_option( self::SP_BASE, self::DEFAULT_BASE );

		$this->assertNotSame( '', $this->stored( self::SP_BASE ), 'never blank' );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit(), 'no spurious idp_trust_changed for an unchanged save' );
	}

	public function test_a_network_admin_changes_the_sso_base_url_and_it_is_audited_once(): void {
		$this->as_network_admin();
		$this->store( self::SP_BASE, 'https://custom.example.test/' );

		$this->save_option( self::SP_BASE, 'https://sso.example.test/' );

		$this->assertSame( 'https://sso.example.test/', $this->stored( self::SP_BASE ) );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame(
			[ [ 'event' => 'idp_trust_changed', 'site_id' => self::SITE, 'user_id' => self::NET_ADMIN, 'option' => self::SP_BASE, 'fields' => self::SP_BASE ] ],
			$this->audit()
		);
	}

	public function test_a_network_admin_changing_a_never_stored_sso_base_url_is_audited_once(): void {
		$this->as_network_admin();

		$this->save_option( self::SP_BASE, 'https://sso.example.test/' );

		$this->assertSame( 'https://sso.example.test/', $this->stored( self::SP_BASE ) );
		$this->assertSame( [ 'idp_trust_changed' ], array_column( $this->audit(), 'event' ) );
	}

	public function test_the_sso_base_url_is_not_gated_for_wp_cli(): void {
		$this->store( self::SP_BASE, 'https://custom.example.test/' );

		define( 'WP_CLI', true );
		$this->save_option( self::SP_BASE, 'https://cli.example.test/' );
		$this->assertSame( 'https://cli.example.test/', $this->stored( self::SP_BASE ), 'operator path' );
		$this->assertSame( [], $this->audit() );
	}

	public function test_the_sso_base_url_is_not_gated_on_a_single_site(): void {
		$GLOBALS['__wp_is_multisite'] = false;
		$this->store( self::SP_BASE, 'https://custom.example.test/' );

		$this->save_option( self::SP_BASE, 'https://other.example.test/' );

		$this->assertSame( 'https://other.example.test/', $this->stored( self::SP_BASE ) );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_the_sso_base_url_is_not_gated_in_network_mode(): void {
		$this->network_mode( true );
		$this->store( self::SP_BASE, 'https://custom.example.test/' );

		$this->save_option( self::SP_BASE, 'https://other.example.test/' );

		$this->assertSame( 'https://other.example.test/', $this->stored( self::SP_BASE ) );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_network_admin_saving_a_blank_sso_base_url_from_the_never_saved_state_writes_nothing(): void {
		$this->as_network_admin();

		$this->assertFalse( $this->save_option( self::SP_BASE, '' ), 'nothing written' );

		$this->assertFalse( $this->stored( self::SP_BASE ), 'never an empty string' );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit(), 'blank over no value is no change' );
	}

	public function test_a_network_admin_saving_a_blank_sso_base_url_over_a_saved_one_deletes_it_and_is_audited_once(): void {
		$this->as_network_admin();
		$this->store( self::SP_BASE, 'https://custom.example.test/' );

		$this->save_option( self::SP_BASE, '' );

		$this->assertFalse( $this->stored( self::SP_BASE ), 'the default applies again; no empty string is stored' );
		$this->assertSame( [ 'idp_trust_changed' ], array_column( $this->audit(), 'event' ) );
	}

	public function test_a_blank_sso_base_url_over_a_stored_blank_removes_the_broken_value(): void {
		$this->as_network_admin();
		$this->store( self::SP_BASE, '' );

		$this->save_option( self::SP_BASE, '  ' );

		$this->assertFalse( $this->stored( self::SP_BASE ) );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_blank_direct_add_option_stores_the_default_never_blank(): void {
		$this->as_network_admin();

		$this->add_option_like( self::SP_BASE, '' );

		$this->assertSame( self::DEFAULT_BASE, $this->stored( self::SP_BASE ) );
	}

	public function test_a_blank_sso_base_url_is_not_stored_on_a_single_site_or_by_wp_cli(): void {
		$GLOBALS['__wp_is_multisite'] = false;

		$this->assertFalse( $this->save_option( self::SP_BASE, '' ), 'never saved: nothing written' );
		$this->assertFalse( $this->stored( self::SP_BASE ) );

		$this->store( self::SP_BASE, 'https://custom.example.test/' );
		$this->save_option( self::SP_BASE, '' );
		$this->assertFalse( $this->stored( self::SP_BASE ), 'saved: deleted, not blanked' );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_sub_site_admin_blank_sso_base_url_is_refused_from_the_never_saved_state_too(): void {
		$this->save_option( self::SP_BASE, '' );

		$this->assertFalse( $this->stored( self::SP_BASE ), 'nothing stored' );
		$this->assertSame( [ 'idp_trust_change_refused' ], array_column( $this->audit(), 'event' ) );
	}

	/** update_site_option(), in core's order: pre_update_site_option_{$option}, no write when unchanged, add when none. */
	private function save_site_option( string $option, $value ): bool {
		$old   = $GLOBALS['__wp_site_options'][ $option ] ?? false;
		$value = apply_filters( "pre_update_site_option_{$option}", $value, $old, $option, 1 );

		if ( $value === $old ) {
			return false;
		}

		if ( false === $old ) {
			$value = apply_filters( "pre_add_site_option_{$option}", $value, $option );
		}

		$GLOBALS['__wp_site_options'][ $option ] = $value;
		return true;
	}

	public function test_a_blank_network_sso_base_url_from_the_never_saved_state_writes_nothing(): void {
		$this->network_mode( true );
		$this->as_network_admin();

		$this->assertFalse( $this->save_site_option( self::SP_BASE, '' ), 'nothing written' );

		$this->assertArrayNotHasKey( self::SP_BASE, $GLOBALS['__wp_site_options'] ?? [], 'never an empty string' );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit(), 'network mode writes no trust audit line for this option' );
	}

	public function test_a_blank_network_sso_base_url_over_a_saved_one_deletes_it(): void {
		$this->network_mode( true );
		$this->as_network_admin();
		$GLOBALS['__wp_site_options'][ self::SP_BASE ] = 'https://custom.example.test/';

		$this->save_site_option( self::SP_BASE, '' );

		$this->assertArrayNotHasKey( self::SP_BASE, $GLOBALS['__wp_site_options'], 'the default applies again' );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_blank_network_sso_base_url_over_a_stored_blank_removes_it(): void {
		$this->network_mode( true );
		$GLOBALS['__wp_site_options'][ self::SP_BASE ] = '';

		$this->save_site_option( self::SP_BASE, '' );

		$this->assertArrayNotHasKey( self::SP_BASE, $GLOBALS['__wp_site_options'] );
	}

	public function test_a_network_sso_base_url_that_is_not_blank_saves_as_submitted(): void {
		$this->network_mode( true );
		$GLOBALS['__wp_site_options'][ self::SP_BASE ] = 'https://custom.example.test/';

		$this->save_site_option( self::SP_BASE, 'https://other.example.test/' );
		$this->assertSame( 'https://other.example.test/', $GLOBALS['__wp_site_options'][ self::SP_BASE ] );
	}

	public function test_a_blank_direct_network_add_stores_the_default_never_blank(): void {
		$this->network_mode( true );

		$this->assertSame( 'https://main.example.com/', apply_filters( 'pre_add_site_option_' . self::SP_BASE, '', self::SP_BASE ) );
	}

	public function test_the_sso_base_url_is_refused_while_the_metadata_in_the_same_save_is_refused_too(): void {
		$this->store( self::META, 'meta-a' );

		$this->save_option( self::META, 'meta-b' );
		$this->save_option( self::SP_BASE, 'https://main.example.test/' );

		$this->assertSame( 'meta-a', $this->stored( self::META ) );
		$this->assertFalse( $this->stored( self::SP_BASE ) );
		$this->assertSame( [ [ self::META, self::META ], [ self::SP_BASE, self::SP_BASE ] ], array_map( static function ( $l ) {
			return [ $l['option'], $l['fields'] ];
		}, $this->audit() ), 'one line per option, no values' );
		$this->assertStringNotContainsString( 'main.example.test', (string) file_get_contents( $this->log_file ) );
	}

	public function test_a_sub_site_admin_cannot_clear_the_metadata(): void {
		$this->store( self::META, '<md:EntityDescriptor entityID="https://idp-a.example.test/"/>' );

		$this->save_option( self::META, '' );

		$this->assertSame( '<md:EntityDescriptor entityID="https://idp-a.example.test/"/>', $this->stored( self::META ) );
		$this->assertSame( [ 'idp_trust_change_refused' ], array_column( $this->audit(), 'event' ) );
	}

	public function test_a_sub_site_admin_cannot_set_the_metadata_on_the_first_save(): void {
		$this->save_option( self::META, '<md:EntityDescriptor entityID="https://idp-b.example.test/"/>' );

		$this->assertNotSame( '<md:EntityDescriptor entityID="https://idp-b.example.test/"/>', $this->stored( self::META ), 'update_option() of a missing option' );
		$this->assertSame( '', (string) $this->stored( self::META ) );
		$this->assertSame( [ 'idp_trust_change_refused' ], array_column( $this->audit(), 'event' ) );
	}

	public function test_a_direct_add_option_of_the_metadata_is_refused(): void {
		$this->add_option_like( self::META, '<md:EntityDescriptor entityID="https://idp-b.example.test/"/>' );

		$this->assertSame( '', (string) $this->stored( self::META ) );
		$this->assertSame( [ 'idp_trust_change_refused' ], array_column( $this->audit(), 'event' ) );
	}

	/** @return array<string, array{string}> */
	public function trust_field_provider(): array {
		$cases = [];
		foreach ( self::TRUST_FIELDS as $field ) {
			$cases[ $field ] = [ $field ];
		}
		return $cases;
	}

	/**
	 * @dataProvider trust_field_provider
	 */
	public function test_a_sub_site_admin_cannot_change_a_trust_field_but_the_rest_of_the_save_stands( string $field ): void {
		$this->store( self::SETTINGS, $this->settings( [ $field => 'value-a' ] ) );

		$this->save_option( self::SETTINGS, $this->settings( [ $field => 'value-b', 'role_map' => [ 'CMS-Admins' => 'administrator' ] ] ) );

		$stored = $this->stored( self::SETTINGS );
		$this->assertSame( 'value-a', $stored[ $field ], "$field is unchanged" );
		$this->assertSame( [ 'CMS-Admins' => 'administrator' ], $stored['role_map'], 'the role map in the same save is stored' );
		$expected = 'attr_email' === $field ? self::MATCH_MSG : ( in_array( $field, [ 'attr_first_name', 'attr_last_name' ], true ) ? self::NAMES_MSG : self::MESSAGE );
		$this->assertSame( [ $expected ], array_column( $GLOBALS['__settings_errors'], 'message' ) );
		$this->assertSame(
			[ [ 'event' => 'idp_trust_change_refused', 'site_id' => self::SITE, 'user_id' => self::SUB_ADMIN, 'option' => self::SETTINGS, 'fields' => $field ] ],
			$this->audit()
		);
	}

	/**
	 * @dataProvider trust_field_provider
	 */
	public function test_a_sub_site_admin_cannot_add_a_trust_field_on_the_first_save( string $field ): void {
		$this->save_option( self::SETTINGS, [ $field => 'value-b', 'role_map' => [ 'CMS-Admins' => 'administrator' ] ] );

		$stored = $this->stored( self::SETTINGS );
		$this->assertSame( '', (string) ( $stored[ $field ] ?? '' ), "$field was not stored" );
		$this->assertSame( [ 'CMS-Admins' => 'administrator' ], $stored['role_map'] );
		$this->assertSame( [ 'idp_trust_change_refused' ], array_column( $this->audit(), 'event' ) );
	}

	public function test_a_direct_add_option_of_the_settings_is_refused(): void {
		$this->add_option_like( self::SETTINGS, [ 'idp_cert' => 'MIIB-b', 'role_map' => [] ] );

		$this->assertArrayNotHasKey( 'idp_cert', $this->stored( self::SETTINGS ) );
		$this->assertSame( [ 'idp_trust_change_refused' ], array_column( $this->audit(), 'event' ) );
	}

	public function test_one_refusal_line_and_one_error_when_both_options_are_refused(): void {
		$this->store( self::META, 'meta-a' );
		$this->store( self::SETTINGS, $this->settings() );

		$this->save_option( self::META, 'meta-b' );
		$this->save_option( self::SETTINGS, $this->settings( [ 'idp_slo_url' => 'https://idp-b.example.test/slo', 'idp_cert' => 'MIIB-b' ] ) );

		$this->assertCount( 1, $GLOBALS['__settings_errors'], 'one error for the whole save' );
		$this->assertSame(
			[ [ self::META, self::META ], [ self::SETTINGS, 'idp_cert,idp_slo_url' ] ],
			array_map( static function ( $l ) {
				return [ $l['option'], $l['fields'] ];
			}, $this->audit() ),
			'one line per option, though each passes two hooks'
		);
	}

	public function test_a_network_admin_changes_the_metadata_and_it_is_audited_once(): void {
		$this->as_network_admin();
		$this->store( self::META, 'meta-a' );

		$this->save_option( self::META, 'meta-b' );

		$this->assertSame( 'meta-b', $this->stored( self::META ) );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame(
			[ [ 'event' => 'idp_trust_changed', 'site_id' => self::SITE, 'user_id' => self::NET_ADMIN, 'option' => self::META, 'fields' => self::META ] ],
			$this->audit()
		);
	}

	public function test_a_network_admin_changes_a_trust_field(): void {
		$this->as_network_admin();
		$this->store( self::SETTINGS, $this->settings() );

		$this->save_option( self::SETTINGS, $this->settings( [ 'idp_slo_url' => 'https://idp-b.example.test/slo' ] ) );

		$this->assertSame( 'https://idp-b.example.test/slo', $this->stored( self::SETTINGS )['idp_slo_url'] );
		$this->assertSame( [ 'idp_trust_changed' ], array_column( $this->audit(), 'event' ) );
		$this->assertSame( 'idp_slo_url', $this->audit()[0]['fields'] );
	}

	public function test_a_network_admin_changes_the_email_attribute(): void {
		$this->as_network_admin();
		$this->store( self::SETTINGS, $this->settings( [ 'attr_email' => 'email' ] ) );

		$this->save_option( self::SETTINGS, $this->settings( [ 'attr_email' => 'mail' ] ) );

		$this->assertSame( 'mail', $this->stored( self::SETTINGS )['attr_email'] );
		$this->assertSame( [ [ 'idp_trust_changed', 'attr_email' ] ], array_map( static function ( $l ) {
			return [ $l['event'], $l['fields'] ];
		}, $this->audit() ) );
	}

	public function test_a_blank_and_the_default_email_attribute_are_the_same_setting(): void {
		// Never saved (absent), blank and 'email' all resolve to upstream's default.
		foreach ( [ [ [], 'email' ], [ [ 'attr_email' => '' ], 'email' ], [ [ 'attr_email' => 'email' ], '' ], [ [ 'attr_email' => ' email ' ], '' ] ] as [ $old, $new ] ) {
			$this->assertSame( [], \WPVIP\SSO\IdpTrust\changed_fields( $this->settings( [ 'attr_email' => $new ] ), $this->settings( $old ) ), 'no change: ' . json_encode( [ $old, $new ] ) );
		}

		$this->assertSame( [ 'attr_email' ], \WPVIP\SSO\IdpTrust\changed_fields( $this->settings( [ 'attr_email' => 'mail' ] ), $this->settings( [ 'attr_email' => '' ] ) ), 'a real change from blank is still one' );
		$this->assertSame( [ 'attr_email' ], \WPVIP\SSO\IdpTrust\changed_fields( $this->settings( [ 'attr_email' => '' ] ), $this->settings( [ 'attr_email' => 'mail' ] ) ), 'blanking a custom value is one too' );
	}

	public function test_saving_the_default_email_attribute_over_a_blank_one_is_silent(): void {
		$this->store( self::SETTINGS, $this->settings( [ 'attr_email' => '' ] ) );

		$this->save_option( self::SETTINGS, $this->settings( [ 'attr_email' => 'email', 'role_attribute' => 'roles' ] ) );

		$this->assertSame( [], $GLOBALS['__settings_errors'], 'no refusal notice' );
		$this->assertSame( [], $this->audit(), 'no audit line' );
		$this->assertSame( 'roles', $this->stored( self::SETTINGS )['role_attribute'] );
	}

	public function test_the_refusal_names_account_matching_only_when_attr_email_is_refused(): void {
		$message = '\WPVIP\SSO\IdpTrust\refusal_message';

		$this->assertSame( self::MESSAGE, $message( [ 'idp_entity_id' ] ) );
		$this->assertSame( self::MESSAGE, $message() );
		$this->assertSame( self::MATCH_MSG, $message( [ 'attr_email' ] ) );
		$this->assertSame( self::MATCH_MSG, $message( [ 'idp_cert', 'attr_email' ] ) );
	}

	public function test_the_read_only_note_on_the_email_attribute_names_account_matching(): void {
		$html = \WPVIP\SSO\IdpTrust\read_only_markup( '<input type="text" name="vip_simple_saml_settings[attr_email]" value="email">', 'note-6' );
		$this->assertStringContainsString( '<p class="description" id="note-6">' . self::MATCH_MSG . ' ', $html );

		$html = \WPVIP\SSO\IdpTrust\read_only_markup( '<input type="text" name="vip_simple_saml_settings[idp_entity_id]" value="x">', 'note-7' );
		$this->assertStringContainsString( '<p class="description" id="note-7">' . self::MESSAGE . ' ', $html );
	}

	public function test_a_sub_site_admin_still_saves_the_role_attribute_and_default_role(): void {
		$this->store( self::SETTINGS, $this->settings( [ 'attr_email' => 'email', 'attr_first_name' => 'givenName', 'attr_last_name' => 'sn', 'role_attribute' => 'groups', 'default_role' => 'subscriber' ] ) );

		$this->save_option( self::SETTINGS, $this->settings( [ 'attr_email' => 'email', 'attr_first_name' => 'givenName', 'attr_last_name' => 'sn', 'role_attribute' => 'roles', 'default_role' => 'editor' ] ) );

		$stored = $this->stored( self::SETTINGS );
		$this->assertSame( [ 'givenName', 'sn', 'roles', 'editor', 'email' ], [ $stored['attr_first_name'], $stored['attr_last_name'], $stored['role_attribute'], $stored['default_role'], $stored['attr_email'] ] );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	// --- red-team 0.12.1 PR-01: the name attributes are trust fields ---------

	public function test_a_sub_site_admin_cannot_change_the_name_attributes(): void {
		$this->store( self::SETTINGS, $this->settings( [ 'attr_email' => 'email', 'attr_first_name' => 'givenName', 'attr_last_name' => 'sn', 'role_attribute' => 'groups' ] ) );

		$this->save_option( self::SETTINGS, $this->settings( [ 'attr_email' => 'email', 'attr_first_name' => 'email', 'attr_last_name' => 'department', 'role_attribute' => 'roles' ] ) );

		$stored = $this->stored( self::SETTINGS );
		$this->assertSame( [ 'givenName', 'sn' ], [ $stored['attr_first_name'], $stored['attr_last_name'] ], 'the stored name attributes are kept' );
		$this->assertSame( 'roles', $stored['role_attribute'], 'the rest of the save is stored' );

		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$this->assertSame( self::NAMES_MSG, $GLOBALS['__settings_errors'][0]['message'] );

		$audit = $this->audit();
		$this->assertCount( 1, $audit, 'one line for the two hooks of the save' );
		$this->assertSame( 'idp_trust_change_refused', $audit[0]['event'] );
		$this->assertSame( 'attr_first_name,attr_last_name', $audit[0]['fields'], 'names only' );
		$this->assertStringNotContainsString( 'department', (string) file_get_contents( $this->log_file ), 'never the value' );
	}

	public function test_a_forced_name_attribute_change_through_the_gate_is_refused(): void {
		$stored = [ 'attr_email' => 'email', 'attr_first_name' => 'firstName', 'attr_last_name' => 'lastName' ];

		$saved = \WPVIP\SSO\IdpTrust\gate_settings( [ 'attr_email' => 'email', 'attr_first_name' => 'email', 'attr_last_name' => 'department' ], $stored );

		$this->assertSame( $stored, $saved );
		$this->assertSame( [ 'idp_trust_change_refused' ], array_column( $this->audit(), 'event' ) );
	}

	public function test_an_unchanged_or_default_name_attribute_save_writes_nothing(): void {
		// Never saved: the screen posts the defaults back.
		$this->save_option( self::SETTINGS, [ 'attr_first_name' => 'firstName', 'attr_last_name' => 'lastName' ] );
		$this->assertSame( [], $GLOBALS['__settings_errors'], 'the posted defaults over no value are not a change' );
		$this->assertSame( [], $this->audit() );

		$this->store( self::SETTINGS, $this->settings( [ 'attr_first_name' => 'givenName', 'attr_last_name' => '' ] ) );
		$before = $this->stored( self::SETTINGS );

		$this->assertFalse( $this->save_option( self::SETTINGS, $before ), 'an unchanged save writes nothing' );
		$this->assertSame( $before, $this->stored( self::SETTINGS ) );

		// Other white space, or the default over a blank: the same setting, so no refusal and no line.
		$this->save_option( self::SETTINGS, $this->settings( [ 'attr_first_name' => "givenName \r\n", 'attr_last_name' => 'lastName' ] ) );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_network_admin_changes_the_name_attributes_and_it_is_audited(): void {
		$this->as_network_admin();
		$this->store( self::SETTINGS, $this->settings( [ 'attr_first_name' => 'givenName' ] ) );

		$this->save_option( self::SETTINGS, $this->settings( [ 'attr_first_name' => 'first' ] ) );

		$this->assertSame( 'first', $this->stored( self::SETTINGS )['attr_first_name'] );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$audit = $this->audit();
		$this->assertSame( [ 'idp_trust_changed' ], array_column( $audit, 'event' ) );
		$this->assertSame( 'attr_first_name', $audit[0]['fields'] );
	}

	public function test_network_mode_and_a_single_site_leave_the_name_attributes_alone(): void {
		$this->store( self::SETTINGS, $this->settings( [ 'attr_first_name' => 'givenName' ] ) );

		$this->network_mode( true );
		$this->save_option( self::SETTINGS, $this->settings( [ 'attr_first_name' => 'first' ] ) );
		$this->assertSame( 'first', $this->stored( self::SETTINGS )['attr_first_name'], 'network mode: no gate' );

		$this->network_mode( false );
		$GLOBALS['__wp_is_multisite'] = false;
		$this->save_option( self::SETTINGS, $this->settings( [ 'attr_first_name' => 'second' ] ) );
		$this->assertSame( 'second', $this->stored( self::SETTINGS )['attr_first_name'], 'single site: no gate' );

		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_the_name_attribute_controls_render_read_only_with_the_described_note(): void {
		$html = \WPVIP\SSO\IdpTrust\read_only_markup(
			'<input type="text" name="vip_simple_saml_settings[attr_first_name]" value="givenName"><input type="text" name="vip_simple_saml_settings[attr_last_name]" value="sn">',
			'note-8'
		);

		$this->assertStringContainsString( '<input type="text" name="vip_simple_saml_settings[attr_first_name]" value="givenName" aria-describedby="note-8" readonly>', $html );
		$this->assertStringContainsString( '<input type="text" name="vip_simple_saml_settings[attr_last_name]" value="sn" aria-describedby="note-8" readonly>', $html );
		$this->assertStringContainsString( '<p class="description" id="note-8">' . self::NAMES_MSG . ' ', $html );
	}

	public function test_the_refusal_names_the_name_attributes_when_one_is_refused(): void {
		$message = '\WPVIP\SSO\IdpTrust\refusal_message';

		$this->assertSame( self::NAMES_MSG, $message( [ 'attr_first_name' ] ) );
		$this->assertSame( self::NAMES_MSG, $message( [ 'idp_cert', 'attr_last_name' ] ) );
		$this->assertSame( self::MATCH_AND_NAMES_MSG, $message( [ 'attr_email', 'attr_first_name' ] ) );
	}

	public function test_wp_cli_is_an_operator_path(): void {
		define( 'WP_CLI', true );
		$this->store( self::META, 'meta-a' );
		$this->store( self::SETTINGS, $this->settings() );

		$this->save_option( self::META, 'meta-b' );
		$this->save_option( self::SETTINGS, $this->settings( [ 'idp_cert' => 'MIIB-b' ] ) );

		$this->assertSame( 'meta-b', $this->stored( self::META ) );
		$this->assertSame( 'MIIB-b', $this->stored( self::SETTINGS )['idp_cert'] );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_network_mode_is_unchanged(): void {
		$this->network_mode( true );
		$this->store( self::META, 'meta-a' );
		$this->store( self::SETTINGS, $this->settings() );

		$this->save_option( self::META, 'meta-b' );
		$this->save_option( self::SETTINGS, $this->settings( [ 'idp_cert' => 'MIIB-b' ] ) );

		$this->assertSame( 'meta-b', $this->stored( self::META ) );
		$this->assertSame( 'MIIB-b', $this->stored( self::SETTINGS )['idp_cert'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_single_site_is_unchanged(): void {
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$this->store( self::META, 'meta-a' );
		$this->store( self::SETTINGS, $this->settings() );

		$this->save_option( self::META, 'meta-b' );
		$this->save_option( self::SETTINGS, $this->settings( [ 'idp_cert' => 'MIIB-b' ] ) );

		$this->assertSame( 'meta-b', $this->stored( self::META ) );
		$this->assertSame( 'MIIB-b', $this->stored( self::SETTINGS )['idp_cert'] );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_sub_site_admin_still_saves_fields_that_are_not_trust_fields(): void {
		$this->store( self::SETTINGS, $this->settings( [ 'allowed_hosts' => 'a.example.test', 'debug' => false ] ) );

		$this->save_option( self::SETTINGS, $this->settings( [ 'allowed_hosts' => 'b.example.test', 'debug' => true, 'role_map' => [] ] ) );
		$this->save_option( 'sso_debug', 1 );

		$stored = $this->stored( self::SETTINGS );
		$this->assertSame( 'b.example.test', $stored['allowed_hosts'] );
		$this->assertTrue( $stored['debug'] );
		$this->assertSame( [], $stored['role_map'] );
		$this->assertSame( 1, $this->stored( 'sso_debug' ) );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_resubmitting_the_stored_metadata_with_browser_line_endings_is_no_change(): void {
		$this->store( self::META, "<md:EntityDescriptor>\n<x/>\n</md:EntityDescriptor>" );

		$this->assertFalse( $this->save_option( self::META, "<md:EntityDescriptor>\r\n<x/>\r\n</md:EntityDescriptor>\r\n" ), 'nothing written' );

		$this->assertSame( "<md:EntityDescriptor>\n<x/>\n</md:EntityDescriptor>", $this->stored( self::META ) );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_metadata_that_was_not_submitted_is_kept_silently(): void {
		$this->store( self::META, 'meta-a' );

		$this->save_option( self::META, null ); // options.php, when the form has no such field.

		$this->assertSame( 'meta-a', $this->stored( self::META ) );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_trust_field_that_was_not_submitted_is_kept_silently(): void {
		$this->store( self::SETTINGS, $this->settings() );

		$this->save_option( self::SETTINGS, [ 'role_map' => [ 'CMS-Admins' => 'administrator' ] ] );

		$stored = $this->stored( self::SETTINGS );
		$this->assertSame( 'https://idp-a.example.test/slo', $stored['idp_slo_url'], 'the sanitizer did not empty it' );
		$this->assertSame( [ 'CMS-Admins' => 'administrator' ], $stored['role_map'] );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_read_only_markup_marks_trust_controls_and_ties_the_note_to_them(): void {
		$this->assertTrue( function_exists( 'WPVIP\\SSO\\IdpTrust\\read_only_markup' ), 'src/idp-trust.php defines read_only_markup()' );

		$html = \WPVIP\SSO\IdpTrust\read_only_markup( '<textarea name="sso_idp_metadata" id="sso_idp_metadata" style="width: 100%">x</textarea>', 'note-1' );

		$this->assertMatchesRegularExpression( '#<textarea name="sso_idp_metadata" id="sso_idp_metadata" style="width: 100%" aria-describedby="note-1" readonly>x</textarea>#', $html );
		$this->assertStringContainsString( '<p class="description" id="note-1">' . self::MESSAGE . ' ', $html );
	}

	public function test_read_only_markup_keeps_an_existing_description_and_leaves_other_controls_alone(): void {
		$this->assertTrue( function_exists( 'WPVIP\\SSO\\IdpTrust\\read_only_markup' ) );

		$html = \WPVIP\SSO\IdpTrust\read_only_markup(
			'<input type="url" name="vip_simple_saml_settings[idp_slo_url]" value="https://idp" aria-describedby="help-1" />'
			. '<input type="text" name="vip_simple_saml_settings[role_attribute]" value="groups">',
			'note-2'
		);

		$this->assertStringContainsString( '<input type="url" name="vip_simple_saml_settings[idp_slo_url]" value="https://idp" aria-describedby="help-1 note-2" readonly />', $html );
		$this->assertStringContainsString( '<input type="text" name="vip_simple_saml_settings[role_attribute]" value="groups">', $html, 'a non-trust control is untouched' );

		$base = \WPVIP\SSO\IdpTrust\read_only_markup( '<input type="text" name="sso_sp_base" id="sso_sp_base" value="https://sub.example.test/">', 'note-4' );
		$this->assertStringContainsString( '<input type="text" name="sso_sp_base" id="sso_sp_base" value="https://sub.example.test/" aria-describedby="note-4" readonly>', $base, 'the SSO Base URL is a trust control and keeps its effective value' );

		$attrs = \WPVIP\SSO\IdpTrust\read_only_markup(
			'<input type="text" name="vip_simple_saml_settings[attr_email]" value="email"><input type="text" name="vip_simple_saml_settings[attr_first_name]" value="givenName">',
			'note-5'
		);
		$this->assertStringContainsString( '<input type="text" name="vip_simple_saml_settings[attr_email]" value="email" aria-describedby="note-5" readonly>', $attrs, 'the email attribute is a trust control' );
		$this->assertStringContainsString( '<input type="text" name="vip_simple_saml_settings[attr_first_name]" value="givenName" aria-describedby="note-5" readonly>', $attrs, 'and so is a name attribute (red-team 0.12.1 PR-01)' );

		$plain = '<input type="text" name="vip_simple_saml_settings[role_attribute]" value="groups">';
		$this->assertSame( $plain, \WPVIP\SSO\IdpTrust\read_only_markup( $plain, 'note-3' ), 'no trust control, no note' );
	}

	public function test_the_settings_screen_renders_the_trust_controls_read_only_for_a_sub_site_admin_only(): void {
		$field = static function () {
			echo '<textarea name="sso_idp_metadata" id="sso_idp_metadata">x</textarea>';
		};

		$GLOBALS['wp_settings_fields'] = [ 'general' => [ 'sso_settings' => [ 'sso_idp_metadata' => [ 'id' => 'sso_idp_metadata', 'callback' => $field ] ] ] ];
		do_action( 'admin_init' );
		ob_start();
		call_user_func( $GLOBALS['wp_settings_fields']['general']['sso_settings']['sso_idp_metadata']['callback'], [] );
		$sub = (string) ob_get_clean();

		$this->assertStringContainsString( 'aria-describedby="vip-sso-idp-trust-note-sso_idp_metadata" readonly', $sub );
		$this->assertStringContainsString( 'id="vip-sso-idp-trust-note-sso_idp_metadata"', $sub );

		$this->as_network_admin();
		$GLOBALS['wp_settings_fields'] = [ 'general' => [ 'sso_settings' => [ 'sso_idp_metadata' => [ 'id' => 'sso_idp_metadata', 'callback' => $field ] ] ] ];
		do_action( 'admin_init' );
		$this->assertSame( $field, $GLOBALS['wp_settings_fields']['general']['sso_settings']['sso_idp_metadata']['callback'], 'not wrapped for a network admin' );
	}
}
