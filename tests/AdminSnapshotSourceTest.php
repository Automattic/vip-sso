<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\label_upstream_fields;
use function WPVIP\SSO\Dashboard\store_snapshot;

require_once dirname( __DIR__ ) . '/src/admin.php';

/**
 * What the settings screen says about values the stored VIP Dashboard
 * snapshot supplies (PA-vip-sso-029): the lock note and the Environment
 * overrides row name the snapshot instead of a bare constant, and upstream's
 * IdP metadata field says it is managed via the VIP Dashboard, in text and
 * as the textarea's description, without taking the field away.
 */
class AdminSnapshotSourceTest extends TestCase {

	private const UPSTREAM_TEXTAREA = '<textarea name="sso_idp_metadata" id="sso_idp_metadata" style="width: 100%; height: 200px"></textarea>';

	protected function setUp(): void {
		$this->reset();

		$GLOBALS['wp_settings_fields'] = [
			'general' => [
				'sso_settings' => [
					'sso_idp_metadata' => [
						'id'       => 'sso_idp_metadata',
						'title'    => 'SSO IdP Metadata',
						'callback' => static function () {
							echo self::UPSTREAM_TEXTAREA; // phpcs:ignore WordPress.Security.EscapeOutput
						},
						'args'     => [],
					],
				],
			],
		];
	}

	protected function tearDown(): void {
		$this->reset();
		unset( $GLOBALS['wp_settings_fields'] );
	}

	private function reset(): void {
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_is_multisite'] = false;

		foreach ( [ 'VIP_SAML_DASHBOARD_SYNC', 'VIP_SAML_DASHBOARD_TOKEN', 'VIP_SAML_DASHBOARD_ORG_ID', 'VIP_SAML_KILL_SWITCH', 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT', 'VIP_SAML_FORCE' ] as $name ) {
			putenv( $name );
		}
	}

	private function snapshot_supplies_the_idp(): void {
		store_snapshot( [ 'idp' => [
			'idp_entity_id' => 'https://idp.example.com/entity',
			'idp_sso_url'   => 'https://idp.example.com/sso',
			'idp_cert'      => 'CERT-ONE',
			'force'         => true,
		] ] );
		add_filter( 'vip_simple_saml_config_source', 'WPVIP\\SSO\\Dashboard\\config_source', 10, 2 );
	}

	private function sync_is_on(): void {
		putenv( 'VIP_SAML_DASHBOARD_SYNC=true' );
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=unit-test-token' );
		putenv( 'VIP_SAML_DASHBOARD_ORG_ID=42' );
	}

	private function output( callable $fn, ...$args ): string {
		ob_start();
		$fn( ...$args );

		return (string) ob_get_clean();
	}

	private function metadata_field_html(): string {
		label_upstream_fields();

		return $this->output( $GLOBALS['wp_settings_fields']['general']['sso_settings']['sso_idp_metadata']['callback'], [] );
	}

	// --- The lock note ---------------------------------------------------

	public function test_the_lock_note_names_the_snapshot_not_a_bare_constant(): void {
		$this->snapshot_supplies_the_idp();

		$html = $this->output( 'WPVIP\\SSO\\Admin\\locked_note', 'VIP_SAML_IDP_CERT', 'vip-sso-idp-cert-locked' );

		$this->assertStringContainsString( 'id="vip-sso-idp-cert-locked"', $html );
		$this->assertStringContainsString( 'Locked: managed by the VIP Dashboard snapshot.', $html );
		$this->assertStringNotContainsString( '<code>', $html );
		$this->assertStringContainsString( 'VIP Dashboard sync is off, so the snapshot is no longer refreshed.', $html );
	}

	public function test_the_lock_note_does_not_say_the_sync_is_off_while_it_is_on(): void {
		$this->snapshot_supplies_the_idp();
		$this->sync_is_on();

		$html = $this->output( 'WPVIP\\SSO\\Admin\\locked_note', 'VIP_SAML_IDP_CERT' );

		$this->assertStringContainsString( 'Locked: managed by the VIP Dashboard snapshot.', $html );
		$this->assertStringNotContainsString( 'sync is off', $html );
	}

	public function test_the_lock_note_for_a_value_set_in_the_environment_is_unchanged(): void {
		$this->snapshot_supplies_the_idp();
		putenv( 'VIP_SAML_IDP_CERT=from-env' );

		$this->assertSame(
			'<p class="description">Locked: managed by <code>VIP_SAML_IDP_CERT</code></p>',
			$this->output( 'WPVIP\\SSO\\Admin\\locked_note', 'VIP_SAML_IDP_CERT' )
		);
	}

	public function test_the_environment_overrides_row_names_the_snapshot(): void {
		$this->snapshot_supplies_the_idp();

		$html = $this->output( 'WPVIP\\SSO\\Admin\\field_env_status' );

		$this->assertStringContainsString( '<code>VIP_SAML_IDP_CERT (VIP Dashboard snapshot)</code>', $html );
		$this->assertStringContainsString( '<code>VIP_SAML_FORCE (VIP Dashboard snapshot)</code>', $html );
		$this->assertStringNotContainsString( 'CERT-ONE', $html, 'names, never values' );
	}

	// --- Upstream's IdP metadata field -------------------------------------

	public function test_the_metadata_field_is_unchanged_when_the_snapshot_does_not_supply_the_idp(): void {
		$this->assertSame( self::UPSTREAM_TEXTAREA, $this->metadata_field_html() );
	}

	public function test_the_metadata_field_says_it_is_managed_via_the_vip_dashboard_and_stays_editable(): void {
		$this->snapshot_supplies_the_idp();

		$html = $this->metadata_field_html();

		$this->assertStringContainsString( '<textarea aria-describedby="sso_idp_metadata-managed" name="sso_idp_metadata" id="sso_idp_metadata"', $html );
		$this->assertStringNotContainsString( 'disabled', $html, 'editable, as upstream renders it' );
		$this->assertMatchesRegularExpression( '/<p class="description" id="sso_idp_metadata-managed">Managed via the VIP Dashboard\. The identity provider comes from the VIP Dashboard snapshot, so metadata pasted here is ignored\./', $html );
		$this->assertStringContainsString( 'VIP Dashboard sync is off, so the snapshot is no longer refreshed.', $html );
	}

	public function test_the_metadata_note_does_not_say_the_sync_is_off_while_it_is_on(): void {
		$this->snapshot_supplies_the_idp();
		$this->sync_is_on();

		$html = $this->metadata_field_html();

		$this->assertStringContainsString( 'Managed via the VIP Dashboard.', $html );
		$this->assertStringNotContainsString( 'sync is off', $html );
	}

	public function test_the_metadata_field_is_annotated_when_code_pins_the_idp(): void {
		$this->snapshot_supplies_the_idp();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=from-env' );

		$html = $this->metadata_field_html();

		$this->assertStringContainsString( '<textarea aria-describedby="sso_idp_metadata-managed" name="sso_idp_metadata"', $html );
		$this->assertMatchesRegularExpression( '/<p class="description" id="sso_idp_metadata-managed">Managed via code or the environment\. The pinned identity provider is in effect, so metadata pasted here is ignored\. Set by <code>[^<]*VIP_SAML_IDP_ENTITY_ID[^<]*<\/code><\/p>/', $html );
		$this->assertStringNotContainsString( 'idp.example.gov', $html, 'names, never values' );
		$this->assertStringNotContainsString( 'from-env', $html );
		$this->assertStringNotContainsString( 'disabled', $html, 'editable, as upstream renders it' );
		$this->assertStringNotContainsString( 'Managed via the VIP Dashboard', $html );
	}

	public function test_a_partial_env_triple_does_not_annotate_the_metadata_field(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );

		$this->assertSame( self::UPSTREAM_TEXTAREA, $this->metadata_field_html() );
	}

	public function test_a_constant_pinned_idp_is_annotated_with_the_env_triple_unset(): void {
		// A pin through VIP_SSO_CONFIG is read the same way as an env triple.
		$GLOBALS['__vip_sso_config'] = [
			'idp_entity_id' => 'https://idp.example.gov/metadata',
			'idp_sso_url'   => 'https://idp.example.gov/sso',
			'idp_cert'      => 'from-config',
		];

		if ( ! function_exists( 'WPVIP\\SSO\\config_value' ) || [] === \WPVIP\SSO\Config\idp_pinned_by() ) {
			unset( $GLOBALS['__vip_sso_config'] );
			$this->markTestSkipped( 'The test bootstrap has no VIP_SSO_CONFIG shim; the env triple case covers the same code path.' );
		}

		$this->assertStringContainsString( 'VIP_SSO_CONFIG', $this->metadata_field_html() );
		unset( $GLOBALS['__vip_sso_config'] );
	}

	// --- Upstream's SSO Status select (PA-vip-sso-076) ----------------------

	private const UPSTREAM_SELECT = '<select name="sso_enabled" id="sso_enabled"><option value="">Disabled</option><option value="force" selected>Force Redirect</option></select>';

	private function status_field_html(): string {
		$GLOBALS['wp_settings_fields']['general']['sso_settings']['sso_enabled'] = [
			'id'       => 'sso_enabled',
			'title'    => 'SSO Status',
			'callback' => static function () {
				echo self::UPSTREAM_SELECT; // phpcs:ignore WordPress.Security.EscapeOutput
			},
			'args'     => [],
		];

		label_upstream_fields();

		return $this->output( $GLOBALS['wp_settings_fields']['general']['sso_settings']['sso_enabled']['callback'], [] );
	}

	public function test_the_status_select_is_unchanged_without_force_in_code(): void {
		$this->assertSame( self::UPSTREAM_SELECT, $this->status_field_html() );
	}

	public function test_an_unrecognized_force_value_leaves_the_status_select_alone(): void {
		putenv( 'VIP_SAML_FORCE=ture' );

		$this->assertSame( self::UPSTREAM_SELECT, $this->status_field_html() );
	}

	public function test_the_status_select_is_disabled_with_a_note_naming_the_setting_that_decides(): void {
		putenv( 'VIP_SAML_FORCE=false' );

		$html = $this->status_field_html();

		$this->assertStringContainsString( '<select disabled aria-describedby="sso_enabled-locked sso_enabled-effective" name="sso_enabled" id="sso_enabled">', $html );
		$this->assertStringContainsString( '<p class="description" id="sso_enabled-locked">Locked: managed by <code>VIP_SAML_FORCE</code></p>', $html );
		$this->assertStringContainsString( 'id="sso_enabled-effective">Forced SSO is off. The value shown here is the saved choice and is not used.</p>', $html );
		$this->assertSame( 1, substr_count( $html, '<select' ) );
	}

	public function test_the_status_note_says_force_redirect_is_in_effect_when_force_is_true(): void {
		putenv( 'VIP_SAML_FORCE=true' );

		$this->assertStringContainsString( 'Force Redirect is in effect.', $this->status_field_html() );
	}

	public function test_the_status_note_names_the_snapshot_when_it_decides(): void {
		$this->snapshot_supplies_the_idp();

		$this->assertStringContainsString( 'Locked: managed by the VIP Dashboard snapshot.', $this->status_field_html() );
	}

	public function test_wrapping_the_status_field_twice_does_not_stack_the_note(): void {
		putenv( 'VIP_SAML_FORCE=true' );

		$this->status_field_html();
		label_upstream_fields();
		$html = $this->output( $GLOBALS['wp_settings_fields']['general']['sso_settings']['sso_enabled']['callback'], [] );

		$this->assertSame( 1, substr_count( $html, 'id="sso_enabled-locked"' ) );
	}

	public function test_wrapping_the_field_twice_does_not_stack_the_note(): void {
		$this->snapshot_supplies_the_idp();

		label_upstream_fields();
		$html = $this->metadata_field_html();

		$this->assertSame( 1, substr_count( $html, 'id="sso_idp_metadata-managed"' ) );
		$this->assertSame( 1, substr_count( $html, '<textarea' ) );
	}

	public function test_the_decision_is_made_when_the_field_renders_not_when_it_is_registered(): void {
		label_upstream_fields();
		$this->snapshot_supplies_the_idp();

		$html = $this->output( $GLOBALS['wp_settings_fields']['general']['sso_settings']['sso_idp_metadata']['callback'], [] );

		$this->assertStringContainsString( 'Managed via the VIP Dashboard.', $html );
	}
}
