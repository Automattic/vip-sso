<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\label_upstream_fields;

// WordPress's form-state helpers, which the field renderer uses. Same
// contract as core: the attribute string, echoed unless $echo is false.
if ( ! function_exists( 'checked' ) ) {
	function checked( $checked, $current = true, $echo = true ) {
		$result = (string) $checked === (string) $current ? " checked='checked'" : '';
		if ( $echo ) {
			echo $result; // phpcs:ignore WordPress.Security.EscapeOutput
		}
		return $result;
	}
}

if ( ! function_exists( 'disabled' ) ) {
	function disabled( $disabled, $current = true, $echo = true ) {
		$result = (string) $disabled === (string) $current ? " disabled='disabled'" : '';
		if ( $echo ) {
			echo $result; // phpcs:ignore WordPress.Security.EscapeOutput
		}
		return $result;
	}
}

require_once dirname( __DIR__ ) . '/src/admin.php';

/**
 * Upstream's "SSO Debug via Cookies" option let a cookie turn forced SSO
 * off. VIP SSO ignores it, and the settings screen says so: the checkbox is
 * disabled, still labelled, and described by a sentence that stays visible
 * (WCAG 1.3.1, 3.3.2, 4.1.2; no color-only cue).
 */
class AdminSsoDebugFieldTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['wp_settings_fields'] = [
			'general' => [
				'sso_settings' => [
					'sso_debug'   => [ 'id' => 'sso_debug', 'title' => 'SSO Debug via Cookies', 'callback' => 'upstream_callback', 'args' => [] ],
					'sso_enabled' => [ 'id' => 'sso_enabled', 'title' => 'SSO Status', 'callback' => 'upstream_callback', 'args' => [] ],
					'sso_sp_base' => [ 'id' => 'sso_sp_base', 'title' => 'SSO Base URL', 'callback' => 'upstream_callback', 'args' => [] ],
				],
			],
		];
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wp_settings_fields'], $GLOBALS['__wp_options']['sso_debug'], $GLOBALS['__wp_site_options']['sso_debug'], $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );
	}

	/** The field's markup after label_upstream_fields() has run. */
	private function rendered( string $page = 'general' ): string {
		label_upstream_fields();

		ob_start();
		call_user_func( $GLOBALS['wp_settings_fields'][ $page ]['sso_settings']['sso_debug']['callback'] );

		return (string) ob_get_clean();
	}

	public function test_the_checkbox_is_disabled_and_keeps_upstreams_id_and_name(): void {
		$html = $this->rendered();

		$this->assertMatchesRegularExpression( '/<input type="checkbox" name="sso_debug" id="sso_debug"[^>]* disabled=\'disabled\'/', $html );
		$this->assertSame( 'sso_debug', $GLOBALS['wp_settings_fields']['general']['sso_settings']['sso_debug']['args']['label_for'], 'the row title is still its label' );
	}

	public function test_the_explanation_is_visible_text_and_the_accessible_description(): void {
		$html = $this->rendered();

		$this->assertStringContainsString( 'aria-describedby="sso_debug-description"', $html );
		$this->assertMatchesRegularExpression( '/<p class="description" id="sso_debug-description">VIP SSO ignores this option[^<]*<\/p>/', $html );
	}

	public function test_it_shows_the_stored_value(): void {
		$this->assertStringNotContainsString( 'checked=', $this->rendered(), 'off' );

		$GLOBALS['__wp_options']['sso_debug'] = 1;
		$this->assertStringContainsString( "checked='checked'", $this->rendered(), 'on' );
	}

	public function test_network_mode_shows_the_network_option_on_the_network_screen(): void {
		$GLOBALS['wp_settings_fields']['network_sso_settings'] = $GLOBALS['wp_settings_fields']['general'];
		$GLOBALS['__wp_filters']['wpsimplesaml_network_activated'][10][] = '__return_true';
		$GLOBALS['__wp_options']['sso_debug']      = 0;
		$GLOBALS['__wp_site_options']['sso_debug'] = 1;

		$this->assertStringContainsString( "checked='checked'", $this->rendered( 'network_sso_settings' ) );
	}

	public function test_other_upstream_fields_keep_their_own_renderer(): void {
		label_upstream_fields();

		$fields = $GLOBALS['wp_settings_fields']['general']['sso_settings'];

		$this->assertSame( 'upstream_callback', $fields['sso_sp_base']['callback'], 'a field VIP SSO only labels keeps upstream renderer' );
		// The settings screen wraps SSO Status (and the IdP metadata box) to decide at render time.
		$this->assertInstanceOf( \Closure::class, $fields['sso_enabled']['callback'] );
	}

	public function test_a_screen_without_the_field_is_left_alone(): void {
		unset( $GLOBALS['wp_settings_fields']['general']['sso_settings']['sso_debug'] );

		label_upstream_fields();

		$this->assertArrayNotHasKey( 'sso_debug', $GLOBALS['wp_settings_fields']['general']['sso_settings'] );
	}
}
