<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\SettingsFields\config_validate_block;
use function WPVIP\SSO\SettingsFields\replace_upstream_renders;
use function WPVIP\SSO\SettingsFields\sp_base_input;

if ( ! function_exists( 'esc_url_raw' ) ) {
	function esc_url_raw( $url ) {
		return (string) $url;
	}
}

require_once dirname( __DIR__ ) . '/src/settings-fields.php';

/**
 * The SSO Config validation block and the SSO Base URL input print escaped
 * output (PA-vip-sso-071, A1 review packet Q9 and Q15). Upstream printed
 * php-saml's errors as raw JSON and put esc_url_raw() output in an attribute.
 */
class SettingsFieldsEscapingTest extends TestCase {

	private const PAYLOAD = '<script>alert("x")</script> it\'s';

	private function validate( $config, bool $instance, $errors, $path = '' ): string {
		ob_start();
		config_validate_block( $path, false, $config, $instance, $errors );

		return (string) ob_get_clean();
	}

	public function test_php_saml_errors_with_markup_and_quotes_print_escaped(): void {
		$html = $this->validate( [ 'sp' => [] ], true, [ self::PAYLOAD ] );

		$this->assertStringNotContainsString( '<script>', $html );
		$this->assertStringContainsString( '&lt;script&gt;', $html );
		$this->assertStringContainsString( '&quot;', $html );
		$this->assertStringContainsString( '<br/><code>', $html, 'the structural markup is still ours' );
	}

	public function test_a_config_error_message_prints_escaped(): void {
		$html = $this->validate( new WP_Error( 'invalid-idp-metadata', self::PAYLOAD ), false, null );

		$this->assertStringNotContainsString( '<script>', $html );
		$this->assertStringContainsString( '&lt;script&gt;', $html );
	}

	public function test_the_xml_path_prints_escaped(): void {
		$html = $this->validate( [], false, null, '/tmp/<b>x</b>.xml' );

		$this->assertStringNotContainsString( '<b>', $html );
	}

	public function test_the_plain_facts_are_unchanged(): void {
		$html = $this->validate( [ 'sp' => [] ], true, null );

		$this->assertStringContainsString( '<strong>Passed config</strong>: Yes', $html );
		$this->assertStringContainsString( '<br/><strong>Valid config</strong>: Yes', $html );
		$this->assertStringContainsString( '<br/><strong>Errors</strong>: No', $html );
		$this->assertStringStartsWith( '<strong>XML Path</strong>: No', $html, 'XML Path is the first line, as upstream prints it, with no leading <br/>' );
	}

	public function test_a_base_url_with_quote_and_angle_bracket_stays_inside_the_attribute(): void {
		ob_start();
		sp_base_input( 'https://a.example/"><script>alert(1)</script>', 'https://d.example/"><b>' );
		$html = (string) ob_get_clean();

		$this->assertSame( 1, preg_match( '/^<input type="text" name="sso_sp_base" id="sso_sp_base" value="[^"<>]*" placeholder="[^"<>]*">$/', $html ), $html );
		$this->assertStringNotContainsString( '<script', $html );
	}

	public function test_a_normal_url_renders_unchanged(): void {
		ob_start();
		sp_base_input( 'https://example.com/', 'https://default.example/' );
		$html = (string) ob_get_clean();

		$this->assertSame( '<input type="text" name="sso_sp_base" id="sso_sp_base" value="https://example.com/" placeholder="https://default.example/">', $html );
	}

	public function test_the_callbacks_are_replaced_once_and_keep_the_field_set(): void {
		$GLOBALS['wp_settings_fields'] = [
			'general' => [
				'sso_settings' => [
					'sso_sp_base'         => [ 'id' => 'sso_sp_base', 'title' => 'SSO Base URL', 'callback' => 'upstream_callback', 'args' => [ 'label_for' => 'sso_sp_base' ] ],
					'sso_config_validate' => [ 'id' => 'sso_config_validate', 'title' => 'SSO Config validation', 'callback' => 'upstream_callback', 'args' => [] ],
					'sso_enabled'         => [ 'id' => 'sso_enabled', 'title' => 'SSO Status', 'callback' => 'upstream_callback', 'args' => [] ],
				],
			],
		];

		replace_upstream_renders();
		$once = $GLOBALS['wp_settings_fields'];
		replace_upstream_renders();

		$fields = $GLOBALS['wp_settings_fields']['general']['sso_settings'];
		$this->assertSame( $once, $GLOBALS['wp_settings_fields'] );
		$this->assertSame( 'WPVIP\\SSO\\SettingsFields\\render_sp_base_field', $fields['sso_sp_base']['callback'] );
		$this->assertSame( 'WPVIP\\SSO\\SettingsFields\\render_config_validate_field', $fields['sso_config_validate']['callback'] );
		$this->assertSame( 'upstream_callback', $fields['sso_enabled']['callback'], 'other fields are untouched' );
		$this->assertSame( 'SSO Base URL', $fields['sso_sp_base']['title'] );
		$this->assertSame( 'sso_sp_base', $fields['sso_sp_base']['args']['label_for'] );

		unset( $GLOBALS['wp_settings_fields'] );
	}
}
