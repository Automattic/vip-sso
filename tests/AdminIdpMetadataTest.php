<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\check_idp_metadata;
use function WPVIP\SSO\Admin\idp_metadata_problem;

// Shims (add_settings_error capture etc.) live in AdminSanitizeTest.php,
// which PHPUnit loads first; repeated here so this file also runs alone.
if ( ! function_exists( 'add_settings_error' ) ) {
	function add_settings_error( $setting, $code, $message, $type = 'error' ) {
		$GLOBALS['__settings_errors'][] = compact( 'setting', 'code', 'message', 'type' );
	}
}

if ( ! function_exists( 'is_network_admin' ) ) {
	function is_network_admin() {
		return ! empty( $GLOBALS['__wp_is_network_admin'] );
	}
}

require_once dirname( __DIR__ ) . '/src/admin.php';

/**
 * Upstream's "SSO IdP Metadata" box stores any paste and core says
 * "Settings saved."; check_idp_metadata() makes an unusable paste an error
 * at the save (WCAG 3.3.1), without changing what is stored.
 */
class AdminIdpMetadataTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__settings_errors'] = [];
	}

	protected function tearDown(): void {
		$GLOBALS['__settings_errors'] = [];
	}

	private function metadata(): string {
		return '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/">'
			. '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
			. '<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>MIIBfake</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
			. '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>'
			. '</md:IDPSSODescriptor></md:EntityDescriptor>';
	}

	public function test_usable_metadata_has_no_problem(): void {
		$this->assertSame( '', idp_metadata_problem( $this->metadata() ) );
	}

	public function test_malformed_xml_is_named_as_such(): void {
		$this->assertStringContainsString( 'not well-formed', idp_metadata_problem( '<md:EntityDescriptor entityID="x">' ) );
		$this->assertStringContainsString( 'not well-formed', idp_metadata_problem( 'garbage' ) );
	}

	public function test_xml_without_an_identity_provider_is_named_as_such(): void {
		$this->assertStringContainsString( 'IDPSSODescriptor', idp_metadata_problem( '<not-metadata/>' ) );
	}

	public function test_metadata_without_a_signing_certificate_is_named_as_such(): void {
		$xml = preg_replace( '#<md:KeyDescriptor.*</md:KeyDescriptor>#', '', $this->metadata() );

		$this->assertStringContainsString( 'certificate', idp_metadata_problem( $xml ) );
	}

	public function test_saving_unusable_metadata_reports_an_error_but_stores_the_value(): void {
		$this->assertSame( '<not-metadata/>', check_idp_metadata( '<not-metadata/>' ) );

		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$this->assertSame( 'error', $GLOBALS['__settings_errors'][0]['type'] );
		$this->assertStringContainsString( 'SSO IdP Metadata was saved, but single sign-on cannot use it', $GLOBALS['__settings_errors'][0]['message'] );
	}

	public function test_saving_good_or_empty_metadata_reports_nothing(): void {
		check_idp_metadata( $this->metadata() );
		check_idp_metadata( '' );
		check_idp_metadata( null );

		$this->assertSame( [], $GLOBALS['__settings_errors'] );
	}

	public function test_unchanged_unusable_metadata_reports_nothing(): void {
		$this->assertSame( '<not-metadata/>', check_idp_metadata( '<not-metadata/>', '<not-metadata/>' ) );

		$this->assertSame( [], $GLOBALS['__settings_errors'] );
	}

	public function test_value_kept_by_the_trust_gate_reports_nothing(): void {
		// The gate (priority 1) returns the stored value for a refused user; this filter then sees new == old.
		$stored = '<truncated';

		$this->assertSame( $stored, check_idp_metadata( $stored, $stored ) );
		// A first save the gate refused hands back false: not a string, nothing to check.
		$this->assertFalse( check_idp_metadata( false, false ) );

		$this->assertSame( [], $GLOBALS['__settings_errors'] );
	}

	public function test_real_change_to_unusable_metadata_still_reports(): void {
		check_idp_metadata( '<not-metadata/>', $this->metadata() );
		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$this->assertStringContainsString( 'was saved, but single sign-on cannot use it', $GLOBALS['__settings_errors'][0]['message'] );

		$GLOBALS['__settings_errors'] = [];
		check_idp_metadata( '<not-metadata/>', false );
		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
	}

	public function test_hook_is_registered_with_the_old_value_argument(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/admin.php' );

		$this->assertStringContainsString( "'pre_update_option_sso_idp_metadata', __NAMESPACE__ . '\\\\check_idp_metadata', 10, 2", $source );
		$this->assertStringContainsString( "'pre_update_site_option_sso_idp_metadata', __NAMESPACE__ . '\\\\check_idp_metadata', 10, 2", $source );
	}
}
