<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\idp_metadata_problem;
use function WPVIP\SSO\Admin\render_idp_metadata_field;
use function WPVIP\SSO\SettingsFields\config_validate_block;

if ( ! function_exists( 'esc_url_raw' ) ) {
	function esc_url_raw( $url ) {
		return (string) $url;
	}
}

require_once dirname( __DIR__ ) . '/src/admin.php';
require_once dirname( __DIR__ ) . '/src/settings-fields.php';

/**
 * PA-vip-sso-194: pasted IdP metadata that cannot be used is explained on
 * the settings screen, by class, without echoing the paste.
 */
class IdpMetadataReasonTest extends TestCase {

	private const SECRET_CERT = 'MIIBsecretcertbody0123456789';

	private function metadata( array $drop = [] ): string {
		$parts = [
			'head' => '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">',
			'cert' => '<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>' . self::SECRET_CERT . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>',
			'sso'  => '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>',
			'tail' => '</md:IDPSSODescriptor></md:EntityDescriptor>',
		];

		return implode( '', array_diff_key( $parts, array_flip( $drop ) ) );
	}

	/** What a browser's XML viewer hands over: the declarations are gone. */
	private function stripped(): string {
		return str_replace( [ ' xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"', ' xmlns:ds="http://www.w3.org/2000/09/xmldsig#"' ], '', $this->metadata() );
	}

	private function status( string $problem, $config = [], bool $instance = false ): string {
		ob_start();
		config_validate_block( '', true, $config, $instance, null, $problem );

		return (string) ob_get_clean();
	}

	public function test_valid_metadata_has_no_problem(): void {
		$this->assertSame( '', idp_metadata_problem( $this->metadata() ) );
	}

	public function test_stripped_namespaces_are_named_with_the_fix(): void {
		$problem = idp_metadata_problem( $this->stripped() );

		$this->assertStringContainsString( 'missing its namespace declarations (xmlns:md, xmlns:ds)', $problem );
		$this->assertStringContainsString( 'Paste the raw metadata file, not the browser\'s rendered view.', $problem );
	}

	public function test_only_the_missing_declaration_is_named(): void {
		$problem = idp_metadata_problem( str_replace( ' xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"', '', $this->metadata() ) );

		$this->assertStringContainsString( '(xmlns:md)', $problem );
		$this->assertStringNotContainsString( 'xmlns:ds', $problem );
	}

	public function test_xml_error_is_named(): void {
		$this->assertStringContainsString( 'not well-formed', idp_metadata_problem( '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x">' ) );
		$this->assertStringContainsString( 'not well-formed', idp_metadata_problem( 'garbage' ) );
	}

	public function test_no_entity_descriptor_is_named(): void {
		$this->assertStringContainsString( 'no EntityDescriptor', idp_metadata_problem( '<not-metadata/>' ) );
	}

	public function test_no_idp_descriptor_is_named(): void {
		$sp = '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com/"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>';

		$this->assertStringContainsString( 'no IDPSSODescriptor', idp_metadata_problem( $sp ) );
	}

	public function test_no_sign_in_url_is_named(): void {
		$this->assertStringContainsString( 'no SingleSignOnService', idp_metadata_problem( $this->metadata( [ 'sso' ] ) ) );
	}

	public function test_no_signing_certificate_is_named(): void {
		$this->assertStringContainsString( 'no signing certificate', idp_metadata_problem( $this->metadata( [ 'cert' ] ) ) );

		$encryption_only = str_replace( 'use="signing"', 'use="encryption"', $this->metadata() );
		$this->assertStringContainsString( 'no signing certificate', idp_metadata_problem( $encryption_only ) );
	}

	public function test_no_reason_repeats_the_paste_or_a_certificate(): void {
		$pastes = [ $this->stripped(), $this->metadata( [ 'sso' ] ), $this->metadata( [ 'cert' ] ), '<not-metadata/>', '<md:x entityID="LEAK-ME"' ];

		foreach ( $pastes as $paste ) {
			$problem = idp_metadata_problem( $paste );

			$this->assertNotSame( '', $problem );
			$this->assertStringNotContainsString( self::SECRET_CERT, $problem );
			$this->assertStringNotContainsString( 'LEAK-ME', $problem );
			$this->assertStringNotContainsString( 'idp.example.com', $problem );
		}
	}

	public function test_status_block_shows_the_reason_instead_of_no(): void {
		$html = $this->status( idp_metadata_problem( $this->stripped() ) );

		$this->assertStringContainsString( '<br/><strong>Valid config</strong>: No', $html );
		$this->assertStringNotContainsString( '<strong>Errors</strong>: No', $html );
		$this->assertStringContainsString( '<strong>Errors</strong>: The XML is missing its namespace declarations (xmlns:md, xmlns:ds). Paste', $html );
		$this->assertStringContainsString( 'browser&#039;s rendered view', $html, 'the reason is escaped' );
	}

	public function test_errors_never_says_no_while_valid_config_says_no(): void {
		foreach ( [ '', 'It has no signing certificate.' ] as $problem ) {
			$html = $this->status( $problem );

			$this->assertStringContainsString( '<strong>Valid config</strong>: No', $html );
			$this->assertStringNotContainsString( '<strong>Errors</strong>: No', $html );
		}
	}

	public function test_a_reason_with_markup_prints_escaped(): void {
		$html = $this->status( '<script>alert(1)</script>' );

		$this->assertStringNotContainsString( '<script>', $html );
		$this->assertStringContainsString( '&lt;script&gt;', $html );
	}

	public function test_valid_config_output_is_unchanged(): void {
		$html = $this->status( '', [ 'sp' => [] ], true );

		$this->assertStringContainsString( '<br/><strong>Valid config</strong>: Yes', $html );
		$this->assertStringContainsString( '<br/><strong>Errors</strong>: No', $html );
	}

	public function test_help_text_under_the_metadata_box_says_to_paste_the_raw_xml_file(): void {
		ob_start();
		render_idp_metadata_field(
			static function () {
				echo '<textarea></textarea>';
			},
			[]
		);
		$html = (string) ob_get_clean();

		$this->assertStringContainsString( '<textarea></textarea>', $html );
		$this->assertStringContainsString( 'Paste the raw XML file', $html );
	}
}
