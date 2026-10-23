<?php

use PHPUnit\Framework\TestCase;

/**
 * PA-vip-sso-099 (E3 to E7): the guides say what the code does for the
 * encryption and signing settings. Phrase checks, so a reworded guide that
 * drops a rule fails here.
 */
class EncryptionSigningDocsTest extends TestCase {

	private static function guide( string $name ): string {
		return (string) file_get_contents( dirname( __DIR__ ) . '/docs/guides/' . $name );
	}

	/** E4: GCM wins over the escape hatch. */
	public function test_e4_gcm_wins_over_the_escape_hatch_is_documented(): void {
		foreach ( [ 'certificates.md', 'configuration-reference.md' ] as $guide ) {
			$text = self::guide( $guide );

			$this->assertStringContainsString( '`VIP_SAML_REQUIRE_AES_GCM`', $text, $guide );
			$this->assertMatchesRegularExpression( '/wins over (the escape hatch|`VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`)/i', $text, $guide );
		}
	}

	/** E5: with assertion signing off, an unsigned CBC response is still refused, uniformly. */
	public function test_e5_unsigned_cbc_response_is_still_refused_is_documented(): void {
		$certificates = self::guide( 'certificates.md' );
		$reference    = self::guide( 'configuration-reference.md' );

		$this->assertStringContainsString( 'nothing in it is signed', $certificates );
		$this->assertStringContainsString( 'status 400', $certificates );
		$this->assertStringContainsString( 'because nothing in it is signed, with the same uniform 400', $reference );
	}

	/** E6: the Dashboard variable lowers the protection without a deploy. */
	public function test_e6_dashboard_access_risk_is_documented(): void {
		foreach ( [ 'certificates.md', 'configuration-reference.md' ] as $guide ) {
			$text = self::guide( $guide );

			$this->assertStringContainsString( 'WPVIP_SSO_ALLOW_UNAUTHENTICATED_CBC', $text, $guide );
			$this->assertStringContainsString( 'without a deploy', $text, $guide );
			$this->assertMatchesRegularExpression( '/VIP Dashboard/', $text, $guide );
		}

		$this->assertStringContainsString( 'lower this protection', self::guide( 'configuration-reference.md' ) );
		$this->assertStringContainsString( 'Treat that access accordingly', self::guide( 'certificates.md' ) );
	}

	/** E7: a forwarded sign-in is never decrypted on the forwarding site. */
	public function test_e7_forwarding_never_decrypts_is_documented(): void {
		$this->assertStringContainsString( 'never decrypted on the site that forwards it', self::guide( 'certificates.md' ) );
	}

	/** E3: the one-way rule, in the configuration reference and the hooks guide. */
	public function test_e3_one_way_rule_is_documented_where_the_filters_are(): void {
		$reference = self::guide( 'configuration-reference.md' );
		$hooks     = self::guide( 'hooks.md' );

		foreach ( [ $reference, $hooks ] as $text ) {
			$this->assertStringContainsString( 'wantAssertionsEncrypted', $text );
			$this->assertStringContainsString( 'wantMessagesSigned', $text );
			$this->assertStringContainsString( 'config_value_refused', $text );
		}

		$this->assertStringContainsString( 'wpsimplesaml_config', $reference );
		$this->assertStringContainsString( 'vip_simple_saml_settings', $reference );
		$this->assertStringContainsString( '`security.wantAssertionsSigned` is different', $reference, 'wantAssertionsSigned is not one-way for code' );
		$this->assertStringContainsString( '`layer`', self::guide( 'audit-log.md' ) );
	}
}
