<?php
/**
 * PA-vip-sso-002 AC7: the admin and user docs match the new default.
 *
 * Text checks only, kept loose on wording: they pin the facts the ticket
 * requires each page to state, not the prose. Written by PresAux QA from the
 * ticket's Acceptance Criteria.
 */

use PHPUnit\Framework\TestCase;

class PA002DocsContractTest extends TestCase {

	private static function doc( string $path ): string {
		$file = dirname( __DIR__, 2 ) . '/' . $path;
		self::assertFileExists( $file );
		return (string) file_get_contents( $file );
	}

	/** The Markdown table row whose first cell names the setting. */
	private static function row( string $markdown, string $setting ): string {
		foreach ( explode( "\n", $markdown ) as $line ) {
			if ( preg_match( '/^\|\s*`' . preg_quote( $setting, '/' ) . '`\s*\|/', $line ) ) {
				return $line;
			}
		}
		self::fail( "no table row for $setting" );
	}

	public function test_ac7_configuration_reference_no_longer_ties_signature_settings_to_the_sp_keypair(): void {
		$doc = self::doc( 'docs/guides/configuration-reference.md' );

		foreach ( [ 'VIP_SAML_WANT_ASSERTIONS_SIGNED', 'VIP_SAML_WANT_MESSAGES_SIGNED' ] as $setting ) {
			$row = self::row( $doc, $setting );
			$this->assertDoesNotMatchRegularExpression( '/applies only with an SP certificate/i', $row, "$setting row" );
		}
		$this->assertMatchesRegularExpression( '/\|\s*`covering`\s*\|/', self::row( $doc, 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ), 'default covering (PA-vip-sso-177)' );
		$this->assertMatchesRegularExpression( '/\|\s*`false`\s*\|/', self::row( $doc, 'VIP_SAML_WANT_MESSAGES_SIGNED' ), 'default stays false' );
	}

	public function test_ac7_certificates_guide_says_the_default_does_not_depend_on_an_sp_keypair(): void {
		$doc = self::doc( 'docs/guides/certificates.md' );

		$this->assertStringContainsString( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', $doc );
		$this->assertMatchesRegularExpression( '/WANT_ASSERTIONS_SIGNED[\s\S]{0,2000}(without|with or without|regardless of|does not (need|require|depend on))[^.]{0,120}(SP )?(certificate|keypair|key pair|key)/i', $doc, 'states the requirement holds without an SP keypair' );
	}

	public function test_ac7_troubleshooting_has_a_row_for_the_unsigned_assertion_error(): void {
		$doc = self::doc( 'docs/guides/troubleshoot-sign-in.md' );

		$this->assertStringContainsString( 'The Assertion of the Response is not signed and the SP requires it', $doc );
		$this->assertMatchesRegularExpression( '/identity provider|IdP/i', $doc, 'names who fixes it' );
	}

	public function test_ac7_changelog_unreleased_has_the_upgrade_note_with_the_override(): void {
		$changelog = self::doc( 'CHANGELOG.md' );

		// The 0.5.0 section, the release this change shipped in. Pinned by version,
		// not position, so a later release heading above it does not break this test.
		preg_match( '/^## 0\.5\.0 .*?(?=^## |\z)/ms', $changelog, $m );
		$unreleased = $m[0] ?? '';

		$this->assertStringContainsString( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', $unreleased, 'the one-line override is named' );
		$this->assertMatchesRegularExpression( '/WANT_ASSERTIONS_SIGNED[^\n]{0,80}false/i', $unreleased, 'shows the override value' );
		$this->assertMatchesRegularExpression( '/(without|no) (an )?SP (certificate|keypair|key)/i', $unreleased, 'says who is affected' );
	}

	public function test_style_no_em_dashes_in_the_touched_docs(): void {
		foreach ( [ 'docs/guides/configuration-reference.md', 'docs/guides/certificates.md', 'docs/guides/troubleshoot-sign-in.md' ] as $path ) {
			$this->assertStringNotContainsString( "\u{2014}", self::doc( $path ), "$path contains an em dash" );
		}
	}
}
