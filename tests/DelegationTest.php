<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Delegation\form_status;
use function WPVIP\SSO\Delegation\wrap_document;

require_once dirname( __DIR__ ) . '/src/delegation.php';

/**
 * Upstream's cross-site forwarding page is a bare form; the buffer callback
 * makes it a document, and leaves everything else alone.
 */
class DelegationTest extends TestCase {

	private const HEAD = "<!DOCTYPE html>\n<html lang=\"en-US\">\n<head><title>Continuing sign-in</title></head>\n<body>\n";

	public function test_the_bare_forwarding_form_is_wrapped_in_a_document(): void {
		$form = '<form action="https://sub.example.com/sso/verify" method="post" id="sso_form"><input type="hidden" name="SAMLResponse" value="x"></form><script src="csr.js"></script>';

		$html = wrap_document( $form, self::HEAD );

		$this->assertStringStartsWith( '<!DOCTYPE html>', $html );
		$this->assertStringContainsString( $form, $html );
		$this->assertStringEndsWith( "</body>\n</html>\n", $html );
	}

	public function test_a_refusal_page_passes_through_untouched(): void {
		// Upstream wp_die()s for a host outside the allowlist; that is
		// already a full document and has no forwarding form.
		$die = '<!DOCTYPE html><html lang="en-US"><head><title>WordPress &rsaquo; Error</title></head><body>evil.example is not a whitelisted cross-network SSO site.</body></html>';

		$this->assertSame( $die, wrap_document( $die, self::HEAD ) );
	}

	public function test_output_without_the_form_passes_through_untouched(): void {
		$this->assertSame( '', wrap_document( '', self::HEAD ) );
		$this->assertSame( 'redirecting', wrap_document( 'redirecting', self::HEAD ) );
	}

	public function test_the_form_gets_a_visible_status_and_a_no_script_continue_button(): void {
		ob_start();
		form_status();
		$html = ob_get_clean();

		$this->assertStringContainsString( '<p>Continuing sign-in', $html );
		$this->assertMatchesRegularExpression( '#<noscript>.*<button type="submit">Continue</button>.*</noscript>#', $html );
	}
}
