<?php
/**
 * R2 (test plan): assertion-replay window under object-cache eviction.
 *
 * reject_replayed_assertion() records each accepted assertion ID in a site
 * transient until its NotOnOrAfter. On VIP, site transients live in the
 * object cache, so an eviction inside the assertion's (minutes-long) validity
 * window drops the "seen" record and a captured SAMLResponse could be
 * replayed once more. DESIGN.md / SECURITY-REVIEW.md accept this against the
 * short window; this test CHARACTERISES that residual explicitly so the
 * behaviour is documented and any future change (e.g. a persistent store)
 * shows up as a deliberate flip here, not a silent one.
 *
 * The happy path (accepted once, refused after) and empty-ID fail-closed are
 * covered in SecurityTest; this only adds the eviction case.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\is_replayed_assertion;

class ReplayEvictionTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__wp_site_transients'] = [];
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_site_transients'] = [];
	}

	public function test_eviction_inside_the_validity_window_reopens_the_replay_once(): void {
		$id      = '_assertion-' . bin2hex( random_bytes( 6 ) );
		$expires = time() + 300; // a typical few-minute window

		// First use is accepted and recorded.
		$this->assertFalse( is_replayed_assertion( $id, $expires ) );
		// Immediate replay is refused - the record is present.
		$this->assertTrue( is_replayed_assertion( $id, $expires ) );

		// Object-cache eviction inside the window: the record is gone.
		$GLOBALS['__wp_site_transients'] = [];

		// Documented residual: with the record evicted, the same assertion is
		// accepted again. If this ever becomes false (persistent store), that
		// is a security improvement and this assertion should be updated to
		// match, deliberately.
		$this->assertFalse(
			is_replayed_assertion( $id, $expires ),
			'eviction reopens the replay window - the accepted, documented residual (R2)'
		);
	}

	public function test_an_empty_assertion_id_still_fails_closed_regardless_of_cache_state(): void {
		$this->assertTrue( is_replayed_assertion( '', time() + 300 ), 'no ID means fail closed, never a free pass' );
	}
}
