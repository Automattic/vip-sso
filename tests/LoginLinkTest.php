<?php
/**
 * The wp-login.php SSO link.
 *
 * The bug these guard against is not a crash. Upstream's renderer emits a
 * hardcoded `background: #fff` inline style and a bare `<a>` with no button
 * classes, which works perfectly on a stock login screen and renders as a
 * white slab with an unstyled link on any site that has themed one. Nothing
 * errors, so only an assertion about the markup catches a regression back to
 * it.
 *
 * The second thing worth guarding is that replacing upstream's callback did
 * not quietly drop upstream's show/hide switch. That would be a
 * security-posture regression wearing a styling fix's clothes: every site
 * that had turned the link off would get it back.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Login\enqueue_layout_css;
use function WPVIP\SSO\Login\link_url;
use function WPVIP\SSO\Login\render_link;
use function WPVIP\SSO\Login\replace_upstream_link;
use function WPVIP\SSO\Login\should_render;

class LoginLinkTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_removed_actions'] = [];
		$GLOBALS['__wp_inline_styles']   = [];
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_removed_actions'] = [];
		$GLOBALS['__wp_inline_styles']   = [];
	}

	// ---- The styling contract ---------------------------------------------

	/**
	 * No colour of our own reaches the page.
	 *
	 * This is the whole reported defect: a white background baked into the
	 * markup, which beats any stylesheet the site enqueues because it is
	 * inline. The link must carry no style attribute at all.
	 */
	public function test_markup_carries_no_inline_styling() {
		$html = render_link( '' );

		$this->assertStringNotContainsString( 'style=', $html, 'Inline styles override the site stylesheet and are the bug.' );
		$this->assertStringNotContainsString( '#fff', $html );
		$this->assertStringNotContainsString( 'background', $html );
	}

	/**
	 * The link uses core's own button classes, so it inherits whatever the
	 * site has decided a button looks like.
	 */
	public function test_link_uses_core_button_classes() {
		$html = render_link( '' );

		$this->assertStringContainsString( 'class="button button-large vip-sso-login-button"', $html );
	}

	/**
	 * Upstream's element id survives. Sites and upstream's own e2e target
	 * `#login-via-sso`; renaming it to something tidier would break CSS that
	 * already works.
	 */
	public function test_upstream_element_id_is_preserved() {
		$this->assertStringContainsString( 'id="login-via-sso"', render_link( '' ) );
	}

	/**
	 * A site can promote the link to the primary action through a filter
	 * rather than having to fight specificity in CSS.
	 */
	public function test_classes_are_filterable() {
		add_filter(
			'vip_sso_login_button_classes',
			static function () {
				return [ 'button', 'button-primary', 'button-hero' ];
			}
		);

		$this->assertStringContainsString( 'class="button button-primary button-hero"', render_link( '' ) );
	}

	/**
	 * Class names from a filter cannot break out of the attribute.
	 *
	 * The property under test is attribute integrity, not the absence of a
	 * particular word: `sanitize_html_class` strips the quote and the space,
	 * so "evil\" onmouseover=\"alert(1)" survives as the harmless class name
	 * "evilonmouseoveralert1". Asserting the word is gone would fail on
	 * correct output, which is what the first version of this test did.
	 */
	public function test_filtered_classes_cannot_escape_the_attribute() {
		add_filter(
			'vip_sso_login_button_classes',
			static function () {
				return [ 'button', 'evil" onmouseover="alert(1)' ];
			}
		);

		$html = render_link( '' );

		// Scoped to the anchor: the wrapper <p> carries a class of its own,
		// so counting attributes across the whole string measures the wrong
		// thing.
		preg_match( '/<a\b[^>]*>/', $html, $anchor );
		$this->assertNotEmpty( $anchor, 'The anchor should still parse.' );

		preg_match( '/class="([^"]*)"/', $anchor[0], $matches );
		$this->assertNotEmpty( $matches, 'The class attribute should still parse.' );

		$this->assertMatchesRegularExpression(
			'/^[A-Za-z0-9 _-]+$/',
			$matches[1],
			'Only class-safe characters may reach the attribute.'
		);
		// One class attribute on the anchor, and no event handler smuggled
		// in beside it.
		$this->assertSame( 1, substr_count( $anchor[0], 'class="' ) );
		$this->assertStringNotContainsString( 'onmouseover=', $anchor[0] );
	}

	/**
	 * The injected CSS is geometry only. The moment a colour appears here,
	 * the plugin is deciding what the site's login screen looks like again.
	 */
	public function test_injected_css_sets_no_colour() {
		enqueue_layout_css();

		$css = implode( '', $GLOBALS['__wp_inline_styles']['login'] ?? [] );

		$this->assertNotSame( '', $css, 'Layout CSS should be registered.' );

		foreach ( [ 'color', 'background', '#', 'rgb', 'border' ] as $forbidden ) {
			$this->assertStringNotContainsString(
				$forbidden,
				$css,
				sprintf( 'Layout CSS must not set "%s"; palette belongs to the site.', $forbidden )
			);
		}
	}

	// ---- The show/hide switch ---------------------------------------------

	/**
	 * Upstream's switch is still honoured. Dropping it while swapping the
	 * renderer would turn the link back on for every site that hid it.
	 */
	public function test_upstream_hide_filter_is_honoured() {
		add_filter( 'wpsimplesaml_log_in_link', '__return_false' );

		$this->assertFalse( should_render() );
		$this->assertSame( 'existing message', render_link( 'existing message' ) );
	}

	/**
	 * And no CSS is injected for a link that is not rendering.
	 */
	public function test_no_css_when_the_link_is_hidden() {
		add_filter( 'wpsimplesaml_log_in_link', '__return_false' );

		enqueue_layout_css();

		$this->assertSame( [], $GLOBALS['__wp_inline_styles'] );
	}

	// ---- Not swallowing other messages ------------------------------------

	/**
	 * `login_message` is a filter with other callers, so the link is appended
	 * to whatever came before rather than replacing it.
	 *
	 * Upstream got this wrong in a way that is easy to miss: its callback
	 * echoes the link and returns nothing, and core does
	 * `echo apply_filters( 'login_message', $message )`, so the real message
	 * is discarded. Anything a previous callback added disappeared.
	 */
	public function test_existing_login_message_survives() {
		$html = render_link( '<p class="message">Check your email.</p>' );

		$this->assertStringContainsString( 'Check your email.', $html );
		$this->assertStringContainsString( 'login-via-sso', $html );
		$this->assertStringStartsWith( '<p class="message">', $html, 'Ours is appended, not prepended over theirs.' );
	}

	// ---- The URL ----------------------------------------------------------

	/**
	 * The URL is built from home_url(), so it carries the site's own scheme
	 * and path rather than an assumed one. On a subdirectory multisite that
	 * path segment is the difference between a working link and a 404.
	 */
	public function test_url_is_built_from_home_url() {
		$url = link_url();

		$this->assertStringStartsWith( 'https://example.com/sso/login/', $url );
		$this->assertStringContainsString( 'redirect_to=', $url );
	}

	// ---- The swap itself --------------------------------------------------

	/**
	 * Upstream's callback is removed, not merely shadowed. Leaving it
	 * registered would render both links.
	 */
	public function test_upstream_callback_is_removed() {
		replace_upstream_link();

		$removed = array_map(
			static function ( $entry ) {
				return $entry[0] . '|' . $entry[1];
			},
			$GLOBALS['__wp_removed_actions']
		);

		$this->assertContains( 'login_message|HumanMade\\SimpleSaml\\login_form_link', $removed );
	}

	/**
	 * And ours is registered in its place.
	 */
	public function test_our_callback_is_registered() {
		replace_upstream_link();

		$callbacks = $GLOBALS['__wp_filters']['login_message'][10] ?? [];

		$this->assertContains( 'WPVIP\\SSO\\Login\\render_link', $callbacks );
	}
}
