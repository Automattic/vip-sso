<?php
/**
 * The one upstream helper the login-link renderer calls.
 *
 * `HumanMade\SimpleSaml\get_redirection_url()` derives the post-login target
 * from the request and site config. The link tests care that whatever it
 * returns is carried into the URL, not how it is derived, so this stands in
 * for it. Lives in its own file because a bracketed namespace cannot be mixed
 * with unbraced code in tests/bootstrap.php.
 *
 * @package WPVIP\SSO\Tests
 */

namespace HumanMade\SimpleSaml;

if ( ! function_exists( __NAMESPACE__ . '\\get_redirection_url' ) ) {
	/**
	 * Post-login redirect target.
	 *
	 * @return string
	 */
	function get_redirection_url() {
		return $GLOBALS['__saml_redirect_url'] ?? 'https://example.com/wp-admin/';
	}
}

if ( ! function_exists( __NAMESPACE__ . '\\get_blog_id' ) ) {
	/**
	 * Blog that owns a URL. Defaults to the current blog (no delegation);
	 * a test sets $GLOBALS['__saml_target_blog'] to make upstream forward.
	 *
	 * @param string $url URL.
	 * @return int
	 */
	function get_blog_id( $url ) {
		return (int) ( $GLOBALS['__saml_target_blog'] ?? get_current_blog_id() );
	}
}
