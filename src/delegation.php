<?php
/**
 * The cross-site delegation page, made a proper document.
 *
 * On a multisite network the main site is the only SP, so a sign-in started
 * on another site is verified at the main site's ACS and then forwarded to
 * that site. Upstream (`HumanMade\SimpleSaml\cross_site_sso_redirect()`)
 * does the forwarding by printing a bare auto-submitting form and exiting:
 *
 *   <form action="..." method="post" id="sso_form"> hidden inputs </form>
 *   <script src=".../csr.js"></script>
 *
 * No doctype, no <html lang>, no <title> (WCAG 2.4.2, 3.1.1), no visible
 * text, and with JavaScript off a blank page with no way forward. Upstream
 * has no filter over that markup, and vendored code is never edited, so:
 *
 *  - the one hook it does offer inside the form,
 *    `wpsimplesaml_cross_sso_form_inputs`, adds a visible status line and a
 *    Continue button for when the script does not run;
 *  - an output buffer started just before upstream's handler, and only when
 *    upstream is about to forward (the same test it applies), wraps what it
 *    prints in a document with a language, a charset and a title.
 *
 * The buffer only rewraps output that contains upstream's form and is not
 * already a document: if upstream refuses the target host, its wp_die()
 * page passes through untouched.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\Delegation;

/**
 * Hook the delegation page. Called from the plugin bootstrap.
 */
function bootstrap() {
	// Upstream forwards from its handler at the default priority 10.
	add_action( 'wpsimplesaml_action_verify', __NAMESPACE__ . '\\start_document', 9 );
	add_action( 'wpsimplesaml_action_login', __NAMESPACE__ . '\\start_document', 9 );
	add_action( 'wpsimplesaml_cross_sso_form_inputs', __NAMESPACE__ . '\\form_status' );
}

/**
 * Whether upstream's cross_site_sso() is about to forward this request.
 * Mirrors its test exactly, through its own helpers.
 *
 * @return bool
 */
function is_forwarding() {
	if ( ! isset( $_POST['SAMLResponse'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification -- IdP POST, verified by upstream.
		return false;
	}

	if ( ! function_exists( 'HumanMade\\SimpleSaml\\get_redirection_url' ) || ! function_exists( 'HumanMade\\SimpleSaml\\get_blog_id' ) ) {
		return false;
	}

	return get_current_blog_id() !== \HumanMade\SimpleSaml\get_blog_id( \HumanMade\SimpleSaml\get_redirection_url() );
}

/**
 * Start buffering upstream's forwarding page.
 *
 * @action wpsimplesaml_action_verify, 9
 * @action wpsimplesaml_action_login, 9
 */
function start_document() {
	if ( ! is_forwarding() ) {
		return;
	}

	// Built now, not in the buffer callback, which runs during exit.
	$head = document_head();

	ob_start(
		function ( $html ) use ( $head ) {
			return wrap_document( (string) $html, $head );
		}
	);
}

/**
 * The document start: doctype, <html> with the site language, and a head
 * with charset, viewport and title.
 *
 * @return string
 */
function document_head() {
	return sprintf(
		"<!DOCTYPE html>\n<html %s>\n<head>\n<meta charset=\"%s\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>%s</title>\n</head>\n<body>\n",
		get_language_attributes(),
		esc_attr( get_bloginfo( 'charset' ) ),
		esc_html__( 'Continuing sign-in', 'vip-sso' )
	);
}

/**
 * Wrap upstream's bare forwarding form in a document.
 *
 * @param string $html Buffered output.
 * @param string $head document_head() output.
 * @return string
 */
function wrap_document( $html, $head ) {
	if ( false === strpos( $html, 'id="sso_form"' ) || false !== stripos( $html, '<html' ) ) {
		return $html;
	}

	return $head . $html . "\n</body>\n</html>\n";
}

/**
 * A visible status line inside upstream's form, and a submit button for
 * when its auto-submit script does not run.
 *
 * @action wpsimplesaml_cross_sso_form_inputs
 */
function form_status() {
	printf(
		'<p>%s</p><noscript><p><button type="submit">%s</button></p></noscript>',
		esc_html__( 'Continuing sign-in to the site you started from.', 'vip-sso' ),
		esc_html__( 'Continue', 'vip-sso' )
	);
}
