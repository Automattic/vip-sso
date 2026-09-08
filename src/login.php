<?php
/**
 * The SSO link on wp-login.php.
 *
 * WHY THIS REPLACES UPSTREAM'S. `HumanMade\SimpleSaml\login_form_link()`
 * renders:
 *
 *   <div style="padding:8px; background: #fff; text-align: center;">
 *     <a href="..." id="login-via-sso">SSO Login</a>
 *   </div>
 *
 * Three things are wrong with that on a site that has themed its login page,
 * which is most of them:
 *
 *  1. `background: #fff` is an inline style, so it beats any stylesheet the
 *     site enqueues on `login_enqueue_scripts` without `!important`. On a
 *     dark login screen it renders as a white slab.
 *  2. The link carries no button classes at all, so it inherits none of
 *     core's button styling and none of the site's. It reads as a bare
 *     hyperlink next to a styled submit button.
 *  3. There is no filter over the markup. Upstream exposes
 *     `wpsimplesaml_log_in_link` (show or hide) and
 *     `wpsimplesaml_log_in_text` (the words), and nothing for the wrapper,
 *     so this cannot be corrected by filtering. Replacing the callback is
 *     the only route that does not fork the vendored plugin.
 *
 * WHAT "FOLLOWS THE LOCAL SCHEME" MEANS HERE. This file ships no colour. It
 * emits core's own button classes plus one stable hook class, so the link
 * picks up whatever the site has already decided a button looks like:
 * core's default on a stock install, the theme's on a themed one. The only
 * CSS it does add is layout (full width, spacing) to sit correctly in the
 * login form, which is true regardless of palette.
 *
 * The `id="login-via-sso"` is kept deliberately. It is upstream's published
 * hook, and sites and tests target it; changing it to something tidier would
 * break CSS that already works.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\Login;

/**
 * The class applied to the link, for sites to target.
 *
 * @var string
 */
const BUTTON_CLASS = 'vip-sso-login-button';

/**
 * Swap upstream's login-link renderer for this one.
 *
 * Runs on `plugins_loaded` at 20, after upstream's `bootstrap()` has
 * registered its own callback. Matches how this plugin already displaces
 * upstream's `map_user_roles()`.
 *
 * @return void
 */
function replace_upstream_link(): void {
	remove_action( 'login_message', 'HumanMade\\SimpleSaml\\login_form_link' );
	add_filter( 'login_message', __NAMESPACE__ . '\\render_link' );
	add_action( 'login_enqueue_scripts', __NAMESPACE__ . '\\enqueue_layout_css' );
}

/**
 * Whether the link should render at all.
 *
 * Upstream's own callback consults `wpsimplesaml_log_in_link`, and this
 * plugin already filters that (env kill switch, the hide-login-link setting).
 * Replacing the renderer means re-asking the same question: dropping it would
 * silently re-enable the link on every site that had turned it off, which is
 * a security-posture regression wearing a styling fix's clothes.
 *
 * @return bool
 */
function should_render(): bool {
	/**
	 * Filters whether to show the SSO login link on wp-login.php.
	 *
	 * Upstream's filter, honoured here so the two renderers answer to the
	 * same switch.
	 *
	 * @param bool $show Whether to render the link.
	 */
	return (bool) apply_filters( 'wpsimplesaml_log_in_link', true );
}

/**
 * The SSO endpoint URL for this site, with the post-login redirect attached.
 *
 * Built from `home_url()` so it is correct per site: on a subdirectory
 * multisite that keeps the site's path segment, and the scheme follows
 * whatever the install considers canonical rather than being assumed.
 *
 * @return string
 */
function link_url(): string {
	$redirect = \HumanMade\SimpleSaml\get_redirection_url();

	return add_query_arg(
		'redirect_to',
		rawurlencode( $redirect ),
		home_url( 'sso/login/' )
	);
}

/**
 * Render the link.
 *
 * @param string $message Existing login message from earlier callbacks.
 * @return string The message with the SSO link appended.
 */
function render_link( $message = '' ) {
	if ( ! should_render() ) {
		return $message;
	}

	/**
	 * Filters the SSO login button text.
	 *
	 * Upstream's filter name, kept so existing customisations survive this
	 * renderer swap.
	 *
	 * @param string $text Button label.
	 */
	$text = (string) apply_filters( 'wpsimplesaml_log_in_text', __( 'SSO Login', 'vip-sso' ) );

	/**
	 * Filters the CSS classes on the SSO login link.
	 *
	 * The default is core's own button classes plus one stable hook class.
	 * A site wanting the SSO route to read as the primary action can add
	 * `button-primary` here rather than restyling by ID.
	 *
	 * @param string[] $classes Class names.
	 */
	$classes = (array) apply_filters(
		'vip_sso_login_button_classes',
		array( 'button', 'button-large', BUTTON_CLASS )
	);

	$classes = array_filter( array_map( 'sanitize_html_class', $classes ) );

	$link = sprintf(
		'<p class="vip-sso-login"><a href="%1$s" id="login-via-sso" class="%2$s">%3$s</a></p>',
		esc_url( link_url() ),
		esc_attr( implode( ' ', $classes ) ),
		esc_html( $text )
	);

	// Appended rather than returned alone: `login_message` is a filter with
	// other callers (core's own "check your email" notices, for one), and
	// returning only our markup would swallow theirs.
	return $message . $link;
}

/**
 * Layout-only CSS for the link.
 *
 * Deliberately no colour, background, or border. Those are the site's to
 * decide, and hardcoding them is the bug this file exists to fix. What is
 * here is geometry: match the submit button's width so the two read as one
 * stack, and leave room around it.
 *
 * Registered against a style core always enqueues on wp-login.php, so the
 * rule lands after core's button CSS and can be overridden by anything the
 * theme enqueues afterwards.
 *
 * @return void
 */
function enqueue_layout_css(): void {
	if ( ! should_render() ) {
		return;
	}

	$css = '.vip-sso-login{margin:16px 0 0;}'
		. '.vip-sso-login .' . BUTTON_CLASS . '{display:block;width:100%;text-align:center;}';

	wp_add_inline_style( 'login', $css );
}
