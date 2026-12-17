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
 * The `wp-login.php?action=` value of the chooser page (plan decision D16).
 *
 * @var string
 */
const CHOOSER_ACTION = 'vip-sso-choose';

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

	// The chooser (plan 0.17.0 section 3.4, D16). Both redirects run at 8,
	// ahead of the start gates and the bound and managed starts at 9: they
	// only redirect, write nothing and start nothing, so no start path skips
	// a gate. Several IdPs offered and none named is the only case they act on.
	add_action( 'login_form_' . CHOOSER_ACTION, __NAMESPACE__ . '\\render_chooser' );
	add_action( 'wp_authenticate', __NAMESPACE__ . '\\redirect_forced_login_to_chooser', 8, 2 );
	add_action( 'wpsimplesaml_action_login', __NAMESPACE__ . '\\redirect_login_endpoint_to_chooser', 8 );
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
 * With an IdP key, the start names that IdP (`Idps\QUERY_ARG`); the endpoint
 * validates it before anything is built. Without one, byte for byte as before.
 *
 * Built from `home_url()` so it is correct per site: on a subdirectory
 * multisite that keeps the site's path segment, and the scheme follows
 * whatever the install considers canonical rather than being assumed.
 *
 * @param string $idp An offered IdP key, or '' for no named IdP.
 * @return string
 */
function link_url( string $idp = '' ): string {
	$redirect = \HumanMade\SimpleSaml\get_redirection_url();
	$url      = home_url( 'sso/login/' );

	if ( '' !== $idp ) {
		$url = add_query_arg( \WPVIP\SSO\Idps\QUERY_ARG, rawurlencode( $idp ), $url );
	}

	return add_query_arg( 'redirect_to', rawurlencode( $redirect ), $url );
}

/**
 * The link classes, filtered: core's own button classes plus one stable hook
 * class.
 *
 * @return string Space-separated, each name sanitized.
 */
function button_classes(): string {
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

	return implode( ' ', array_filter( array_map( 'sanitize_html_class', $classes ) ) );
}

/**
 * The IdPs a sign-in may start with on this site, key to label, in registry
 * order. Only the registry's offered list: a key it does not offer never gets
 * a link, so the refusals at the start are not reachable from this page.
 *
 * @return array<string,string> Raw labels (operator text): escape on output.
 */
function offered_idps(): array {
	$all  = \WPVIP\SSO\Idps\all();
	$list = array();

	foreach ( \WPVIP\SSO\Idps\offered() as $key ) {
		if ( isset( $all[ $key ] ) ) {
			$list[ $key ] = (string) $all[ $key ]['label'];
		}
	}

	return $list;
}

/**
 * The accessible name and visible text of one IdP's button.
 *
 * @param string $label The IdP's label (raw).
 * @return string Raw text: escape on output.
 */
function sign_in_text( string $label ): string {
	/* translators: %s: the name of an identity provider, as the site administrator entered it. */
	return sprintf( __( 'Sign in with %s', 'vip-sso' ), $label );
}

/**
 * The chooser page's URL, carrying the post-login redirect.
 *
 * @return string
 */
function chooser_url(): string {
	return add_query_arg(
		'redirect_to',
		rawurlencode( \HumanMade\SimpleSaml\get_redirection_url() ),
		add_query_arg( 'action', CHOOSER_ACTION, wp_login_url() )
	);
}

/**
 * Send a start that named no IdP, with several offered and no
 * `vip_sso_sign_in_idp` rule choosing, to the chooser. A redirect only: the
 * chooser's links are the starts, and each goes through every start gate.
 * Not for a signed-in user (upstream redirects them; `reauth` asks for a new
 * sign-in).
 *
 * @return void
 */
function redirect_to_chooser(): void {
	if ( ( is_user_logged_in() && empty( $_REQUEST['reauth'] ) ) || ! \WPVIP\SSO\Idps\needs_choice() ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- core's own wp-login.php flag, presence check.
		return;
	}

	wp_safe_redirect( chooser_url() );
	exit;
}

/**
 * `wp_authenticate` at 8, ahead of the forced-SSO starts at 9 and upstream's
 * redirect at 10: forced SSO's redirect from wp-login.php goes to the chooser
 * when the site offers several IdPs. Acts only where upstream's redirect
 * would have started a sign-in: forced, upstream's callback still hooked (the
 * kill switch and VIP Support unhook it), and not a credential attempt, which
 * the forced-password refusal handles. One IdP offered: nothing happens here.
 *
 * @param mixed $username Submitted username (wp_signon() passes it).
 * @param mixed $password Submitted password.
 * @return void
 */
function redirect_forced_login_to_chooser( $username = '', $password = '' ): void {
	if ( false === has_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' ) || ! apply_filters( 'wpsimplesaml_force', false ) ) {
		return;
	}

	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- presence check only, as the forced start's own.
	if ( ( is_string( $username ) && '' !== $username ) || ( is_string( $password ) && '' !== $password ) || isset( $_POST['log'] ) || isset( $_POST['pwd'] ) ) {
		return;
	}

	redirect_to_chooser();
}

/**
 * `wpsimplesaml_action_login` at 8, ahead of the bound and managed starts at
 * 9: `/sso/login/` with no IdP named goes to the chooser, on forced and
 * unforced sites alike (a start with no IdP would otherwise have nowhere to go).
 *
 * @return void
 */
function redirect_login_endpoint_to_chooser(): void {
	if ( isset( $_POST['SAMLResponse'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- presence check only; the response handlers own the value.
		return;
	}

	redirect_to_chooser();
}

/**
 * The chooser's body: a heading, one sentence, the offered IdPs as a list of
 * links named "Sign in with <label>". Labels are operator text, escaped.
 *
 * @param array<string,string> $offered Key to raw label, from offered_idps().
 * @return string HTML.
 */
function chooser_markup( array $offered ): string {
	$classes = button_classes();
	$items   = '';

	foreach ( $offered as $key => $label ) {
		$items .= sprintf(
			'<li><a href="%1$s" class="%2$s" data-vip-sso-idp="%3$s">%4$s</a></li>',
			esc_url( link_url( $key ) ),
			esc_attr( $classes ),
			esc_attr( $key ),
			esc_html( sign_in_text( $label ) )
		);
	}

	return sprintf(
		'<div class="vip-sso-chooser"><h2>%1$s</h2><p>%2$s</p><ul>%3$s</ul></div>',
		esc_html__( 'Choose how to sign in', 'vip-sso' ),
		esc_html__( 'Select the account provider you use for this site.', 'vip-sso' ),
		$items
	);
}

/**
 * `login_form_vip-sso-choose`: the chooser page, core's own login screen with
 * a list of the offered IdPs instead of the password form. One `h1` (core's),
 * an `h2`, a list of links named "Sign in with <label>". Fewer than two IdPs
 * offered, or a signed-in user, go back to the ordinary login URL, where the
 * existing flow decides.
 *
 * @return void
 */
function render_chooser(): void {
	$offered = offered_idps();

	if ( count( $offered ) < 2 || ( is_user_logged_in() && empty( $_REQUEST['reauth'] ) ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- core's own wp-login.php flag, presence check.
		wp_safe_redirect( wp_login_url( \HumanMade\SimpleSaml\get_redirection_url() ) );
		exit;
	}

	nocache_headers();
	// The chooser is the page of links; the form's own buttons would repeat them.
	remove_filter( 'login_message', __NAMESPACE__ . '\\render_link' );
	add_action( 'login_enqueue_scripts', __NAMESPACE__ . '\\enqueue_chooser_css' );
	login_header( __( 'Sign in', 'vip-sso' ) );

	echo chooser_markup( $offered ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built from esc_url(), esc_attr() and esc_html() only.

	login_footer();
	exit;
}

/**
 * Layout-only CSS for the chooser list; no colors, as for the link.
 *
 * @return void
 */
function enqueue_chooser_css(): void {
	wp_add_inline_style( 'login', '.vip-sso-chooser ul{list-style:none;margin:16px 0 0;padding:0;}.vip-sso-chooser li{margin:0 0 12px;}.vip-sso-chooser .' . BUTTON_CLASS . '{display:block;width:100%;box-sizing:border-box;text-align:center;white-space:normal;height:auto;}' );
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

	$classes = button_classes();
	$offered = offered_idps();

	if ( count( $offered ) > 1 ) {
		$items = '';

		foreach ( $offered as $key => $label ) {
			$items .= sprintf(
				'<p><a href="%1$s" id="login-via-sso-%2$s" class="%3$s" data-vip-sso-idp="%2$s">%4$s</a></p>',
				esc_url( link_url( $key ) ),
				esc_attr( $key ),
				esc_attr( $classes ),
				esc_html( sign_in_text( $label ) )
			);
		}

		return $message . '<div class="vip-sso-login vip-sso-login-list">' . $items . '</div>';
	}

	$link = sprintf(
		'<p class="vip-sso-login"><a href="%1$s" id="login-via-sso" class="%2$s">%3$s</a></p>',
		esc_url( link_url() ),
		esc_attr( $classes ),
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
		. '.vip-sso-login .' . BUTTON_CLASS . '{display:block;width:100%;text-align:center;}'
		. '.vip-sso-login-list p{margin:0 0 12px;}';

	wp_add_inline_style( 'login', $css );
}
