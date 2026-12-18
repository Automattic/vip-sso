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

	// The chooser (plan 0.17.0 section 3.4, D16). Starts that name no IdP are
	// refused by src/sign-in-binding.php at template_redirect 8 and
	// wp_authenticate 2, before anything of ours at a later priority could run;
	// just before refusing, that gate fires `vip_sso_idp_choice_needed`, and the
	// chooser takes the request there. The redirect starts nothing and writes
	// nothing, and a request this does not end is refused as before.
	add_action( 'login_form_' . CHOOSER_ACTION, __NAMESPACE__ . '\\render_chooser' );
	add_action( 'vip_sso_idp_choice_needed', __NAMESPACE__ . '\\redirect_to_chooser' );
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
 * @param string $redirect Where the user lands after sign-in ('' reads the request's).
 * @return string
 */
function chooser_url( string $redirect = '' ): string {
	return add_query_arg(
		'redirect_to',
		rawurlencode( '' === $redirect ? \HumanMade\SimpleSaml\get_redirection_url() : $redirect ),
		add_query_arg( 'action', CHOOSER_ACTION, wp_login_url() )
	);
}

/**
 * `vip_sso_idp_choice_needed`: a start named no IdP, several are offered and
 * no `vip_sso_sign_in_idp` rule chose. Send it to the chooser and end the
 * request. Returns, so the gate refuses as it would have, for a credential
 * attempt, a signed-in user (unless `reauth` asks for a new sign-in), a posted
 * response, the kill switch, and any request that is not the chooser's case.
 *
 * @param string $redirect Where the user lands after sign-in.
 * @return void
 */
function redirect_to_chooser( $redirect = '' ): void {
	// phpcs:disable WordPress.Security.NonceVerification -- presence checks only; core's own wp-login.php fields and flag.
	if (
		\WPVIP\SSO\kill_switch_on()
		|| isset( $_POST['SAMLResponse'] ) || isset( $_POST['log'] ) || isset( $_POST['pwd'] )
		|| ( is_user_logged_in() && empty( $_REQUEST['reauth'] ) )
		|| ! \WPVIP\SSO\Idps\needs_choice()
	) {
		return;
	}
	// phpcs:enable WordPress.Security.NonceVerification

	wp_safe_redirect( chooser_url( is_string( $redirect ) ? $redirect : '' ) );
	exit;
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
 * Whether the chooser page sends the request back to the ordinary login URL
 * instead of rendering: fewer than 2 IdPs offered, a signed-in user (unless
 * core's `reauth` flag asks for a new sign-in), or a hidden login link. A
 * hidden link means no chooser either, the same switch the form answers to,
 * except on a site that forces SSO: there the hidden link is about the
 * password form's button, and wp-login.php sends every start to the chooser,
 * so sending it back would loop (red team 0.18.0 PR-02).
 *
 * @param array<string,string> $offered Key to raw label, from offered_idps().
 * @return bool
 */
function chooser_bounces( array $offered ): bool {
	$hidden = ! should_render() && ! apply_filters( 'wpsimplesaml_force', false );

	return $hidden || count( $offered ) < 2 || ( is_user_logged_in() && empty( $_REQUEST['reauth'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- core's own wp-login.php flag, presence check.
}

/**
 * `login_form_vip-sso-choose`: the chooser page, core's own login screen with
 * a list of the offered IdPs instead of the password form. One `h1` (core's),
 * an `h2`, a list of links named "Sign in with <label>". Fewer than two IdPs
 * offered, a signed-in user, or a hidden login link (`wpsimplesaml_log_in_link`,
 * except on a site that forces SSO, where wp-login.php sends every start here)
 * go back to the ordinary login URL, where the existing flow decides. The kill
 * switch ends the request with the plugin's usual 503.
 *
 * @return void
 */
function render_chooser(): void {
	// The kill switch is absolute: the usual 503 and one audit line, before anything else.
	if ( \WPVIP\SSO\kill_switch_on() ) {
		\WPVIP\SSO\Security\refuse_sso_while_killed( 'choose' );
		return;
	}

	$offered = offered_idps();

	if ( chooser_bounces( $offered ) ) {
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
