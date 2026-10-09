<?php
/**
 * Upstream's `wpsimplesaml_force` callback, as the unit tests run it.
 *
 * A copy of `HumanMade\SimpleSaml\Admin\filter_forced_sso()` (wp-simple-saml
 * 0.5.5, inc/admin/namespace.php, priority 10): off for a request with the
 * `sso_debug` cookie while the option is on and the cookie is not "force",
 * off for a proxied request, otherwise the saved SSO Status. The proxied
 * flag is $GLOBALS['__a8c_proxied'], the one the is_proxied_request() shim
 * in SupportAccessTest reads; the real constant cannot be defined and then
 * undefined inside one PHP process. Single-site options only.
 *
 * Registering it at 10 with VIP SSO's force_sso() at 20 reproduces the
 * chain a real request runs, so a test can show what the proxy flag or the
 * cookie did to the value force_sso() was handed. A site's own callbacks go
 * in through vip_sso_test_force_chain(); upstream's callback ignores the
 * value it is handed, so a site callback only reaches force_sso() when it
 * runs after upstream's (priority 11 to 19, or 10 registered later). The e2e
 * suite runs the real upstream callback.
 *
 * @package WPVIP\SSO\Tests
 */

if ( ! function_exists( 'vip_sso_test_upstream_force_filter' ) ) {
	/**
	 * Upstream's decision.
	 *
	 * @return bool
	 */
	function vip_sso_test_upstream_force_filter() {
		$options = $GLOBALS['__wp_options'] ?? [];

		if ( ! empty( $options['sso_debug'] ) && isset( $_COOKIE['sso_debug'] ) ) {
			return 'force' !== $_COOKIE['sso_debug'];
		}

		if ( ! empty( $GLOBALS['__a8c_proxied'] ) ) {
			return false;
		}

		return 'force' === ( $options['sso_enabled'] ?? '' );
	}
}

if ( ! function_exists( 'vip_sso_test_force_chain' ) ) {
	/**
	 * Register upstream's callback (10) and VIP SSO's (20) on
	 * `wpsimplesaml_force`, replacing whatever was there.
	 *
	 * @param array<int, callable[]> $site Site callbacks by priority, added
	 *                                     after upstream's within a priority.
	 */
	function vip_sso_test_force_chain( array $site = [] ) {
		$chain = [
			10 => [ 'vip_sso_test_upstream_force_filter' ],
			20 => [ 'WPVIP\\SSO\\Security\\force_sso' ],
		];

		foreach ( $site as $priority => $callbacks ) {
			foreach ( $callbacks as $callback ) {
				$chain[ $priority ][] = $callback;
			}
		}

		$GLOBALS['__wp_filters']['wpsimplesaml_force'] = $chain;
	}
}
