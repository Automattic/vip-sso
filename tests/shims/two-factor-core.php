<?php
/**
 * Test stand-ins for the Two Factor plugin and the wp-login.php and core
 * session functions src/two-factor.php calls. Test-only, never shipped.
 *
 * Two_Factor_Core has the public signatures src/two-factor.php relies on
 * (REQUIRED_API_METHODS), pinned against the real file by the e2e contract
 * spec. State lives in $GLOBALS['__two_factor']:
 *
 * - `providers`: user ID => list of provider keys the user has available.
 *   Real Two Factor 0.14.2 reads this from the `_two_factor_enabled_providers`
 *   meta, and every enable, disable and reset ends in one update_user_meta():
 *   the `update_user_metadata` filter fires before the write, so a test sets
 *   this list AFTER its update_user_meta() call, never before (R4-01);
 * - `codes`: provider key => the code that passes;
 * - `rate_limited`: user IDs is_user_rate_limited() is true for and process_provider() answers "too fast" for;
 *   `delay`: what get_user_time_delay() answers (default 30);
 * - `processed`: every process_provider() call, as array( key, user ID, is_post ).
 *
 * wp_set_auth_cookie() follows core's order (session created, `set_auth_cookie`
 * and `set_logged_in_cookie` actions, then `send_auth_cookies`, then the
 * cookies), so a test drives the real hooks the plugin registers.
 */

if ( ! class_exists( 'VipSsoTwoFactorShimProvider' ) ) {
	class VipSsoTwoFactorShimProvider {
		private $key;

		public function __construct( $key ) {
			$this->key = $key;
		}

		public function get_key() {
			return $this->key;
		}

		public function authentication_page( $user ) {
			echo '<p class="two-factor-prompt"><label for="authcode">Authentication code</label>'
				. '<input type="text" name="authcode" id="authcode" autocomplete="one-time-code" /></p>';
		}

		public function get_alternative_provider_label() {
			return 'Use ' . $this->key;
		}
	}
}

// A test that needs Two Factor absent or short of a method sets
// $GLOBALS['__two_factor_no_class'] (and may define its own Two_Factor_Core) first.
if ( empty( $GLOBALS['__two_factor_no_class'] ) && ! class_exists( 'Two_Factor_Core' ) ) {
	class Two_Factor_Core {
		public const USER_RATE_LIMIT_KEY            = '_two_factor_last_login_failure';
		public const USER_FAILED_LOGIN_ATTEMPTS_KEY = '_two_factor_failed_login_attempts';

		/** Two Factor's provider list (Two_Factor_Core::get_providers()): provider key => provider; a test sets `all_providers` (keys). */
		public static function get_providers() {
			$out = [];

			foreach ( $GLOBALS['__two_factor']['all_providers'] ?? [] as $key ) {
				$out[ $key ] = new VipSsoTwoFactorShimProvider( $key );
			}

			return $out;
		}

		public static function get_available_providers_for_user( $user = null ) {
			$id   = is_object( $user ) ? $user->ID : (int) $user;
			$keys = $GLOBALS['__two_factor']['providers'][ $id ] ?? [];
			$out  = [];

			foreach ( $keys as $key ) {
				$out[ $key ] = new VipSsoTwoFactorShimProvider( $key );
			}

			return $out;
		}

		public static function get_provider_for_user( $user = null, $preferred = null ) {
			$available = self::get_available_providers_for_user( $user );

			if ( is_string( $preferred ) && isset( $available[ $preferred ] ) ) {
				return $available[ $preferred ];
			}

			return $available ? reset( $available ) : null;
		}

		public static function maybe_show_last_login_failure_notice( $user ) {
			if ( (int) get_user_meta( $user->ID, self::USER_RATE_LIMIT_KEY, true ) ) {
				echo '<div id="login_notice" class="message">WARNING: failed sign-ins</div>';
			}
		}

		/** Only the users a test lists in `rate_limited`; the real one also counts time since the last failure. */
		public static function is_user_rate_limited( $user ) {
			return in_array( $user->ID, $GLOBALS['__two_factor']['rate_limited'] ?? [], true );
		}

		/** Seconds of the backoff: `delay` (default 30; a float is allowed). */
		public static function get_user_time_delay( $user ) {
			return $GLOBALS['__two_factor']['delay'] ?? 30;
		}

		public static function process_provider( $provider, $user, $is_post_request ) {
			$GLOBALS['__two_factor']['processed'][] = [ $provider->get_key(), $user->ID, $is_post_request ];

			if ( ! $is_post_request ) {
				return false;
			}

			if ( in_array( $user->ID, $GLOBALS['__two_factor']['rate_limited'] ?? [], true ) ) {
				return new WP_Error( 'two_factor_too_fast', 'ERROR: Too many invalid verification codes.' );
			}

			$code = $GLOBALS['__two_factor']['codes'][ $provider->get_key() ] ?? null;

			if ( null !== $code && isset( $_REQUEST['authcode'] ) && $_REQUEST['authcode'] === $code ) { // phpcs:ignore WordPress.Security.NonceVerification
				return true;
			}

			update_user_meta( $user->ID, self::USER_RATE_LIMIT_KEY, time() );
			update_user_meta( $user->ID, self::USER_FAILED_LOGIN_ATTEMPTS_KEY, 1 + (int) get_user_meta( $user->ID, self::USER_FAILED_LOGIN_ATTEMPTS_KEY, true ) );

			return new WP_Error( 'two_factor_invalid', 'ERROR: Invalid verification code.' );
		}
	}
}

if ( ! function_exists( 'is_ssl' ) ) {
	function is_ssl() {
		return $GLOBALS['__is_ssl'] ?? true;
	}
}

if ( ! function_exists( 'site_url' ) ) {
	function site_url( $path = '', $scheme = null ) {
		return 'https://example.com/' . ltrim( $path, '/' );
	}
}

if ( ! function_exists( 'admin_url' ) ) {
	function admin_url( $path = '' ) {
		return 'https://example.com/wp-admin/' . ltrim( $path, '/' );
	}
}

if ( ! function_exists( 'wp_login_url' ) ) {
	function wp_login_url( $redirect = '', $force_reauth = false ) {
		// A test that needs another answer sets this global for its own duration
		// (PerSiteSessionOriginTest does); whichever file defines the function
		// first, the answer comes from here.
		if ( isset( $GLOBALS['__wp_login_url_override'] ) ) {
			return ( $GLOBALS['__wp_login_url_override'] )( $redirect, $force_reauth );
		}

		return 'https://example.com/wp-login.php';
	}
}

if ( ! function_exists( 'nocache_headers' ) ) {
	function nocache_headers() {
		$GLOBALS['__wp_nocache_headers'] = true;
	}
}

if ( ! function_exists( 'wp_validate_redirect' ) ) {
	function wp_validate_redirect( $location, $fallback = '' ) {
		return 0 === strpos( (string) $location, 'https://example.com/' ) ? $location : $fallback;
	}
}

if ( ! function_exists( 'user_can' ) ) {
	function user_can( $user, $capability, ...$args ) {
		// A test arms __wp_core_caps_pipeline to run core's order: map_meta_cap, then user_has_cap (WP_User::has_cap()).
		if ( is_object( $user ) && ! empty( $GLOBALS['__wp_core_caps_pipeline'] ) ) {
			$caps = (array) apply_filters( 'map_meta_cap', [ $capability ], $capability, (int) $user->ID, $args );

			if ( in_array( 'do_not_allow', $caps, true ) ) {
				return false;
			}

			$all = [];

			foreach ( $caps as $name ) {
				$all[ $name ] = $user->has_cap( $name );
			}

			$all = (array) apply_filters( 'user_has_cap', $all, $caps, array_merge( [ $capability, (int) $user->ID ], $args ), $user );

			foreach ( $caps as $name ) {
				if ( empty( $all[ $name ] ) ) {
					return false;
				}
			}

			return true;
		}

		return is_object( $user ) && $user->has_cap( $capability );
	}
}

if ( ! function_exists( 'login_header' ) ) {
	function login_header( $title = 'Log In', $message = '', $wp_error = null ) {
		echo '<html><head><title>' . htmlspecialchars( $title ) . '</title></head><body class="login"><div id="login">' . $message;
	}
}

if ( ! function_exists( 'login_footer' ) ) {
	function login_footer() {
		echo '</div></body></html>';
	}
}

if ( ! function_exists( 'wp_set_auth_cookie' ) ) {
	/**
	 * Core's order: session created (attach_session_information), then
	 * set_auth_cookie, set_logged_in_cookie, send_auth_cookies, then cookies.
	 * Sent cookies are recorded in $GLOBALS['__wp_auth_cookies_sent'].
	 */
	function wp_set_auth_cookie( $user_id, $remember = false, $secure = '', $token = '' ) {
		$lifetime   = (int) apply_filters( 'auth_cookie_expiration', 14 * 86400, $user_id, $remember );
		$expiration = time() + $lifetime;
		$session    = apply_filters( 'attach_session_information', [ 'expiration' => $expiration ], $user_id );
		$token      = 'tok-' . bin2hex( random_bytes( 6 ) );

		$GLOBALS['__wp_sessions'][ $user_id ][ $token ] = $session;

		do_action( 'set_auth_cookie', 'auth', $expiration, $expiration, $user_id, 'secure_auth', $token );
		do_action( 'set_logged_in_cookie', 'logged_in', $expiration, $expiration, $user_id, 'logged_in', $token );

		if ( apply_filters( 'send_auth_cookies', true, $expiration, $expiration, $user_id, 'secure_auth', $token ) ) {
			$GLOBALS['__wp_auth_cookies_sent'][] = [ 'user_id' => $user_id, 'token' => $token ];
		}
	}
}
