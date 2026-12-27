<?php
/**
 * Minimal WP shims so the Config/Users/Security logic can be unit tested
 * without a WordPress install. Only what the code under test touches.
 * src/admin.php is intentionally not loaded here; a hand-shimmed WP layer
 * can't render or POST to a real Settings API screen meaningfully. It's
 * exercised for real in tests/e2e/specs/settings-ui.spec.js instead, against
 * an actual WordPress admin screen - not skipped, just covered elsewhere.
 */

// Before anything can call xmlseclibs: counts every decryption it performs
// (CiphertextAuthenticationTest's structural proof). Test-only, never shipped.
require_once __DIR__ . '/shims/xmlseclibs-crypto-probe.php';

// Core's WP_Hook order model, used by a hook only when a test opts it in.
require_once __DIR__ . '/shims/wp-hook-model.php';

// In-memory option stores, settable from tests.
$GLOBALS['__wp_options']         = [];
$GLOBALS['__wp_site_options']    = [];
$GLOBALS['__wp_is_multisite']    = false;
$GLOBALS['__wp_filters']         = [];
$GLOBALS['__wp_users']           = []; // email => WP_User
$GLOBALS['__wp_super_admins']    = []; // user_id => true
$GLOBALS['__wp_blogs_of_user']   = []; // user_id => [ site_id => true ]
$GLOBALS['__wp_sites']           = []; // site ids get_sites() returns
$GLOBALS['__wp_current_blog']    = 1;
$GLOBALS['__wp_blog_stack']      = [];
$GLOBALS['__wp_current_user_id'] = 0;
$GLOBALS['__wp_site_transients'] = [];
$GLOBALS['__saml_instance']      = false;
$GLOBALS['__wp_session_token']   = '';
$GLOBALS['__wp_sessions']        = [];
$GLOBALS['__wp_redirects']       = [];
$GLOBALS['__wp_user_meta']       = [];
$GLOBALS['__wp_status_header']   = null;
$GLOBALS['__wp_destroyed_all']   = [];
$GLOBALS['__wp_removed_actions'] = [];
$GLOBALS['__wp_inline_styles']   = [];
$GLOBALS['__wp_write_calls']     = []; // every state-changing or outbound WP call, by function name
$GLOBALS['__wp_mark_writes']     = 0; // update_user_meta() calls for the takeover mark (a test that counts them resets it)
$GLOBALS['__wp_get_users_calls'] = 0;
$GLOBALS['__wp_get_home_url_calls'] = []; // blog ids passed to get_home_url(); each is a core switch_to_blog()

/**
 * Record a call that writes state or leaves the site, so a test can assert
 * that code under test made none (PreflightTest's no-write guarantee).
 */
function vip_sso_test_record_write( $function ) {
	$GLOBALS['__wp_write_calls'][] = $function;
}

/**
 * Tell the store shim that a user meta access reached a named point, so a
 * test can interleave another request or stall this one there
 * (VIP_SSO_Test_Store_Wpdb::interleave() and stall()). Points:
 * `meta:read:<key>` (after the read), `meta:add:<key>` (before the insert's
 * unique check), `meta:insert:<key>` (the unique check passed, the row has not
 * landed: inside the insert), `meta:added:<key>` (the row landed),
 * `meta:update:<key>` and `meta:delete:<key>` (before the write lands).
 */
function vip_sso_test_point( $point ) {
	if ( ( $GLOBALS['wpdb'] ?? null ) instanceof VIP_SSO_Test_Store_Wpdb ) {
		$GLOBALS['wpdb']->at( $point );
	}
}

if ( ! function_exists( 'home_url' ) ) {
	function home_url( $path = '' ) {
		// Matches core: a relative path is joined with exactly one slash.
		// The naive concatenation this replaced produced
		// "https://example.comsso/login/" and made a correct caller look
		// broken.
		$url = $GLOBALS['__wp_home_url'] ?? 'https://example.com';

		if ( '' !== $path && is_string( $path ) ) {
			$url .= '/' . ltrim( $path, '/' );
		}

		// Core runs get_home_url()'s result through the home_url filter.
		return apply_filters( 'home_url', $url, $path );
	}
}

if ( ! function_exists( 'wp_installing' ) ) {
	/** Core's flag, as a static like core's: get_option() reads the row directly while it is set. */
	function wp_installing( $is_installing = null ) {
		static $installing = false;

		if ( null !== $is_installing ) {
			$old        = $installing;
			$installing = (bool) $is_installing;
			return $old;
		}

		return $installing;
	}
}

// Core's `notoptions` cache, per blog: get_option() records every name it
// found no row for (unless wp_installing()), and add_option() drops the name
// again. Recorded only, never short-circuited, so no existing test changes.
$GLOBALS['__wp_notoptions']         = [];
$GLOBALS['__wp_option_names_read'] = [];

if ( ! function_exists( 'get_option' ) ) {
	function get_option( $name, $default = false ) {
		$GLOBALS['__wp_option_reads'] = ( $GLOBALS['__wp_option_reads'] ?? 0 ) + 1;
		$GLOBALS['__wp_option_names_read'][] = $name;
		$blog = $GLOBALS['__wp_current_blog'];

		if ( ! isset( $GLOBALS['__wp_options'][ $name ] ) && ! isset( $GLOBALS['__wp_option_rows'][ $blog ][ $name ] ) && ! wp_installing() ) {
			$GLOBALS['__wp_notoptions'][ $blog ][ $name ] = true;
		}

		// Rows add_option() wrote (per blog) read back too, as in the database.
		return $GLOBALS['__wp_options'][ $name ] ?? $GLOBALS['__wp_option_rows'][ $blog ][ $name ]['value'] ?? $default;
	}
}

if ( ! function_exists( 'get_site_option' ) ) {
	function get_site_option( $name, $default = false ) {
		$GLOBALS['__wp_option_reads'] = ( $GLOBALS['__wp_option_reads'] ?? 0 ) + 1;
		$GLOBALS['__wp_site_option_names_read'][] = $name; // By name (0.14.0 V1-02: preflight reads no census token).

		// Core's network `notoptions` entry ("<network>:notoptions" in the site-options group): a name it lists
		// reads as the default whatever the row holds (0.14.0 V1-05). Only when a test seeds the entry.
		if ( isset( $GLOBALS['__wp_object_cache'][ vip_sso_test_cache_blog( 'site-options' ) ]['site-options']['1:notoptions'][ $name ] ) ) {
			return $default;
		}

		return $GLOBALS['__wp_site_options'][ $name ] ?? $default;
	}
}

if ( ! function_exists( 'wp_prime_network_option_caches' ) ) {
	/** Core 6.6+: one query for several network options. Calls are recorded. */
	function wp_prime_network_option_caches( $network_id, array $options ) {
		$GLOBALS['__wp_prime_network_calls'][] = [ $network_id, $options ];
	}
}

if ( ! function_exists( 'is_multisite' ) ) {
	function is_multisite() {
		return $GLOBALS['__wp_is_multisite'];
	}
}

if ( ! function_exists( 'is_wp_error' ) ) {
	function is_wp_error( $thing ) {
		return $thing instanceof WP_Error;
	}
}

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		public $code;
		public $message;
		public $data;
		public function __construct( $code = '', $message = '', $data = '' ) {
			$this->code    = $code;
			$this->message = $message;
			$this->data    = $data;
		}
		public function get_error_data() {
			return $this->data;
		}
		public function get_error_code() {
			return $this->code;
		}
		public function get_error_message() {
			return $this->message;
		}
	}
}

if ( ! function_exists( 'apply_filters' ) ) {
	// Just enough of the hook API for the code under test: registered
	// test callbacks run in priority order, mimicking the upstream chain.
	function apply_filters( $hook, $value, ...$args ) {
		if ( ( $GLOBALS['wp_filter'][ $hook ] ?? null ) instanceof VipSsoTestWpHook ) {
			return $GLOBALS['wp_filter'][ $hook ]->run( $value, $args );
		}

		$callbacks = $GLOBALS['__wp_filters'][ $hook ] ?? [];
		ksort( $callbacks );

		foreach ( $callbacks as $priority_group ) {
			foreach ( $priority_group as $callback ) {
				$value = $callback( $value, ...$args );
			}
		}

		return $value;
	}
}

if ( ! function_exists( 'add_filter' ) ) {
	function add_filter( $hook, $callback, $priority = 10 ) {
		if ( ( $GLOBALS['wp_filter'][ $hook ] ?? null ) instanceof VipSsoTestWpHook ) {
			$GLOBALS['wp_filter'][ $hook ]->add( $callback, $priority );
			return true;
		}

		$GLOBALS['__wp_filters'][ $hook ][ $priority ][] = $callback;
		return true;
	}
}

if ( ! function_exists( 'has_filter' ) ) {
	// Core's has_filter(): the priority a callback is registered at, or false; with no callback, whether the hook
	// has any callback at all.
	function has_filter( $hook, $callback = false ) {
		if ( ( $GLOBALS['wp_filter'][ $hook ] ?? null ) instanceof VipSsoTestWpHook && false !== $callback ) {
			return $GLOBALS['wp_filter'][ $hook ]->priority_of( $callback );
		}

		if ( false === $callback && ! ( ( $GLOBALS['wp_filter'][ $hook ] ?? null ) instanceof VipSsoTestWpHook ) ) {
			return [] !== array_filter( (array) ( $GLOBALS['__wp_filters'][ $hook ] ?? [] ) );
		}

		foreach ( $GLOBALS['__wp_filters'][ $hook ] ?? [] as $priority => $callbacks ) {
			if ( in_array( $callback, $callbacks, true ) ) {
				return $priority;
			}
		}

		return false;
	}
}

if ( ! function_exists( 'remove_filter' ) ) {
	function remove_filter( $hook, $callback, $priority = 10 ) {
		if ( ( $GLOBALS['wp_filter'][ $hook ] ?? null ) instanceof VipSsoTestWpHook ) {
			return $GLOBALS['wp_filter'][ $hook ]->remove( $callback, $priority );
		}

		foreach ( $GLOBALS['__wp_filters'][ $hook ][ $priority ] ?? [] as $i => $registered ) {
			if ( $registered === $callback ) {
				unset( $GLOBALS['__wp_filters'][ $hook ][ $priority ][ $i ] );
				return true;
			}
		}

		return false;
	}
}

if ( ! function_exists( '__return_false' ) ) {
	function __return_false() {
		return false;
	}
}

if ( ! function_exists( '__return_true' ) ) {
	function __return_true() {
		return true;
	}
}

if ( ! function_exists( 'remove_action' ) ) {
	// Records the removal rather than unhooking anything, because the
	// assertion the login tests need is "did we displace upstream's
	// callback", and the shim hook API never registered upstream's in the
	// first place.
	function remove_action( $hook, $callback, $priority = 10 ) {
		$GLOBALS['__wp_removed_actions'][] = [ $hook, $callback, $priority ];

		// A callback the code under test registered itself is unhooked too
		// (the replay store's per-claim add_option_{$name} capture).
		foreach ( $GLOBALS['__wp_filters'][ $hook ][ $priority ] ?? [] as $i => $registered ) {
			if ( $registered === $callback ) {
				unset( $GLOBALS['__wp_filters'][ $hook ][ $priority ][ $i ] );
			}
		}

		if ( isset( $GLOBALS['__wp_filters'][ $hook ][ $priority ] ) && [] === $GLOBALS['__wp_filters'][ $hook ][ $priority ] ) {
			unset( $GLOBALS['__wp_filters'][ $hook ][ $priority ] );
		}

		if ( isset( $GLOBALS['__wp_filters'][ $hook ] ) && [] === $GLOBALS['__wp_filters'][ $hook ] ) {
			unset( $GLOBALS['__wp_filters'][ $hook ] );
		}

		return true;
	}
}

if ( ! function_exists( 'has_action' ) ) {
	// Whether a callback is still hooked: false once remove_action() has
	// been recorded for it, otherwise its default priority. Upstream's
	// callbacks are never actually registered with the shim hook API, so
	// "not removed" is the only state a test can set.
	function has_action( $hook, $callback = false ) {
		foreach ( $GLOBALS['__wp_removed_actions'] ?? [] as $removed ) {
			if ( $removed[0] === $hook && $removed[1] === $callback ) {
				return false;
			}
		}
		return 10;
	}
}

if ( ! function_exists( 'add_action' ) ) {
	function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
		if ( is_string( $callback ) ) {
			$GLOBALS['__wp_action_args'][ $hook ][ $callback ] = $args;
		}
		return add_filter( $hook, $callback, $priority );
	}
}

if ( ! function_exists( 'add_query_arg' ) ) {
	function add_query_arg( $key, $value, $url ) {
		$glue = false === strpos( $url, '?' ) ? '?' : '&';
		return $url . $glue . $key . '=' . $value;
	}
}

if ( ! function_exists( 'esc_url' ) ) {
	function esc_url( $url ) {
		return str_replace( [ '"', '<', '>' ], '', (string) $url );
	}
}

if ( ! function_exists( 'esc_attr' ) ) {
	function esc_attr( $text ) {
		return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
	}
}

if ( ! function_exists( 'sanitize_html_class' ) ) {
	function sanitize_html_class( $class ) {
		return preg_replace( '/[^A-Za-z0-9_-]/', '', (string) $class );
	}
}

if ( ! function_exists( 'wp_add_inline_style' ) ) {
	function wp_add_inline_style( $handle, $css ) {
		$GLOBALS['__wp_inline_styles'][ $handle ][] = $css;
		return true;
	}
}

if ( ! function_exists( 'wp_json_encode' ) ) {
	function wp_json_encode( $data ) {
		return json_encode( $data );
	}
}

if ( ! function_exists( 'untrailingslashit' ) ) {
	// Matches core: strips trailing forward slashes and backslashes.
	function untrailingslashit( $value ) {
		return rtrim( $value, '/\\' );
	}
}

if ( ! function_exists( 'wp_parse_url' ) ) {
	function wp_parse_url( $url, $component = -1 ) {
		return parse_url( $url, $component );
	}
}

if ( ! class_exists( 'WP_User' ) ) {
	class WP_User {
		public $ID;
		public $user_email;
		public $user_login = '';
		public $display_name = '';
		public $roles  = []; // Roles on the current site, like core.
		public $caps   = []; // User-level capability grants on the current site, like core.
		public $writes = 0;  // set_role()/add_role() calls, to assert no-op skips.
		private $current_site;
		private $site_roles = [];

		public function __construct( $id, $email ) {
			$this->ID            = $id;
			$this->user_email    = $email;
			$this->current_site  = $GLOBALS['__wp_current_blog'];
			$this->site_roles[ $this->current_site ] = [];
		}

		public function for_site( $site_id ) {
			$this->current_site = $site_id;
			if ( ! isset( $this->site_roles[ $site_id ] ) ) {
				$this->site_roles[ $site_id ] = [];
			}
			$this->roles = $this->site_roles[ $site_id ];
		}

		public function set_role( $role ) {
			$this->writes++;
			$this->site_roles[ $this->current_site ] = [ $role ];
			$this->roles = $this->site_roles[ $this->current_site ];

			// Lets a test land a concurrent request's write mid-fan-out.
			if ( isset( $GLOBALS['__on_set_role'] ) ) {
				( $GLOBALS['__on_set_role'] )( $this->current_site, $role );
			}
		}

		public function add_role( $role ) {
			$this->writes++;
			$this->site_roles[ $this->current_site ][] = $role;
			$this->roles = $this->site_roles[ $this->current_site ];
		}

		public function roles_on( $site_id ) {
			return $this->site_roles[ $site_id ] ?? [];
		}

		/** A user-level grant, or a capability of one of this site's roles ($GLOBALS['__wp_roles']). */
		public function has_cap( $cap ) {
			if ( ! empty( $this->caps[ $cap ] ) ) {
				return true;
			}

			foreach ( $this->roles as $role ) {
				if ( ! empty( $GLOBALS['__wp_roles'][ $role ][ $cap ] ) ) {
					return true;
				}
			}

			return false;
		}
	}
}

/**
 * An email as the database collation compares it: surrounding spaces ignored
 * (WP_User::get_data_by() trims, and PAD SPACE collations ignore trailing
 * ones), case-insensitive, accent-insensitive. A small literal table stands in
 * for utf8mb4_unicode_520_ci; it covers the Latin letters the tests use.
 */
function vip_sso_test_collate_email( $email ) {
	static $fold = [
		'á' => 'a', 'à' => 'a', 'â' => 'a', 'ä' => 'a', 'ã' => 'a', 'å' => 'a',
		'é' => 'e', 'è' => 'e', 'ê' => 'e', 'ë' => 'e',
		'í' => 'i', 'ì' => 'i', 'î' => 'i', 'ï' => 'i',
		'ó' => 'o', 'ò' => 'o', 'ô' => 'o', 'ö' => 'o', 'õ' => 'o',
		'ú' => 'u', 'ù' => 'u', 'û' => 'u', 'ü' => 'u',
		'ý' => 'y', 'ÿ' => 'y', 'ç' => 'c', 'ñ' => 'n',
	];

	return strtr( mb_strtolower( trim( (string) $email ), 'UTF-8' ), $fold );
}

if ( ! function_exists( 'get_user_by' ) ) {
	function get_user_by( $field, $value ) {
		if ( 'email' === $field ) {
			if ( isset( $GLOBALS['__wp_users'][ $value ] ) ) {
				return $GLOBALS['__wp_users'][ $value ];
			}

			// Like WHERE user_email = %s under the database collation.
			$wanted = vip_sso_test_collate_email( $value );

			foreach ( $GLOBALS['__wp_users'] as $email => $user ) {
				if ( vip_sso_test_collate_email( $email ) === $wanted ) {
					return $user;
				}
			}

			return false;
		}

		foreach ( $GLOBALS['__wp_users'] as $user ) {
			if ( 'ID' === $field && (int) $user->ID === (int) $value ) {
				return $user;
			}
			if ( 'login' === $field && $user->user_login === (string) $value ) {
				return $user;
			}
		}

		return false;
	}
}

if ( ! function_exists( 'is_super_admin' ) ) {
	function is_super_admin( $user_id ) {
		return ! empty( $GLOBALS['__wp_super_admins'][ $user_id ] );
	}
}

if ( ! function_exists( 'grant_super_admin' ) ) {
	function grant_super_admin( $user_id ) {
		$GLOBALS['__wp_super_admins'][ $user_id ] = true;
	}
}

if ( ! function_exists( 'revoke_super_admin' ) ) {
	function revoke_super_admin( $user_id ) {
		unset( $GLOBALS['__wp_super_admins'][ $user_id ] );
	}
}

if ( ! function_exists( 'get_blogs_of_user' ) ) {
	function get_blogs_of_user( $user_id ) {
		return $GLOBALS['__wp_blogs_of_user'][ $user_id ] ?? [];
	}
}

if ( ! function_exists( 'remove_user_from_blog' ) ) {
	function remove_user_from_blog( $user_id, $site_id ) {
		unset( $GLOBALS['__wp_blogs_of_user'][ $user_id ][ $site_id ] );
	}
}

if ( ! function_exists( 'switch_to_blog' ) ) {
	function switch_to_blog( $site_id ) {
		$GLOBALS['__wp_switch_count'] = ( $GLOBALS['__wp_switch_count'] ?? 0 ) + 1;
		$GLOBALS['__wp_blog_stack'][] = $GLOBALS['__wp_current_blog'];
		$GLOBALS['__wp_current_blog'] = $site_id;
	}
}

if ( ! function_exists( 'get_blog_option' ) ) {
	/** Core's get_blog_option(): switches to the site unless it is the current one. */
	function get_blog_option( $site_id, $name, $default = false ) {
		if ( (int) $site_id === (int) $GLOBALS['__wp_current_blog'] ) {
			return get_option( $name, $default );
		}

		switch_to_blog( (int) $site_id );
		$value = get_option( $name, $default );
		restore_current_blog();

		return $value;
	}
}

if ( ! function_exists( 'restore_current_blog' ) ) {
	function restore_current_blog() {
		$GLOBALS['__wp_current_blog'] = array_pop( $GLOBALS['__wp_blog_stack'] );
	}
}

if ( ! function_exists( 'get_userdata' ) ) {
	function get_userdata( $user_id ) {
		return get_user_by( 'ID', $user_id );
	}
}

if ( ! function_exists( 'sanitize_text_field' ) ) {
	function sanitize_text_field( $value ) {
		return trim( strip_tags( (string) $value ) );
	}
}

if ( ! function_exists( 'is_email' ) ) {
	/** Core's is_email() in outline: local@domain.tld, at most 254 bytes, no spaces; returns the address or false. */
	function is_email( $email ) {
		if ( ! is_string( $email ) || strlen( $email ) < 6 || strlen( $email ) > 254 ) {
			return false;
		}

		return 1 === preg_match( '/^[^@\s]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/', $email ) ? $email : false;
	}
}

if ( ! function_exists( 'wp_slash' ) ) {
	function wp_slash( $value ) {
		if ( is_array( $value ) ) {
			return array_map( 'wp_slash', $value );
		}

		return is_string( $value ) ? addslashes( $value ) : $value;
	}
}

if ( ! function_exists( 'wp_filter_kses' ) ) {
	// As core, less the kses pass itself: slashed in, slashed out.
	function wp_filter_kses( $data ) {
		return addslashes( stripslashes( (string) $data ) );
	}
}

if ( ! function_exists( '_wp_specialchars' ) ) {
	// Core's defaults: &, < and > encoded, quotes left alone, no double encoding.
	function _wp_specialchars( $text ) {
		return htmlspecialchars( (string) $text, ENT_NOQUOTES, 'UTF-8', false );
	}
}

/**
 * Register core's default `pre_user_*` filters (wp-includes/default-filters.php)
 * for the three profile fields, for a test that needs storage to behave like core.
 */
function vip_sso_test_register_core_user_name_filters() {
	foreach ( [ 'pre_user_first_name', 'pre_user_last_name', 'pre_user_display_name' ] as $hook ) {
		add_filter( $hook, 'sanitize_text_field' );
		add_filter( $hook, 'wp_filter_kses' );
		add_filter( $hook, '_wp_specialchars', 30 );
	}
}

if ( ! function_exists( 'wp_update_user' ) ) {
	// Records the call and applies it like core: slashed data in, each value
	// through its `pre_user_*` filters, unslashed on the way to storage; names
	// to user meta, display_name to the user.
	function wp_update_user( $userdata ) {
		vip_sso_test_record_write( 'wp_update_user' );
		$GLOBALS['__wp_update_user_calls'][] = $userdata;

		foreach ( [ 'first_name', 'last_name', 'display_name' ] as $key ) {
			if ( isset( $userdata[ $key ] ) ) {
				$userdata[ $key ] = stripslashes( (string) apply_filters( 'pre_user_' . $key, $userdata[ $key ] ) );
			}
		}

		foreach ( [ 'first_name', 'last_name' ] as $key ) {
			if ( isset( $userdata[ $key ] ) ) {
				$GLOBALS['__wp_user_meta'][ $userdata['ID'] ][ $key ] = $userdata[ $key ];
			}
		}

		foreach ( $GLOBALS['__wp_users'] as $user ) {
			if ( $user->ID === $userdata['ID'] && isset( $userdata['display_name'] ) ) {
				$user->display_name = $userdata['display_name'];
			}
		}

		return $userdata['ID'];
	}
}

if ( ! function_exists( 'get_sites' ) ) {
	function get_sites( $args = [] ) {
		$GLOBALS['__wp_get_sites_args'][] = $args;

		$number = (int) ( $args['number'] ?? 0 );
		$offset = (int) ( $args['offset'] ?? 0 );
		$sites  = $GLOBALS['__wp_sites'];

		// A test that lists no sites still has a network on multisite: its
		// main site, and every site an account holds a capabilities row on.
		if ( ! $sites && ! empty( $GLOBALS['__wp_is_multisite'] ) ) {
			$sites = [ 1 ];

			foreach ( (array) ( $GLOBALS['__wp_user_meta'] ?? [] ) as $meta ) {
				foreach ( array_keys( (array) $meta ) as $key ) {
					if ( preg_match( '/^wp_(\d+)_capabilities$/', (string) $key, $m ) ) {
						$sites[] = (int) $m[1];
					}
				}
			}

			$sites = array_values( array_unique( $sites ) );
			sort( $sites );
		}

		// Core's `count`: the number of sites, one COUNT query (Census\ uses it).
		if ( ! empty( $args['count'] ) ) {
			$GLOBALS['__wp_site_count_calls'] = ( $GLOBALS['__wp_site_count_calls'] ?? 0 ) + 1;
			return count( $sites );
		}

		$GLOBALS['__wp_get_sites_calls'][] = [ $offset, $number ];

		return $number ? array_slice( $sites, $offset, $number ) : $sites;
	}
}

if ( ! function_exists( 'get_home_url' ) ) {
	/**
	 * Core switches to $blog_id (when one is given on multisite) and back to
	 * read its home option. Each call is recorded so tests can count those
	 * switches and see which site they went to.
	 */
	function get_home_url( $blog_id = null, $path = '' ) {
		$GLOBALS['__wp_get_home_url_calls'][] = $blog_id;
		return 'https://main.example.com' . $path;
	}
}

if ( ! function_exists( 'get_main_site_id' ) ) {
	function get_main_site_id() {
		return 1;
	}
}

if ( ! defined( 'WPVIP\\SSO\\VERSION' ) ) {
	define( 'WPVIP\\SSO\\VERSION', '0.1.0' ); // normally set by vip-sso.php
}

if ( ! defined( 'DAY_IN_SECONDS' ) ) {
	define( 'DAY_IN_SECONDS', 86400 );
}

if ( ! function_exists( 'esc_html__' ) ) {
	function esc_html__( $text, $domain = 'default' ) {
		return $text;
	}
}

if ( ! function_exists( 'esc_html' ) ) {
	function esc_html( $text ) {
		return htmlspecialchars( (string) $text, ENT_QUOTES );
	}
}

if ( ! function_exists( '__' ) ) {
	function __( $text, $domain = 'default' ) {
		return $text;
	}
}

if ( ! function_exists( '_n' ) ) {
	function _n( $single, $plural, $number, $domain = 'default' ) {
		return 1 === (int) $number ? $single : $plural;
	}
}

if ( ! function_exists( 'status_header' ) ) {
	function status_header( $code ) {
		$GLOBALS['__wp_status_header'] = $code;
	}
}

if ( ! function_exists( 'update_user_meta' ) ) {
	function update_user_meta( $user_id, $key, $value, $prev_value = '' ) {
		vip_sso_test_record_write( 'update_user_meta' );
		if ( '_vip_sso_takeover' === $key ) {
			$GLOBALS['__wp_mark_writes'] = (int) ( $GLOBALS['__wp_mark_writes'] ?? 0 ) + 1;
		}
		vip_sso_test_point( 'meta:update:' . $key );
		// Core's compare-and-swap: with a previous value, every row holding that value is replaced and no other
		// (update_metadata() adds `AND meta_value = %s`); no row holding it changes nothing. Like core, the
		// previous value arrives slashed.
		if ( '' !== $prev_value ) {
			apply_filters( 'update_user_metadata', null, $user_id, $key, wp_unslash( $value ), $prev_value );
			$prev  = wp_unslash( $prev_value );
			$rows  = vip_sso_test_meta_values( $user_id, $key );
			$match = false;
			foreach ( $rows as $i => $row ) {
				if ( maybe_serialize( $prev ) === maybe_serialize( $row ) ) {
					$rows[ $i ] = wp_unslash( $value );
					$match      = true;
				}
			}
			if ( ! $match ) {
				return false;
			}
			$GLOBALS['__wp_update_user_meta_calls'][] = [ $user_id, $key, $value ];
			vip_sso_test_meta_mids( $user_id, $key );
			$GLOBALS['__wp_user_meta'][ $user_id ][ $key ] = array_shift( $rows );
			unset( $GLOBALS['__wp_user_meta'][ $user_id ][ "\0extra\0" . $key ] );
			if ( $rows ) {
				$GLOBALS['__wp_user_meta'][ $user_id ][ "\0extra\0" . $key ] = $rows;
			}
			return true;
		}
		// Core's pre-write filter (update_metadata()), run before the same-value check: the 0.17.0 enrollment
		// provenance reads the old value here. A non-null answer would short-circuit in core; none does here.
		apply_filters( 'update_user_metadata', null, $user_id, $key, wp_unslash( $value ), $prev_value );
		// The raw arguments, for a test that checks what a caller passed.
		$GLOBALS['__wp_update_user_meta_calls'][] = [ $user_id, $key, $value ];
		$existed = array_key_exists( $key, $GLOBALS['__wp_user_meta'][ $user_id ] ?? [] );
		$changed = ! $existed || maybe_serialize( $GLOBALS['__wp_user_meta'][ $user_id ][ $key ] ) !== maybe_serialize( wp_unslash( $value ) );
		// Like core's update_metadata(): the value arrives slashed.
		$GLOBALS['__wp_user_meta'][ $user_id ][ $key ] = wp_unslash( $value );
		// Core fires added_user_meta for a new key and updated_user_meta for a changed value, nothing for the
		// same value (0.14.0 V1-04: a role written straight into a capabilities row).
		if ( $changed ) {
			do_action( $existed ? 'updated_user_meta' : 'added_user_meta', 0, $user_id, $key, wp_unslash( $value ) );
		}
		return true;
	}
}

/**
 * One-shot hook a test arms to land another request's write at the next
 * access to one meta key: $GLOBALS['__meta_race'] = [ key, callable ].
 * An optional third element skips that many accesses first.
 */
function vip_sso_test_meta_race( $key ) {
	if ( isset( $GLOBALS['__meta_race'] ) && $GLOBALS['__meta_race'][0] === $key ) {
		if ( ( $GLOBALS['__meta_race'][2] ?? 0 ) > 0 ) {
			$GLOBALS['__meta_race'][2]--;
			return;
		}

		$fire = $GLOBALS['__meta_race'][1];
		unset( $GLOBALS['__meta_race'] );
		$fire();
	}
}

if ( ! function_exists( 'wp_cache_delete' ) ) {
	// No object cache in the shim: user meta reads already see the latest write, unless a test froze a request's
	// view with $GLOBALS['__wp_meta_snapshot'][ $user_id ] (a meta cache primed before another request wrote).
	// Deleting the user's 'user_meta' cache drops that view, as core's does.
	function wp_cache_delete( $key, $group = '' ) {
		if ( 'user_meta' === $group ) {
			unset( $GLOBALS['__wp_meta_snapshot'][ $key ] );
		}

		return true;
	}
}

/**
 * Where the shim cache keeps a group: under blog 0 for a group registered with
 * wp_cache_add_global_groups() (shared by every site, as core's object cache
 * does), under the current blog otherwise.
 */
function vip_sso_test_cache_blog( $group ) {
	return isset( $GLOBALS['__wp_cache_global_groups'][ $group ] ) ? 0 : $GLOBALS['__wp_current_blog'];
}

if ( ! function_exists( 'wp_cache_add_global_groups' ) ) {
	function wp_cache_add_global_groups( $groups ) {
		foreach ( (array) $groups as $group ) {
			$GLOBALS['__wp_cache_global_groups'][ $group ] = true;
		}
	}
}

if ( ! function_exists( 'wp_cache_decr' ) ) {
	// Decrement a number in the shim cache, not below 0; false when the key is absent. Recorded as
	// [ blog, group, key ] in $GLOBALS['__wp_cache_decrs'].
	function wp_cache_decr( $key, $offset = 1, $group = '' ) {
		$blog = vip_sso_test_cache_blog( $group );

		$GLOBALS['__wp_cache_decrs'][] = [ $blog, $group, $key ];

		if ( ! isset( $GLOBALS['__wp_object_cache'][ $blog ][ $group ] ) || ! array_key_exists( $key, $GLOBALS['__wp_object_cache'][ $blog ][ $group ] ) ) {
			return false;
		}

		$value = max( 0, (int) $GLOBALS['__wp_object_cache'][ $blog ][ $group ][ $key ] - (int) $offset );

		$GLOBALS['__wp_object_cache'][ $blog ][ $group ][ $key ] = $value;

		return $value;
	}
}

if ( ! function_exists( 'wp_cache_add' ) ) {
	// Add-if-absent into the shim cache, per blog and group. The TTL is not
	// applied (a test that needs an expiry empties the cache); every call is
	// recorded as [ blog, group, key, expire ] in $GLOBALS['__wp_cache_adds'].
	function wp_cache_add( $key, $data, $group = '', $expire = 0 ) {
		$blog = vip_sso_test_cache_blog( $group );

		$GLOBALS['__wp_cache_adds'][] = [ $blog, $group, $key, $expire ];

		if ( isset( $GLOBALS['__wp_object_cache'][ $blog ][ $group ] ) && array_key_exists( $key, $GLOBALS['__wp_object_cache'][ $blog ][ $group ] ) ) {
			return false;
		}

		$GLOBALS['__wp_object_cache'][ $blog ][ $group ][ $key ] = $data;

		return true;
	}
}

if ( ! function_exists( 'wp_cache_set' ) ) {
	// Set into the shim cache, per blog and group (the forwarding window flag). The TTL is not
	// applied; every call is recorded as [ blog, group, key, expire ] in $GLOBALS['__wp_cache_sets'].
	function wp_cache_set( $key, $data, $group = '', $expire = 0 ) {
		$blog = vip_sso_test_cache_blog( $group );

		$GLOBALS['__wp_cache_sets'][] = [ $blog, $group, $key, $expire ];

		$GLOBALS['__wp_object_cache'][ $blog ][ $group ][ $key ] = $data;

		return true;
	}
}

if ( ! function_exists( 'wp_salt' ) ) {
	// Core's salt for a scheme: $GLOBALS['__wp_salt'][ $scheme ] when a test sets it (a rotation), a fixed value
	// otherwise (the sign-in token key).
	function wp_salt( $scheme = 'auth' ) {
		return $GLOBALS['__wp_salt'][ $scheme ] ?? 'unit-test-salt-' . $scheme . '-' . str_repeat( 'k', 48 );
	}
}

if ( ! function_exists( 'wp_using_ext_object_cache' ) ) {
	// Whether the site has a persistent object cache: the same switch wp_cache_incr() reads below
	// ($GLOBALS['__wp_cache_persistent'], default true).
	function wp_using_ext_object_cache( $using = null ) {
		return false !== ( $GLOBALS['__wp_cache_persistent'] ?? true );
	}
}

if ( ! function_exists( 'wp_cache_incr' ) ) {
	// Increment a number in the shim cache, as a persistent cache does: false when the key is absent
	// (the per-site count of sign-in starts). A test sets
	// $GLOBALS['__wp_cache_incr_fails'] for a cache that cannot count, and
	// $GLOBALS['__wp_cache_persistent'] = false for a site with no persistent object cache, where
	// nothing outlives the request: the entry is dropped once it has been read back.
	function wp_cache_incr( $key, $offset = 1, $group = '' ) {
		$blog = vip_sso_test_cache_blog( $group );

		$GLOBALS['__wp_cache_incrs'][] = [ $blog, $group, $key ];

		if ( ! empty( $GLOBALS['__wp_cache_incr_fails'] ) || ! isset( $GLOBALS['__wp_object_cache'][ $blog ][ $group ][ $key ] ) && ! array_key_exists( $key, $GLOBALS['__wp_object_cache'][ $blog ][ $group ] ?? [] ) ) {
			return false;
		}

		$value = (int) $GLOBALS['__wp_object_cache'][ $blog ][ $group ][ $key ] + (int) $offset;

		if ( false === ( $GLOBALS['__wp_cache_persistent'] ?? true ) ) {
			unset( $GLOBALS['__wp_object_cache'][ $blog ][ $group ][ $key ] );
		} else {
			$GLOBALS['__wp_object_cache'][ $blog ][ $group ][ $key ] = $value;
		}

		return $value;
	}
}

// A persistent object cache, per blog and group. Empty unless a test seeds
// it (as core's add_option() and update_option() would on a persistent
// cache), so every read falls through to the option shims as before. Each
// lookup is recorded as [ blog, group, key ].
$GLOBALS['__wp_object_cache'] = [];
$GLOBALS['__wp_cache_gets']   = [];

if ( ! function_exists( 'wp_cache_get' ) ) {
	function wp_cache_get( $key, $group = '', $force = false, &$found = null ) {
		$blog                         = vip_sso_test_cache_blog( $group );
		$GLOBALS['__wp_cache_gets'][] = [ $blog, $group, $key ];
		$found                        = isset( $GLOBALS['__wp_object_cache'][ $blog ][ $group ] ) && array_key_exists( $key, $GLOBALS['__wp_object_cache'][ $blog ][ $group ] );

		return $found ? $GLOBALS['__wp_object_cache'][ $blog ][ $group ][ $key ] : false;
	}
}

/**
 * Every row of one user meta key, in insertion order, as core's
 * get_user_meta( $id, $key, false ) returns them. The shim keeps the first
 * row under the key and any further rows (add_user_meta() without $unique)
 * under a marker key, so a test that resets $GLOBALS['__wp_user_meta']
 * resets them too.
 */
function vip_sso_test_meta_values( $user_id, $key, $frozen = false ) {
	$meta = ( $frozen && isset( $GLOBALS['__wp_meta_snapshot'][ $user_id ] ) ) ? $GLOBALS['__wp_meta_snapshot'][ $user_id ] : ( $GLOBALS['__wp_user_meta'][ $user_id ] ?? [] );

	if ( ! array_key_exists( $key, $meta ) ) {
		return [];
	}

	return array_merge( [ $meta[ $key ] ], $meta[ "\0extra\0" . $key ] ?? [] );
}

/**
 * The meta ID of every row of one user meta key, in the order
 * vip_sso_test_meta_values() returns the rows. Core gives
 * each row a `umeta_id` and add_user_meta() returns it; the shim keeps the
 * IDs beside the rows. A row a test wrote straight into
 * $GLOBALS['__wp_user_meta'] gets an ID the first time it is asked for, and
 * IDs of rows that are gone are dropped. IDs are never reused.
 *
 * @return int[]
 */
function vip_sso_test_meta_mids( $user_id, $key ) {
	$count = count( vip_sso_test_meta_values( $user_id, $key ) );
	$mids  = array_slice( $GLOBALS['__wp_meta_mids'][ $user_id ][ $key ] ?? [], 0, $count );

	while ( count( $mids ) < $count ) {
		$GLOBALS['__wp_meta_mid_seq'] = (int) ( $GLOBALS['__wp_meta_mid_seq'] ?? 0 ) + 1;
		$mids[]                       = $GLOBALS['__wp_meta_mid_seq'];
	}

	if ( $mids ) {
		$GLOBALS['__wp_meta_mids'][ $user_id ][ $key ] = $mids;
	} else {
		unset( $GLOBALS['__wp_meta_mids'][ $user_id ][ $key ] );
	}

	return $mids;
}

/** Put the rows of one key back, with their meta IDs: the first under the key, the rest under the marker key. */
function vip_sso_test_meta_store( $user_id, $key, array $rows, array $mids ) {
	unset( $GLOBALS['__wp_user_meta'][ $user_id ][ $key ], $GLOBALS['__wp_user_meta'][ $user_id ][ "\0extra\0" . $key ], $GLOBALS['__wp_meta_mids'][ $user_id ][ $key ] );

	if ( ! $rows ) {
		return;
	}

	$rows = array_values( $rows );

	$GLOBALS['__wp_meta_mids'][ $user_id ][ $key ] = array_values( $mids );
	$GLOBALS['__wp_user_meta'][ $user_id ][ $key ] = array_shift( $rows );

	if ( $rows ) {
		$GLOBALS['__wp_user_meta'][ $user_id ][ "\0extra\0" . $key ] = $rows;
	}
}

/** Where the row with a meta ID is: [ user ID, key, position ], or null. */
function vip_sso_test_meta_find( $mid ) {
	foreach ( (array) ( $GLOBALS['__wp_meta_mids'] ?? [] ) as $user_id => $keys ) {
		foreach ( array_keys( (array) $keys ) as $key ) {
			$at = array_search( (int) $mid, vip_sso_test_meta_mids( $user_id, $key ), true );

			if ( false !== $at ) {
				return [ $user_id, $key, $at ];
			}
		}
	}

	return null;
}

if ( ! function_exists( 'get_metadata_by_mid' ) ) {
	// Like core: the row as an object (umeta_id, user_id, meta_key, meta_value), or false.
	function get_metadata_by_mid( $meta_type, $meta_id ) {
		$found = ( 'user' === $meta_type && is_numeric( $meta_id ) && (int) $meta_id > 0 ) ? vip_sso_test_meta_find( $meta_id ) : null;

		if ( null === $found ) {
			return false;
		}

		return (object) [
			'umeta_id'   => (int) $meta_id,
			'user_id'    => $found[0],
			'meta_key'   => $found[1],
			'meta_value' => vip_sso_test_meta_values( $found[0], $found[1] )[ $found[2] ],
		];
	}
}

if ( ! function_exists( 'delete_metadata_by_mid' ) ) {
	// Like core: deletes the one row with that meta ID, whatever its value; false when there is none.
	function delete_metadata_by_mid( $meta_type, $meta_id ) {
		vip_sso_test_record_write( 'delete_metadata_by_mid' );
		$found = ( 'user' === $meta_type && is_numeric( $meta_id ) && (int) $meta_id > 0 ) ? vip_sso_test_meta_find( $meta_id ) : null;

		if ( null === $found ) {
			return false;
		}

		vip_sso_test_point( 'meta:delete:' . $found[1] );

		// The row is looked up again: what landed during a stall at the point above decides.
		$found = vip_sso_test_meta_find( $meta_id );

		if ( null === $found ) {
			return false;
		}

		[ $user_id, $key, $at ] = $found;
		$rows                   = vip_sso_test_meta_values( $user_id, $key );
		$mids                   = vip_sso_test_meta_mids( $user_id, $key );

		unset( $rows[ $at ], $mids[ $at ] );
		vip_sso_test_meta_store( $user_id, $key, $rows, $mids );

		return true;
	}
}

if ( ! function_exists( 'get_user_meta' ) ) {
	function get_user_meta( $user_id, $key = '', $single = false ) {
		// No key: every key with its list of rows, like core.
		if ( '' === $key ) {
			$all = [];

			foreach ( array_keys( $GLOBALS['__wp_user_meta'][ $user_id ] ?? [] ) as $meta_key ) {
				if ( 0 !== strpos( (string) $meta_key, "\0extra\0" ) ) {
					$all[ $meta_key ] = vip_sso_test_meta_values( $user_id, $meta_key );
				}
			}

			return $all;
		}

		$values = vip_sso_test_meta_values( $user_id, $key, true );
		vip_sso_test_meta_race( $key ); // after the read: what the caller saw is now stale
		vip_sso_test_point( 'meta:read:' . $key );

		return $single ? ( $values[0] ?? '' ) : $values;
	}
}

if ( ! function_exists( 'delete_user_meta' ) ) {
	// Like core's delete_metadata(): false when nothing matched; with a value, every row holding that value goes
	// and no other (the value arrives slashed); with none, every row of the key.
	function delete_user_meta( $user_id, $key, $value = '' ) {
		vip_sso_test_record_write( 'delete_user_meta' );

		// A test can make a key undeletable (`__meta_delete_blocked`: keys), as a failed database write would.
		if ( in_array( $key, (array) ( $GLOBALS['__meta_delete_blocked'] ?? [] ), true ) ) {
			return false;
		}

		vip_sso_test_meta_race( $key ); // before the write
		vip_sso_test_point( 'meta:delete:' . $key );
		apply_filters( 'delete_user_metadata', null, $user_id, $key, $value, false ); // Core's pre-write filter.
		$rows = vip_sso_test_meta_values( $user_id, $key );
		if ( ! $rows ) {
			return false;
		}
		$mids = vip_sso_test_meta_mids( $user_id, $key );
		if ( '' !== $value && null !== $value && false !== $value ) {
			$value = wp_unslash( $value );
			$match = false;
			foreach ( $rows as $i => $row ) {
				if ( maybe_serialize( $value ) === maybe_serialize( $row ) ) {
					$match = true;
					unset( $rows[ $i ], $mids[ $i ] );
				}
			}
			if ( ! $match ) {
				return false;
			}
		} else {
			$rows = [];
			$mids = [];
		}
		vip_sso_test_meta_store( $user_id, $key, $rows, $mids );
		return true;
	}
}

if ( ! function_exists( 'delete_metadata' ) ) {
	// Like core's delete_metadata() for users: with $delete_all, the key goes from every user's meta, whatever
	// the value (uninstall.php's use); otherwise it is delete_user_meta() on the one user.
	function delete_metadata( $meta_type, $object_id, $meta_key, $meta_value = '', $delete_all = false ) {
		vip_sso_test_record_write( 'delete_metadata' );

		if ( 'user' !== $meta_type ) {
			return false;
		}

		if ( ! $delete_all ) {
			return delete_user_meta( $object_id, $meta_key, $meta_value );
		}

		$found = false;

		foreach ( array_keys( (array) $GLOBALS['__wp_user_meta'] ) as $user_id ) {
			if ( array_key_exists( $meta_key, $GLOBALS['__wp_user_meta'][ $user_id ] ) ) {
				$found = true;
			}

			unset( $GLOBALS['__wp_user_meta'][ $user_id ][ $meta_key ], $GLOBALS['__wp_user_meta'][ $user_id ][ "\0extra\0" . $meta_key ] );
		}

		return $found;
	}
}

if ( ! function_exists( 'maybe_serialize' ) ) {
	function maybe_serialize( $data ) {
		return ( is_array( $data ) || is_object( $data ) ) ? serialize( $data ) : $data;
	}
}

if ( ! function_exists( 'add_user_meta' ) ) {
	function add_user_meta( $user_id, $key, $value, $unique = false ) {
		vip_sso_test_record_write( 'add_user_meta' );
		// A test lands another request's whole write just before this insert:
		// $GLOBALS['__before_add_user_meta'] = [ key, callable ], one shot.
		if ( isset( $GLOBALS['__before_add_user_meta'] ) && $GLOBALS['__before_add_user_meta'][0] === $key ) {
			$fire = $GLOBALS['__before_add_user_meta'][1];
			unset( $GLOBALS['__before_add_user_meta'] );
			$fire();
		}
		vip_sso_test_point( 'meta:add:' . $key );
		apply_filters( 'add_user_metadata', null, $user_id, $key, $value, $unique ); // Core's pre-write filter.
		$exists = array_key_exists( $key, $GLOBALS['__wp_user_meta'][ $user_id ] ?? [] );
		if ( $unique && $exists ) {
			return false;
		}
		// Inside the insert: core has made its unique check and the row has not landed. A request stalled here
		// lands its row afterward whatever another request wrote meanwhile, as a second row.
		vip_sso_test_point( 'meta:insert:' . $key );
		$exists = array_key_exists( $key, $GLOBALS['__wp_user_meta'][ $user_id ] ?? [] );
		// Like core: the new row's meta ID is the answer (add_metadata() returns it).
		vip_sso_test_meta_mids( $user_id, $key );
		if ( $exists ) {
			// Core adds a second row for the same key.
			$GLOBALS['__wp_user_meta'][ $user_id ][ "\0extra\0" . $key ][] = $value;
			$mids = vip_sso_test_meta_mids( $user_id, $key );
			$mid  = (int) end( $mids );
			vip_sso_test_point( 'meta:added:' . $key );
			return $mid;
		}
		$GLOBALS['__wp_user_meta'][ $user_id ][ $key ] = $value;
		$mids = vip_sso_test_meta_mids( $user_id, $key );
		$mid  = (int) end( $mids );
		vip_sso_test_point( 'meta:added:' . $key );
		// A test lands a simultaneous request's insert right after this one:
		// $GLOBALS['__after_add_user_meta'] = [ key, callable ], one shot.
		if ( isset( $GLOBALS['__after_add_user_meta'] ) && $GLOBALS['__after_add_user_meta'][0] === $key ) {
			$fire = $GLOBALS['__after_add_user_meta'][1];
			unset( $GLOBALS['__after_add_user_meta'] );
			$fire();
		}
		return $mid;
	}
}

if ( ! function_exists( 'update_meta_cache' ) ) {
	function update_meta_cache( $type, $ids ) {
		$GLOBALS['__wp_meta_cache_calls'][] = [ $type, array_values( (array) $ids ) ];
		return [];
	}
}

/**
 * Only what the plugin asks of WP_User_Query (Identity\super_admin_ids() and
 * others): role__in and login__in, each ignored when empty like core,
 * fields => 'ID', number, count_total. Every query's arguments are recorded in
 * $GLOBALS['__wp_user_queries'].
 */
if ( ! class_exists( 'WP_User_Query' ) ) {
	class WP_User_Query {
		private array $results = [];
		private int $total     = 0;

		public function __construct( array $args = [] ) {
			$GLOBALS['__wp_user_queries'][] = $args;

			// A test arms this to see a failing query.
			if ( ! empty( $GLOBALS['__wp_user_query_throws'] ) ) {
				throw new RuntimeException( 'query failed' );
			}

			$users = array_values( $GLOBALS['__wp_users'] );
			usort( $users, fn( $a, $b ) => $a->ID <=> $b->ID );

			$found = [];

			foreach ( $users as $user ) {
				if ( ! empty( $args['role__in'] ) && ! array_intersect( (array) $user->roles, (array) $args['role__in'] ) ) {
					continue;
				}
				if ( ! empty( $args['login__in'] ) && ! in_array( $user->user_login, (array) $args['login__in'], true ) ) {
					continue;
				}
				$found[] = $user;
			}

			$this->total   = count( $found );
			$found         = isset( $args['number'] ) ? array_slice( $found, 0, (int) $args['number'] ) : $found;
			$this->results = 'ID' === ( $args['fields'] ?? null ) ? array_map( fn( $user ) => (int) $user->ID, $found ) : $found;
		}

		public function get_results() {
			return $this->results;
		}

		public function get_total() {
			return $this->total;
		}
	}
}

/**
 * What Identity\enforce_binding() does at priority 19 once every identity
 * check has returned, for upstream's own match by email ($user null): record
 * the account the sign-in resolved to, which is the only account the
 * priority-20 writers act on (red-team 0.12.1 PR-04). Starts from a clean
 * request.
 */
function vip_sso_test_resolve_signing_account( $email ) {
	\WPVIP\SSO\Identity\resolved_account( null, true );
	\WPVIP\SSO\Identity\note_resolved_account( null, $email );
}

/** A sign-in as role re-application sees it: resolved at 19, applied at 20. */
function vip_sso_test_roles_sign_in( $email, array $attributes, $name_id ) {
	vip_sso_test_resolve_signing_account( $email );

	return \WPVIP\SSO\Users\reapply_roles_on_login( null, $email, $attributes, $name_id );
}

if ( ! function_exists( 'wp_roles' ) ) {
	function wp_roles() {
		return new class() {
			public function get_names() {
				return array_combine( array_keys( $GLOBALS['__wp_roles'] ), array_map( 'ucfirst', array_keys( $GLOBALS['__wp_roles'] ) ) );
			}
		};
	}
}

if ( ! function_exists( 'get_super_admins' ) ) {
	function get_super_admins() {
		$logins = [];

		foreach ( $GLOBALS['__wp_users'] as $user ) {
			if ( ! empty( $GLOBALS['__wp_super_admins'][ $user->ID ] ) ) {
				$logins[] = $user->user_login;
			}
		}

		return $logins;
	}
}

if ( ! function_exists( 'wp_schedule_single_event' ) ) {
	function wp_schedule_single_event( $timestamp, $hook ) {
		vip_sso_test_record_write( 'wp_schedule_single_event' );
		$GLOBALS['__wp_cron'][ $hook ]      = $timestamp;
		$GLOBALS['__wp_cron_blog'][ $hook ] = $GLOBALS['__wp_current_blog'] ?? 1;
		return true;
	}
}

if ( ! defined( 'MINUTE_IN_SECONDS' ) ) {
	define( 'MINUTE_IN_SECONDS', 60 );
}

// VIP Dashboard environment variables as the platform exposes them to PHP
// (Environment::get_var(), constants named VIP_ENV_VAR_<NAME>), settable per
// test through $GLOBALS['__vip_env'].
$GLOBALS['__vip_env'] = [];

if ( ! function_exists( 'vip_get_env_var' ) ) {
	function vip_get_env_var( $key, $default_value = '' ) {
		return array_key_exists( $key, $GLOBALS['__vip_env'] ) ? $GLOBALS['__vip_env'][ $key ] : $default_value;
	}
}

/**
 * A meta_query as WP_Meta_Query evaluates it, for one user's meta: nested
 * AND/OR relations of clauses with key, value and compare =, EXISTS or NOT
 * EXISTS. Values compare exactly, as a 'BINARY' type does in MySQL (the
 * shim has no collation to imitate otherwise).
 */
function vip_sso_test_meta_query_matches( array $meta, array $query ) {
	if ( isset( $query['key'] ) ) {
		$compare = strtoupper( $query['compare'] ?? ( array_key_exists( 'value', $query ) ? '=' : 'EXISTS' ) );
		$exists  = array_key_exists( $query['key'], $meta );

		if ( 'NOT EXISTS' === $compare ) {
			return ! $exists;
		}

		if ( 'EXISTS' === $compare ) {
			return $exists;
		}

		if ( '=' === $compare ) {
			return $exists && in_array( (string) $query['value'], array_map( 'strval', vip_sso_test_meta_values_of( $meta, $query['key'] ) ), true );
		}

		throw new LogicException( 'meta_query compare not in the shim: ' . $compare );
	}

	$relation = strtoupper( $query['relation'] ?? 'AND' );
	$clauses  = array_filter( $query, 'is_array' );

	foreach ( $clauses as $clause ) {
		$match = vip_sso_test_meta_query_matches( $meta, $clause );

		if ( 'OR' === $relation && $match ) {
			return true;
		}

		if ( 'AND' === $relation && ! $match ) {
			return false;
		}
	}

	return 'AND' === $relation;
}

/** Every row of one key in a user's shim meta array. */
function vip_sso_test_meta_values_of( array $meta, $key ) {
	return array_key_exists( $key, $meta ) ? array_merge( [ $meta[ $key ] ], $meta[ "\0extra\0" . $key ] ?? [] ) : [];
}

if ( ! function_exists( 'get_users' ) ) {
	/**
	 * Only what find_user_by_name_id() needs: an exact meta_key/meta_value
	 * match, one result.
	 */
	/**
	 * What the Security\\ NameID code needs: meta_key (with meta_value, an
	 * exact match; without, the key exists), include, number, fields => 'ID',
	 * and orderby ID. Counts calls that filter by meta_value, the unindexed
	 * lookup, in $GLOBALS['__wp_meta_value_scans'].
	 */
	function get_users( array $args ) {
		$GLOBALS['__wp_get_users_calls']++;
		$key     = $args['meta_key'] ?? null;
		$has_val = array_key_exists( 'meta_value', $args );
		$value   = $args['meta_value'] ?? null;
		$include = isset( $args['include'] ) ? array_map( 'intval', (array) $args['include'] ) : null;
		$users   = array_values( $GLOBALS['__wp_users'] );
		$found   = [];

		if ( $has_val ) {
			$GLOBALS['__wp_meta_value_scans'] = ( $GLOBALS['__wp_meta_value_scans'] ?? 0 ) + 1;
		}

		usort( $users, fn( $a, $b ) => ( 'DESC' === ( $args['order'] ?? 'ASC' ) ? -1 : 1 ) * ( $a->ID <=> $b->ID ) );

		foreach ( $users as $user ) {
			if ( null !== $include && ! in_array( (int) $user->ID, $include, true ) ) {
				continue;
			}
			if ( null !== $key ) {
				$meta = $GLOBALS['__wp_user_meta'][ $user->ID ] ?? [];
				if ( $has_val ? ( $meta[ $key ] ?? null ) !== $value : ! array_key_exists( $key, $meta ) ) {
					continue;
				}
			}
			if ( isset( $args['meta_query'] ) && ! vip_sso_test_meta_query_matches( $GLOBALS['__wp_user_meta'][ $user->ID ] ?? [], $args['meta_query'] ) ) {
				continue;
			}
			$found[] = 'ID' === ( $args['fields'] ?? null ) ? (int) $user->ID : $user;
			if ( isset( $args['number'] ) && count( $found ) >= (int) $args['number'] ) {
				break;
			}
		}

		return $found;
	}
}

if ( ! function_exists( 'get_site_transient' ) ) {
	function get_site_transient( $key ) {
		$row = $GLOBALS['__wp_site_transients'][ $key ] ?? null;
		if ( ! $row || ( $row['expires'] && $row['expires'] < time() ) ) {
			return false;
		}
		return $row['value'];
	}
}

// Options-table rows written with add_option(), per blog, as the database
// holds them.
$GLOBALS['__wp_option_rows']      = [];
$GLOBALS['__wp_expired_purges']   = [];

// The one `$wpdb` stand-in: models the statements src/store.php issues (a "first
// INSERT IGNORE wins" replay table and NameID claim table) for the store's own
// tests and for every caller of it. Tests call
// $GLOBALS['wpdb']->reset() in setUp().
require_once __DIR__ . '/shims/wpdb-store.php';
// The Store namespace's clock, which the shim's stall hook moves.
require_once __DIR__ . '/shims/store-clock.php';

$GLOBALS['wpdb'] = new VIP_SSO_Test_Store_Wpdb();

if ( ! function_exists( 'add_option' ) ) {
	/**
	 * Core's add_option(), as the option records depend on it (the AuthnRequest
	 * rows and the outgoing LogoutRequest rows; replay claims are table rows
	 * now):
	 *
	 * 1. Pre-check: unless the name is in `notoptions`, an existing option
	 *    returns false before any write. (Core asks get_option(); this reads
	 *    the stores directly so read counters are unchanged.)
	 * 2. The row is written; the name leaves `notoptions`, then
	 *    `add_option_{$name}` fires.
	 */
	function add_option( $name, $value = '', $deprecated = '', $autoload = null ) {
		vip_sso_test_record_write( 'add_option' );
		$blog = $GLOBALS['__wp_current_blog'];
		$row  = $GLOBALS['__wp_option_rows'][ $blog ][ $name ] ?? null;

		if ( ! isset( $GLOBALS['__wp_notoptions'][ $blog ][ $name ] ) && ( null !== $row || isset( $GLOBALS['__wp_options'][ $name ] ) ) ) {
			return false;
		}

		$GLOBALS['__wp_option_rows'][ $blog ][ $name ] = [ 'value' => $value, 'autoload' => $autoload ];
		unset( $GLOBALS['__wp_notoptions'][ $blog ][ $name ] );
		do_action( "add_option_{$name}", $name, $value );
		return true;
	}
}

if ( ! function_exists( 'do_action' ) ) {
	function do_action( $hook, ...$args ) {
		$callbacks = $GLOBALS['__wp_filters'][ $hook ] ?? [];
		ksort( $callbacks );

		foreach ( $callbacks as $priority_group ) {
			foreach ( $priority_group as $callback ) {
				$callback( ...$args );
			}
		}
	}
}

if ( ! function_exists( 'get_current_blog_id' ) ) {
	function get_current_blog_id() {
		return (int) $GLOBALS['__wp_current_blog'];
	}
}

if ( ! function_exists( 'is_main_site' ) ) {
	function is_main_site( $site_id = null ) {
		return 1 === (int) ( $site_id ?? $GLOBALS['__wp_current_blog'] );
	}
}

if ( ! function_exists( 'delete_expired_transients' ) ) {
	/** Core's DB sweep: removes _transient_ pairs whose timeout has passed. */
	function delete_expired_transients( $force_db = false ) {
		$GLOBALS['__wp_expired_purges'][] = $force_db;
		$blog = $GLOBALS['__wp_current_blog'];
		foreach ( $GLOBALS['__wp_option_rows'][ $blog ] ?? [] as $name => $row ) {
			if ( 0 === strpos( $name, '_transient_timeout_' ) && (int) $row['value'] < time() ) {
				unset( $GLOBALS['__wp_option_rows'][ $blog ][ $name ], $GLOBALS['__wp_option_rows'][ $blog ][ '_transient_' . substr( $name, 19 ) ] );
			}
		}
	}
}

if ( ! function_exists( 'set_site_transient' ) ) {
	function set_site_transient( $key, $value, $expiration = 0 ) {
		vip_sso_test_record_write( 'set_site_transient' );
		$GLOBALS['__wp_site_transients'][ $key ] = [ 'value' => $value, 'expires' => $expiration ? time() + $expiration : 0, 'ttl' => $expiration ];
		return true;
	}
}

if ( ! function_exists( 'wp_get_environment_type' ) ) {
	function wp_get_environment_type() {
		return $GLOBALS['__wp_environment_type'] ?? 'production';
	}
}

if ( ! function_exists( 'wp_strip_all_tags' ) ) {
	function wp_strip_all_tags( $text ) {
		return trim( strip_tags( (string) $text ) );
	}
}

if ( ! function_exists( 'sanitize_key' ) ) {
	// As core: lower case, then only a-z, 0-9, dash and underscore.
	function sanitize_key( $key ) {
		return is_scalar( $key ) ? preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) ) : '';
	}
}

if ( ! function_exists( 'wp_unslash' ) ) {
	function wp_unslash( $value ) {
		return is_string( $value ) ? stripslashes( $value ) : $value;
	}
}

if ( ! function_exists( 'wp_die' ) ) {
	function wp_die( $message = '', $title = '', $args = [] ) {
		throw new RuntimeException( (string) $message, (int) ( $args['response'] ?? 500 ) );
	}
}

if ( ! function_exists( 'wp_get_session_token' ) ) {
	function wp_get_session_token() {
		return $GLOBALS['__wp_session_token'] ?? '';
	}
}

if ( ! class_exists( 'WP_Session_Tokens' ) ) {
	class WP_Session_Tokens {
		private $user_id;
		public static function get_instance( $user_id ) {
			$i          = new self();
			$i->user_id = $user_id;
			return $i;
		}
		public function get( $token ) {
			return $GLOBALS['__wp_sessions'][ $this->user_id ][ $token ] ?? null;
		}
		public function get_all() {
			return array_values( $GLOBALS['__wp_sessions'][ $this->user_id ] ?? [] );
		}
		public function update( $token, $session ) {
			$GLOBALS['__wp_sessions'][ $this->user_id ][ $token ] = $session;
		}
		public function destroy( $token ) {
			unset( $GLOBALS['__wp_sessions'][ $this->user_id ][ $token ] );
		}
		public function destroy_all() {
			$GLOBALS['__wp_destroyed_all'][] = $this->user_id;

			// A test can make the call do nothing (`__reset_fail`: step name => true), as a store that failed would.
			if ( ! empty( $GLOBALS['__reset_fail']['sessions'] ) ) {
				return;
			}

			$GLOBALS['__wp_sessions'][ $this->user_id ] = [];
		}
		// The storage pair every real handler implements (protected in core).
		protected function get_sessions() {
			return $GLOBALS['__wp_sessions'][ $this->user_id ] ?? [];
		}
		protected function update_sessions( $sessions ) {
			$GLOBALS['__wp_sessions'][ $this->user_id ] = $sessions;
		}
	}
}

// Credential shims for the first-login reset (Identity\reset_account_credentials()): they record what was done and
// never write user meta, so the meta write lists other tests pin stay as they were.
if ( ! function_exists( 'wp_generate_password' ) ) {
	function wp_generate_password( $length = 12, $special_chars = true, $extra_special_chars = false ) {
		return str_repeat( 'x', (int) $length );
	}
}

if ( ! function_exists( 'wp_set_password' ) ) {
	function wp_set_password( $password, $user_id ) {
		if ( ! empty( $GLOBALS['__reset_fail']['password'] ) ) {
			throw new RuntimeException( 'wp_set_password failed' );
		}

		$GLOBALS['__wp_password_sets'][] = [ (int) $user_id, (string) $password ];
	}
}

if ( ! class_exists( 'WP_Application_Passwords' ) ) {
	class WP_Application_Passwords {
		public static function delete_all_application_passwords( $user_id ) {
			if ( ! empty( $GLOBALS['__reset_fail']['app_passwords'] ) ) {
				return new WP_Error( 'application_passwords_failed', 'failed' );
			}

			$GLOBALS['__wp_app_passwords_deleted'][] = (int) $user_id;
			return 0;
		}
	}
}

if ( ! function_exists( 'wp_redirect' ) ) {
	function wp_redirect( $url, $status = 302 ) {
		$GLOBALS['__wp_redirects'][] = $url;
		throw new RuntimeException( 'redirect:' . $url );
	}
}

if ( ! function_exists( 'wp_safe_redirect' ) ) {
	function wp_safe_redirect( $url, $status = 302 ) {
		wp_redirect( $url, $status );
	}
}

if ( ! function_exists( 'is_user_logged_in' ) ) {
	function is_user_logged_in() {
		return get_current_user_id() > 0;
	}
}

if ( ! function_exists( 'wp_get_current_user' ) ) {
	function wp_get_current_user() {
		foreach ( $GLOBALS['__wp_users'] as $user ) {
			if ( $user->ID === get_current_user_id() ) {
				return $user;
			}
		}
		return new WP_User( get_current_user_id(), '' );
	}
}

if ( ! function_exists( 'wp_destroy_current_session' ) ) {
	function wp_destroy_current_session() {
		$GLOBALS['__wp_current_session_destroyed'] = true;
	}
}

if ( ! function_exists( 'wp_clear_auth_cookie' ) ) {
	function wp_clear_auth_cookie() {
		$GLOBALS['__wp_cookie_cleared'] = true;
	}
}

if ( ! function_exists( 'wp_set_current_user' ) ) {
	function wp_set_current_user( $id ) {
		$GLOBALS['__wp_current_user_id'] = (int) $id;
	}
}

require_once __DIR__ . '/shims/upstream-instance.php';
require_once __DIR__ . '/shims/telemetry-recorder.php';

if ( ! function_exists( 'get_current_user_id' ) ) {
	function get_current_user_id() {
		// A test arms __wp_core_unresolved to behave like core while it resolves the user:
		// the user is not set yet, so the call runs determine_current_user again.
		if ( ! empty( $GLOBALS['__wp_core_unresolved'] ) ) {
			$GLOBALS['__wp_core_depth'] = (int) ( $GLOBALS['__wp_core_depth'] ?? 0 ) + 1;

			if ( $GLOBALS['__wp_core_depth'] > 8 ) {
				throw new RuntimeException( 'determine_current_user recursion: get_current_user_id() called while the user is unresolved' );
			}

			try {
				apply_filters( 'determine_current_user', false );
			} finally {
				--$GLOBALS['__wp_core_depth'];
			}
		}

		return (int) ( $GLOBALS['__wp_current_user_id'] ?? 0 );
	}
}

if ( ! function_exists( 'get_current_network_id' ) ) {
	function get_current_network_id() {
		return 1;
	}
}

if ( ! function_exists( 'absint' ) ) {
	function absint( $value ) {
		return abs( (int) $value );
	}
}

if ( ! function_exists( 'update_option' ) ) {
	function update_option( $name, $value, $autoload = null ) {
		vip_sso_test_record_write( 'update_option' );
		// The autoload flag each option was last written with (the census options are not autoloaded).
		$GLOBALS['__wp_option_autoload'][ $name ] = $autoload;
		$GLOBALS['__wp_option_writes'][]          = $name;
		// A row add_option() wrote is updated in place, as in the database.
		$blog = $GLOBALS['__wp_current_blog'];
		if ( isset( $GLOBALS['__wp_option_rows'][ $blog ][ $name ] ) ) {
			$old = $GLOBALS['__wp_option_rows'][ $blog ][ $name ]['value'];
			$GLOBALS['__wp_option_rows'][ $blog ][ $name ] = [ 'value' => $value, 'autoload' => $autoload ?? $GLOBALS['__wp_option_rows'][ $blog ][ $name ]['autoload'] ];
			if ( $old !== $value ) {
				do_action( "update_option_{$name}", $old, $value, $name ); // Core's post-write action (PA-vip-sso-220).
			}
			return true;
		}
		$old                              = $GLOBALS['__wp_options'][ $name ] ?? false;
		$GLOBALS['__wp_options'][ $name ] = $value;
		if ( $old !== $value ) {
			do_action( "update_option_{$name}", $old, $value, $name );
		}
		return true;
	}
}

if ( ! function_exists( 'update_site_option' ) ) {
	function update_site_option( $name, $value ) {
		vip_sso_test_record_write( 'update_site_option' );
		$GLOBALS['__wp_option_writes'][] = $name; // By name, for the census job's write counts.

		// Core's update_network_option() reads the old value first; a name the network `notoptions` entry lists
		// reads as absent, so core takes add_network_option(), which INSERTs a row (a second one when the row
		// exists) and drops the name from the list. Each insert is counted by name (0.14.0 V1-05).
		$blog = vip_sso_test_cache_blog( 'site-options' );
		if ( isset( $GLOBALS['__wp_object_cache'][ $blog ]['site-options']['1:notoptions'][ $name ] ) || ! array_key_exists( $name, $GLOBALS['__wp_site_options'] ?? [] ) ) {
			$GLOBALS['__wp_site_option_inserts'][ $name ] = ( $GLOBALS['__wp_site_option_inserts'][ $name ] ?? 0 ) + 1;
			unset( $GLOBALS['__wp_object_cache'][ $blog ]['site-options']['1:notoptions'][ $name ] );
		}

		$GLOBALS['__wp_site_options'][ $name ] = $value;
		return true;
	}
}

if ( ! function_exists( 'wp_next_scheduled' ) ) {
	function wp_next_scheduled( $hook ) {
		return $GLOBALS['__wp_cron'][ $hook ] ?? false;
	}
}

if ( ! function_exists( 'wp_schedule_event' ) ) {
	function wp_schedule_event( $timestamp, $recurrence, $hook ) {
		vip_sso_test_record_write( 'wp_schedule_event' );
		$GLOBALS['__wp_cron'][ $hook ]      = $timestamp;
		$GLOBALS['__wp_cron_blog'][ $hook ] = $GLOBALS['__wp_current_blog'] ?? 1; // The site whose cron table took it.
		return true;
	}
}

if ( ! function_exists( 'is_admin' ) ) {
	/** An administration request, set by a test with $GLOBALS['__wp_is_admin']. */
	function is_admin() {
		return ! empty( $GLOBALS['__wp_is_admin'] );
	}
}

if ( ! function_exists( 'wp_doing_cron' ) ) {
	/** A cron request, set by a test with $GLOBALS['__wp_doing_cron']. */
	function wp_doing_cron() {
		return ! empty( $GLOBALS['__wp_doing_cron'] );
	}
}

if ( ! function_exists( 'wp_clear_scheduled_hook' ) ) {
	function wp_clear_scheduled_hook( $hook ) {
		vip_sso_test_record_write( 'wp_clear_scheduled_hook' );
		unset( $GLOBALS['__wp_cron'][ $hook ] );
		return 1;
	}
}

if ( ! function_exists( 'wp_unschedule_hook' ) ) {
	// Core's: every event of a hook on the current site, whatever its
	// arguments. Each call is recorded as [ blog, hook ].
	function wp_unschedule_hook( $hook ) {
		vip_sso_test_record_write( 'wp_unschedule_hook' );
		$GLOBALS['__wp_unscheduled_hooks'][] = [ $GLOBALS['__wp_current_blog'], $hook ];
		unset( $GLOBALS['__wp_cron'][ $hook ] );
		return 1;
	}
}

if ( ! function_exists( 'wp_unschedule_event' ) ) {
	function wp_unschedule_event( $timestamp, $hook ) {
		vip_sso_test_record_write( 'wp_unschedule_event' );
		unset( $GLOBALS['__wp_cron'][ $hook ] );
		return true;
	}
}

if ( ! function_exists( 'add_action' ) ) {
	function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
		if ( is_string( $callback ) ) {
			$GLOBALS['__wp_action_args'][ $hook ][ $callback ] = $args;
		}
		return add_filter( $hook, $callback, $priority );
	}
}

/**
 * Queue of canned HTTP responses. Nothing in the plugin sends a request, so
 * tests assert the queue stays unused. Each entry is
 * either a WP_Error or [ 'code' => int, 'body' => string ]. Requests are
 * recorded in $GLOBALS['__wp_http_requests'] so tests can assert on the
 * GraphQL document and headers actually sent.
 */
$GLOBALS['__wp_http_responses'] = [];
$GLOBALS['__wp_http_requests']  = [];
$GLOBALS['__wp_cron']           = [];

if ( ! function_exists( 'wp_remote_post' ) ) {
	function wp_remote_post( $url, $args = [] ) {
		vip_sso_test_record_write( 'wp_remote_post' );
		$GLOBALS['__wp_http_requests'][] = [ 'url' => $url, 'args' => $args ];

		if ( empty( $GLOBALS['__wp_http_responses'] ) ) {
			return new WP_Error( 'no_canned_response', 'Test made an unexpected HTTP request.' );
		}

		return array_shift( $GLOBALS['__wp_http_responses'] );
	}
}

if ( ! function_exists( 'wp_safe_remote_post' ) ) {
	/**
	 * Shares the canned-response queue with wp_remote_post(); the URL is not
	 * validated.
	 */
	function wp_safe_remote_post( $url, $args = [] ) {
		vip_sso_test_record_write( 'wp_safe_remote_post' );
		$GLOBALS['__wp_http_requests'][] = [ 'url' => $url, 'args' => $args, 'safe' => true ];

		if ( empty( $GLOBALS['__wp_http_responses'] ) ) {
			return new WP_Error( 'no_canned_response', 'Test made an unexpected HTTP request.' );
		}

		return array_shift( $GLOBALS['__wp_http_responses'] );
	}
}

if ( ! function_exists( 'wp_remote_request' ) ) {
	function wp_remote_request( $url, $args = [] ) {
		vip_sso_test_record_write( 'wp_remote_request' );
		$GLOBALS['__wp_http_requests'][] = [ 'url' => $url, 'args' => $args ];
		return new WP_Error( 'no_canned_response', 'Test made an unexpected HTTP request.' );
	}
}

if ( ! function_exists( 'wp_remote_get' ) ) {
	function wp_remote_get( $url, $args = [] ) {
		vip_sso_test_record_write( 'wp_remote_get' );
		$GLOBALS['__wp_http_requests'][] = [ 'url' => $url, 'args' => $args ];
		return new WP_Error( 'no_canned_response', 'Test made an unexpected HTTP request.' );
	}
}

if ( ! function_exists( 'wp_remote_head' ) ) {
	function wp_remote_head( $url, $args = [] ) {
		vip_sso_test_record_write( 'wp_remote_head' );
		$GLOBALS['__wp_http_requests'][] = [ 'url' => $url, 'args' => $args ];
		return new WP_Error( 'no_canned_response', 'Test made an unexpected HTTP request.' );
	}
}

if ( ! function_exists( 'delete_option' ) ) {
	function delete_option( $name ) {
		vip_sso_test_record_write( 'delete_option' );
		unset( $GLOBALS['__wp_options'][ $name ] );
		// A row add_option() wrote goes too (the managed SP keypair is added, then deleted).
		unset( $GLOBALS['__wp_option_rows'][ $GLOBALS['__wp_current_blog'] ][ $name ] );
		return true;
	}
}

if ( ! function_exists( 'add_site_option' ) ) {
	/** Core's add_network_option(): add-only, false when the network option exists. */
	function add_site_option( $name, $value ) {
		vip_sso_test_record_write( 'add_site_option' );

		if ( array_key_exists( $name, $GLOBALS['__wp_site_options'] ?? [] ) ) {
			return false;
		}

		$GLOBALS['__wp_site_options'][ $name ] = $value;
		return true;
	}
}

if ( ! function_exists( 'delete_site_option' ) ) {
	function delete_site_option( $name ) {
		vip_sso_test_record_write( 'delete_site_option' );
		unset( $GLOBALS['__wp_site_options'][ $name ] );
		return true;
	}
}

if ( ! function_exists( 'set_transient' ) ) {
	function set_transient( $key, $value, $expiration = 0 ) {
		vip_sso_test_record_write( 'set_transient' );
		$GLOBALS['__wp_transients'][ $key ]     = $value;
		$GLOBALS['__wp_transient_ttls'][ $key ] = $expiration;
		return true;
	}
}

// The rest of the transient API (uninstall deletes the 0.13.x notice cache,
// vip_sso_unbound_admins, by name). A delete is
// a write, and is recorded as one. `__wp_transient_ttls` holds the expiration
// each key was last set with (a site transient keeps its own, as `ttl`).
if ( ! function_exists( 'get_transient' ) ) {
	function get_transient( $key ) {
		return array_key_exists( $key, $GLOBALS['__wp_transients'] ?? [] ) ? $GLOBALS['__wp_transients'][ $key ] : false;
	}
}

if ( ! function_exists( 'delete_transient' ) ) {
	function delete_transient( $key ) {
		vip_sso_test_record_write( 'delete_transient' );
		$had = array_key_exists( $key, $GLOBALS['__wp_transients'] ?? [] );
		unset( $GLOBALS['__wp_transients'][ $key ] );
		return $had;
	}
}

if ( ! function_exists( 'delete_site_transient' ) ) {
	function delete_site_transient( $key ) {
		vip_sso_test_record_write( 'delete_site_transient' );
		$had = isset( $GLOBALS['__wp_site_transients'][ $key ] );
		unset( $GLOBALS['__wp_site_transients'][ $key ] );
		return $had;
	}
}

// Role definitions, as wp_roles() would load them from the user_roles
// option: slug => capability list. Tests replace this to add or drop roles.
$GLOBALS['__wp_roles'] = [
	'administrator' => [ 'manage_options' => true, 'edit_posts' => true, 'read' => true ],
	'editor'        => [ 'edit_posts' => true, 'edit_others_posts' => true, 'read' => true ],
	'author'        => [ 'edit_posts' => true, 'read' => true ],
	'contributor'   => [ 'edit_posts' => true, 'read' => true ],
	'subscriber'    => [ 'read' => true ],
];
// The defaults above, kept where no test can overwrite them: the reset hook
// (tests/shims/reset-between-tests.php) puts them back after every test.
define( 'VIP_SSO_TEST_DEFAULT_ROLES', $GLOBALS['__wp_roles'] );

if ( ! class_exists( 'WP_Role' ) ) {
	class WP_Role {
		public $name;
		public $capabilities;
		public function __construct( $role, $capabilities ) {
			$this->name         = $role;
			$this->capabilities = $capabilities;
		}
		public function has_cap( $cap ) {
			return ! empty( $this->capabilities[ $cap ] );
		}
	}
}

if ( ! function_exists( 'get_role' ) ) {
	function get_role( $role ) {
		return isset( $GLOBALS['__wp_roles'][ $role ] ) ? new WP_Role( $role, $GLOBALS['__wp_roles'][ $role ] ) : null;
	}
}

if ( ! function_exists( 'wp_remote_retrieve_response_code' ) ) {
	function wp_remote_retrieve_response_code( $response ) {
		return is_array( $response ) ? ( $response['code'] ?? 0 ) : 0;
	}
}

if ( ! function_exists( 'wp_remote_retrieve_body' ) ) {
	function wp_remote_retrieve_body( $response ) {
		return is_array( $response ) ? ( $response['body'] ?? '' ) : '';
	}
}

if ( ! defined( 'HOUR_IN_SECONDS' ) ) {
	define( 'HOUR_IN_SECONDS', 3600 );
}

require_once dirname( __DIR__ ) . '/src/namespace.php';
require_once dirname( __DIR__ ) . '/src/config.php';
require_once dirname( __DIR__ ) . '/src/users.php';
require_once dirname( __DIR__ ) . '/src/store.php';
// Absent on the base commit, where the new tests must fail one by one, not stop the run.
if ( is_file( dirname( __DIR__ ) . '/src/sp-key.php' ) ) {
	require_once dirname( __DIR__ ) . '/src/sp-key.php';
}
// Likewise absent on the base commit.
if ( is_file( dirname( __DIR__ ) . '/src/sp-signing-key.php' ) ) {
	require_once dirname( __DIR__ ) . '/src/sp-signing-key.php';
}
require_once dirname( __DIR__ ) . '/src/security.php';
require_once __DIR__ . '/shims/two-factor-cookie.php';
require_once dirname( __DIR__ ) . '/src/two-factor.php';
require_once dirname( __DIR__ ) . '/src/two-factor-setup.php';
require_once __DIR__ . '/shims/sign-in-binding-cookie.php';
require_once dirname( __DIR__ ) . '/src/sign-in-binding.php';
require_once dirname( __DIR__ ) . '/src/audience-binding.php';
require_once dirname( __DIR__ ) . '/src/covering-signature.php';
require_once dirname( __DIR__ ) . '/src/sp-metadata.php';
require_once dirname( __DIR__ ) . '/src/support.php';
require_once dirname( __DIR__ ) . '/src/identity.php';
require_once dirname( __DIR__ ) . '/src/idps.php';
require_once __DIR__ . '/shims/idps-registry.php';
require_once dirname( __DIR__ ) . '/src/census.php';
require_once dirname( __DIR__ ) . '/src/login.php';
require_once __DIR__ . '/shims/upstream-redirection.php';
require_once dirname( __DIR__ ) . '/src/legacy-cleanup.php';
require_once dirname( __DIR__ ) . '/src/preflight.php';
require_once dirname( __DIR__ ) . '/src/jetpack.php';
