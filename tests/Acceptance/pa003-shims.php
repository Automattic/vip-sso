<?php
/**
 * PA-vip-sso-003 acceptance tests: WordPress shims the preflight needs that
 * tests/bootstrap.php does not have on main (screening r1 lists them: role
 * lookups, delete_option, set_transient, wp_remote_get/request).
 *
 * Every shim is guarded with function_exists/class_exists, so when the
 * developer extends tests/bootstrap.php (in scope per screening r1), those
 * definitions win and these become no-ops. Integration points SecUnit should
 * reconcile at merge, if the dev's shim reads a different store:
 *   - roles:          $GLOBALS['__wp_roles']   role => [ cap => true ]
 *   - write spies:    $GLOBALS['__pa003_writes'][] = [ function, args ]
 *   - hook registry:  $GLOBALS['wp_filter'][ hook ]->callbacks (WP_Hook shape)
 *
 * Written by PresAux QA from the ticket, not from the implementation.
 */

$GLOBALS['__wp_roles']     = $GLOBALS['__wp_roles'] ?? [];
$GLOBALS['__pa003_writes'] = $GLOBALS['__pa003_writes'] ?? [];

if ( ! function_exists( 'pa003_record_write' ) ) {
	function pa003_record_write( string $fn, array $args ) {
		$GLOBALS['__pa003_writes'][] = [ $fn, $args ];
	}
}

// ---- roles -------------------------------------------------------------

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

if ( ! class_exists( 'WP_Roles' ) ) {
	class WP_Roles {
		public $roles        = [];
		public $role_objects = [];
		public $role_names   = [];
		public function __construct() {
			foreach ( $GLOBALS['__wp_roles'] as $name => $caps ) {
				$this->roles[ $name ]        = [ 'name' => ucfirst( $name ), 'capabilities' => $caps ];
				$this->role_objects[ $name ] = new WP_Role( $name, $caps );
				$this->role_names[ $name ]   = ucfirst( $name );
			}
		}
		public function is_role( $role ) {
			return isset( $this->roles[ $role ] );
		}
		public function get_role( $role ) {
			return $this->role_objects[ $role ] ?? null;
		}
		public function get_names() {
			return $this->role_names;
		}
	}
}

if ( ! function_exists( 'wp_roles' ) ) {
	function wp_roles() {
		return new WP_Roles(); // rebuilt per call so tests can change $GLOBALS['__wp_roles']
	}
}

if ( ! function_exists( 'get_role' ) ) {
	function get_role( $role ) {
		return wp_roles()->get_role( $role );
	}
}

// get_editable_roles() is deliberately not shimmed here: tests/AdminSanitizeTest.php
// defines a fixed one and must keep it (an earlier draft of this file broke
// eight of its tests by defining it first).

// ---- hook registry -----------------------------------------------------

if ( ! class_exists( 'WP_Hook' ) ) {
	class WP_Hook {
		public $callbacks = [];
	}
}

if ( ! function_exists( 'has_filter' ) ) {
	function has_filter( $hook, $callback = false ) {
		$groups = $GLOBALS['__wp_filters'][ $hook ] ?? [];
		if ( false === $callback ) {
			return ! empty( $groups );
		}
		foreach ( $groups as $priority => $callbacks ) {
			foreach ( $callbacks as $cb ) {
				if ( $cb === $callback ) {
					return $priority;
				}
			}
		}
		return false;
	}
}

if ( ! function_exists( 'has_action' ) ) {
	function has_action( $hook, $callback = false ) {
		return has_filter( $hook, $callback );
	}
}

// ---- write spies (functions bootstrap.php lacks on main) -----------------

if ( ! function_exists( 'delete_option' ) ) {
	function delete_option( $name ) {
		pa003_record_write( 'delete_option', func_get_args() );
		unset( $GLOBALS['__wp_options'][ $name ] );
		return true;
	}
}

if ( ! function_exists( 'delete_site_option' ) ) {
	function delete_site_option( $name ) {
		pa003_record_write( 'delete_site_option', func_get_args() );
		unset( $GLOBALS['__wp_site_options'][ $name ] );
		return true;
	}
}

if ( ! function_exists( 'add_site_option' ) ) {
	function add_site_option( $name, $value ) {
		pa003_record_write( 'add_site_option', func_get_args() );
		$GLOBALS['__wp_site_options'][ $name ] = $value;
		return true;
	}
}

if ( ! function_exists( 'get_transient' ) ) {
	function get_transient( $key ) {
		return $GLOBALS['__pa003_transients'][ $key ] ?? false;
	}
}

if ( ! function_exists( 'set_transient' ) ) {
	function set_transient( $key, $value, $expiration = 0 ) {
		pa003_record_write( 'set_transient', func_get_args() );
		$GLOBALS['__pa003_transients'][ $key ] = $value;
		return true;
	}
}

if ( ! function_exists( 'delete_transient' ) ) {
	function delete_transient( $key ) {
		pa003_record_write( 'delete_transient', func_get_args() );
		unset( $GLOBALS['__pa003_transients'][ $key ] );
		return true;
	}
}

if ( ! function_exists( 'delete_site_transient' ) ) {
	function delete_site_transient( $key ) {
		pa003_record_write( 'delete_site_transient', func_get_args() );
		unset( $GLOBALS['__wp_site_transients'][ $key ] );
		return true;
	}
}

if ( ! function_exists( 'wp_remote_get' ) ) {
	function wp_remote_get( $url, $args = [] ) {
		pa003_record_write( 'wp_remote_get', func_get_args() );
		$GLOBALS['__wp_http_requests'][] = [ 'url' => $url, 'args' => $args ];
		return new WP_Error( 'no_canned_response', 'Test made an unexpected HTTP request.' );
	}
}

if ( ! function_exists( 'wp_remote_request' ) ) {
	function wp_remote_request( $url, $args = [] ) {
		pa003_record_write( 'wp_remote_request', func_get_args() );
		$GLOBALS['__wp_http_requests'][] = [ 'url' => $url, 'args' => $args ];
		return new WP_Error( 'no_canned_response', 'Test made an unexpected HTTP request.' );
	}
}

if ( ! function_exists( 'wp_remote_head' ) ) {
	function wp_remote_head( $url, $args = [] ) {
		pa003_record_write( 'wp_remote_head', func_get_args() );
		$GLOBALS['__wp_http_requests'][] = [ 'url' => $url, 'args' => $args ];
		return new WP_Error( 'no_canned_response', 'Test made an unexpected HTTP request.' );
	}
}

if ( ! function_exists( 'wp_safe_remote_get' ) ) {
	function wp_safe_remote_get( $url, $args = [] ) {
		return wp_remote_get( $url, $args );
	}
}

if ( ! function_exists( 'wp_safe_remote_post' ) ) {
	function wp_safe_remote_post( $url, $args = [] ) {
		return wp_remote_post( $url, $args );
	}
}

if ( ! function_exists( 'wp_clear_scheduled_hook' ) ) {
	function wp_clear_scheduled_hook( $hook ) {
		pa003_record_write( 'wp_clear_scheduled_hook', func_get_args() );
		unset( $GLOBALS['__wp_cron'][ $hook ] );
		return 0;
	}
}

if ( ! function_exists( 'delete_user_option' ) ) {
	function delete_user_option( $user_id, $key ) {
		pa003_record_write( 'delete_user_option', func_get_args() );
		return true;
	}
}

if ( ! function_exists( 'update_user_option' ) ) {
	function update_user_option( $user_id, $key, $value ) {
		pa003_record_write( 'update_user_option', func_get_args() );
		return true;
	}
}
