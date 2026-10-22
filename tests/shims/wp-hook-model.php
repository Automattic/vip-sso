<?php
/**
 * A faithful model of core's WP_Hook registry for the tests that need hook
 * order, not just hook membership (PA-vip-sso-098).
 *
 * The bootstrap's default hook shim keeps a flat priority => list array, which
 * cannot show where a callback sits inside its priority or what key it has.
 * Core keeps $wp_filter[ hook ] as a WP_Hook whose public $callbacks is
 * priority => [ id => [ 'function' => ..., 'accepted_args' => n ] ]; add_filter()
 * appends to the END of the priority (or overwrites the same id in place), and
 * the id of a string callback is the string, of a closure its object hash.
 *
 * A hook uses this model only when a test puts a VipSsoTestWpHook in
 * $GLOBALS['wp_filter'][ hook ]; the bootstrap's add_filter, remove_filter,
 * has_filter and apply_filters then route to it. Every other hook, and every
 * other test, keeps the flat shim. Test-only, never shipped.
 */

if ( ! class_exists( 'WP_Hook' ) ) {
	class WP_Hook {
		public $callbacks = [];
	}
}

if ( ! class_exists( 'VipSsoTestWpHook' ) ) {
	class VipSsoTestWpHook extends WP_Hook {
		/** Core's _wp_filter_build_unique_id() for the callback kinds the tests use. */
		public static function id( $callback ) {
			if ( is_string( $callback ) ) {
				return $callback;
			}

			if ( is_object( $callback ) ) {
				return spl_object_hash( $callback );
			}

			return is_object( $callback[0] ) ? spl_object_hash( $callback[0] ) . $callback[1] : $callback[0] . '::' . $callback[1];
		}

		public function add( $callback, $priority, $accepted_args = 1 ) {
			$this->callbacks[ $priority ][ self::id( $callback ) ] = [
				'function'      => $callback,
				'accepted_args' => $accepted_args,
			];
			ksort( $this->callbacks );
		}

		public function remove( $callback, $priority ) {
			$id = self::id( $callback );

			if ( ! isset( $this->callbacks[ $priority ][ $id ] ) ) {
				return false;
			}

			unset( $this->callbacks[ $priority ][ $id ] );

			if ( [] === $this->callbacks[ $priority ] ) {
				unset( $this->callbacks[ $priority ] );
			}

			return true;
		}

		/** Core's has_filter( $hook, $callback ): the priority, or false. */
		public function priority_of( $callback ) {
			$id = self::id( $callback );

			foreach ( $this->callbacks as $priority => $group ) {
				if ( isset( $group[ $id ] ) ) {
					return $priority;
				}
			}

			return false;
		}

		public function run( $value, array $args ) {
			ksort( $this->callbacks );

			foreach ( $this->callbacks as $group ) {
				foreach ( $group as $entry ) {
					$value = ( $entry['function'] )( $value, ...$args );
				}
			}

			return $value;
		}
	}
}
