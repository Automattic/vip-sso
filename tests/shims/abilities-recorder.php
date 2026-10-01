<?php
/**
 * Just enough of the Abilities API (WP 6.9+) and capabilities to load
 * src/abilities.php in a unit test: registrations are recorded, not
 * validated, and current_user_can() answers from a settable list.
 *
 * Core's own behavior (input and output schema validation, the permission
 * error, the REST run endpoint) is real only on the e2e stack; see
 * tests/e2e/specs/cli-and-abilities.spec.js.
 */

$GLOBALS['__wp_abilities']        = $GLOBALS['__wp_abilities'] ?? [];
$GLOBALS['__wp_ability_category'] = $GLOBALS['__wp_ability_category'] ?? [];
$GLOBALS['__wp_user_caps']        = $GLOBALS['__wp_user_caps'] ?? [];

if ( ! function_exists( 'wp_register_ability' ) ) {
	function wp_register_ability( $name, $args ) {
		$GLOBALS['__wp_abilities'][ $name ] = $args;
		return $args;
	}
}

if ( ! function_exists( 'wp_register_ability_category' ) ) {
	function wp_register_ability_category( $slug, $args ) {
		$GLOBALS['__wp_ability_category'][ $slug ] = $args;
		return $args;
	}
}

if ( ! function_exists( 'current_user_can' ) ) {
	function current_user_can( $capability ) {
		return in_array( $capability, $GLOBALS['__wp_user_caps'], true );
	}
}
