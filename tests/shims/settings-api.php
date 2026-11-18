<?php
/**
 * Core's Settings API registry, enough for upstream's real settings_fields()
 * to register its fields into $wp_settings_fields as core does (in order,
 * keyed by page, section and field ID). Only for a test in a separate
 * process.
 */

if ( ! function_exists( 'add_settings_section' ) ) {
	function add_settings_section( $id, $title, $callback, $page, $args = [] ) {
		$GLOBALS['wp_settings_sections'][ $page ][ $id ] = compact( 'id', 'title', 'callback' );
	}
}

if ( ! function_exists( 'add_settings_field' ) ) {
	function add_settings_field( $id, $title, $callback, $page, $section = 'default', $args = [] ) {
		$GLOBALS['wp_settings_fields'][ $page ][ $section ][ $id ] = [
			'id'       => $id,
			'title'    => $title,
			'callback' => $callback,
			'args'     => $args,
		];
	}
}

if ( ! function_exists( 'register_setting' ) ) {
	function register_setting( $group, $name, $args = [] ) {
		$GLOBALS['__wp_registered_settings'][ $group ][] = $name;
	}
}

if ( ! function_exists( 'disabled' ) ) {
	function disabled( $disabled, $current = true, $display = true ) {
		$result = (string) $disabled === (string) $current ? " disabled='disabled'" : '';
		if ( $display ) {
			echo $result; // phpcs:ignore
		}
		return $result;
	}
}

if ( ! function_exists( 'selected' ) ) {
	function selected( $selected, $current = true, $display = true ) {
		$result = (string) $selected === (string) $current ? " selected='selected'" : '';
		if ( $display ) {
			echo $result; // phpcs:ignore
		}
		return $result;
	}
}

if ( ! function_exists( 'checked' ) ) {
	function checked( $checked, $current = true, $display = true ) {
		$result = (string) $checked === (string) $current ? " checked='checked'" : '';
		if ( $display ) {
			echo $result; // phpcs:ignore
		}
		return $result;
	}
}

if ( ! function_exists( 'esc_url_raw' ) ) {
	function esc_url_raw( $url ) {
		return (string) $url;
	}
}

if ( ! function_exists( 'esc_html_e' ) ) {
	function esc_html_e( $text, $domain = 'default' ) {
		echo esc_html( $text ); // phpcs:ignore
	}
}
