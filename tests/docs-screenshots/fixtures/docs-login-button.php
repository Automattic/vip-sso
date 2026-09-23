<?php
/**
 * Plugin Name: docs screenshot: restyled SSO login button
 *
 * The two filters from docs/guides/login-button.md, verbatim in effect.
 * capture.js copies this file into client-mu-plugins/ on the 8095 instance
 * for the login-button-2 capture and removes it afterwards. Screenshot
 * fixture only - never deployed.
 */

declare( strict_types = 1 );

add_filter( 'wpsimplesaml_log_in_text', function ( string $text ): string {
	return 'Sign in with Example Corp';
} );

add_filter( 'vip_sso_login_button_classes', function ( array $classes ): array {
	$classes[] = 'button-primary';

	return $classes;
} );
