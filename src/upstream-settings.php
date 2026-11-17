<?php
/**
 * Allow-lists for upstream's two enumerated settings (PA-vip-sso-070,
 * A1 review packet Q8).
 *
 * Upstream registers `sso_enabled` and `sso_role_management` with the
 * sanitize callback 'sanitize_text', a function that does not exist, so
 * WordPress hooks nothing and any string was stored. Both options are
 * choices from a fixed list, and every consumer compares them strictly
 * against those words, so an odd value was harmless but meant "off" in a
 * way nobody chose. This file adds the missing sanitizers from VIP SSO,
 * never by editing vendor/.
 *
 * Hook: `sanitize_option_{$option}` at priority 20 (VIP over upstream, whose
 * own callbacks sit at 10). Core runs it on every write path:
 *
 * - per-site `update_option()` and `add_option()` (options.php, WP-CLI
 *   `wp option update`);
 * - network `update_site_option()` and `add_site_option()`, which call
 *   `sanitize_option()` in update_network_option() and
 *   add_network_option(), so Network Settings and `wp site option update`
 *   get the same result. Upstream's own network save also runs
 *   sanitize_text_field() first; that is harmless ahead of this check.
 *
 * Order against the other gates: the PA-047/058 trust gate
 * (src/idp-trust.php, priority 1 on `sanitize_option_*` and
 * `pre_update_option_*`) guards `sso_idp_metadata` and `sso_sp_base` only
 * (IdpTrust\trust_options()); neither of these options is a trust input, so
 * the two never act on the same option. This sanitizer is not mode gated and
 * not capability gated: an unsupported value is refused for everyone,
 * including WP-CLI and Super Admins.
 *
 * A value outside the list keeps the value already stored for the option
 * (the network option in network mode, the site option otherwise), and ''
 * when nothing is stored, plus one settings error and one
 * `config_value_ignored` audit line naming the option (never the value).
 * A value stored before this release is left alone: reads are unchanged.
 *
 * Locked SSO Status (PA-vip-sso-076): while VIP_SAML_FORCE decides forced SSO
 * (Admin\is_field_locked( 'sso_enabled' )), `sso_enabled` is not in effect and the
 * settings screen disables the select. Whatever is submitted then keeps the
 * stored value, checked before the allow-list so a disabled control (which
 * posts nothing, or '' from Network Settings) cannot blank it. A different
 * non-empty string, as from WP-CLI or a crafted post, also shows one settings
 * error and one `config_value_ignored` line naming the option. This is the
 * "field is locked, do not store" rule of PA-vip-sso-074 for an upstream
 * option, which is not in VIP's settings array.
 */

namespace WPVIP\SSO\UpstreamSettings;

use WPVIP\SSO\Admin;
use WPVIP\SSO\Config;

/** After upstream's register_setting() sanitizers (10); VIP's priority over upstream. */
const PRIORITY = 20;

/**
 * Allowed values and the label a refusal names, by option.
 *
 * @return array<string, array{values: string[], label: string}>
 */
function settings() {
	return array(
		'sso_enabled'         => array(
			'values' => array( '', 'link', 'force' ),
			'label'  => 'SSO Status',
		),
		'sso_role_management' => array(
			'values' => array( '', 'enabled', 'forced' ),
			'label'  => 'SSO Role Management',
		),
	);
}

/**
 * Register the sanitizers. Called from vip-sso.php.
 */
function bootstrap() {
	foreach ( array_keys( settings() ) as $option ) {
		add_filter( 'sanitize_option_' . $option, __NAMESPACE__ . '\\sanitize', PRIORITY, 2 );
	}

	// A stored empty SSO Base URL reads as the default (PA-vip-sso-081).
	add_filter( 'option_sso_sp_base', 'WPVIP\\SSO\\Config\\default_blank_sp_base', PRIORITY );
	add_filter( 'site_option_sso_sp_base', 'WPVIP\\SSO\\Config\\default_blank_sp_base', PRIORITY );
}

/**
 * Filter callback for `sanitize_option_sso_enabled` and
 * `sanitize_option_sso_role_management`.
 *
 * @param mixed  $value  Submitted value.
 * @param string $option Option name.
 * @return string The value when it is on the list, else the stored value
 *                ('' when none is stored).
 */
function sanitize( $value, $option = '' ) {
	$settings = settings();

	if ( ! isset( $settings[ $option ] ) ) {
		return $value;
	}

	if ( 'sso_enabled' === $option && Admin\is_field_locked( 'sso_enabled' ) ) {
		return keep_locked( $value, $option, $settings[ $option ]['label'] );
	}

	if ( is_string( $value ) && in_array( $value, $settings[ $option ]['values'], true ) ) {
		return $value;
	}

	refuse( $option, $settings[ $option ]['label'] );

	return stored( $option );
}

/**
 * A locked option keeps its stored value. Quiet for the submissions a
 * disabled control makes (null, '', or the stored value itself).
 *
 * @param mixed  $value  Submitted value.
 * @param string $option Option name.
 * @param string $label  Field label shown in the message.
 * @return string The stored value.
 */
function keep_locked( $value, $option, $label ) {
	$stored = stored( $option );

	if ( null !== $value && '' !== $value && $value !== $stored ) {
		Admin\report_setting_error(
			'vip_sso_' . $option . '_locked',
			sprintf( '%s was not changed: it is managed by VIP_SAML_FORCE', $label )
		);

		// A refused save is an act by a signed-in administrator: one line each time, not once per hour.
		Config\log_once( 'config_value_ignored', $option, array(), true );
	}

	return $stored;
}

/**
 * The value stored for an option, read from the store the SSO mode uses
 * (the same switch as Security\upstream_option()); '' when none.
 *
 * @param string $option Option name.
 * @return string
 */
function stored( $option ) {
	$value = apply_filters( 'wpsimplesaml_network_activated', false )
		? get_site_option( $option, '' )
		: get_option( $option, '' );

	return is_string( $value ) ? $value : '';
}

/**
 * Tell the person saving and write the audit line.
 *
 * @param string $option Option name.
 * @param string $label  Field label shown in the message.
 */
function refuse( $option, $label ) {
	// Same path as the other settings errors: options.php notice, or the
	// per-user transient on Network Settings; nothing outside an admin save.
	Admin\report_setting_error(
		'vip_sso_' . $option . '_unsupported',
		sprintf( '%s was not changed: unsupported value', $label )
	);

	// The setting name only, once per request and site; never the value.
	// A refused save is an act: no hourly limit across requests.
	Config\log_once( 'config_value_ignored', $option, array(), true );
}
