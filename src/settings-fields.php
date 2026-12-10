<?php
/**
 * Escaped replacements for two of upstream's settings fields
 * (PA-vip-sso-071, A1 review packet Q9 and Q15).
 *
 * Upstream's "SSO Config validation" field prints php-saml's errors as
 * unescaped JSON and the config WP_Error message as it is, and its "SSO Base
 * URL" input puts esc_url_raw() output inside an HTML attribute, which is not
 * an attribute escaper. Both are administrator-only screens, but a value
 * that reaches them (a stored base URL, a message that quotes IdP metadata)
 * should never become markup.
 *
 * The callbacks are replaced in $wp_settings_fields after upstream's
 * settings_fields() (admin_init 10), the same technique Admin\label_upstream_fields()
 * uses, and before IdpTrust\render_read_only() (admin_init 100), which wraps
 * whatever callback is registered then. So PA-vip-sso-058's read-only render
 * for a refused sub-site administrator applies to the replaced input
 * unchanged: the input keeps upstream's id and name. The field set, titles
 * and labels are untouched. Nothing under vendor/ is edited.
 *
 * Upstream's IdP Metadata field keeps its markup; its render is wrapped so
 * the metadata callback order it changes is put back (red team 0.13.1
 * VAL-I3), and the validation field swaps the paste box in place
 * (PA-vip-sso-168). Together the "Valid config" line describes the chain a
 * sign-in uses, whichever field renders first.
 */

namespace WPVIP\SSO\SettingsFields;

use function HumanMade\SimpleSaml\instance;
use function HumanMade\SimpleSaml\is_sso_enabled_network_wide;
use function HumanMade\SimpleSaml\Admin\get_sso_settings;
use function WPVIP\SSO\Admin\settings_page;
use function WPVIP\SSO\Config\apply_filters_with_paste_box_as;

/** After upstream's settings_fields() (10), before Admin\label_upstream_fields() (99) and IdpTrust\render_read_only() (100), which both work on the callback registered then. */
const PRIORITY = 90;

/**
 * Replace the two field callbacks, and wrap upstream's IdP Metadata field so
 * its render no longer reorders the metadata chain. Idempotent.
 *
 * @action admin_init, 90
 */
function replace_upstream_renders() {
	global $wp_settings_fields;

	$page = settings_page();

	$callbacks = array(
		'sso_sp_base'         => __NAMESPACE__ . '\\render_sp_base_field',
		'sso_config_validate' => __NAMESPACE__ . '\\render_config_validate_field',
	);

	// phpcs:disable WordPress.WP.GlobalVariablesOverride.Prohibited -- WordPress has no API to amend a registered settings field; its callback and args live only in this global registry.
	foreach ( $callbacks as $id => $callback ) {
		if ( ! isset( $wp_settings_fields[ $page ]['sso_settings'][ $id ] ) || ! empty( $wp_settings_fields[ $page ]['sso_settings'][ $id ]['args']['vip_sso_escaped'] ) ) {
			continue;
		}

		$wp_settings_fields[ $page ]['sso_settings'][ $id ]['callback']                = $callback;
		$wp_settings_fields[ $page ]['sso_settings'][ $id ]['args']['vip_sso_escaped'] = true;
	}

	// Upstream's IdP Metadata field (registered before the validation field,
	// so rendered first) removes its paste-box callback and adds it back,
	// which moves it to the end of priority 10 for the rest of the request.
	// Its own markup is kept; the order is put back once it has rendered.
	if ( isset( $wp_settings_fields[ $page ]['sso_settings']['sso_idp_metadata'] ) && empty( $wp_settings_fields[ $page ]['sso_settings']['sso_idp_metadata']['args']['vip_sso_order_kept'] ) ) {
		$original = $wp_settings_fields[ $page ]['sso_settings']['sso_idp_metadata']['callback'];

		$wp_settings_fields[ $page ]['sso_settings']['sso_idp_metadata']['args']['vip_sso_order_kept'] = true;
		$wp_settings_fields[ $page ]['sso_settings']['sso_idp_metadata']['callback']                   = static function ( ...$args ) use ( $original ) {
			render_keeping_metadata_order( $original, $args );
		};
	}
	// phpcs:enable WordPress.WP.GlobalVariablesOverride.Prohibited
}

/**
 * Run a field render and put the `wpsimplesaml_idp_metadata_xml` callbacks
 * back in the order they had before it (red team 0.13.1 VAL-I3, review
 * PR-03). Whatever order the fields render in, the "Valid config" line and
 * a sign-in later in the request then build from the same chain.
 *
 * Only a reordering is undone: when the render left the same callbacks at
 * the same priorities (same keys, same functions), the registry's entries
 * are restored as they were. A render that added or removed a callback is
 * left as it is. A registry that is not core's WP_Hook shape is left alone.
 *
 * @param callable $render The field's callback.
 * @param array    $args   Its arguments, as the Settings API passes them.
 */
function render_keeping_metadata_order( callable $render, array $args ) {
	$registry = $GLOBALS['wp_filter'][ \WPVIP\SSO\Config\METADATA_XML_FILTER_NAME ] ?? null;
	$before   = is_object( $registry ) && isset( $registry->callbacks ) && is_array( $registry->callbacks ) ? $registry->callbacks : null;

	try {
		call_user_func_array( $render, $args );
	} finally {
		if ( null !== $before && is_array( $registry->callbacks ) && same_callbacks( $before, $registry->callbacks ) ) {
			$registry->callbacks = $before;
		}
	}
}

/**
 * Whether two WP_Hook callback tables hold the same entries, ignoring their
 * order within a priority.
 *
 * @param array $a One table: priority => key => entry.
 * @param array $b The other.
 * @return bool
 */
function same_callbacks( array $a, array $b ) {
	$flat = static function ( array $table ) {
		$out = array();

		foreach ( $table as $priority => $entries ) {
			foreach ( (array) $entries as $key => $entry ) {
				$out[ $priority . '|' . $key ] = is_array( $entry ) ? ( $entry['function'] ?? null ) : null;
			}
		}

		ksort( $out );

		return $out;
	};

	return $flat( $a ) === $flat( $b );
}

/**
 * The SSO Base URL input, upstream's markup with attribute escaping.
 */
function render_sp_base_field() {
	$value   = get_sso_settings( 'sso_sp_base' );
	$default = is_sso_enabled_network_wide() ? get_home_url( get_main_site_id(), '/' ) : home_url( '/' );

	sp_base_input( $value, $default );
}

/**
 * Print the input. A normal URL shows exactly what upstream showed
 * (esc_url_raw first, as upstream did); esc_attr() is what makes it safe
 * inside the attribute.
 *
 * @param mixed $value   Stored value.
 * @param mixed $fallback Placeholder URL.
 */
function sp_base_input( $value, $fallback ) {
	$value    = is_scalar( $value ) ? esc_url_raw( (string) $value ) : '';
	$fallback = is_scalar( $fallback ) ? esc_url_raw( (string) $fallback ) : '';

	printf(
		'<input type="text" name="sso_sp_base" id="sso_sp_base" value="%s" placeholder="%s">',
		esc_attr( $value ),
		esc_attr( $fallback )
	);
}

/**
 * The SSO Config validation block: upstream's facts, every dynamic part escaped.
 */
function render_config_validate_field() {
	$path = apply_filters( 'wpsimplesaml_idp_metadata_xml_path', '' );

	if ( $path ) {
		$xml = true;
	} else {
		// Upstream's fact: is there XML without the paste box. Upstream
		// removes its paste-box callback and adds it back, which moves it to
		// the end of priority 10 for the rest of the request, so the config
		// built below could come from another chain than a sign-in uses.
		// Swapped in place for a pass-through instead: the order is as it was.
		$xml = apply_filters_with_paste_box_as( 'wpsimplesaml_idp_metadata_xml', '', static fn( $value ) => $value );
	}

	$config   = apply_filters( 'wpsimplesaml_config', array() );
	$instance = instance();
	$errors   = $instance ? $instance->getErrors() : null;

	// Why the metadata cannot be used, for the Errors line (PA-vip-sso-194).
	// Only a pasted or filtered document is diagnosed; a file path is not read.
	$problem = '';

	if ( ! ( $config && $instance ) && ! $path && is_string( $xml ) && '' !== trim( $xml ) && function_exists( 'WPVIP\\SSO\\Admin\\idp_metadata_problem' ) ) {
		$problem = \WPVIP\SSO\Admin\idp_metadata_problem( $xml );
	}

	config_validate_block( $path, (bool) $xml, $config, (bool) $instance, $errors, $problem );
}

/**
 * Print the block.
 *
 * @param mixed          $path     IdP metadata XML path filter value.
 * @param bool           $xml      Whether metadata XML is available.
 * @param array|\WP_Error $config  The php-saml configuration, or the error building it.
 * @param bool           $instance Whether a php-saml instance exists.
 * @param mixed          $errors   php-saml's errors, null without an instance.
 * @param string         $problem  Why the metadata cannot be used, '' when unknown or fine.
 */
function config_validate_block( $path, $xml, $config, $instance, $errors, $problem = '' ) {
	// phpcs:disable WordPress.WP.I18n.TextDomainMismatch -- the labels of upstream's own config-validate block, deliberately in upstream's text domain so they stay translated.
	$yes = esc_html__( 'Yes', 'wp-simple-saml' );
	$no  = esc_html__( 'No', 'wp-simple-saml' );

	printf(
		'<strong>%s</strong>: %s',
		esc_html__( 'XML Path', 'wp-simple-saml' ),
		$path ? esc_html( (string) $path ) : $no // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
	);

	printf(
		'<br/><strong>%s</strong>: %s',
		esc_html__( 'XML', 'wp-simple-saml' ),
		$xml ? $yes : $no // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
	);

	printf(
		'<br/><strong>%s</strong>: %s',
		esc_html__( 'Passed config', 'wp-simple-saml' ),
		( ! empty( $config ) && ! is_wp_error( $config ) ) ? $yes : $no // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
	);

	$is_valid = $config && $instance;

	if ( $is_valid ) {
		$valid = $yes;
	} elseif ( is_wp_error( $config ) ) {
		$valid = esc_html( $config->get_error_message() );
	} else {
		$valid = $no;
	}

	printf(
		'<br/><strong>%s</strong>: %s',
		esc_html__( 'Valid config', 'wp-simple-saml' ),
		$valid // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
	);

	if ( $errors ) {
		$error_line = sprintf( '<br/><code>%s</code>', esc_html( (string) wp_json_encode( $errors ) ) );
	} elseif ( $is_valid ) {
		$error_line = $no;
	} else {
		// "Valid config: No" never sits beside "Errors: No" (PA-vip-sso-194).
		$error_line = esc_html( is_string( $problem ) && '' !== $problem ? $problem : fallback_config_problem( $config, $xml ) );
	}

	printf(
		'<br/><strong>%s</strong>: %s',
		esc_html__( 'Errors', 'wp-simple-saml' ),
		$error_line // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
	);

	printf(
		'<br/><strong>%1$s</strong>: <a href="%2$s">%3$s</a>',
		esc_html__( 'SP Metadata', 'wp-simple-saml' ),
		esc_url( home_url( '/sso/metadata' ) ),
		esc_html( home_url( '/sso/metadata' ) )
	);
	// phpcs:enable WordPress.WP.I18n.TextDomainMismatch

	// PA-vip-sso-199: set by the config build that ran just before this block.
	if ( \WPVIP\SSO\Config\metadata_slo_dropped() ) {
		printf(
			'<br/><strong id="vip-sso-metadata-slo-own-warning">%s</strong>',
			esc_html__( 'Warning: the identity provider metadata lists a single logout service at this site\'s own address, so it is ignored. Sign-out sends no logout request to this site. Correct the single logout location in the metadata, or enter the identity provider\'s logout URL in the single logout URL field.', 'vip-sso' )
		);
	}
}

/**
 * The Errors line text when the configuration is not valid and nothing more
 * specific is known: a fixed sentence, never the metadata.
 *
 * @param mixed $config The php-saml configuration, or the error building it.
 * @param bool  $xml    Whether metadata XML is available.
 * @return string
 */
function fallback_config_problem( $config, $xml ) {
	if ( is_wp_error( $config ) ) {
		return $config->get_error_message();
	}

	if ( ! $xml ) {
		return __( 'No identity provider metadata is available. Paste the metadata XML, or set the VIP_SAML_IDP_* settings.', 'vip-sso' );
	}

	return __( 'The configuration could not be built from the identity provider settings. Check the metadata and the VIP_SAML_IDP_* settings.', 'vip-sso' );
}
