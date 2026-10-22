<?php
/**
 * Stand-in for upstream's HumanMade\SimpleSaml\Admin\get_config_from_db(),
 * the wpsimplesaml_idp_metadata_xml callback that supplies pasted metadata.
 * Same contract (the option when non-empty, else the incoming value), and it
 * switches blogs the way upstream's get_sso_settings() does on a multisite
 * (get_home_url( main )), so a reader that runs it shows in
 * $GLOBALS['__wp_switch_count'].
 */

namespace HumanMade\SimpleSaml\Admin {
	if ( ! function_exists( __NAMESPACE__ . '\\get_config_from_db' ) ) {
		function get_config_from_db( $default ) {
			if ( is_multisite() ) {
				switch_to_blog( 1 );
				restore_current_blog();
			}

			$value = is_multisite() && apply_filters( 'wpsimplesaml_network_activated', false )
				? get_site_option( 'sso_idp_metadata', '' )
				: get_option( 'sso_idp_metadata', '' );

			return $value ? $value : $default;
		}
	}
}
