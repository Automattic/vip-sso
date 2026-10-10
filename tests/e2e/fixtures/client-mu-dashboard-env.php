<?php
/**
 * e2e stand-in for VIP Dashboard environment variables.
 *
 * On VIP, a Dashboard environment variable NAME reaches PHP as the constant
 * VIP_ENV_VAR_NAME, which vip_get_env_var() (the real mu-plugins helper,
 * loaded in this stack) reads. This defines those constants from the
 * X-E2E-Dashboard-Env request header ("NAME=value;NAME2=value"), so one
 * instance can show a setting with and without its variable.
 *
 * Test fixture only - never deployed: on VIP nothing a client sends can
 * define these constants. It acts only on the e2e stack (VIP_SSO_E2E, set
 * by run.sh), because the header can switch security settings off.
 */
if ( ! defined( 'VIP_SSO_E2E' ) || true !== VIP_SSO_E2E ) {
	return;
}

$vip_sso_e2e_env = (string) ( $_SERVER['HTTP_X_E2E_DASHBOARD_ENV'] ?? '' );

foreach ( array_filter( explode( ';', $vip_sso_e2e_env ) ) as $vip_sso_e2e_pair ) {
	[ $vip_sso_e2e_name, $vip_sso_e2e_value ] = array_pad( explode( '=', $vip_sso_e2e_pair, 2 ), 2, '' );
	$vip_sso_e2e_const = 'VIP_ENV_VAR_' . strtoupper( trim( $vip_sso_e2e_name ) );

	if ( preg_match( '/^VIP_ENV_VAR_WPVIP_SSO_[A-Z0-9_]+$/', $vip_sso_e2e_const ) && ! defined( $vip_sso_e2e_const ) ) {
		define( $vip_sso_e2e_const, trim( $vip_sso_e2e_value ) );
	}
}
