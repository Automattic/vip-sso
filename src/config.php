<?php
/**
 * Configuration pipeline.
 *
 * Upstream's admin layer builds the php-saml settings array from the
 * point-and-click UI (Settings -> General, or Network Settings) at priority
 * 10 on `wpsimplesaml_config`, replacing whatever earlier filters returned.
 * The VIP layer therefore attaches AROUND it, never before it:
 *
 *   - `wpsimplesaml_idp_metadata_xml_path` (10): env-provided metadata file
 *     wins; upstream's UI then shows "Managed via code" for the paste box.
 *   - `wpsimplesaml_idp_metadata` (10): explicit env IdP values override the
 *     parsed metadata.
 *   - `wpsimplesaml_config` (20, finalize): runs after upstream's builder.
 *     Falls back to a fully env-built config when the UI is unconfigured,
 *     enforces strict mode, merges SP certs, applies the kill switch.
 *
 * Precedence, highest first: kill switch > env/constants > admin UI.
 */

namespace WPVIP\SimpleSaml\Config;

use function WPVIP\SimpleSaml\env;
use function WPVIP\SimpleSaml\env_bool;
use function WPVIP\SimpleSaml\normalize_pem;

/**
 * Filter callback for `wpsimplesaml_idp_metadata_xml_path` (priority 10).
 *
 * @param string $path Path from earlier filters or empty.
 * @return string
 */
function idp_metadata_xml_path( $path ) {
	$env_path = env( 'VIP_SAML_IDP_METADATA_XML_PATH' );

	if ( $env_path && file_exists( $env_path ) ) {
		return $env_path;
	}

	return $path;
}

/**
 * Filter callback for `wpsimplesaml_idp_metadata` (priority 10). Overrides
 * the parsed IdP section when explicit env values are configured.
 *
 * @param array $settings Parsed metadata settings ([ 'idp' => ... ]).
 * @return array
 */
function idp_metadata( $settings ) {
	$idp = idp_from_env();

	if ( $idp ) {
		$settings        = is_array( $settings ) ? $settings : [];
		$settings['idp'] = $idp;
	}

	return $settings;
}

/**
 * Filter callback for `wpsimplesaml_config` (priority 20). Runs after
 * upstream's UI-driven builder and has the final word.
 *
 * @param array|\WP_Error $config Config from upstream (or WP_Error when the
 *                                pasted metadata failed to parse).
 * @return array|\WP_Error
 */
function finalize( $config ) {
	if ( env_bool( 'VIP_SAML_KILL_SWITCH' ) ) {
		return [];
	}

	// UI unconfigured (or broken) but env fully specifies an IdP: build from env.
	if ( empty( $config ) || is_wp_error( $config ) ) {
		$env_config = build_from_env();

		if ( null === $env_config ) {
			return $config; // Nothing configured anywhere; stay inert.
		}

		$config = $env_config;
	}

	return apply_filters( 'vip_simple_saml_settings', harden( $config ) );
}

/**
 * Post-process any config (UI-built or env-built) with VIP requirements:
 * strict mode, no debug, env overrides for SP identity, SP cert pair.
 *
 * @param array $config php-saml settings array.
 * @return array
 */
function harden( array $config ) {
	$config['strict'] = true;
	$config['debug']  = false;

	$sp_entity_id = env( 'VIP_SAML_SP_ENTITY_ID' );

	if ( $sp_entity_id ) {
		$config['sp']['entityId'] = $sp_entity_id;
	}

	$nameid = env( 'VIP_SAML_NAMEID_FORMAT' );

	if ( $nameid ) {
		$config['sp']['NameIDFormat'] = $nameid;
	}

	$sp_cert = normalize_pem( env( 'VIP_SAML_SP_CERT' ) );
	$sp_key  = normalize_pem( env( 'VIP_SAML_SP_KEY' ) );

	if ( $sp_cert && $sp_key ) {
		$config['sp']['x509cert']   = $sp_cert;
		$config['sp']['privateKey'] = $sp_key;

		$config['security'] = array_merge(
			[
				'authnRequestsSigned'  => env_bool( 'VIP_SAML_SIGN_REQUESTS', true ),
				'wantAssertionsSigned' => env_bool( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', true ),
				'wantMessagesSigned'   => env_bool( 'VIP_SAML_WANT_MESSAGES_SIGNED', false ),
			],
			$config['security'] ?? []
		);
	}

	return $config;
}

/**
 * Full php-saml settings built from env alone, used when the admin UI has no
 * metadata. Returns null unless env specifies a complete IdP.
 *
 * @return array|null
 */
function build_from_env() {
	$idp = idp_from_env();

	if ( ! $idp ) {
		// A metadata file from env also counts as "fully env-configured",
		// but that path flows through upstream's parser and never gets here.
		return null;
	}

	return [
		'baseurl' => home_url( '/sso/' ),
		'sp'      => [
			'entityId'                 => env( 'VIP_SAML_SP_ENTITY_ID', home_url( '/' ) ),
			'assertionConsumerService' => [
				'url'     => home_url( '/sso/verify/' ),
				'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST',
			],
			'NameIDFormat'             => env(
				'VIP_SAML_NAMEID_FORMAT',
				'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'
			),
		],
		'idp'     => $idp,
	];
}

/**
 * Explicit IdP settings from env, or null when not (fully) configured.
 *
 * @return array|null
 */
function idp_from_env() {
	$entity_id = env( 'VIP_SAML_IDP_ENTITY_ID' );
	$sso_url   = env( 'VIP_SAML_IDP_SSO_URL' );
	$cert      = normalize_pem( env( 'VIP_SAML_IDP_CERT' ) );

	if ( ! $entity_id || ! $sso_url || ! $cert ) {
		return null;
	}

	$idp = [
		'entityId'            => $entity_id,
		'singleSignOnService' => [
			'url'     => $sso_url,
			'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect',
		],
		'x509cert'            => $cert,
	];

	// Second cert during IdP certificate rotation windows.
	$cert_new = normalize_pem( env( 'VIP_SAML_IDP_CERT_NEW' ) );

	if ( $cert_new ) {
		$idp['x509certMulti'] = [
			'signing' => [ $cert, $cert_new ],
		];
	}

	return $idp;
}
