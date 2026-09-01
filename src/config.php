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
 *   - `wpsimplesaml_idp_metadata_xml` (10, idp_metadata_xml() below):
 *     synthesizes a minimal valid metadata XML document from the individual
 *     VIP_SAML_IDP_* env vars. Required, not cosmetic - see its docblock.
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
 * Filter callback for `wpsimplesaml_idp_metadata_xml` (priority 10).
 *
 * Found via this repo's e2e suite (tests/e2e/), not by inspection: upstream's
 * login flow (Auth::login(), used to build the AuthnRequest) resolves config
 * through the full `wpsimplesaml_config` filter chain, which reaches
 * finalize() below and correctly falls back to env vars. But upstream's
 * *response verification* (process_response() in inc/namespace.php) calls
 * Admin\get_config() directly - bypassing that chain entirely. Admin\get_config()
 * tries to parse IdP metadata XML unconditionally; with no XML file and no
 * XML string configured (an env-only deployment, using
 * VIP_SAML_IDP_ENTITY_ID/_SSO_URL/_CERT rather than a metadata blob),
 * IdPMetadataParser::parseXML('') throws, and verification fails with
 * "Unable to get config from SAML plugin" - even though login (the redirect
 * to the IdP) worked fine. An env-only VIP_SAML_SSO deployment would
 * authenticate at the IdP and then fail to ever complete the login.
 *
 * The fix rides the one remaining hook in that path: `wpsimplesaml_idp_metadata_xml`
 * is applied before the parse attempt, so returning valid synthesized XML
 * here (when the individual env vars are present and nothing else has
 * already supplied XML) gives Admin\get_config() something real to parse,
 * closing the gap without touching vendor/ or upstream.
 *
 * @param string $xml XML string from earlier filters (upstream's own
 *                     get_config_from_db() reads the DB-stored paste-box
 *                     value here; empty if unconfigured).
 * @return string
 */
function idp_metadata_xml( $xml ) {
	if ( ! empty( $xml ) ) {
		return $xml;
	}

	// Same guard as idp_metadata_xml_path(): a path that is set but does not
	// exist is NOT handled there (it forwards nothing), so it must not be
	// treated as handled here either, or the empty-XML parse this function
	// exists to prevent comes straight back for the missing-file case.
	$path = env( 'VIP_SAML_IDP_METADATA_XML_PATH' );

	if ( $path && file_exists( $path ) ) {
		return $xml; // The file path branch handles it.
	}

	$idp = idp_from_env();

	if ( ! $idp ) {
		return $xml;
	}

	return build_idp_metadata_xml( $idp );
}

/**
 * Build a minimal, valid SAML IdP metadata XML document from the settings
 * idp_from_env() already produces. DOMDocument, not string interpolation -
 * entity IDs and SSO URLs are operator-controlled, not attacker input, but
 * there is no reason to hand-escape XML when the DOM API does it correctly.
 *
 * @param array $idp Shape produced by idp_from_env(): entityId,
 *                    singleSignOnService.url, x509cert, optionally
 *                    x509certMulti.signing (rotation window, second cert).
 * @return string
 */
function build_idp_metadata_xml( array $idp ) {
	$dom = new \DOMDocument( '1.0' );

	$md = 'urn:oasis:names:tc:SAML:2.0:metadata';
	$ds = 'http://www.w3.org/2000/09/xmldsig#';

	$entity_descriptor = $dom->createElementNS( $md, 'md:EntityDescriptor' );
	$entity_descriptor->setAttribute( 'entityID', $idp['entityId'] );
	$dom->appendChild( $entity_descriptor );

	$idp_descriptor = $dom->createElementNS( $md, 'md:IDPSSODescriptor' );
	$idp_descriptor->setAttribute( 'protocolSupportEnumeration', 'urn:oasis:names:tc:SAML:2.0:protocol' );
	$entity_descriptor->appendChild( $idp_descriptor );

	$certs = [ $idp['x509cert'] ];

	if ( ! empty( $idp['x509certMulti']['signing'][1] ) ) {
		$certs[] = $idp['x509certMulti']['signing'][1];
	}

	foreach ( $certs as $cert ) {
		$key_descriptor = $dom->createElementNS( $md, 'md:KeyDescriptor' );
		$key_descriptor->setAttribute( 'use', 'signing' );
		$idp_descriptor->appendChild( $key_descriptor );

		$key_info = $dom->createElementNS( $ds, 'ds:KeyInfo' );
		$key_descriptor->appendChild( $key_info );

		$x509_data = $dom->createElementNS( $ds, 'ds:X509Data' );
		$key_info->appendChild( $x509_data );

		$x509_certificate = $dom->createElementNS( $ds, 'ds:X509Certificate', $cert );
		$x509_data->appendChild( $x509_certificate );
	}

	$sso_service = $dom->createElementNS( $md, 'md:SingleSignOnService' );
	$sso_service->setAttribute( 'Binding', 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect' );
	$sso_service->setAttribute( 'Location', $idp['singleSignOnService']['url'] );
	$idp_descriptor->appendChild( $sso_service );

	return $dom->saveXML();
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
