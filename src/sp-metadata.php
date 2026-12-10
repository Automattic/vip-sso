<?php
/**
 * SP metadata before the identity provider is configured (PA-vip-sso-152).
 *
 * THE GAP. Setting up SAML starts at the IdP: its administrator imports this
 * site's SP metadata (entity ID, ACS URL, SLS URL, SP certificate) and only
 * then hands back the IdP metadata. Upstream's endpoint() refuses every
 * /sso/ request with "Invalid SSO settings" while there is no complete
 * configuration (no php-saml instance without an IdP), so /sso/metadata
 * answered nothing useful until the IdP side was already saved.
 *
 * THE ANSWER. On `template_redirect` at priority 8, one ahead of upstream's
 * endpoint(), a request for /sso/metadata on a site with no usable SSO
 * configuration is answered here with the SP half alone:
 *
 * - The `sp` block is built the way upstream's UI builder builds it
 *   (Admin\get_config()): the SSO Base URL as entity ID, that base plus
 *   `sso/verify` and `sso/sls`, with no trailing slash. It then passes
 *   through Config\harden() and the `vip_simple_saml_settings` filter, the
 *   same two steps finalize() applies, so VIP_SAML_SP_ENTITY_ID, the SP
 *   keypair, the NameID format and wantAssertionsSigned read exactly as they
 *   will once the IdP is saved. Any `idp` key is dropped.
 * - php-saml validates the SP half only (`new Settings( $config, true )`),
 *   builds the document (getSPMetadata()) and checks it against the metadata
 *   schema (validateMetadata()), as upstream's get_metadata() does.
 * - A configured SP certificate or key that does not parse is refused: the
 *   same "Invalid SSO settings" answer as upstream's, never a document that
 *   publishes a certificate nobody can use.
 *
 * WHAT IT DOES NOT TOUCH. With a configuration in place (an IdP from the
 * settings screen, the environment, or a filter) this returns without
 * output and upstream serves its own document, unchanged. /sso/login,
 * /sso/verify and /sso/sls are never answered here: without an IdP they are
 * refused with 400 by Security\refuse_sso_endpoint_when_unconfigured()
 * (PA-vip-sso-198). With the kill switch on the request was
 * already refused at parse_request (503); the same refusal is repeated here
 * for a request that reached this hook another way.
 *
 * The document holds nothing private: SP metadata is public by design, and
 * the SP private key never enters it (php-saml publishes the certificate
 * only). With no operator keypair it also carries the managed encryption
 * certificate, use="encryption" (src/sp-key.php).
 */

namespace WPVIP\SSO\Config;

/**
 * `template_redirect` callback at priority 8: serve SP-only metadata when
 * /sso/metadata is requested and no SSO configuration exists. See the file
 * header.
 */
function serve_sp_metadata_without_idp() {
	$response = sp_metadata_response( $GLOBALS['wp_query'] ?? null );

	if ( null === $response ) {
		return;
	}

	if ( is_wp_error( $response ) ) {
		// Upstream's own text and status for a metadata document it cannot build.
		wp_die( esc_html__( 'Invalid SSO settings. Contact your administrator.', 'vip-sso' ) );
	}

	emit_sp_metadata( $response );
}

/**
 * The decision behind serve_sp_metadata_without_idp(), without the output.
 *
 * @param object|null $query The main query; only its `sso` query var is read.
 * @return string|\WP_Error|null The SP metadata document; a WP_Error when
 *                               the SP settings are broken; null when this
 *                               request is not answered here.
 */
function sp_metadata_response( $query ) {
	$vars = is_object( $query ) && isset( $query->query_vars ) && is_array( $query->query_vars ) ? $query->query_vars : array();

	if ( ! isset( $vars['sso'] ) || ! is_string( $vars['sso'] ) ) {
		return null;
	}

	// The action upstream's endpoint() would dispatch: the first path segment.
	if ( 'metadata' !== current( explode( '/', $vars['sso'] ) ) ) {
		return null;
	}

	if ( \WPVIP\SSO\kill_switch_on() ) {
		\WPVIP\SSO\Security\refuse_sso_while_killed( 'metadata' );

		return null;
	}

	// A usable configuration: upstream serves its own document. A config
	// php-saml refuses to load throws here as it will in upstream's
	// endpoint(); that failure is upstream's to report, as before.
	try {
		$configured = (bool) \WPVIP\SSO\Security\saml_auth();
	} catch ( \Throwable $e ) {
		return null;
	}

	if ( $configured ) {
		return null;
	}

	return sp_only_metadata();
}

/**
 * The SP metadata document for a site with no identity provider configured.
 *
 * @return string|\WP_Error XML, or `vip_sso_invalid_sp_settings` with
 *                          php-saml's error codes as data (never key or
 *                          certificate material).
 */
function sp_only_metadata() {
	try {
		$config = sp_only_config();

		if ( ! sp_keypair_parses( $config ) ) {
			return new \WP_Error( 'vip_sso_invalid_sp_settings', 'Invalid SP settings.', array( 'sp_keypair_unreadable' ) );
		}

		$settings = new \OneLogin\Saml2\Settings( $config, true );
		$metadata = $settings->getSPMetadata();

		// No operator keypair: publish the managed encryption key, made now
		// when this is the first request for it (PA-vip-sso-180). An SP
		// certificate in $config is the operator's, and php-saml published it.
		if ( ! \WPVIP\SSO\SpKey\config_has_keypair( $config ) ) {
			$metadata = \WPVIP\SSO\SpKey\publish_in_metadata( $metadata, time() );
		}

		$errors = $settings->validateMetadata( $metadata );
	} catch ( \Throwable $e ) {
		// The class only: a php-saml message can quote settings.
		$errors = array( get_class( $e ) );
	}

	if ( ! empty( $errors ) || ! is_string( $metadata ?? null ) || '' === $metadata ) {
		return new \WP_Error( 'vip_sso_invalid_sp_settings', 'Invalid SP settings.', $errors );
	}

	return $metadata;
}

/**
 * php-saml settings holding the SP half only, as finalize() would produce it
 * once an IdP is added through the settings screen or the environment.
 *
 * @return array Settings with no `idp` key.
 */
function sp_only_config(): array {
	$base = sp_base_url();

	// Same shape and same strings as upstream's Admin\get_config().
	$config = array(
		'sp' => array(
			'entityId'                 => $base,
			'assertionConsumerService' => array(
				'url' => sp_endpoint_url( 'verify', $base ),
			),
			'singleLogoutService'      => array(
				'url' => sp_endpoint_url( 'sls', $base ),
			),
			'NameIDFormat'             => NAME_ID_FORMAT_UNSPECIFIED,
		),
	);

	$config = apply_filters( 'vip_simple_saml_settings', harden( $config ) );
	$config = is_array( $config ) ? $config : array();

	// SP only, whatever a filter added.
	unset( $config['idp'] );

	return $config;
}

/**
 * The SSO Base URL the SP is built from: upstream's own read of its
 * `sso_sp_base` setting (the home URL by default, the main site's in network
 * mode), so this document names the SP upstream's builder will name.
 *
 * @return string
 */
function sp_base_url(): string {
	$base = function_exists( '\\HumanMade\\SimpleSaml\\Admin\\get_sso_settings' )
		? \HumanMade\SimpleSaml\Admin\get_sso_settings( 'sso_sp_base' )
		: stored_sp_base( '' );

	if ( ! is_string( $base ) || '' === trim( $base ) ) {
		$base = sp_home_url( '/' );
	}

	return $base;
}

/**
 * The URL of one SSO endpoint of the service provider, in the one form the
 * plugin prints and advertises: the SSO Base URL, then `/sso/<action>`,
 * with no trailing slash (PA-vip-sso-158). `verify` gives the ACS URL the
 * config and the SP metadata advertise, `metadata` the SP metadata URL.
 *
 * Built from sp_base_url(), not home_url(): with a custom SSO Base URL, and
 * on a subsite of a network in network mode (where the main site is the
 * SP), this site's own home URL is not where the IdP posts. The routes
 * themselves answer with or without a trailing slash.
 *
 * @param string      $action `verify`, `metadata`, `sls` or `login`.
 * @param string|null $base   The SSO Base URL when the caller already read
 *                            it; null to read it here.
 * @return string
 */
function sp_endpoint_url( $action, $base = null ): string {
	return untrailingslashit( null === $base ? sp_base_url() : (string) $base ) . '/sso/' . $action;
}

/**
 * Whether the SP certificate and private key in a config, when present,
 * are readable. harden() sets both or neither; a value that is set and does
 * not parse is a broken SP configuration, not a missing one.
 *
 * @param array $config php-saml settings.
 * @return bool
 */
function sp_keypair_parses( array $config ): bool {
	$sp   = is_array( $config['sp'] ?? null ) ? $config['sp'] : array();
	$cert = $sp['x509cert'] ?? '';
	$key  = $sp['privateKey'] ?? '';
	$ok   = true;

	if ( ! is_string( $cert ) || ! is_string( $key ) ) {
		return false;
	}

	// @ - openssl raises a PHP warning on garbage; that is the answer here.
	if ( '' !== $cert && false === @openssl_x509_read( (string) \OneLogin\Saml2\Utils::formatCert( $cert ) ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$ok = false;
	}

	if ( '' !== $key && false === @openssl_pkey_get_private( (string) \OneLogin\Saml2\Utils::formatPrivateKey( $key ) ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$ok = false;
	}

	// Leave nothing on the OpenSSL error queue for a later caller to misread.
	while ( false !== openssl_error_string() ) {
		continue;
	}

	return $ok;
}

/**
 * Write the SP metadata document and end the request. The only output in
 * this file, kept apart so the decision runs under PHPUnit without `exit`.
 *
 * @param string $metadata XML from php-saml's metadata builder.
 */
function emit_sp_metadata( $metadata ) {
	// Upstream's header for the same document, so an IdP reads both alike.
	header( 'Content-Type: text/xml' );

	echo $metadata; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- XML built by php-saml's metadata builder and validated against the metadata schema.
	exit;
}
