<?php
/**
 * The managed SP signing key at work (PA-vip-sso-191): signing AuthnRequests,
 * SP-initiated LogoutRequests and LogoutResponses with a key VIP SSO manages.
 *
 * THE PROBLEM. Keycloak's default SAML client has "Client signature required"
 * on. Through 0.15.0 a request was signed only with an operator keypair
 * (VIP_SAML_SP_CERT and VIP_SAML_SP_KEY), so a Keycloak client with default
 * settings refused every sign-in until someone deployed a keypair or turned
 * the setting off.
 *
 * THE ANSWER. A second managed keypair that only signs. It is stored, sealed,
 * generated, rotated and deleted by src/sp-key.php (USE_SIGNING), by the same
 * rules as the decrypt-only encryption keypair but in its own record, under
 * its own sealing label. This module is the only code that hands its private
 * key to php-saml, and only right before something is signed:
 *
 * - use_for_signing() puts the signing certificate and key into the live
 *   php-saml settings of the request (Settings has no setter, so by
 *   reflection on `_sp` and `_security`, the properties the upstream contract
 *   pins) and turns AuthnRequest, LogoutRequest and LogoutResponse signing on
 *   with RSA-SHA256 and SHA-256, whatever a filter chose. Called at the start
 *   of a sign-in (Security\start_bound_sign_in()), before an SP-initiated
 *   logout (Security\idp_logout_url()), and on /sso/sls only after the
 *   LogoutRequest's NameID was read, just before the LogoutResponse is built
 *   (Redirect, POST and SOAP), so the encryption key has done its job and is
 *   replaced in the settings, never used beside the signing key.
 * - AN OPERATOR KEYPAIR ALWAYS WINS. VIP_SAML_SP_CERT or VIP_SAML_SP_KEY set,
 *   or a certificate or key of a filter's in the settings, and nothing here
 *   changes them: the operator's flags and key sign as in 0.15.0.
 * - OFF BY CHOICE. VIP_SAML_SIGN_REQUESTS false: nothing is signed, no signing
 *   key is made or published (SpKey\publish_in_metadata()).
 * - NO FALLBACK. A signing key that cannot be used (the salts changed, an
 *   unreadable record, a certificate that is also an encryption certificate)
 *   sends the request unsigned, with an `sp_signing_key_unavailable` line, and
 *   preflight fails. It never signs with the encryption key: when that key is
 *   in the settings, every signing flag is forced off (force_unsigned()).
 * - REQUEST REUSE. The sign-in reuse context and the signed sign-in cookie
 *   (Security\sign_in_reuse_context()) name the signing mode; label() gives
 *   it the same way on the start and on /sso/verify, where the settings hold
 *   the encryption key and no signing flag, without a database read.
 *
 * NEVER LOGGED. The signing key is unsealed only in the request that signs,
 * and in the memory of `sp-key` and preflight checks that it opens. No audit
 * line, status field or metadata carries it.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\SpSigningKey;

use WPVIP\SSO\SpKey;

use function WPVIP\SSO\env_bool;

/** The one signature algorithm a managed signature uses. */
const SIGNATURE_ALGORITHM = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

/** The digest of an enveloped managed signature (the HTTP-POST LogoutResponse). */
const DIGEST_ALGORITHM = 'http://www.w3.org/2001/04/xmlenc#sha256';

/**
 * Whether request signing is wanted: VIP_SAML_SIGN_REQUESTS, on unless set
 * false. The same setting turns an operator keypair's signing off.
 *
 * @return bool
 */
function requested(): bool {
	return env_bool( 'VIP_SAML_SIGN_REQUESTS', true );
}

/**
 * Whether the managed signing key may sign for this site: signing wanted and
 * no operator keypair in the environment. A filter's keypair is seen in the
 * settings (operator_keypair_in()).
 *
 * @return bool
 */
function applies(): bool {
	return requested() && ! SpKey\operator_keypair_configured();
}

/**
 * The managed signing keypair, unsealed, or null when it cannot be used. An
 * entry whose certificate is also an encryption certificate is never used:
 * one key, one job.
 *
 * @param bool $audit Write an `sp_signing_key_unavailable` line when it cannot be used.
 * @return array{cert: string, key: string}|null Certificate body and private key (PEM).
 */
function pair( bool $audit = true ): ?array {
	$loaded = SpKey\load( false, SpKey\USE_SIGNING );

	if ( 'ok' !== $loaded['state'] ) {
		if ( $audit && 'invalid' === $loaded['state'] ) {
			SpKey\audit_unavailable( 'record_invalid', SpKey\USE_SIGNING );
		}

		return null;
	}

	$record = $loaded['record'];

	if ( in_array( $record['cert'], SpKey\all_encryption_certs(), true ) ) {
		if ( $audit ) {
			SpKey\audit_unavailable( 'shared_certificate', SpKey\USE_SIGNING );
		}

		return null;
	}

	$pem = SpKey\unseal( $record, SpKey\USE_SIGNING );

	if ( '' === $pem ) {
		if ( $audit ) {
			SpKey\audit_unavailable( 'unseal_failed', SpKey\USE_SIGNING );
		}

		return null;
	}

	return array(
		'cert' => $record['cert'],
		'key'  => $pem,
	);
}

/**
 * Whether php-saml settings carry an SP keypair of the operator's: a
 * certificate that is not the one use_for_signing() put there in this
 * request, or a private key with no certificate that is not the managed
 * encryption key. Reads nothing from the database.
 *
 * @param \OneLogin\Saml2\Settings $settings The request's settings.
 * @return bool
 */
function operator_keypair_in( \OneLogin\Saml2\Settings $settings ): bool {
	$cert = SpKey\cert_body( (string) $settings->getSPcert() );
	$key  = (string) $settings->getSPkey();

	if ( '' !== $cert ) {
		$installed = installed_cert();

		return '' === $installed || ! hash_equals( $installed, $cert );
	}

	return '' !== trim( $key ) && ! SpKey\is_managed_encryption_key( $key );
}

/**
 * The certificate body use_for_signing() last put into php-saml settings in
 * this request: the managed signing certificate. Public information.
 *
 * @param string|null $set A certificate body to remember; null to read.
 * @return string '' when it has put none in.
 */
function installed_cert( ?string $set = null ): string {
	static $cert = '';

	if ( null !== $set ) {
		$cert = $set;
	}

	return $cert;
}

/**
 * use_for_signing() for a php-saml Auth: its settings, when it has any. Never
 * throws: a request that cannot be signed goes out as php-saml builds it.
 *
 * @param mixed $auth \OneLogin\Saml2\Auth of the request.
 * @return bool
 */
function sign_with( $auth ): bool {
	try {
		return is_object( $auth ) && method_exists( $auth, 'getSettings' ) && use_for_signing( $auth->getSettings() );
	} catch ( \Throwable $e ) {
		return false;
	}
}

/**
 * Hand the managed signing key to the request's php-saml settings, right
 * before something is signed: certificate and key in `sp`, AuthnRequest,
 * LogoutRequest and LogoutResponse signing on, RSA-SHA256 and SHA-256.
 *
 * Changes nothing when an operator keypair is set (it signs as before). When
 * signing is off or the managed key cannot be used, forces every signing flag
 * off instead and returns false: the message goes out unsigned, never signed
 * with the encryption key. Idempotent.
 *
 * @param mixed $settings The request's \OneLogin\Saml2\Settings.
 * @return bool True when the managed signing key will sign.
 */
function use_for_signing( $settings ): bool {
	if ( ! $settings instanceof \OneLogin\Saml2\Settings || SpKey\operator_keypair_configured() || operator_keypair_in( $settings ) ) {
		return false;
	}

	$pair = requested() ? pair() : null;

	if ( null === $pair ) {
		force_unsigned( $settings );

		return false;
	}

	$cert = \OneLogin\Saml2\Utils::formatCert( $pair['cert'] );
	$key  = \OneLogin\Saml2\Utils::formatPrivateKey( $pair['key'] );

	sodium_memzero( $pair['key'] );
	installed_cert( $pair['cert'] );

	$written = write_settings(
		$settings,
		'_sp',
		array(
			'x509cert'   => $cert,
			'privateKey' => $key,
		),
		array( 'x509certNew' )
	) && write_settings(
		$settings,
		'_security',
		array(
			'authnRequestsSigned'  => true,
			'logoutRequestSigned'  => true,
			'logoutResponseSigned' => true,
			'signMetadata'         => false,
			'signatureAlgorithm'   => SIGNATURE_ALGORITHM,
			'digestAlgorithm'      => DIGEST_ALGORITHM,
		)
	);

	if ( ! $written || (string) $settings->getSPcert() !== $cert || (string) $settings->getSPkey() !== $key ) {
		sodium_memzero( $key );
		write_settings(
			$settings,
			'_sp',
			array(
				'x509cert'   => '',
				'privateKey' => '',
			)
		);
		force_unsigned( $settings );

		return false;
	}

	sodium_memzero( $key );

	return true;
}

/**
 * Turn every signing flag of the settings off, and take away any certificate
 * from beside the managed encryption key: nothing can then sign, with any key.
 *
 * @param \OneLogin\Saml2\Settings $settings The request's settings.
 */
function force_unsigned( \OneLogin\Saml2\Settings $settings ): void {
	write_settings(
		$settings,
		'_security',
		array(
			'authnRequestsSigned'  => false,
			'logoutRequestSigned'  => false,
			'logoutResponseSigned' => false,
			'signMetadata'         => false,
		)
	);

	if ( SpKey\is_managed_encryption_key( (string) $settings->getSPkey() ) ) {
		write_settings( $settings, '_sp', array(), array( 'x509cert', 'x509certNew' ) );
	}
}

/**
 * The signing state the sign-in reuse context and the signed sign-in cookie
 * name when the managed key decides it: `signed <RSA-SHA256>` while managed
 * request signing is on (VIP_SAML_SIGN_REQUESTS not false, no operator
 * keypair), '' when it is not (the caller then reads php-saml's flags, as
 * before). The same on the start, where use_for_signing() set the flags, and
 * on /sso/verify, where the settings hold the encryption key and no flag. It
 * names the mode, not whether the key opened on this request, so it reads
 * nothing from the database: the cookie-bound /sso/verify reads nothing
 * before its claim (PA-vip-sso-174). Turning signing on or off, or setting an
 * operator keypair, still changes it; a request sent again is signed afresh
 * with the current key (Security\reusable_sign_in_url()).
 *
 * @param mixed $settings The request's \OneLogin\Saml2\Settings.
 * @return string
 */
function label( $settings ): string {
	if ( ! $settings instanceof \OneLogin\Saml2\Settings || ! applies() || operator_keypair_in( $settings ) ) {
		return '';
	}

	return 'signed ' . SIGNATURE_ALGORITHM;
}

/**
 * Set entries of one of php-saml Settings' private arrays (`_sp` or
 * `_security`) by reflection, as Security\use_settings_private_key() does.
 *
 * @param \OneLogin\Saml2\Settings $settings The request's settings.
 * @param string                   $property `_sp` or `_security`.
 * @param array                    $values   Entries to set.
 * @param string[]                 $remove   Entries to remove.
 * @return bool False when the property cannot be written.
 */
function write_settings( \OneLogin\Saml2\Settings $settings, string $property, array $values, array $remove = array() ): bool {
	try {
		$reflection = new \ReflectionProperty( \OneLogin\Saml2\Settings::class, $property );
		$current    = $reflection->getValue( $settings );

		if ( ! is_array( $current ) ) {
			return false;
		}

		foreach ( $remove as $name ) {
			unset( $current[ $name ] );
		}

		$reflection->setValue( $settings, array_merge( $current, $values ) );
	} catch ( \Throwable $e ) {
		return false;
	}

	return true;
}
