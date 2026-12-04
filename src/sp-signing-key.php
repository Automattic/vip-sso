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
 *   of every sign-in VIP SSO causes (see EVERY START below), before an
 *   SP-initiated logout (Security\idp_logout_url()), and on /sso/sls only after the
 *   LogoutRequest's NameID was read, just before the LogoutResponse is built
 *   (Redirect, POST and SOAP), so the encryption key has done its job and is
 *   replaced in the settings, never used beside the signing key.
 * - EVERY START (0.15.1). A sign-in starts in exactly three places, and each
 *   signs: VIP's bound start (Security\start_bound_sign_in(), with
 *   VIP_SAML_REJECT_UNSOLICITED on, new, reused and cookie-bound requests
 *   alike), and upstream's two calls to Auth::login(), action_login() on
 *   /sso/login and authenticate_with_sso() on forced SSO's wp-login.php
 *   redirect, which run when the setting is off (the default). Upstream
 *   builds the request inside login() with no hook of its own, so
 *   sign_upstream_login_start() and sign_upstream_forced_start() run just
 *   ahead of them on the same actions (priority 9, after the bound start,
 *   which exits when it runs) and hand the key to the very Auth instance
 *   upstream is about to call, under upstream's own conditions. A network's
 *   subsite start is the same /sso/login action on that site. The SP
 *   metadata says AuthnRequestsSigned="true" only while the key opens
 *   (SpKey\publish_in_metadata()), which is exactly when each of these signs.
 * - AN OPERATOR KEYPAIR ALWAYS WINS. VIP_SAML_SP_CERT or VIP_SAML_SP_KEY set,
 *   or a certificate or key of a filter's in the settings array, and nothing
 *   here changes them: the operator's flags and key sign as in 0.15.0. Never
 *   php-saml's certs/ file fallback, and never settings that hold a managed
 *   encryption key, whatever certificate sits beside it (operator_keypair_in(),
 *   red team 0.15.1 CH-02, PR-05).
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
 * Whether the managed signing key is about to sign on this site: it applies
 * and a signing record is stored. One read of the record and no unseal, so a
 * start can be counted before the private key operation it would cost (red
 * team 0.15.1 CH-06). A record that turns out not to open signs nothing, and
 * was counted anyway: the count is an upper bound.
 *
 * @return bool
 */
function will_sign(): bool {
	return applies() && 'ok' === SpKey\load( false, SpKey\USE_SIGNING )['state'];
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
 * Whether php-saml settings carry an SP keypair of the operator's, judged
 * only from what VIP SSO's configured sources put into the settings array
 * (the environment through harden(), or a filter): a certificate that is not
 * the one use_for_signing() put there in this request, or a private key with
 * no certificate. Reads nothing from the database.
 *
 * Two things never count (red team 0.15.1 CH-02, PR-05, PR-03):
 * - php-saml's own file fallback (`sp.crt` and `sp.key` under its certs/
 *   directory, which getSPcert() and getSPkey() read when the array has
 *   none): VIP SSO never configures it and never uses it.
 * - Any settings whose private key is a managed encryption key (the current
 *   one, or the previous one the overlap retry swapped in), whatever
 *   certificate a late filter put beside it: that key only decrypts, so such
 *   settings get the managed signing key or sign nothing.
 *
 * @param \OneLogin\Saml2\Settings $settings The request's settings.
 * @return bool
 */
function operator_keypair_in( \OneLogin\Saml2\Settings $settings ): bool {
	$sp   = configured_sp( $settings );
	$cert = SpKey\cert_body( is_string( $sp['x509cert'] ?? null ) ? $sp['x509cert'] : '' );
	$key  = is_string( $sp['privateKey'] ?? null ) ? $sp['privateKey'] : '';

	if ( '' !== trim( $key ) && SpKey\is_managed_encryption_key( $key ) ) {
		return false;
	}

	if ( '' !== $cert ) {
		$installed = installed_cert();

		return '' === $installed || ! hash_equals( $installed, $cert );
	}

	return '' !== trim( $key );
}

/**
 * The `sp` array of php-saml settings as configured, read by reflection, so
 * php-saml's file fallback in getSPcert() and getSPkey() is never mistaken
 * for configuration.
 *
 * @param \OneLogin\Saml2\Settings $settings The request's settings.
 * @return array Empty when it cannot be read.
 */
function configured_sp( \OneLogin\Saml2\Settings $settings ): array {
	try {
		$sp = ( new \ReflectionProperty( \OneLogin\Saml2\Settings::class, '_sp' ) )->getValue( $settings );
	} catch ( \Throwable $e ) {
		return array();
	}

	return is_array( $sp ) ? $sp : array();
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
 * `wpsimplesaml_action_login` at priority 9: sign the AuthnRequest upstream's
 * action_login() (10) is about to build, on the default path where VIP's
 * bound start does not run (VIP_SAML_REJECT_UNSOLICITED off). Under
 * upstream's own conditions only: its callback still hooked (the kill switch
 * and the VIP Support exemption unhook it), nobody signed in (upstream
 * redirects them home) and no SAMLResponse posted (cross_site_sso() and the
 * refusal at priority 1 handle that). Then the bound start's gates
 * (sign_upstream_start()). Never throws: a request that cannot be signed
 * goes out unsigned, as upstream builds it, with the audit line pair() writes.
 *
 * @return bool True when the managed signing key will sign the request.
 */
function sign_upstream_login_start(): bool {
	if ( false === has_action( 'wpsimplesaml_action_login', 'HumanMade\\SimpleSaml\\action_login' ) ) {
		return false;
	}

	if ( isset( $_POST['SAMLResponse'] ) || is_user_logged_in() ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- presence check only; upstream handles the value.
		return false;
	}

	return sign_upstream_start();
}

/**
 * `wp_authenticate` at priority 9: sign the AuthnRequest upstream's
 * authenticate_with_sso() (10) is about to build for forced SSO's redirect
 * from wp-login.php. Same test as upstream's: its callback still hooked
 * (the kill switch at 1, VIP Support at 5 and the bound start's credential
 * and signed-in exits at 9 unhook it) and `wpsimplesaml_force` true. A
 * credential attempt starts, signs and counts nothing here either: it is
 * refused before any password is checked, as on the bound path
 * (Security\end_forced_credential_start(), red team 0.13.1 VAL-02, verify
 * 0.15.1 r1 F-04). Then the bound start's gates (sign_upstream_start()).
 *
 * @param mixed $username Submitted username (wp_signon() passes it).
 * @param mixed $password Submitted password.
 * @return bool True when the managed signing key will sign the request.
 */
function sign_upstream_forced_start( $username = '', $password = '' ): bool {
	if ( false === has_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' ) ) {
		return false;
	}

	if ( ! apply_filters( 'wpsimplesaml_force', false ) ) {
		return false;
	}

	if ( \WPVIP\SSO\Security\end_forced_credential_start( $username, $password ) ) {
		return false;
	}

	return sign_upstream_start();
}

/**
 * The shared step of both upstream starts. First the gates the bound start
 * applies (verify 0.15.1 r1 F-01, Security\gate_upstream_start()): a
 * speculative request, or one that is not a top-level document navigation,
 * gets the 409 page and nothing is signed. Then the key goes to upstream's
 * instance. The default path has no start budget, as before 0.15.1: it
 * writes no row, and with the gates no page can make its visitors' browsers
 * spend private key operations here. Only the bound start counts a request
 * it signs again (Security\signing_start_counted()).
 *
 * @return bool True when the managed signing key will sign the request.
 */
function sign_upstream_start(): bool {
	$auth = \WPVIP\SSO\Security\saml_auth();

	if ( ! $auth ) {
		return false;
	}

	\WPVIP\SSO\Security\gate_upstream_start( \HumanMade\SimpleSaml\get_redirection_url() );

	return sign_with( $auth );
}

/**
 * use_for_signing() that never throws, for a caller holding settings rather
 * than an Auth (the SOAP answer, red team 0.15.1 CH-04): a store read that
 * fails while the logout is being answered leaves the answer unsigned, never
 * a fault after the sessions already ended.
 *
 * @param mixed $settings The request's \OneLogin\Saml2\Settings.
 * @return bool
 */
function sign_settings( $settings ): bool {
	try {
		return use_for_signing( $settings );
	} catch ( \Throwable $e ) {
		try {
			if ( $settings instanceof \OneLogin\Saml2\Settings ) {
				force_unsigned( $settings );
			}
		} catch ( \Throwable $ignored ) {
			return false;
		}

		return false;
	}
}

/**
 * Whether settings may sign a message with their private key now: false when
 * that key is a managed encryption key, which only ever decrypts, whatever
 * certificate php-saml finds beside it (its file fallback included). The last
 * check before a message is signed by hand (the SOAP answer).
 *
 * @param \OneLogin\Saml2\Settings $settings The request's settings.
 * @return bool
 */
function key_may_sign( \OneLogin\Saml2\Settings $settings ): bool {
	$key = (string) $settings->getSPkey();

	return '' !== trim( $key ) && ! SpKey\is_managed_encryption_key( $key );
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

	$key = configured_sp( $settings )['privateKey'] ?? '';

	if ( is_string( $key ) && SpKey\is_managed_encryption_key( $key ) ) {
		write_settings( $settings, '_sp', array(), array( 'x509cert', 'x509certNew' ) );
	}
}

/**
 * The signing state the sign-in reuse context and the signed sign-in cookie
 * name when the managed key decides it: `signed <RSA-SHA256>` while managed
 * request signing is on (VIP_SAML_SIGN_REQUESTS not false, no operator
 * keypair), '' when it is not (the caller then reads php-saml's flags, as
 * before). The same on the start, where use_for_signing() set the flags, and
 * on /sso/verify, where the settings hold a managed encryption key (the
 * current one, or the previous one the overlap retry swapped in) and no flag.
 * It names the request-signing mode, not whether the key opened on this
 * request, so it reads nothing from the database itself and adds no read
 * keyed by the request to the cookie-bound /sso/verify (PA-vip-sso-174; the
 * configuration build that runs on every sign-in reads the managed key option,
 * as since 0.15.0). Turning signing on or off, or setting an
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
