<?php
/**
 * Security posture: force-SSO, kill switch semantics, cross-site host
 * allowlist, assertion replay protection, platform 2FA interplay, single
 * logout (both the HTTP-Redirect front channel and the SOAP back channel),
 * and audit logging.
 *
 * All filters attach at priority 20, after upstream's admin-UI callbacks, so
 * the semantics are: env var set -> env wins; env var absent -> the saved
 * settings-screen value decides, and a site's own callback can only add
 * forcing, never remove it (force_sso() reads the option itself, so a false
 * from upstream's callback does not lower it).
 *
 * Deliberate non-feature: there is no token/query-string backdoor around
 * forced SSO, and no cookie, header, or other request attribute a client
 * sends turns it off (upstream's debug cookie and proxied-request exemptions
 * cannot lower what the saved setting forces; see force_sso()). The
 * break-glass path is operational, not in-band; flip VIP_SAML_KILL_SWITCH
 * or VIP_SAML_FORCE in the VIP Dashboard, which authenticates independently
 * of WordPress. The one password sign-in left under forced SSO is a VIP
 * Support account through the Automattic proxy, which the site can turn off
 * (src/support.php). An SSO plugin aimed at public sector customers does
 * not get a secret side door. See docs/DESIGN.md.
 */

namespace WPVIP\SSO\Security;

use function WPVIP\SSO\env;
use function WPVIP\SSO\env_bool;
use function WPVIP\SSO\setting;
use function WPVIP\SSO\Config\log_once;
use function WPVIP\SSO\Config\parse_force;
use function WPVIP\SSO\Config\setting_audit_name;
use function WPVIP\SSO\Config\soap_logout_advertisement;
use function WPVIP\SSO\Store\claim as store_claim;
use function WPVIP\SSO\Store\purge as store_purge;
use function WPVIP\SSO\Store\unavailable_reason;

use const WPVIP\SSO\Store\CLAIMED;
use const WPVIP\SSO\Store\INSTALL_HOOK;
use const WPVIP\SSO\Store\KIND_ASSERTION;
use const WPVIP\SSO\Store\KIND_LOGOUT_REQUEST;
use const WPVIP\SSO\Store\KIND_LOGOUT_RESPONSE;
use const WPVIP\SSO\Store\UNAVAILABLE;

/** Cron hook that purges expired replay claims (Store\purge()) and expired option records. */
const REPLAY_PURGE_HOOK = 'vip_sso_purge_replay_records';

/** Seconds a replay record outlives php-saml's own acceptance window. */
const REPLAY_MARGIN = 60;

/**
 * Seconds a back-channel logout request with no NotOnOrAfter is remembered:
 * one day (DAY_IN_SECONDS, written out because Composer loads this file
 * before WordPress defines its time constants).
 */
const SOAP_LOGOUT_REPLAY_TTL = 86400;

/** Record prefix for the LogoutRequests this site sent to the IdP (an option pair, see put_record_row()). */
const SLO_OUTGOING_PREFIX = 'vip_sso_slo_out_';

/**
 * Seconds a LogoutRequest this site sent can still be answered: one hour
 * (HOUR_IN_SECONDS, written out because Composer loads this file before
 * WordPress defines its time constants).
 */
const SLO_OUTGOING_TTL = 3600;

/**
 * Filter callback for `wpsimplesaml_force`. Kill switch wins over
 * everything; an env var, when it is a recognized boolean (true/1/yes/on or
 * false/0/no/off), decides in either direction. With none, or with an empty
 * or unrecognized value (ignored, and written once as `config_value_ignored`
 * naming the setting), forced SSO is on when the saved SSO Status is Force Redirect
 * (read from the option) or when an earlier callback already said true; a
 * false from an earlier callback never turns it off, so a site can only add
 * forcing, never remove it.
 *
 * Upstream's own callback (priority 10) returns false for any proxied
 * request and for a request with an `sso_debug` cookie while "SSO Debug via
 * Cookies" is ticked. Taking that false at face value let the Automattic
 * proxy or a cookie lift forced SSO, the VIP Support switch, and the
 * application-password lockdown on a site forced from the settings screen,
 * so the saved status is consulted whatever the incoming value says. An
 * incoming true is kept, so a site that forces in code with
 * `add_filter( 'wpsimplesaml_force', '__return_true' )` below priority 20
 * stays forced.
 *
 * @param bool $force Value decided by earlier callbacks; true is kept.
 * @return bool
 */
function force_sso( $force ) {
	if ( \WPVIP\SSO\kill_switch_on() ) {
		return false;
	}

	$raw = env( 'VIP_SAML_FORCE' );

	if ( null !== $raw ) {
		$parsed = parse_force( $raw );

		if ( null !== $parsed ) {
			return $parsed;
		}

		// An empty or unrecognized value decides nothing, as if unset. It
		// must not lift forcing chosen on the settings screen (red-team
		// 0.8.0 V-05); say so once per request, naming the setting only.
		log_once( 'config_value_ignored', setting_audit_name( 'VIP_SAML_FORCE' ) );
	}

	return (bool) $force || 'force' === saved_sso_status();
}

/**
 * The SSO Status saved on the settings screen: 'force' when the admin chose
 * Force Redirect.
 *
 * Read from the option upstream stores it in (a network option in network
 * mode, a site option otherwise), not through Admin\get_sso_settings(),
 * which pays for a switch_to_blog() on every call in network mode. One
 * option read, served from WordPress's option cache after the first.
 *
 * @return string The saved value, '' when unset.
 */
function saved_sso_status() {
	$value = upstream_option( 'sso_enabled' );

	return is_string( $value ) ? $value : '';
}

/**
 * Whether upstream's "SSO Debug via Cookies" option is ticked. VIP SSO
 * ignores it (see force_sso()); the settings screen and preflight say so.
 *
 * @return bool
 */
function sso_debug_enabled() {
	return (bool) upstream_option( 'sso_debug' );
}

/**
 * One of upstream's SSO options, from the scope upstream saves it in.
 *
 * @param string $name Option name, one of the SSO Configuration fields.
 * @return mixed Empty string when unset.
 */
function upstream_option( $name ) {
	return apply_filters( 'wpsimplesaml_network_activated', false )
		? get_site_option( $name, '' )
		: get_option( $name, '' );
}

/**
 * The only signature transforms a SAML IdP uses: enveloped-signature plus a
 * canonicalization method. Anything else is refused before php-saml runs.
 */
const SAFE_SIGNATURE_TRANSFORMS = array(
	'http://www.w3.org/2000/09/xmldsig#enveloped-signature',
	'http://www.w3.org/2001/10/xml-exc-c14n#',
	'http://www.w3.org/2001/10/xml-exc-c14n#WithComments',
	'http://www.w3.org/TR/2001/REC-xml-c14n-20010315',
	'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments',
	'http://www.w3.org/2006/12/xml-c14n11',
	'http://www.w3.org/2006/12/xml-c14n11#WithComments',
);

/**
 * Whether a document carries a signature transform outside
 * SAFE_SIGNATURE_TRANSFORMS.
 *
 * xmlseclibs 3.1 applies a Reference's transforms while checking the
 * digest, which php-saml does BEFORE it verifies the signature, so the
 * transforms are attacker-controlled input on unauthenticated endpoints.
 * An XPath filter transform is evaluated once per node, each evaluation
 * free to scan the whole document: an 81 KB SOAP logout request cost
 * 20 s of CPU before being refused (xmlseclibs 4.0 refuses XPath
 * transforms by default; php-saml still requires 3.1).
 *
 * @param \DOMDocument $dom Parsed message (decrypted, if it was encrypted).
 * @return bool
 */
function has_unsafe_signature_transform( \DOMDocument $dom ) {
	$xpath = new \DOMXPath( $dom );
	$xpath->registerNamespace( 'ds', 'http://www.w3.org/2000/09/xmldsig#' );

	foreach ( xpath_nodes( $xpath, '//ds:Transform' ) as $transform ) {
		if ( ! in_array( $transform->getAttribute( 'Algorithm' ), SAFE_SIGNATURE_TRANSFORMS, true ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Key transport algorithms accepted for an encrypted assertion: RSA-OAEP
 * only. RSA-1.5 (PKCS#1 v1.5) key transport is refused before any
 * private-key operation, because with it every decryption attempt is a
 * padding oracle (Bleichenbacher) that recovers the session key of a
 * captured assertion. xmlseclibs 4.0 denies it by default; 3.1, which
 * php-saml still requires, honours whatever the message asks for.
 */
const SAFE_KEY_TRANSPORTS = array(
	'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p',
	'http://www.w3.org/2009/xmlenc11#rsa-oaep',
);

/**
 * Content encryption accepted when VIP_SAML_REQUIRE_AES_GCM is on:
 * authenticated (AES-GCM) only. xmlseclibs 3.1 strips AES-CBC padding
 * without checking it, and a CBC ciphertext can be altered block by block,
 * so how long a sign-in takes to fail can hint whether an altered assertion
 * still decrypted to well-formed XML (the XML Encryption CBC attack). GCM
 * rejects any alteration before decrypting. Off by default: many IdPs
 * still encrypt with CBC unless told otherwise.
 */
const AEAD_CONTENT_ENCRYPTION = array(
	'http://www.w3.org/2009/xmlenc11#aes128-gcm',
	'http://www.w3.org/2009/xmlenc11#aes192-gcm',
	'http://www.w3.org/2009/xmlenc11#aes256-gcm',
);

/**
 * Whether any EncryptedData in the document is encrypted with something
 * other than AES-GCM, resolved through XMLSecEnc as xmlseclibs will.
 *
 * @param \DOMDocument $dom Message.
 * @return bool
 */
function has_non_aead_content_encryption( \DOMDocument $dom ) {
	foreach ( xpath_nodes( new \DOMXPath( $dom ), '//*[local-name()="EncryptedData"]' ) as $data ) {
		try {
			$enc = new \RobRichards\XMLSecLibs\XMLSecEnc();
			$enc->setNode( $data );
			$session = $enc->locateKey();
		} catch ( \Throwable $e ) {
			return true;
		}

		if ( ! $session || ! in_array( $session->getAlgorithm(), AEAD_CONTENT_ENCRYPTION, true ) ) {
			return true;
		}
	}

	return false;
}

/** What the browser sees for any refused sign-in response. Details go to the audit log. */
function refused_sign_in_message() {
	return __( 'The sign-in response could not be accepted. Start the login again, and contact your administrator if this keeps happening.', 'vip-sso' );
}

/**
 * Whether the document carries a key transport that isn't RSA-OAEP, or one
 * we can't resolve. Resolves keys exactly as xmlseclibs will rather than
 * pattern-matching: XMLSecEnc::locateKeyInfo() takes an EncryptedKey by
 * local name in any namespace, and XMLSecEnc::locateKey() uses the first
 * descendant EncryptionMethod, so a look-alike check can be steered away
 * from the key that actually gets decrypted (verified 2026-09-28).
 *
 * - Every EncryptedData, in any namespace, must resolve through
 *   XMLSecEnc to an encrypted key whose algorithm is in SAFE_KEY_TRANSPORTS.
 * - Every element named EncryptedKey must be in the xenc namespace, and
 *   its first descendant EncryptionMethod must be safe.
 *
 * @param \DOMDocument $dom Message.
 * @return bool
 */
function has_unsafe_key_transport( \DOMDocument $dom ) {
	$xenc  = 'http://www.w3.org/2001/04/xmlenc#';
	$xpath = new \DOMXPath( $dom );
	$xpath->registerNamespace( 'xenc', $xenc );

	foreach ( xpath_nodes( $xpath, '//*[local-name()="EncryptedKey"]' ) as $key ) {
		$method = $xpath->query( './/xenc:EncryptionMethod', $key )->item( 0 );

		if ( $xenc !== $key->namespaceURI || ! $method || ! in_array( $method->getAttribute( 'Algorithm' ), SAFE_KEY_TRANSPORTS, true ) ) {
			return true;
		}
	}

	foreach ( xpath_nodes( $xpath, '//*[local-name()="EncryptedData"]' ) as $data ) {
		try {
			$enc = new \RobRichards\XMLSecLibs\XMLSecEnc();
			$enc->setNode( $data );
			$enc->type = $data->getAttribute( 'Type' );
			$session   = $enc->locateKey();
			$transport = $session ? $enc->locateKeyInfo( $session ) : null;
		} catch ( \Throwable $e ) {
			return true;
		}

		if ( ! $transport || ! $transport->isEncrypted || ! in_array( $transport->getAlgorithm(), SAFE_KEY_TRANSPORTS, true ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Decrypt a response's EncryptedAssertion for screening, the way php-saml
 * would but refusing anything but RSA-OAEP key transport, and without
 * touching an EncryptedID inside it (php-saml's Response constructor
 * decrypts that too, with whatever algorithm it names). Null on any failure.
 *
 * @param \DOMDocument $dom SP private key comes from $pem.
 * @param string       $pem SP private key.
 * @return \DOMDocument|null The decrypted assertion.
 */
function decrypt_assertion_for_screening( \DOMDocument $dom, $pem ) {
	if ( '' === (string) $pem ) {
		return null;
	}

	try {
		$enc  = new \RobRichards\XMLSecLibs\XMLSecEnc();
		$data = $enc->locateEncryptedData( $dom );

		if ( ! $data ) {
			return null;
		}

		$enc->setNode( $data );
		$enc->type = $data->getAttribute( 'Type' );
		$session   = $enc->locateKey();
		$transport = $session ? $enc->locateKeyInfo( $session ) : null;

		if ( ! $transport || ! $transport->isEncrypted || ! in_array( $transport->getAlgorithm(), SAFE_KEY_TRANSPORTS, true ) ) {
			return null;
		}

		$transport->loadKey( $pem, false, false );
		$key = $transport->encryptedCtx->decryptKey( $transport );

		// The unwrapped session key must be exactly the content algorithm's
		// key size, as php-saml's Utils::decryptElement() insists (its "key
		// oracle" guard). A wrong-sized key is a plain refusal, never a
		// decryption attempt with it.
		if ( ! is_string( $key ) || null === $session->getSymmetricKeySize() || strlen( $key ) !== $session->getSymmetricKeySize() ) {
			return null;
		}

		$session->loadKey( $key );
		$plain = $enc->decryptNode( $session, false );
	} catch ( \Throwable $e ) {
		return null;
	}

	// xmlseclibs 3.1 strips CBC padding without checking it, so tampered
	// ciphertext can come back as '' (or garbage). An empty string makes
	// DOMDocument::loadXML() throw a ValueError, which escaped as a fatal
	// 500 instead of the uniform 400: a response the attacker could tell
	// apart. Every outcome here is a plain refusal. Parsed with php-saml's
	// own loader, which also refuses a DOCTYPE.
	if ( ! is_string( $plain ) || '' === $plain ) {
		return null;
	}

	try {
		$decrypted = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), $plain );
	} catch ( \Throwable $e ) {
		return null;
	}

	return $decrypted instanceof \DOMDocument ? $decrypted : null;
}

/**
 * `wpsimplesaml_action_verify` at priority 1, ahead of upstream's
 * cross_site_sso() and action_verify() at 10: screen a SAMLResponse before
 * php-saml decrypts or validates anything.
 *
 * - Signature transforms outside SAFE_SIGNATURE_TRANSFORMS (pre-auth DoS),
 *   in the response and inside an encrypted assertion. Anyone can encrypt
 *   to the SP's public certificate, so the inside matters.
 * - Key transport other than RSA-OAEP, at both layers: an EncryptedID
 *   inside an assertion the attacker encrypted with OAEP can still carry a
 *   victim's RSA-1.5 key.
 * - A SAMLResponse that is not strict base64: the screen
 *   reads the same slashed bytes php-saml reads and refuses anything a
 *   lenient decoder could read differently, so the checks below cannot be
 *   skipped with one crafted byte.
 * - Ciphertext decrypted only when authenticated first:
 *   covered by a verified IdP signature on the Response root, or AES-GCM
 *   throughout (ciphertext_authentication()). Anything else is refused
 *   before any private-key or symmetric operation, so altered AES-CBC
 *   ciphertext never becomes plaintext and no refusal's timing can depend
 *   on it. Escape hatch: VIP_SAML_ALLOW_UNAUTHENTICATED_CBC.
 * - Signature and digest algorithms outside SAFE_SIGNATURE_METHODS and
 *   SAFE_DIGEST_METHODS, by identifier only, before any
 *   signature is verified, in the response and inside an encrypted
 *   assertion. Escape hatch for SHA-1: VIP_SAML_ALLOW_SHA1.
 * - One uniform refusal for every decryption failure, whatever the cause
 *   (padding, parse, algorithm), so the response doesn't say how far
 *   decryption got. For the same reason, when the response is encrypted,
 *   upstream's detailed error for a later failure is replaced by the same
 *   message (sign_in_die_handler()).
 *
 * First, before any early return: flag the request as a sign-in verify, so
 * every refusal on it answers 400 rather than core's default 500
 * (sign_in_die_handler()).
 */
function screen_sign_in_response() {
	$GLOBALS['vip_sso_sign_in_verify'] = true;

	// Before the empty and unconfigured exits below: upstream's
	// cross_site_sso() (10) forwards without needing a usable SP, a
	// response, or a signed-out user. See refuse_forward_in_per_site_mode().
	refuse_forward_in_per_site_mode();

	// Deliberately not wp_unslash()ed: WordPress adds slashes to $_POST
	// (wp_magic_quotes()), and upstream hands php-saml that slashed value
	// as is. Unslashing here would turn a backslash and a zero (a NUL
	// byte as WordPress presents it) back into a real NUL, which a
	// non-strict base64_decode() drops and the zero it replaced survives
	// in php-saml's copy, so the two would parse different documents.
	// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- SAML POST binding; authenticity is the signature, checked downstream, and the bytes must be the ones php-saml reads.
	$raw  = isset( $_POST['SAMLResponse'] ) ? (string) $_POST['SAMLResponse'] : '';
	$auth = saml_auth();

	if ( '' === $raw || ! $auth ) {
		return;
	}

	// Before the signed-in exit below: upstream's cross_site_sso() forwards
	// without checking whether the user is signed in, so the refusal has
	// to cover them too. See refuse_implicit_local_forward().
	refuse_implicit_local_forward();

	// Signed-in users never reach php-saml: upstream's action_verify()
	// redirects them first, so don't spend a decrypt on their behalf.
	if ( is_user_logged_in() ) {
		return;
	}

	// Anything that is not strict base64 (a stray byte, a slashed NUL)
	// is where a lenient decoder and the screen could part ways, so refuse
	// it here. Whitespace, including the CRLF wrapping IdPs add, is fine.
	if ( false === base64_decode( $raw, true ) ) { // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- SAML POST binding; must match php-saml.
		refuse_sign_in( 'invalid_base64' );
	}

	// Parse exactly as php-saml's Response constructor will (non-strict
	// base64, Utils::loadXML), so the screen and php-saml always see the
	// same document. After the strict check above the two decoders agree
	// byte for byte. When this fails, php-saml's constructor fails the same
	// way before any crypto or transform runs.
	try {
		$dom = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), base64_decode( $raw ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- SAML POST binding; must match php-saml.
	} catch ( \Throwable $e ) {
		return;
	}

	if ( ! $dom instanceof \DOMDocument ) {
		return;
	}

	if ( has_unsafe_signature_transform( $dom ) ) {
		refuse_sign_in( 'unsafe_signature_transform' );
	}

	// Before ciphertext_authentication() verifies a Response signature.
	screen_signature_algorithms( $dom );

	// Anything encrypted, in any namespace: php-saml finds EncryptedAssertion
	// by name and decrypts the first xenc:EncryptedData it sees.
	$encrypted = ( new \DOMXPath( $dom ) )->query( '//*[starts-with(local-name(), "Encrypted")]' );

	if ( ! $encrypted || 0 === $encrypted->length ) {
		return;
	}

	$GLOBALS['vip_sso_encrypted_sign_in'] = true;

	if ( has_unsafe_key_transport( $dom ) ) {
		refuse_sign_in( 'unsafe_key_transport' );
	}

	$require_gcm = env_bool( 'VIP_SAML_REQUIRE_AES_GCM' );

	if ( $require_gcm && has_non_aead_content_encryption( $dom ) ) {
		refuse_sign_in( 'non_aead_content_encryption' );
	}

	// Decrypt only authenticated ciphertext (ciphertext_authentication()).
	// Everything up to here, and the gate itself, runs with no plaintext in
	// existence, so no refusal so far can depend on what altered ciphertext
	// would decrypt to. The escape hatch restores the 0.5.x behavior, audited
	// on every use; VIP_SAML_REQUIRE_AES_GCM above still wins over it.
	$settings  = $auth->getSettings();
	$auth_mode = ciphertext_authentication( $dom, (array) $settings->getIdPData(), $detail );

	if ( null === $auth_mode ) {
		if ( ! allows_unauthenticated_cbc() ) {
			refuse_sign_in( 'unauthenticated_ciphertext', array( 'detail' => $detail ) );
		}

		log_event(
			'sign_in_response_warning',
			array(
				'reason' => 'unauthenticated_ciphertext_allowed',
				'detail' => $detail,
			)
		);
	}

	// A response being forwarded to another site on the network is screened
	// there. Decrypting here would make pass/fail visible as "forwarded" vs
	// "refused", an oracle on the ciphertext; the checks above don't depend
	// on it.
	if ( \WPVIP\SSO\Delegation\is_forwarding() ) {
		return;
	}

	$pem       = (string) $settings->getSPkey();
	$assertion = decrypt_assertion_for_screening( $dom, $pem );

	// Managed key rotation overlap (verify 0.15.0 r1 F-03): a response that
	// named no key in its EncryptedKey's KeyInfo got the current key. Only
	// when a verified Response signature covers the ciphertext is the
	// previous key tried, and php-saml then decrypts with it too. Without
	// that signature (assertion-only signed, AES-GCM) the one attempt above
	// is all there is, as with no rotation, and the refusal is the usual one.
	if ( ! $assertion && 'signature' === $auth_mode ) {
		$previous = \WPVIP\SSO\SpKey\overlap_retry_pem( time(), $pem );

		if ( '' !== $previous ) {
			$assertion = decrypt_assertion_for_screening( $dom, $previous );

			if ( $assertion && ! use_settings_private_key( $settings, $previous ) ) {
				$assertion = null;
			}
		}
	}

	if ( ! $assertion ) {
		refuse_sign_in( 'decryption_failed' );
	}

	if ( has_unsafe_key_transport( $assertion ) ) {
		refuse_sign_in( 'unsafe_key_transport' );
	}

	if ( $require_gcm && has_non_aead_content_encryption( $assertion ) ) {
		refuse_sign_in( 'non_aead_content_encryption' );
	}

	// Authenticated only by GCM: an EncryptedID inside the assertion is
	// decrypted by php-saml next, so it must be GCM too. Under a covering
	// Response signature it is already authenticated (it was inside the
	// signed ciphertext).
	if ( 'aead' === $auth_mode && has_non_aead_content_encryption( $assertion ) ) {
		refuse_sign_in( 'unauthenticated_ciphertext', array( 'detail' => 'inner_encryption_not_aead' ) );
	}

	if ( has_unsafe_signature_transform( $assertion ) ) {
		refuse_sign_in( 'unsafe_signature_transform' );
	}

	screen_signature_algorithms( $assertion );
}

/**
 * Whether this is a multisite where each site is its own service provider
 * (VIP_SAML_NETWORK_MODE=false). Reads the same filter as the settings
 * screen (Admin\is_network_mode()), defaulting to network mode so that an
 * unreadable answer never turns the refusal on.
 *
 * @return bool
 */
function is_per_site_mode() {
	return is_multisite() && ! apply_filters( 'wpsimplesaml_network_activated', true );
}

/**
 * In per-site mode, refuse a sign-in response that upstream's cross-site
 * delegation is about to forward to another host or blog
 * (review A1-7).
 *
 * Each site is its own service provider in this mode, so a response is
 * addressed to the site it was posted to and forwarding has no legitimate
 * use. The hosts list that decides where a response may be forwarded
 * (`sso_whitelisted_hosts`) is editable by a site administrator, who could
 * otherwise send an unused response, possibly a Super Admin's, to any host.
 * Runs on `/sso/verify/` (screen_sign_in_response(), priority 1) and
 * `/sso/login/` (refuse_response_at_login(), priority 1), both ahead of
 * upstream's cross_site_sso() at 10, in every environment and for signed-in
 * users too, because upstream forwards for them.
 *
 * Uniform 400. Audit `sign_in_response_refused` with reason
 * `forward_in_per_site_mode`. Network mode, single sites, and a
 * `redirect_to` on this same site are left alone.
 */
function refuse_forward_in_per_site_mode() {
	if ( is_per_site_mode() && \WPVIP\SSO\Delegation\is_forwarding() ) {
		refuse_sign_in( 'forward_in_per_site_mode' );
	}
}

/**
 * Upstream's cross-site delegation forwards the SAMLResponse, before it is
 * consumed, to any host ending in `.local`, whether or not anyone allowed
 * it (cross_site_sso_redirect(), after the allowed-hosts filter). The
 * target comes from RelayState, which a login link sets with redirect_to,
 * and `.local` names are answered by mDNS on the local network: someone on
 * the victim's network could receive a valid, unused sign-in response and
 * use it as the victim. Outside local development, `.local` targets must
 * now be allowed explicitly, like any other host (the settings screen's
 * whitelist or VIP_SAML_ALLOWED_HOSTS).
 */
function refuse_implicit_local_forward() {
	if ( 'local' === wp_get_environment_type() ) {
		return;
	}

	$host = implicit_local_forward_host();

	if ( '' !== $host ) {
		// The host comes from the request (RelayState): cap it at DNS length.
		// One event for both paths (verify here, login in refuse_response_at_login()),
		// told apart by reason, as every other sign-in refusal is.
		refuse_sign_in( 'implicit_local_forward', array( 'host' => substr( $host, 0, 253 ) ) );
	}
}

/**
 * The `.local` host upstream is about to forward this request's
 * SAMLResponse to only because of its implicit `.local` allowance, or ''
 * when it is not forwarding, the target is not `.local`, or the host is
 * allowed explicitly (the settings screen's whitelist, or the
 * `wpsimplesaml_allowed_hosts` filter, which VIP_SAML_ALLOWED_HOSTS feeds).
 * Mirrors cross_site_sso_redirect()'s host test, before its `.local` line.
 *
 * @return string
 */
function implicit_local_forward_host() {
	if ( ! \WPVIP\SSO\Delegation\is_forwarding() ) {
		return '';
	}

	$url  = \HumanMade\SimpleSaml\get_redirection_url();
	$host = (string) wp_parse_url( $url, PHP_URL_HOST );

	if ( '.local' !== substr( strtolower( rtrim( $host, '.' ) ), -6 ) ) {
		return '';
	}

	$whitelist = function_exists( '\\HumanMade\\SimpleSaml\\Admin\\get_sso_settings' ) ? (string) \HumanMade\SimpleSaml\Admin\get_sso_settings( 'sso_whitelisted_hosts' ) : '';
	$allowed   = apply_filters( 'wpsimplesaml_allowed_hosts', array_map( 'trim', explode( ',', $whitelist ) ), $host, $url );

	return in_array( $host, (array) $allowed, true ) ? '' : $host;
}

/**
 * `wpsimplesaml_action_login` at priority 1: after the kill switch
 * (PHP_INT_MIN), ahead of the delegation page and the bound sign-in (9)
 * and upstream's cross_site_sso() and action_login() (10). Refuses every
 * POSTed SAMLResponse on /sso/login (review I-2).
 *
 * Upstream hooks cross_site_sso() on the login action as well as on
 * verify, so a SAMLResponse POSTed to /sso/login with a redirect_to on
 * another host was forwarded, unconsumed, to that host, `.local` included,
 * and the `.local` refusal ran only on verify. No documented flow posts a
 * response here: the ACS the identity provider is given is /sso/verify
 * (upstream's admin config and Config\build_from_env() alike),
 * upstream's forward always targets the other site's /sso/verify, and
 * upstream's action_login() never reads a response (it starts a new
 * sign-in). So a response on this endpoint is either a forward nobody
 * configured or ignored, and refusing it costs no legitimate sign-in.
 *
 * Uniform 400. Audit `sign_in_response_refused` with reason
 * `implicit_local_forward` (plus `host`, capped at DNS length) when it
 * would have taken upstream's implicit `.local` forward, otherwise
 * `response_at_login`. Signed-in users too: upstream forwards for them.
 */
function refuse_response_at_login() {
	if ( ! isset( $_POST['SAMLResponse'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- presence check only; the value is never read.
		return;
	}

	// A forward in per-site mode is named first: it is the broader refusal.
	refuse_forward_in_per_site_mode();

	$host = implicit_local_forward_host();

	if ( '' !== $host ) {
		refuse_sign_in( 'implicit_local_forward', array( 'host' => substr( $host, 0, 253 ) ) );
	}

	refuse_sign_in( 'response_at_login' );
}

/**
 * End a sign-in with the uniform refusal, recording the real reason.
 *
 * @param string $reason Audit reason.
 * @param array  $data   Extra fixed-vocabulary audit fields, such as `detail`.
 */
function refuse_sign_in( $reason, array $data = array() ) {
	// Nothing may be written for this sign-in from here on, even if a site
	// wp_die_handler returns instead of ending the request (PR-04): several
	// callers run inside the wpsimplesaml_match_user chain, ahead of the
	// role and name writers at priority 20.
	\WPVIP\SSO\Identity\resolved_account( false );

	log_event( 'sign_in_response_refused', array_merge( array( 'reason' => $reason ), $data ) );
	wp_die( esc_html( refused_sign_in_message() ), '', array( 'response' => 400 ) );
}

/**
 * A stable name for why a sign-in was refused, for the audit log.
 *
 * Never the message text: php-saml checks the signature last, so its
 * errors quote values an unauthenticated sender chose (Audience, Issuer,
 * Destination, the IdP's free-text StatusMessage, which can name a user),
 * at any length. Instead:
 *
 * - upstream's "Could not parse the authentication response" message:
 *   php-saml's ValidationError or Error code, as its constant name in
 *   lower case (`wrong_audience`, `status_code_is_not_success`), or
 *   `saml_other` when php-saml kept no exception (it threw instead);
 * - a fixed upstream or plugin message: its name from the list below;
 * - anything else, including another locale's translation: `other`.
 *
 * A WP_Error message adds `upstream_code`, its code as a key, capped. So does
 * an account-creation refusal (upstream passes a string): the first WordPress
 * error code raised while the account was created (note_account_creation_error()).
 *
 * @param mixed $message What wp_die() received.
 * @return array{error: string, upstream_code?: string}
 */
function sign_in_refusal_code( $message ) {
	$fields = array( 'error' => 'other' );

	if ( $message instanceof \WP_Error ) {
		$fields['upstream_code'] = substr( sanitize_key( (string) $message->get_error_code() ), 0, 40 );
		$message                 = $message->get_error_message();
	}

	$text = is_scalar( $message ) ? trim( wp_strip_all_tags( html_entity_decode( (string) $message, ENT_QUOTES ) ) ) : '';

	if ( 0 === strpos( $text, 'Error: Could not parse the authentication response' ) ) {
		$fields['error'] = saml_error_code_name();
		return $fields;
	}

	// Anchored at the start, or at the end where a value (the host) leads.
	$fixed = array(
		'Invalid request, did not receive a SAMLResponse to parse.' => 'no_saml_response',
		'Unable to get instance of SAML2 Auth object.'     => 'no_saml_instance',
		'Unable to get config from SAML plugin.'           => 'invalid_config',
		"Error: Authentication wasn't completed successfully." => 'not_authenticated',
		'This sign-in response has already been used.'     => 'assertion_replayed',
		'Single sign-on cannot be used to access a VIP Support account.' => 'saml_into_support_refused',
		'This sign-in could not be matched to an account.' => 'identity_refused',
	);

	foreach ( $fixed as $start => $name ) {
		if ( 0 === strpos( $text, $start ) ) {
			$fields['error'] = $name;
			return $fields;
		}
	}

	$suffix = ' is not a whitelisted cross-network SSO site.';
	if ( strlen( $text ) > strlen( $suffix ) && substr( $text, -strlen( $suffix ) ) === $suffix ) {
		$fields['error'] = 'cross_site_host_refused';
	}

	// An account-creation refusal arrives as upstream's plain message text;
	// the code WordPress raised was kept while the account was created.
	if ( 'other' === $fields['error'] && ! isset( $fields['upstream_code'] ) && ! empty( $GLOBALS['vip_sso_account_creation'] ) ) {
		$fields['upstream_code'] = (string) $GLOBALS['vip_sso_account_creation'];
	}

	return $fields;
}

/**
 * php-saml's last validation failure as its constant name, from the code.
 *
 * @return string
 */
function saml_error_code_name() {
	$auth = saml_auth();
	$e    = $auth && method_exists( $auth, 'getLastErrorException' ) ? $auth->getLastErrorException() : null;

	return saml_exception_code_name( $e ) ?? 'saml_other';
}

/**
 * A php-saml exception's constant name, from its code, in lower case.
 *
 * @param mixed $e What php-saml recorded or threw.
 * @return string|null The name, 'saml_other' for a php-saml exception with
 *                     an unknown code, or null when $e is not one.
 */
function saml_exception_code_name( $e ) {
	foreach ( array( \OneLogin\Saml2\ValidationError::class, \OneLogin\Saml2\Error::class ) as $class ) {
		if ( $e instanceof $class ) {
			$name = array_search( $e->getCode(), ( new \ReflectionClass( $class ) )->getConstants(), true );
			return false === $name ? 'saml_other' : strtolower( (string) $name );
		}
	}

	return null;
}

/**
 * Why a sign-out message was refused, as a fixed code for slo_rejected,
 * never php-saml's text: that text can quote the issuer, destination, or
 * other values the sender chose, as sign_in_refusal_code() explains.
 *
 * @param \Throwable|null $e The exception php-saml recorded or threw.
 * @return string A php-saml constant name; 'saml_other' when php-saml
 *                refused without an exception; 'other' for anything else.
 */
function logout_refusal_code( $e ) {
	if ( null === $e ) {
		return 'saml_other';
	}

	return saml_exception_code_name( $e ) ?? 'other';
}

/**
 * Refusals a sign-in may show as written: fixed text, from the plugin or
 * from upstream, that names no configuration value and nothing the sender
 * chose. Compared whole, after the same decoding sign_in_refusal_code()
 * applies, so a message that only starts with one of them is not on it.
 * Upstream's text is matched in English only; a translation of it is
 * masked like anything else.
 *
 * @return string[]
 */
function disclosable_sign_in_refusals() {
	return array(
		refused_sign_in_message(),
		'Invalid request, did not receive a SAMLResponse to parse.',
		'Unable to get instance of SAML2 Auth object.',
		'Unable to get config from SAML plugin.',
		"Error: Authentication wasn't completed successfully.",
		__( 'This sign-in response has already been used. Start the login again.', 'vip-sso' ),
		__( 'Single sign-on cannot be used to access a VIP Support account.', 'vip-sso' ),
		__( 'This sign-in could not be matched to an account.', 'vip-sso' ),
		\WPVIP\SSO\TwoFactor\refusal_message( 'unenrolled' ),
		\WPVIP\SSO\TwoFactor\refusal_message( 'unavailable' ),
	);
}

/**
 * Whether a sign-in die may show its own text to the client.
 *
 * On an encrypted response only the uniform refusal may; otherwise the
 * fixed refusals in disclosable_sign_in_refusals(). Anything else, php-saml's
 * text above all, is masked.
 *
 * @param mixed $message   What wp_die() received.
 * @param bool  $encrypted Whether the sign-in response was encrypted.
 * @return bool
 */
function sign_in_refusal_is_disclosable( $message, $encrypted ) {
	if ( $message instanceof \WP_Error ) {
		$message = $message->get_error_message();
	}

	if ( ! is_scalar( $message ) ) {
		return false;
	}

	$text    = trim( wp_strip_all_tags( html_entity_decode( (string) $message, ENT_QUOTES ) ) );
	$allowed = $encrypted ? array( refused_sign_in_message() ) : disclosable_sign_in_refusals();

	return in_array( $text, $allowed, true );
}

/**
 * The `wp_die_handler` family (all six filters, see bootstrap), during the
 * sign-in verify action only.
 *
 * Every refusal shows the client the same uniform message unless it is one
 * of the fixed refusals sign_in_refusal_is_disclosable() allows. php-saml's
 * text quotes the configuration it compared against (the expected Issuer,
 * the ACS URL, the SP entityId) next to values the sender chose, so it never
 * reaches the client, whatever the Accept header. No constant, option or
 * cookie turns this off; operators read the reason in the audit log.
 * The reason is in the audit line instead, as a code from
 * sign_in_refusal_code(), never the text. The masked die's title is dropped
 * too.
 *
 * - Encrypted response: every refusal but the uniform one is masked and
 *   answers 400, audited as `validation_failed`. Otherwise the text or the
 *   status tells an attacker that decryption succeeded and validation failed
 *   later, which is the distinction a ciphertext oracle needs.
 * - Any other verify request: answer 400 when the caller set no status.
 *   Upstream's action_verify() calls wp_die() with no status for a missing,
 *   unparseable, or unsigned response, and core defaults that to 500, which
 *   reads as a server fault to monitoring. Every one of those is caused by
 *   the request. A status the caller chose (403 for a replay or a VIP
 *   Support account, 500 from core's fatal error handler, an int shorthand,
 *   a WP_Error's data['status']) is kept, with its message masked unless it
 *   is a fixed refusal. Each defaulted refusal is audited as
 *   `upstream_refusal`.
 *
 * Upstream's "Invalid SSO settings" die in endpoint() runs before the
 * verify action, so it never sees the flag. With no configuration at all
 * it is answered before it can happen, with 400 (see
 * refuse_sso_endpoint_when_unconfigured()). A configuration php-saml
 * refuses to load still ends there with 500.
 *
 * Any wp_die() that reaches the wrapped handler also marks the sign-in
 * refused (Identity\sign_in_refused()), before the handler runs. The
 * refusals VIP SSO makes mark it themselves; this covers the ones it does
 * not make, such as a site's own `wpsimplesaml_match_user` callback that
 * calls wp_die(). If a site `wp_die_handler` then returns instead of ending
 * the request, the priority-20 role and name writers find no account
 * (Users\signing_account()).
 *
 * @param callable $handler Core's handler.
 * @return callable
 */
function sign_in_die_handler( $handler ) {
	$encrypted = ! empty( $GLOBALS['vip_sso_encrypted_sign_in'] );

	if ( ! $encrypted && empty( $GLOBALS['vip_sso_sign_in_verify'] ) ) {
		return $handler;
	}

	return static function ( $message, $title = '', $args = array() ) use ( $handler, $encrypted ) {
		// A die during sign-in processing is a refusal, whoever called it.
		\WPVIP\SSO\Identity\sign_in_refused( true );

		// The int shorthands wp_die() accepts: wp_die( $msg, '', 403 ) and
		// wp_die( $msg, 403 ). wp_die() converts both before this runs; a
		// direct call to the handler gets the same reading.
		if ( is_int( $args ) ) {
			$args = array( 'response' => $args );
		} elseif ( is_int( $title ) ) {
			$args  = array( 'response' => $title );
			$title = '';
		}

		// Core's handlers read $args through wp_parse_args(), which accepts
		// a query string; read it the same way so "response=403" survives.
		if ( is_string( $args ) ) {
			parse_str( $args, $parsed );
			$args = $parsed;
		}

		$args        = (array) $args;
		$disclosable = sign_in_refusal_is_disclosable( $message, $encrypted );

		if ( $encrypted ) {
			if ( ! $disclosable ) {
				log_event( 'sign_in_response_refused', array_merge( array( 'reason' => 'validation_failed' ), sign_in_refusal_code( $message ) ) );
				$args['response'] = 400;
			}
		} else {
			// A WP_Error carrying data['status'] is a status the caller
			// chose: core's _wp_die_process_input() uses it when `response`
			// is empty.
			if ( empty( $args['response'] ) && $message instanceof \WP_Error ) {
				$data = $message->get_error_data();

				if ( is_array( $data ) && ! empty( $data['status'] ) ) {
					$args['response'] = (int) $data['status'];
				}
			}

			// No status (missing, null, 0, ''): the request was refused.
			// Record that it happened, without the message, which can carry
			// IdP or user detail; the access log alone no longer shows these
			// as 5xx.
			if ( empty( $args['response'] ) ) {
				$args['response'] = 400;
				log_event( 'sign_in_response_refused', array_merge( array( 'reason' => 'upstream_refusal' ), sign_in_refusal_code( $message ) ) );
			}
		}

		if ( ! $disclosable ) {
			$message = esc_html( refused_sign_in_message() );
			$title   = '';
		}

		call_user_func( $handler, $message, $title, $args );
	};
}

/**
 * Clear the sign-in flags once the verify action has run.
 *
 * Under PHP-FPM the flags die with the request anyway. In a process that
 * fires the action and keeps going (WP-CLI, a test runner), they would
 * otherwise change every later wp_die() in that process: 400 instead of
 * 500, or the uniform refusal text.
 *
 * @action wpsimplesaml_action_verify PHP_INT_MAX
 */
function clear_sign_in_flags() {
	unset( $GLOBALS['vip_sso_sign_in_verify'], $GLOBALS['vip_sso_encrypted_sign_in'], $GLOBALS['vip_sso_account_creation'] );

	// And the request the verify check accepted (src/sign-in-binding.php).
	accepted_sign_in_request( false );
}

/**
 * Open the account-creation window (a forced SSO follow-up).
 * Upstream creates an account with wp_insert_user(), returns its WP_Error,
 * and then dies with the error's message text alone, so the error code is
 * gone by the time sign_in_refusal_code() sees the refusal. Between this
 * filter (the last step before wp_insert_user()) and the account being
 * created, note_account_creation_error() keeps the first WordPress error
 * code raised. The value passes through untouched.
 *
 * @filter wpsimplesaml_user_data PHP_INT_MAX
 *
 * @param mixed $user_data User data about to be inserted.
 * @return mixed
 */
function open_account_creation_window( $user_data ) {
	$GLOBALS['vip_sso_account_creation'] = '';

	return $user_data;
}

/**
 * Keep the first WordPress error code raised while an account is being
 * created. Only the code (an error key such as `existing_user_login`) is
 * kept, never its message or data.
 *
 * @action wp_error_added
 *
 * @param mixed $code Error code of the error just added.
 */
function note_account_creation_error( $code ) {
	if ( ! isset( $GLOBALS['vip_sso_account_creation'] ) || '' !== $GLOBALS['vip_sso_account_creation'] || ! is_scalar( $code ) ) {
		return;
	}

	$GLOBALS['vip_sso_account_creation'] = substr( sanitize_key( (string) $code ), 0, 40 );
}

/**
 * Close the window once the account exists, so a later, unrelated WordPress
 * error cannot be attributed to account creation.
 *
 * @action wpsimplesaml_user_created
 */
function close_account_creation_window() {
	unset( $GLOBALS['vip_sso_account_creation'] );
}

/**
 * Whether this site refuses Jetpack's "Log in with WordPress.com": while SSO
 * is forced (unless the site re-opened alternative sign-in with
 * `vip_sso_allow_alt_auth_when_forced`), or when the site opted in with
 * `vip_sso_refuse_jetpack_sso`. Never while the kill switch is on.
 *
 * @return bool
 */
function jetpack_sso_refused() {
	if ( \WPVIP\SSO\kill_switch_on() ) {
		return false;
	}

	if ( ! block_alt_auth_when_forced( true ) ) {
		return true;
	}

	/**
	 * Refuse Jetpack's "Log in with WordPress.com" on this site even when SSO
	 * is not forced.
	 *
	 * Default false: some sites offer it deliberately. Return true to close
	 * it on a site where users sign in through the identity provider, so a
	 * WordPress.com account never reaches Jetpack's own account matching.
	 *
	 * @param bool $refuse Whether to refuse it. Default false.
	 */
	return (bool) apply_filters( 'vip_sso_refuse_jetpack_sso', false );
}

/**
 * Refuse Jetpack's "Log in with WordPress.com" while SSO is forced.
 *
 * Jetpack SSO handles `wp-login.php?action=jetpack-sso` on `login_init` and
 * issues the auth cookie itself (wp_set_auth_cookie), so it never reaches
 * `wp_authenticate`, where forced SSO redirects to the IdP. VIP loads
 * Jetpack and leaves the SSO module available to site admins; with it on,
 * any user with a linked WordPress.com account signs in without the IdP,
 * including one the IdP has already offboarded. Same gate, same kill switch
 * and same opt-out filter as application passwords and XML-RPC; a site that
 * is not forced can opt in with `vip_sso_refuse_jetpack_sso`.
 *
 * @action login_init 1 (Jetpack's handler runs at 10)
 */
function block_jetpack_sso_when_forced() {
	global $action;

	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- routing only, mirrors wp-login.php.
	$current = is_string( $action ) ? $action : ( isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '' );

	if ( 'jetpack-sso' !== $current || ! jetpack_sso_refused() ) {
		return;
	}

	log_event( 'jetpack_sso_refused', array() );
	wp_die(
		esc_html__( 'This site requires single sign-on through your organization. WordPress.com sign-in is disabled.', 'vip-sso' ),
		'',
		array( 'response' => 403 )
	);
}

/**
 * Close non-SSO credential paths while SSO is forced.
 *
 * Shared callback for `wp_is_application_passwords_available` and
 * `xmlrpc_enabled` (both boolean gates). Forced SSO redirects only the login
 * form; application passwords, XML-RPC, and REST Basic auth authenticate
 * without ever reaching the IdP, so on a site that has deliberately forced
 * SSO they are a bypass - the offboarded user whose IdP access was revoked
 * but whose app password still works, or anyone dodging IdP-enforced MFA.
 * When SSO is forced, this returns false so those paths are shut.
 *
 * Lifts automatically with the kill switch (which makes `wpsimplesaml_force`
 * false), and a site that genuinely needs app passwords under forced SSO can
 * re-open them with the `vip_sso_allow_alt_auth_when_forced` filter.
 *
 * @param bool $value Incoming gate value.
 * @return bool
 */
function block_alt_auth_when_forced( $value ) {
	if ( \WPVIP\SSO\kill_switch_on() ) {
		return $value;
	}

	if ( ! apply_filters( 'wpsimplesaml_force', false ) ) {
		return $value;
	}

	/**
	 * Allow alternative (non-SSO) authentication even while SSO is forced.
	 *
	 * Default false: application passwords / XML-RPC stay closed under forced
	 * SSO. Return true only if a site has a deliberate, reviewed need.
	 *
	 * @param bool $allow Whether to permit non-SSO auth under forced SSO.
	 */
	if ( apply_filters( 'vip_sso_allow_alt_auth_when_forced', false ) ) {
		return $value;
	}

	return false;
}

/**
 * Refuse a password sign-in made by calling core's wp_authenticate() directly
 * while SSO is forced.
 *
 * Forced SSO redirects on the `wp_authenticate` action, which wp_signon()
 * fires. Code that calls wp_authenticate( $user, $pass ) itself (JWT and
 * headless authentication plugins) fires only the `authenticate` filter, so
 * a password sign-in got through without the IdP. This closes it at
 * priority 99, after core's password check at 20 (which returns a WP_User on
 * a right password even when an earlier filter returned a WP_Error), and
 * refuses a WP_User as well as an error. Every attempt gets the same error
 * whatever the password and whether or not the account exists, so there is
 * no account or password oracle.
 *
 * Same gate as application passwords and XML-RPC (block_alt_auth_when_forced()):
 * the kill switch and `vip_sso_allow_alt_auth_when_forced` lift it, and a
 * site that is not forced is untouched. A blank username and password is
 * cookie authentication, not a password sign-in, and is left alone. The
 * VIP Support path (proxied request, setting on) is not refused here; it is
 * restricted to verified VIP Support accounts by Support\only_vip_support(),
 * which this runs itself when the `wp_authenticate` action did not register
 * it at 100. The audit line is written only for an attempt this refuses.
 * A wp-login.php POST with a password that is not blank to a forced site
 * with VIP_SAML_REJECT_UNSOLICITED on never reaches core's check (a blank
 * one gets core's "the password field is empty" answer): the attempt is
 * refused at priority 1
 * (refuse_forced_credentials_before_password_check()), and this still
 * writes its audit line.
 *
 * @filter authenticate 99, 3 args
 *
 * @param \WP_User|\WP_Error|null $user     Result so far.
 * @param string|null             $username Submitted username or email.
 * @param string|null             $password Submitted password.
 * @return \WP_User|\WP_Error|null
 */
function refuse_password_when_forced( $user, $username = '', $password = '' ) {
	if ( ! is_string( $password ) || '' === $password ) {
		return $user;
	}

	if ( block_alt_auth_when_forced( true ) ) {
		return $user;
	}

	if ( \WPVIP\SSO\Support\is_enabled() && \WPVIP\SSO\Support\is_proxied_request() ) {
		$restrict = 'WPVIP\\SSO\\Support\\only_vip_support';

		// The action already registered it at 100: it runs after this.
		if ( false !== has_filter( 'authenticate', $restrict ) ) {
			return $user;
		}

		return \WPVIP\SSO\Support\only_vip_support( $user, $username, $password );
	}

	$account = $user instanceof \WP_User ? $user : false;

	if ( ! $account ) {
		$account = is_string( $username ) && '' !== $username ? get_user_by( 'login', $username ) : false;
	}

	if ( ! $account && is_string( $username ) && false !== strpos( $username, '@' ) ) {
		$account = get_user_by( 'email', $username );
	}

	log_event(
		'password_auth_refused',
		array(
			'user_id' => $account instanceof \WP_User ? (int) $account->ID : 0,
			'reason'  => 'sso_forced',
		)
	);

	return forced_password_refusal();
}

/**
 * The forced-SSO password refusal: one error, the same for every attempt.
 *
 * @return \WP_Error
 */
function forced_password_refusal() {
	return new \WP_Error(
		'vip_sso_forced',
		__( 'This site requires single sign-on. Password sign-in is not available.', 'vip-sso' )
	);
}

/**
 * Filter callback for `wpsimplesaml_log_in_link` - whether to render the
 * "SSO Login" link on wp-login.php when SSO is not forced. Env overrides
 * the VIP settings checkbox, which overrides upstream's default (show).
 *
 * An empty or unrecognized VIP_SAML_HIDE_LOGIN_LINK decides nothing, like
 * the other boolean settings (\WPVIP\SSO\env_flag()): the settings checkbox
 * does, and one `config_value_ignored` line names the setting.
 *
 * @param bool $show Value from earlier filters.
 * @return bool
 */
function show_login_link( $show ) {
	if ( \WPVIP\SSO\kill_switch_on() ) {
		return false;
	}

	$flag = \WPVIP\SSO\env_flag( 'VIP_SAML_HIDE_LOGIN_LINK' );

	if ( null !== $flag ) {
		return ! $flag;
	}

	if ( setting( 'hide_login_link' ) ) {
		return false;
	}

	return $show;
}

/**
 * Filter callback for `wpsimplesaml_allowed_hosts` - hosts the cross-site
 * (multisite) SSO delegation flow may redirect SAMLResponses to. Upstream
 * already allows network-site hosts and its own UI's whitelist field; this
 * appends any extra hosts from VIP_SAML_ALLOWED_HOSTS (comma-separated, or a
 * list when VIP_SSO_CONFIG delivers it).
 *
 * @param array  $allowed_hosts Hosts allowed so far.
 * @param string $host          Host being validated.
 * @param string $url           Full redirection URL.
 * @return array
 */
function allowed_hosts( $allowed_hosts, $host = '', $url = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	$extra = env( 'VIP_SAML_ALLOWED_HOSTS' );

	if ( empty( $extra ) ) {
		return $allowed_hosts;
	}

	// Normalize each entry to a bare host: if someone pastes a full URL
	// instead of a hostname, comparison against $host (already a bare host
	// from wp_parse_url()) would otherwise never match - fails loud via a
	// broken redirect rather than silently not-matching what looks like a
	// correctly configured host.
	$extra_hosts = array_map(
		function ( $entry ) {
			$entry = trim( $entry );
			$host  = wp_parse_url( $entry, PHP_URL_HOST );

			return $host ? $host : $entry;
		},
		// A list from VIP_SSO_CONFIG (the Dashboard's list field) or a
		// comma-separated string from a constant or environment variable.
		is_array( $extra ) ? array_filter( $extra, 'is_string' ) : explode( ',', (string) $extra )
	);

	$extra_hosts = array_filter( $extra_hosts );

	return array_unique( array_merge( (array) $allowed_hosts, $extra_hosts ) );
}

/**
 * The /sso/ actions the kill switch names in its audit line. Anything else
 * under /sso/ is logged as `other`: the path is request input, and only a
 * fixed name reaches the log. `two_factor` is the one name that is not a
 * path: the two-factor challenge page (TwoFactor\serve_challenge()) refuses
 * under it while the kill switch is on.
 */
const KILL_SWITCH_ACTIONS = array( 'login', 'verify', 'sls', 'metadata', 'two_factor' );

/**
 * The kill switch is absolute (QA-050-1). While it is on, every SSO action
 * is refused before upstream's endpoint builds a config, so no
 * `wpsimplesaml_config` filter, however late, can bring SSO back: sign-in
 * (`/sso/login`), the ACS and IdP-initiated sign-in (`/sso/verify`), single
 * logout over both bindings (`/sso/sls`), and SP metadata (`/sso/metadata`).
 * Local password login is untouched; that is the switch's purpose.
 *
 * Runs on `parse_request`, the first point the `sso` query var exists for
 * both `/sso/<action>/` and `?sso=<action>`. Upstream dispatches at
 * `template_redirect` 9.
 *
 * @action parse_request PHP_INT_MIN
 *
 * @param \WP|mixed $wp The request.
 */
function block_sso_request_when_killed( $wp ) {
	if ( ! \WPVIP\SSO\kill_switch_on() ) {
		return;
	}

	$vars = is_object( $wp ) && isset( $wp->query_vars ) && is_array( $wp->query_vars ) ? $wp->query_vars : array();

	if ( ! array_key_exists( 'sso', $vars ) ) {
		return;
	}

	$request = is_string( $vars['sso'] ) && '' !== $vars['sso'] ? $vars['sso'] : 'login';

	refuse_sso_while_killed( current( explode( '/', $request ) ) );
}

/**
 * The same refusal on each upstream action hook, first in line, for code
 * that fires `wpsimplesaml_action_<action>` without going through the
 * endpoint.
 *
 * @param string $action Action name, one of KILL_SWITCH_ACTIONS.
 */
function block_sso_action_when_killed( $action ) {
	if ( \WPVIP\SSO\kill_switch_on() ) {
		refuse_sso_while_killed( $action );
	}
}

/**
 * Forced SSO's IdP redirect from the login form. VIP SSO's own
 * `wpsimplesaml_force` callback already answers false while the kill switch
 * is on, but a later callback could answer true and send every password
 * login to the IdP. Upstream's redirect is unhooked for this request, so the
 * login form signs in with a password whatever a filter says.
 *
 * wp-login.php runs wp_signon(), and so this hook, on every view, including
 * an anonymous GET. The audit line is written only when a username and a
 * password were posted, so viewing the form cannot fill the log (SEC-P4).
 *
 * @action wp_authenticate 1, 2 args (upstream's redirect runs at 10)
 *
 * @param string|null $username The posted username, '' on a plain view.
 * @param string|null $password The posted password, '' on a plain view.
 */
function block_sso_login_redirect_when_killed( $username = '', $password = '' ) {
	if ( ! \WPVIP\SSO\kill_switch_on() ) {
		return;
	}

	remove_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );

	$posted = is_string( $username ) && '' !== $username && is_string( $password ) && '' !== $password;

	if ( $posted && apply_filters( 'wpsimplesaml_force', false ) ) {
		log_event( 'kill_switch_blocked', array( 'action' => 'login_redirect' ) );
	}
}

/**
 * Refuse an SSO action because the kill switch is on: one audit line with
 * the action name only, then a 503, the status the SLS endpoint already
 * uses when single sign-on is not available. The same text for every
 * action, so the response says nothing about the configuration.
 *
 * The line is written for every refusal of a signed-in user. A request with
 * no signed-in user is anonymous and repeatable (anyone can request
 * /sso/login or /sso/metadata), so its line is written at most once an hour
 * for each site and action: one object cache add, never an
 * option or transient write, and without a persistent object cache one line
 * per request as before (audit_line_recently_written()). The refusal itself
 * is the same either way.
 *
 * @param string $action Action name.
 */
function refuse_sso_while_killed( $action ) {
	$action = in_array( $action, KILL_SWITCH_ACTIONS, true ) ? $action : 'other';

	if ( is_user_logged_in() || ! audit_line_recently_written( 'kill_switch_blocked|' . get_current_blog_id() . '|' . $action ) ) {
		log_event( 'kill_switch_blocked', array( 'action' => $action ) );
	}

	if ( function_exists( 'nocache_headers' ) ) {
		nocache_headers();
	}

	wp_die( esc_html__( 'Single sign-on is turned off on this site.', 'vip-sso' ), '', array( 'response' => 503 ) );
}

/**
 * The /sso/ actions the unconfigured-site refusal names in its audit line.
 * Anything else under /sso/ is logged as `other`: the path is request input.
 */
const UNCONFIGURED_ACTIONS = array( 'login', 'verify', 'sls' );

/**
 * Answer a request to an /sso/ action on a site with no SSO configuration
 * with a 400 instead of upstream's 500.
 *
 * ROOT CAUSE. Upstream's endpoint() (`template_redirect` 9) calls
 * `instance()` before it dispatches any action. With no identity provider
 * configured, `instance()` returns false (the `wpsimplesaml_config` filter
 * yields an empty config) and endpoint() calls wp_die() with a message and
 * no status. Core defaults that to 500. It runs before every
 * `wpsimplesaml_action_*` hook, so VIP SSO's verify-time die handler
 * (sign_in_die_handler(), which turns a no-status refusal into 400) never
 * armed: the same plain GET answered 500 on a site with no IdP and 400 once
 * one was configured.
 *
 * THE ANSWER. On `template_redirect` at priority 8, one ahead of upstream,
 * refuse /sso/login, /sso/verify, /sso/sls and any other action but
 * metadata with 400 and one fixed text. Why 400 and not 503 or 404: the
 * request is one no site in this state can serve, the same status and kind
 * of text the configured site already gives a request with no response in
 * it, and monitoring reads a 5xx as a server fault. 503 stays the kill
 * switch's status (the operator turned SSO off on purpose), so a
 * client can still tell the two apart. 404 would claim the route does not
 * exist. Metadata is answered by Config\serve_sp_metadata_without_idp()
 * (priority 8, registered first), which keeps upstream's text and status
 * for SP settings it cannot build.
 *
 * What does not change: a configured site (this returns before output and
 * upstream runs), a valid IdP-posted response, the kill switch (refused
 * earlier at parse_request with 503), and a configuration php-saml refuses
 * to load (the exception is upstream's to report, as before).
 *
 * The audit line `sso_endpoint_unconfigured` carries the action name only
 * (a fixed list, else `other`). Anyone can repeat the request, so it is
 * written at most once an hour for each site and action
 * (audit_line_recently_written()).
 *
 * @action template_redirect 8
 */
function refuse_sso_endpoint_when_unconfigured() {
	$query = $GLOBALS['wp_query'] ?? null;
	$vars  = is_object( $query ) && isset( $query->query_vars ) && is_array( $query->query_vars ) ? $query->query_vars : array();

	if ( ! isset( $vars['sso'] ) ) {
		return;
	}

	// The action upstream would dispatch: the first path segment, login when empty.
	$request = is_string( $vars['sso'] ) && '' !== $vars['sso'] ? $vars['sso'] : 'login';
	$action  = current( explode( '/', $request ) );

	if ( 'metadata' === $action || \WPVIP\SSO\kill_switch_on() ) {
		return;
	}

	try {
		if ( saml_auth() ) {
			return;
		}
	} catch ( \Throwable $e ) {
		return;
	}

	$action = in_array( $action, UNCONFIGURED_ACTIONS, true ) ? $action : 'other';

	if ( ! audit_line_recently_written( 'sso_endpoint_unconfigured|' . get_current_blog_id() . '|' . $action ) ) {
		log_event( 'sso_endpoint_unconfigured', array( 'action' => $action ) );
	}

	wp_die( esc_html__( 'Single sign-on is not configured.', 'vip-sso' ), '', array( 'response' => 400 ) );
}

/**
 * Upstream's php-saml Auth instance for this request, or false when SSO is
 * not configured or the kill switch is on.
 *
 * The kill switch is checked here directly, not left to the config filter:
 * a `wpsimplesaml_config` filter at PHP_INT_MAX added after VIP SSO's
 * enforce_kill_switch() runs after it, so upstream's instance() can still
 * be built (SEC-P1). VIP SSO's own callers never use one while the kill
 * switch is on.
 *
 * @return \OneLogin\Saml2\Auth|false
 */
function saml_auth() {
	if ( \WPVIP\SSO\kill_switch_on() ) {
		return false;
	}

	return function_exists( '\\HumanMade\\SimpleSaml\\instance' ) ? \HumanMade\SimpleSaml\instance() : false;
}

/**
 * Replay protection. php-saml validates signature, audience, destination and
 * time window, but keeps no record of assertions it has already accepted,
 * and upstream adds none: within the assertion's validity window (minutes)
 * a captured SAMLResponse posted again opens a second session. Every
 * accepted assertion ID is recorded for as long as php-saml would still
 * accept it (see assertion_valid_until()); a repeat is refused here, before upstream matches or creates a user and before any
 * sign-in. Hooked on `wpsimplesaml_match_user` at priority 5, which upstream
 * applies only after processResponse() succeeded.
 *
 * Storage is a row in the replay table, claimed atomically; see
 * is_replayed_assertion().
 *
 * @param \WP_User|null $user       User resolved by an earlier callback, passed through.
 * @param string        $email      Unused.
 * @param array         $attributes Unused.
 * @param string        $name_id    Unused.
 * @return \WP_User|null
 */
function reject_replayed_assertion( $user, $email = '', $attributes = array(), $name_id = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	$auth    = saml_auth();
	$id      = $auth ? (string) $auth->getLastAssertionId() : '';
	$expires = $auth ? assertion_valid_until( $auth ) : 0;

	if ( is_replayed_assertion( $id, $expires ) ) {
		// As Identity\refuse(): no write for this sign-in, even if a site
		// wp_die_handler returns (PR-04).
		\WPVIP\SSO\Identity\resolved_account( false );

		log_event( 'assertion_replayed', array( 'assertion' => substr( md5( $id ), 0, 12 ) ) );
		wp_die(
			esc_html__( 'This sign-in response has already been used. Start the login again.', 'vip-sso' ),
			'',
			array( 'response' => 403 )
		);
	}

	return $user;
}

/**
 * The last moment php-saml would still accept the assertion just processed,
 * as a Unix timestamp, or 0 when nothing bounds it.
 *
 * php-saml checks both the bearer SubjectConfirmationData NotOnOrAfter and
 * the Conditions NotOnOrAfter, each only when present, and each with
 * Constants::ALLOWED_CLOCK_DRIFT (180 s) of grace. The assertion stays
 * acceptable until the earlier of the two plus that drift, so a record
 * that expires at the SCD time alone leaves a window where a captured
 * response is accepted again with no record left to refuse it.
 *
 * @param object $auth php-saml Auth after a successful processResponse().
 * @return int
 */
function assertion_valid_until( $auth ) {
	$scd_bound  = (int) $auth->getLastAssertionNotOnOrAfter();
	$scd_bound  = $scd_bound ? $scd_bound : INF;
	$cond_bound = INF;

	// The decrypted document when the assertion was encrypted.
	$xml = (string) $auth->getLastResponseXML();
	$dom = new \DOMDocument();

	if ( '' !== $xml && @$dom->loadXML( $xml, LIBXML_NONET ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- malformed input just means no extra bound.
		$xpath = new \DOMXPath( $dom );
		$xpath->registerNamespace( 'saml', 'urn:oasis:names:tc:SAML:2.0:assertion' );

		// php-saml takes the FIRST bearer confirmation still valid at the
		// time, so a replay after one expires can ride a later one: the
		// record has to cover the latest, and one with no bound is unbounded.
		$scds = $xpath->query( '//saml:Assertion/saml:Subject/saml:SubjectConfirmation[@Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"]/saml:SubjectConfirmationData' );

		if ( $scds && $scds->length ) {
			$scd_bound = -INF;

			foreach ( $scds as $scd ) {
				$scd_bound = $scd->hasAttribute( 'NotOnOrAfter' )
					? max( $scd_bound, saml_time( $scd->getAttribute( 'NotOnOrAfter' ) ) )
					: INF;
			}
		}

		// Every Conditions element must hold, so the earliest one ends it.
		foreach ( xpath_nodes( $xpath, '//saml:Assertion/saml:Conditions[@NotOnOrAfter]' ) as $conditions ) {
			$cond_bound = min( $cond_bound, saml_time( $conditions->getAttribute( 'NotOnOrAfter' ) ) );
		}
	}

	$until = min( $scd_bound, $cond_bound );

	return is_finite( $until ) && $until > 0 ? (int) $until + \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT : 0;
}

/**
 * A SAML timestamp as a Unix time; INF when php-saml accepted something we
 * can't parse, which errs toward keeping the record (or failing closed).
 *
 * @param string $value xs:dateTime.
 * @return int|float
 */
function saml_time( $value ) {
	try {
		return \OneLogin\Saml2\Utils::parseSAML2Time( $value );
	} catch ( \Throwable $e ) {
		return INF;
	}
}

/**
 * Record an assertion ID as consumed; report whether it already was. An
 * empty ID fails closed: a valid SAML 2.0 assertion always carries one, so
 * its absence means something upstream changed and this check would be
 * silently blind.
 *
 * The record must be claimed atomically and must not be evictable, or a
 * captured response gets through anyway:
 *
 * - Atomic: several copies of one response posted at the same moment must
 *   not all see "not yet recorded". The claim is one `INSERT IGNORE` on the
 *   plugin's replay table (Store\claim()); the primary key arbitrates, so
 *   exactly one concurrent caller gets a row (an affected-row count of 1),
 *   whichever flags the database connection was opened with. A read-then-write
 *   (the site transient this once was) lets copies through; the load harness
 *   accepted 62 to 97 of 100 responses more than once (tests/load S5).
 * - Durable: the row lives in a database table (network-wide, since the
 *   network is one SP), not in the object cache. On VIP a site transient
 *   lives only in memcached, and eviction under memory pressure reopened the
 *   replay window (S5: 0 of 50 records survived, 50 of 50 old responses
 *   accepted).
 * - Fail closed: when the store cannot say (table missing, query failed,
 *   an unexpected result), the claim is not won, so the response is refused
 *   like a replay (claim_replay() writes `replay_store_unavailable`).
 *
 * Kept until REPLAY_MARGIN past the last moment php-saml would accept the
 * assertion, and at least a minute, from the hourly purge's point of view
 * (Store\purge()). The plugin sets no shorter limit of its own: a record
 * that expires while the assertion is still acceptable is a replay window,
 * however long the IdP made it. The one cap is the table's unsigned 32-bit
 * time column (Store\MAX_TIME, 7 February 2106): a record that would have
 * to be kept past it cannot be stored, Store\claim() answers UNAVAILABLE,
 * and the response is refused like a replay (fail closed, above).
 *
 * An assertion with no NotOnOrAfter at all fails closed. php-saml accepts
 * it forever, so no finite record could protect it, and the Web SSO
 * profile requires the bound on bearer confirmations anyway.
 *
 * @param string $id      Assertion ID from php-saml.
 * @param int    $expires From assertion_valid_until(): last acceptable moment, 0 if unbounded.
 * @return bool True when the ID was already consumed (or unusable).
 */
function is_replayed_assertion( $id, $expires ) {
	if ( '' === $id ) {
		return true;
	}

	if ( $expires <= 0 ) {
		log_event( 'assertion_unbounded', array( 'assertion' => substr( md5( $id ), 0, 12 ) ) );
		return true;
	}

	return ! claim_replay( KIND_ASSERTION, replay_scoped_id( $id ), time() + (int) max( $expires + REPLAY_MARGIN - time(), 60 ) );
}

/**
 * Whether a LogoutRequest ID (back-channel SOAP, or the front-channel
 * HTTP-Redirect request of action_sls_redirect()) was already accepted, and
 * if not, claim it. The is_replayed_assertion() store, with its own kind:
 * the same atomic claim through claim_replay(), network-wide, purged hourly
 * by purge_expired_replay_records(). The table holds only a hash of the ID.
 *
 * Called only once every other check has passed, so a refused request never
 * burns an ID the IdP may still send legitimately. A request with a
 * NotOnOrAfter is remembered until REPLAY_MARGIN past it (and at least a
 * minute); php-saml refuses it after that anyway. One without is remembered
 * for SOAP_LOGOUT_REPLAY_TTL: unlike a bearer assertion, a logout request
 * with no bound is legitimate, so it is accepted once rather than failed
 * closed, and unbounded_logout_request_age_refusal() refuses it before its
 * record could expire.
 *
 * @param string $id              LogoutRequest ID from php-saml.
 * @param int    $not_on_or_after The request's NotOnOrAfter as a timestamp, 0 if absent.
 * @return bool True when the ID was already accepted (or is empty, or the store could not say).
 */
function is_replayed_logout_request( $id, $not_on_or_after ) {
	if ( '' === (string) $id ) {
		return true;
	}

	$ttl = $not_on_or_after > 0 ? (int) max( $not_on_or_after + REPLAY_MARGIN - time(), 60 ) : SOAP_LOGOUT_REPLAY_TTL;

	return ! claim_replay( KIND_LOGOUT_REQUEST, replay_scoped_id( (string) $id ), time() + $ttl );
}

/**
 * An ID an IdP chose, as the replay table keys it: the IdP's entity ID, a
 * line break and the ID, for an additional IdP, so one IdP can never use up
 * (or be refused for) an ID another IdP chose. The primary's IDs are keyed as
 * they always were. The IDs we choose ourselves (our request IDs) stay shared.
 *
 * @param string $id The ID the IdP chose.
 * @return string
 */
function replay_scoped_id( $id ) {
	$idp = \WPVIP\SSO\Idps\active();

	return null === $idp || \WPVIP\SSO\Idps\PRIMARY === $idp['key'] ? (string) $id : $idp['entity_id'] . "\n" . $id;
}

/**
 * Whether the LogoutResponse answering a LogoutRequest this site sent was
 * already accepted, and if not, claim it. Keyed by the response's
 * InResponseTo (the ID of our request) under its own kind, so an
 * IdP-chosen LogoutRequest ID can never collide with it. Kept for as long
 * as is_outgoing_logout_request() would still recognize the request plus
 * REPLAY_MARGIN: after that the response is refused as `unknown_request`
 * before this claim is reached.
 *
 * @param string $in_response_to The LogoutResponse's InResponseTo.
 * @return bool True when the response was already accepted (or the ID is empty, or the store could not say).
 */
function is_replayed_logout_response( $in_response_to ) {
	if ( '' === (string) $in_response_to ) {
		return true;
	}

	return ! claim_replay( KIND_LOGOUT_RESPONSE, (string) $in_response_to, time() + SLO_OUTGOING_TTL + REPLAY_MARGIN );
}

/**
 * Claim one replay key on the replay table, and say whether this call won.
 *
 * Only a win (Store\CLAIMED) returns true. A duplicate is a replay. An
 * unavailable store (table missing, query failed, a result that is neither 1
 * nor 0) is not a win either: replay protection that silently stops is worse
 * than a refusal, so the caller refuses exactly as it refuses a replay (same
 * status and text) and one `replay_store_unavailable` line explains why.
 *
 * After a win on the main site the hourly purge is kept scheduled: one read
 * of the autoloaded cron option, no query. It is a no-op anywhere else
 * (schedule_replay_purge() acts on the main site only), so a claim on a
 * sub-site schedules nothing and switches no site. The purge does not rely
 * on this: the installer and the main site's init book it too (see
 * schedule_replay_purge()).
 *
 * @param int    $kind       A Store\KIND_* constant.
 * @param string $id         The value that must be used once (never logged).
 * @param int    $expires_at Unix time from which the purge may delete the row.
 * @return bool True only when this call took the claim.
 */
function claim_replay( $kind, $id, $expires_at ) {
	$result = store_claim( $kind, $id, $expires_at );

	if ( CLAIMED === $result ) {
		schedule_replay_purge();
		return true;
	}

	if ( UNAVAILABLE === $result ) {
		note_replay_store_unavailable();
	}

	return false;
}

/**
 * Write the `replay_store_unavailable` audit line, once per request, and ask
 * for the tables to be installed when they are missing: a due-now single
 * event on this site (core dedupes an identical event scheduled within ten
 * minutes), so a request on an install that skipped activation heals within
 * a cron cycle. No DDL runs here, and no claim ever creates a table.
 */
function note_replay_store_unavailable() {
	static $noted = false;

	if ( $noted ) {
		return;
	}

	$noted  = true;
	$reason = unavailable_reason();

	log_event( 'replay_store_unavailable', array( 'reason' => $reason ) );

	if ( 'table_missing' === $reason && ! wp_next_scheduled( INSTALL_HOOK ) ) {
		wp_schedule_single_event( time(), INSTALL_HOOK );
	}
}

/**
 * Remember a LogoutRequest this site sent to the IdP, so the LogoutResponse
 * that answers it can be recognized (is_outgoing_logout_request()). The
 * browser has no session by then (single_logout_at_idp() runs on `wp_logout`),
 * so the key is the request ID itself: the IdP signs it back to us as the
 * response's InResponseTo. Not a claim: a record written in one request and
 * read in a later one, kept in the main site's options as a transient pair
 * (put_record_row()) and purged hourly with the other option records; the
 * value row holds the expiry, so one read answers "sent and still
 * answerable", then `:` and the ID of the user who signed out
 * (outgoing_logout_request_user()). User IDs are network-wide, so the
 * response can end that user's session in the browser it lands in on another
 * host of a network, and nobody else's.
 *
 * @param string $id      ID of the LogoutRequest php-saml built.
 * @param int    $user_id The user who signed out; 0 when unknown.
 * @return bool True when the record was written.
 */
function record_outgoing_logout_request( $id, $user_id = 0 ) {
	if ( '' === (string) $id ) {
		return false;
	}

	$key     = SLO_OUTGOING_PREFIX . md5( $id );
	$expires = (string) ( time() + SLO_OUTGOING_TTL );

	// Expiry first: if the request dies after this, the row is still one
	// delete_expired_transients() will find.
	put_record_row( '_transient_timeout_' . $key, $expires );

	return put_record_row( '_transient_' . $key, $expires . ':' . max( 0, (int) $user_id ) );
}

/**
 * The user who signed out with the LogoutRequest this site sent with this
 * ID, or 0: unknown ID, or a record that has expired. The value is
 * `<expiry>:<user ID>`.
 *
 * @param string $id The LogoutResponse's InResponseTo.
 * @return int
 */
function outgoing_logout_request_user( $id ) {
	if ( ! is_outgoing_logout_request( $id ) ) {
		return 0;
	}

	$value = (string) get_record_row( '_transient_' . SLO_OUTGOING_PREFIX . md5( $id ) );

	return 1 === preg_match( '/\A\d+:(\d+)\z/', $value, $m ) ? (int) $m[1] : 0;
}

/**
 * Whether this site sent a LogoutRequest with this ID and it can still be
 * answered. Read-only: the answer is claimed separately, so a refused
 * response writes nothing.
 *
 * @param string $id The LogoutResponse's InResponseTo.
 * @return bool
 */
function is_outgoing_logout_request( $id ) {
	if ( '' === (string) $id ) {
		return false;
	}

	return (int) get_record_row( '_transient_' . SLO_OUTGOING_PREFIX . md5( $id ) ) > time();
}

/**
 * Insert or overwrite a record row in the options of the site that holds the
 * plugin's records: the main site on multisite, so the whole network shares
 * them. Records are the AuthnRequest rows (sign-in-binding.php) and the
 * outgoing LogoutRequest rows. They are not claims: each is written in one
 * request, read back in a later one and meant to be overwritten, so no
 * affected-row count is captured and nothing here decides a replay (that is
 * the replay table, Store\claim()).
 *
 * Autoload off: thousands of autoloaded rows would ride along in the main
 * site's alloptions (not add_blog_option(), which cannot turn it off). When a
 * row is added rather than updated the hourly purge is kept scheduled, still
 * on the main site, which holds the rows and runs the job (V96-01: a per-site network whose main site has no
 * identity provider still purges).
 *
 * @param string $name  Option name.
 * @param string $value Option value.
 * @return bool True when the row now holds $value.
 */
function put_record_row( $name, $value ) {
	$switch = is_multisite() && get_current_blog_id() !== get_main_site_id();

	if ( $switch ) {
		switch_to_blog( get_main_site_id() );
	}

	try {
		$stored = add_option( $name, $value, '', false );

		if ( $stored ) {
			schedule_replay_purge();
		} else {
			$stored = update_option( $name, $value, false );
		}
	} finally {
		if ( $switch ) {
			restore_current_blog();
		}
	}

	return (bool) $stored;
}

/**
 * get_option() on the site that holds the plugin's records (see
 * put_record_row()).
 *
 * @param string $name Option name.
 * @return mixed The stored value, null when there is no such row.
 */
function get_record_row( $name ) {
	$switch = is_multisite() && get_current_blog_id() !== get_main_site_id();

	if ( $switch ) {
		switch_to_blog( get_main_site_id() );
	}

	$value = get_option( $name, null );

	if ( $switch ) {
		restore_current_blog();
	}

	return $value;
}

/**
 * Hourly cron: remove expired replay claims (Store\purge(), in batches) and
 * the expired option records that stay in the options table (the AuthnRequest
 * rows and the outgoing LogoutRequest rows). Core's
 * delete_expired_transients() skips the database whenever a persistent
 * object cache is in use; forcing it is the point, since these rows are in
 * the database on every site. It also removes other expired database
 * transients, which is what it is for.
 */
function purge_expired_replay_records() {
	store_purge( time() );

	if ( function_exists( 'delete_expired_transients' ) ) {
		delete_expired_transients( true );
	}
}

/**
 * Keep purge_expired_replay_records() scheduled, on the main site only (the
 * option records live there, and the claims are purged by the same job).
 * The booking does not depend on which site wins claims
 * (verify 0.11.0 V1-04, red-team F-01; third attempt).
 * It is made from three places, all on the main site:
 *
 * - the table installer, once the tables exist (install_store(), switched to
 *   the main site), which covers activation, WP-CLI and the cron self-heal;
 * - the main site's `init` scheduler while the schema marker is current
 *   (schedule_store_install_when_missing()), which re-books it if the event
 *   is lost and covers installs that never ran the installer here;
 * - a won claim or a written option record (claim_replay(),
 *   put_record_row()).
 *
 * A request on a sub-site or on a site with no identity provider books
 * nothing and reads nothing for it: the sub-site returns at is_main_site(),
 * and the main site pays one read of the autoloaded cron option, no query.
 * Asking "is an identity provider configured here" instead missed a per-site
 * network whose main site has none while a sub-site does
 * (red-team V96-01), and cost a settings read on every request of a site
 * without a persistent object cache (verify V1-05). An event that is already
 * scheduled is left alone.
 */
function schedule_replay_purge() {
	if ( ! is_main_site() || wp_next_scheduled( REPLAY_PURGE_HOOK ) ) {
		return;
	}

	wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', REPLAY_PURGE_HOOK );
}

/**
 * Platform 2FA interplay. VIP's mu-plugins (two-factor.php) exempt a site
 * from forced two-factor whenever `HumanMade\SimpleSaml\instance()` is
 * truthy - the whole site, every session, including password logins when
 * SSO is optional. That silently removes a platform control for exactly the
 * users the IdP never saw. These callbacks narrow the exemption to sessions
 * that actually authenticated through SAML:
 *
 * - note_saml_authentication() runs on `wpsimplesaml_match_user` (every
 *   SAML authentication, before sign-on) and flags the request;
 * - attach_saml_session_flag() stores that flag in the WordPress session
 *   token created by upstream's wp_set_auth_cookie();
 * - custom_sso_for_platform_2fa() answers the platform's
 *   `wpcom_vip_use_custom_sso` question per session: true (exempt) only for
 *   a SAML session, false (enforce) otherwise. A value an earlier callback
 *   already decided passes through, so a customer can still override at a
 *   lower priority.
 *
 * With the kill switch on, custom_sso_for_platform_2fa() answers false for
 * every session, including an SSO session that existed before the switch
 * was flipped and a site-wide exemption an earlier callback returned
 * (SEC-P2). It answers false rather than null: on null the platform falls
 * back to upstream's instance(), which a late config filter can still make
 * truthy (SEC-P1).
 */
function note_saml_authentication( $user ) {
	$GLOBALS['vip_simple_saml_authenticating'] = true;

	return $user;
}

/**
 * Filter callback for `attach_session_information`.
 *
 * With VIP_SAML_REQUIRE_2FA on, a SAML sign-on session is handed to
 * TwoFactor\hold_session(), which marks it pending and remembers the SAML
 * data for the challenge's completion session (src/two-factor.php).
 *
 * @param array $session Session data about to be stored.
 * @param int   $user_id The user the session is for.
 * @return array
 */
function attach_saml_session_flag( $session, $user_id = 0 ) {
	if ( empty( $GLOBALS['vip_simple_saml_authenticating'] ) ) {
		return $session;
	}

	$session['vip_saml'] = true;

	// The site whose IdP signed this session in. In per-site mode a forced
	// site accepts a session only when this is its own ID
	// (refuse_non_saml_session_on_forced_site()).
	$session['vip_saml_site'] = (int) get_current_blog_id();

	// The IdP that signed this session in, once more than one is loaded
	// (session_idp(), should_refuse_session_of_unloaded_idp(), idp_logout_url()).
	if ( count( \WPVIP\SSO\Idps\all() ) > 1 ) {
		$idp                     = \WPVIP\SSO\Idps\active();
		$session['vip_saml_idp'] = null === $idp ? \WPVIP\SSO\Idps\PRIMARY : $idp['key'];

		// Which identity the key named when the session began, so an entry edited in place or a key used again for
		// another IdP does not keep the old IdP's sessions (red team 0.18.0 CH-02).
		if ( null !== $idp && \WPVIP\SSO\Idps\PRIMARY !== $idp['key'] ) {
			$session['vip_saml_idp_id'] = idp_session_identity( $idp );
		}
	}

	// What a LogoutRequest to the IdP must name later (single_logout_at_idp()).
	$auth = saml_auth();

	if ( $auth ) {
		$session['vip_saml_name_id']        = (string) $auth->getNameId();
		$session['vip_saml_name_id_format'] = (string) $auth->getNameIdFormat();
		$session['vip_saml_session_index']  = (string) $auth->getSessionIndex();
	}

	return \WPVIP\SSO\TwoFactor\hold_session( $session, (int) $user_id );
}

/**
 * Action-free filter callbacks for `determine_current_user` (first and last):
 * count the time core is still working out who the current user is. Anything
 * reachable from that filter (application-password checks, the second-factor
 * gate's scope test through map_meta_cap, user_has_cap) must not ask for the
 * current user then: get_current_user_id() would run determine_current_user
 * again, until memory runs out (verify 0.17.0 r1 V-01, V-02). While this is
 * true, use the user ID a filter hands over, or skip.
 *
 * @param int|false $user_id Passed through.
 * @return int|false
 */
function user_resolution_started( $user_id ) {
	$GLOBALS['vip_sso_resolving_user'] = (int) ( $GLOBALS['vip_sso_resolving_user'] ?? 0 ) + 1;

	return $user_id;
}

/**
 * See user_resolution_started().
 *
 * @param int|false $user_id Passed through.
 * @return int|false
 */
function user_resolution_ended( $user_id ) {
	$depth = (int) ( $GLOBALS['vip_sso_resolving_user'] ?? 0 ) - 1;

	if ( $depth > 0 ) {
		$GLOBALS['vip_sso_resolving_user'] = $depth;
	} else {
		unset( $GLOBALS['vip_sso_resolving_user'] );
	}

	return $user_id;
}

/**
 * Whether core is still resolving the current user (inside determine_current_user).
 *
 * @return bool
 */
function user_is_resolving() {
	return ! empty( $GLOBALS['vip_sso_resolving_user'] );
}

/**
 * The session tokens of the cookies core accepted for this request's user,
 * in the order core validated them (recorded by record_authenticating_cookie()
 * on `auth_cookie_valid`). This is the one source of "which session is this
 * request": `wp_get_session_token()` only parses the LOGGED_IN cookie and
 * validates nothing, and wp-admin authenticates by the AUTH or SECURE_AUTH
 * cookie alone, so a browser can drop or forge the LOGGED_IN cookie and keep
 * the session that really authenticated it (red-team 0.17.0 RT-P-01).
 *
 * @param int $user_id User ID, the current user when 0.
 * @return string[] Non-empty tokens; empty when no cookie authenticated the request.
 */
function authenticating_tokens( $user_id = 0 ) {
	if ( ! (int) $user_id && user_is_resolving() ) {
		return array();
	}

	$user_id = (int) $user_id ? (int) $user_id : (int) get_current_user_id();
	$tokens  = array();

	foreach ( array_keys( $GLOBALS['vip_sso_cookie_tokens'][ $user_id ] ?? array() ) as $token ) {
		if ( '' !== (string) $token ) {
			$tokens[] = (string) $token;
		}
	}

	return $tokens;
}

/**
 * The one session token to read this request's session data from: the token
 * of a cookie core validated, the LOGGED_IN cookie's when that is one of them,
 * else the first validated. Never a token no cookie validation accepted.
 *
 * @param int $user_id User ID, the current user when 0.
 * @return string The token, or '' when it cannot be established.
 */
function authenticating_token( $user_id = 0 ) {
	$tokens = authenticating_tokens( $user_id );

	if ( ! $tokens ) {
		return '';
	}

	$logged_in = function_exists( 'wp_get_session_token' ) ? (string) wp_get_session_token() : '';

	return ( '' !== $logged_in && in_array( $logged_in, $tokens, true ) ) ? $logged_in : $tokens[0];
}

/**
 * Whether this request is the live setup session of a user (a session that may
 * only enroll a factor), judged on the session behind the cookie that
 * authenticated it.
 *
 * Fails closed: when any validated token is a live setup session the request
 * is one; when a user is signed in and no validated token can be established
 * (token auth, a revalidation that recorded none) it is one when the user
 * holds any live setup session. A sign-in in progress is not a signed-in
 * request and is left alone.
 *
 * @return bool
 */
function request_is_setup_session() {
	// Never ask who the current user is while core works that out (V-01, V-02).
	if ( user_is_resolving() ) {
		return false;
	}

	$user_id = (int) get_current_user_id();

	if ( ! $user_id || ! class_exists( 'WP_Session_Tokens' ) ) {
		return false;
	}

	$manager = \WP_Session_Tokens::get_instance( $user_id );
	$tokens  = authenticating_tokens( $user_id );

	if ( $tokens ) {
		foreach ( $tokens as $token ) {
			if ( is_live_setup_session( $manager->get( $token ) ) ) {
				return true;
			}
		}

		return false;
	}

	if ( ! empty( $GLOBALS['vip_simple_saml_authenticating'] ) ) {
		return false;
	}

	foreach ( (array) $manager->get_all() as $session ) {
		if ( is_live_setup_session( $session ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Whether a session array is a setup session that has not ended.
 *
 * @param mixed $session Session data, or null.
 * @return bool
 */
function is_live_setup_session( $session ) {
	$until = is_array( $session ) ? (int) ( $session[ \WPVIP\SSO\TwoFactor\SESSION_SETUP ] ?? 0 ) : 0;

	return $until > 0 && $until >= time();
}

/**
 * The current request's session data when it is a SAML session, else null.
 * Read from the validated token (authenticating_token()), never from the
 * unvalidated LOGGED_IN cookie.
 *
 * @return array|null
 */
function current_saml_session() {
	if ( ! class_exists( 'WP_Session_Tokens' ) || user_is_resolving() ) {
		return null;
	}

	$user_id = (int) get_current_user_id();
	$token   = $user_id ? authenticating_token( $user_id ) : '';

	if ( ! $user_id || '' === $token ) {
		return null;
	}

	$session = \WP_Session_Tokens::get_instance( $user_id )->get( $token );

	return ( $session && ! empty( $session['vip_saml'] ) ) ? $session : null;
}

/**
 * Action callback for `auth_cookie_valid`: remember the session token of each
 * cookie core accepted, by user, so the per-site session gate judges the
 * cookie that really authenticated the request. Core fires this for the
 * AUTH, SECURE_AUTH and LOGGED_IN schemes alike, with the parsed cookie
 * (`token` included), so no extra query or cookie parsing is needed.
 *
 * @param array    $cookie_elements Parsed cookie: username, expiration, token, hmac, scheme.
 * @param \WP_User $user            The user the cookie validated as.
 */
function record_authenticating_cookie( $cookie_elements, $user ) {
	$user_id = is_object( $user ) ? (int) ( $user->ID ?? 0 ) : 0;
	$token   = is_array( $cookie_elements ) ? (string) ( $cookie_elements['token'] ?? '' ) : '';

	if ( $user_id && '' !== $token ) {
		$GLOBALS['vip_sso_cookie_tokens'][ $user_id ][ $token ] = true;
	} elseif ( $user_id ) {
		// Authenticated by a cookie but no token to judge: fail closed.
		$GLOBALS['vip_sso_cookie_tokens'][ $user_id ][''] = true;
	}
}

/**
 * Whether the session behind the cookie that authenticated this request must
 * be refused on this site: per-site multisite mode, this site forces SSO, and the
 * session was not started by a SAML sign-in on this site
 * (red-team 0.9.1 P-01).
 *
 * Forced SSO is otherwise enforced only at login, and the LOGGED_IN cookie
 * is shared by sibling sites on a subdirectory network and on a subdomain
 * network with the default cookie domain, so a password session started on
 * a non-forced sibling reached the forced site without its IdP or MFA.
 * Cheapest checks first; nothing here queries the database beyond the
 * session tokens core's cookie validation has already loaded.
 *
 * A flag without a site (written before 0.9.1) fails closed: it cannot say
 * which site's IdP issued it, so it is not accepted on a forced per-site site.
 *
 * @param int $user_id The user the request was authenticated as.
 * @return bool True to refuse.
 */
function should_refuse_session_on_forced_site( $user_id ) {
	if ( ! $user_id || ! is_multisite() || ! empty( $GLOBALS['vip_simple_saml_authenticating'] ) ) {
		return false;
	}

	// Network mode: forcing is network-wide, there is no unforced sibling.
	if ( apply_filters( 'wpsimplesaml_network_activated', false ) ) {
		return false;
	}

	// A request that no sign-in cookie authenticated (WP-CLI, cron,
	// application passwords, other token auth) has no session to judge.
	// The tokens are the ones core's cookie validation accepted for this
	// user (AUTH, SECURE_AUTH or LOGGED_IN), recorded by
	// record_authenticating_cookie(); reading only the LOGGED_IN cookie let a
	// request carrying the AUTH cookie alone skip the gate.
	$tokens = $GLOBALS['vip_sso_cookie_tokens'][ (int) $user_id ] ?? array();

	if ( ! $tokens || ! class_exists( 'WP_Session_Tokens' ) ) {
		return false;
	}

	if ( \WPVIP\SSO\kill_switch_on() || ! apply_filters( 'wpsimplesaml_force', false ) ) {
		return false;
	}

	/** This filter is documented in block_alt_auth_when_forced(). */
	if ( apply_filters( 'vip_sso_allow_alt_auth_when_forced', false ) ) {
		return false;
	}

	if ( \WPVIP\SSO\Support\is_enabled() && \WPVIP\SSO\Support\is_proxied_request() && \WPVIP\SSO\Support\is_vip_support_user( $user_id ) ) {
		return false;
	}

	// Every cookie that authenticated this request must belong to a session
	// SAML started on this site: a request mixing a flagged cookie with an
	// unflagged one is judged by the unflagged one.
	$manager = \WP_Session_Tokens::get_instance( $user_id );

	foreach ( array_keys( $tokens ) as $token ) {
		$session = $manager->get( (string) $token );

		if ( is_array( $session ) && ! empty( $session['vip_saml'] ) && isset( $session['vip_saml_site'] ) && (int) get_current_blog_id() === (int) $session['vip_saml_site'] ) {
			continue;
		}

		note_refused_session( $user_id, (string) $token );

		return true;
	}

	return false;
}

/**
 * Whether the session behind the cookie that authenticated this request must
 * be refused: the per-site forced-SSO gate (should_refuse_session_on_forced_site())
 * or the second-factor gate (TwoFactor\should_refuse_session()). The four
 * callers (determine_current_user, set_current_user, the init catch-up and
 * auth_redirect) all ask this.
 *
 * @param int $user_id The user the request was authenticated as.
 * @return bool True to refuse.
 */
function should_refuse_session( $user_id ) {
	return should_refuse_session_on_forced_site( (int) $user_id ) || should_refuse_session_of_unloaded_idp( (int) $user_id ) || \WPVIP\SSO\TwoFactor\should_refuse_session( (int) $user_id );
}

/**
 * The IdP key a session records (`vip_saml_idp`), '' when it has none: a
 * session from before a second IdP was loaded, a password session, or a
 * site with one IdP.
 *
 * @param int    $user_id User ID.
 * @param string $token   Session token.
 * @return string
 */
function session_idp( $user_id, $token ) {
	if ( ! $user_id || '' === $token || ! class_exists( 'WP_Session_Tokens' ) ) {
		return '';
	}

	$session = \WP_Session_Tokens::get_instance( (int) $user_id )->get( $token );

	return is_array( $session ) && is_string( $session['vip_saml_idp'] ?? null ) ? $session['vip_saml_idp'] : '';
}

/**
 * The identity a session recorded for its IdP (idp_session_identity()).
 *
 * @param int    $user_id User ID.
 * @param string $token   Session token.
 * @return mixed '' when none.
 */
function session_idp_identity( $user_id, $token ) {
	if ( ! $user_id || '' === $token || ! class_exists( 'WP_Session_Tokens' ) ) {
		return '';
	}

	$session = \WP_Session_Tokens::get_instance( (int) $user_id )->get( $token );

	return is_array( $session ) ? ( $session['vip_saml_idp_id'] ?? '' ) : '';
}

/**
 * What a session records of the additional IdP that signed it in: the entity
 * ID and the fingerprints of the signing certificates the entry held.
 *
 * @param array $entry An additional IdP's registry entry.
 * @return array{entity: string, certs: string[]}
 */
function idp_session_identity( array $entry ) {
	$certs = array();

	foreach ( (array) ( $entry['certs'] ?? array() ) as $cert ) {
		$fingerprint = signing_cert_fingerprint( $cert );

		if ( '' !== $fingerprint ) {
			$certs[] = $fingerprint;
		}
	}

	return array(
		'entity' => (string) ( $entry['entity_id'] ?? '' ),
		'certs'  => array_values( array_unique( $certs ) ),
	);
}

/**
 * Whether an additional IdP's loaded entry is still the identity a session
 * was started under: the same entity ID, and at least one signing certificate
 * the session saw (a rotation that keeps the old certificate beside the new
 * one keeps the session, a replacement that drops it does not). A session
 * that records no identity (one from before it was recorded) is judged by its
 * key alone.
 *
 * @param mixed $recorded The session's `vip_saml_idp_id`.
 * @param array $entry    The loaded entry under the session's key.
 * @return bool
 */
function session_idp_identity_holds( $recorded, array $entry ) {
	if ( ! is_array( $recorded ) || ! is_string( $recorded['entity'] ?? null ) ) {
		return true;
	}

	$now = idp_session_identity( $entry );

	if ( ! hash_equals( $recorded['entity'], $now['entity'] ) ) {
		return false;
	}

	$seen = array_filter( (array) ( $recorded['certs'] ?? array() ), 'is_string' );

	return array() === $seen || array() !== array_intersect( $seen, $now['certs'] );
}

/**
 * Whether a forced site must refuse the session behind this request's cookie
 * because the IdP that started it is no longer loaded (an IdP removed or
 * disabled, or never valid on this scope) or is no longer the same IdP (its
 * entity ID changed, or none of its certificates the session saw is left, or
 * the key names another IdP now). Trust in that IdP ended with its entry, so
 * its sessions end with it; a site that does not force SSO keeps
 * them, as it keeps password sessions. A session with no recorded IdP is the
 * primary's and never refused here. Reads only the session tokens core's
 * cookie validation already loaded.
 *
 * @param int $user_id The user the request was authenticated as.
 * @return bool True to refuse.
 */
function should_refuse_session_of_unloaded_idp( $user_id ) {
	$tokens = $user_id && empty( $GLOBALS['vip_simple_saml_authenticating'] ) ? ( $GLOBALS['vip_sso_cookie_tokens'][ $user_id ] ?? array() ) : array();

	foreach ( array_keys( $tokens ) as $token ) {
		$idp = session_idp( $user_id, (string) $token );

		// Loads no primary(): its label may translate, and translation resolves the user (PB-1).
		if ( '' === $idp || \WPVIP\SSO\Idps\PRIMARY === $idp ) {
			continue;
		}

		// Loaded under that key, and still the IdP the session began at (same entity ID, a certificate in common).
		$entry = \WPVIP\SSO\Idps\load()['loaded'][ $idp ] ?? null;

		if ( is_array( $entry ) && session_idp_identity_holds( session_idp_identity( $user_id, (string) $token ), $entry ) ) {
			continue;
		}

		if ( \WPVIP\SSO\kill_switch_on() || ! apply_filters( 'wpsimplesaml_force', false ) ) {
			return false;
		}

		note_refused_session( $user_id, (string) $token, 'idp_not_loaded' );

		return true;
	}

	return false;
}

/**
 * One `session_refused` audit line per session per site, and never more than
 * one per request. Across requests the line is deduplicated through the
 * object cache for an hour (a persistent cache on VIP; without one it is
 * once per request). The token is only hashed into the cache key, never
 * logged.
 *
 * @param int    $user_id User ID.
 * @param string $token   Session token.
 * @param string $reason  `not_saml_on_forced_site` or `idp_not_loaded`.
 */
function note_refused_session( $user_id, $token, $reason = 'not_saml_on_forced_site' ) {
	$site = (int) get_current_blog_id();
	$key  = hash( 'sha256', $site . '|' . $token );

	// A global rather than a static so a long-running process or a test can reset it.
	if ( isset( $GLOBALS['vip_sso_refused_sessions'][ $key ] ) ) {
		return;
	}

	$GLOBALS['vip_sso_refused_sessions'][ $key ] = true;

	if ( function_exists( 'wp_cache_add' ) && ! wp_cache_add( $key, 1, 'vip_sso_session_refused', 3600 ) ) {
		return;
	}

	log_event(
		'session_refused',
		array(
			'reason'  => $reason,
			'user_id' => (int) $user_id,
			'site_id' => $site,
		)
	);
}

/**
 * Filter callback for `determine_current_user` at priority 99, after core's
 * cookie check and application passwords (20): a refused session is logged
 * out on this site only. Nothing is destroyed, so it stays valid on the
 * sites that do not force SSO.
 *
 * @param int|false $user_id User ID decided so far.
 * @return int|false
 */
function refuse_non_saml_session_on_forced_site( $user_id ) {
	// Remember that this request's user was resolved with the gate in place;
	// judge_user_resolved_before_hooks() only acts when it was not.
	$GLOBALS['vip_sso_determine_ran'] = true;

	if ( should_refuse_session( (int) $user_id ) ) {
		return 0;
	}

	// Judged and kept: set_current_user, which fires right after this filter,
	// need not decide the same request twice.
	if ( $user_id ) {
		$GLOBALS['vip_sso_session_kept'][ (int) $user_id ] = true;
	}

	return $user_id;
}

/**
 * Action callback for `set_current_user` (item 7A): judge a
 * cookie session again whenever the current user is set, so a user set by
 * code that never ran `determine_current_user` at priority 99 (a later
 * wp_set_current_user() for a session cookie) is refused exactly as there.
 *
 * Only sessions VIP SSO recorded from the auth cookie are judged, so a user
 * set by token auth (application passwords, Jetpack tokens, WP-CLI) is not.
 * The check is the in-memory should_refuse_session(); the
 * recorded-token test stops the common request before it. Refusing calls
 * wp_set_current_user( 0 ), which fires this action again: the guard stops
 * that recursion.
 *
 * @action set_current_user
 */
function refuse_non_saml_session_when_user_set() {
	if ( ! empty( $GLOBALS['vip_sso_judging_current_user'] ) ) {
		return;
	}

	$user_id = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;

	if ( ! $user_id || empty( $GLOBALS['vip_sso_cookie_tokens'][ $user_id ] ) || isset( $GLOBALS['vip_sso_session_kept'][ $user_id ] ) ) {
		return;
	}

	$GLOBALS['vip_sso_judging_current_user'] = true;

	try {
		if ( should_refuse_session( $user_id ) ) {
			wp_set_current_user( 0 );
		}
	} finally {
		unset( $GLOBALS['vip_sso_judging_current_user'] );
	}
}

/**
 * Re-validate, for a user resolved before VIP SSO hooked, the cookie core
 * accepts on `determine_current_user` (verify 0.9.6 V1-03).
 * Core tries the auth cookie first (priority 10, wp_validate_auth_cookie()
 * with the default scheme: SECURE_AUTH_COOKIE over HTTPS, AUTH_COOKIE
 * otherwise, on any request type), then, at priority 20 and outside the
 * blog and network admin, the logged-in cookie. This does the same in the
 * same order and stops at the first cookie that records a token for the
 * user, so whichever cookie core used is the one judged. Each validation
 * fires auth_cookie_valid, which record_authenticating_cookie() reads.
 *
 * @param int $user_id The user already set as the current user.
 */
function revalidate_early_resolved_cookie( $user_id ) {
	if ( ! function_exists( 'wp_validate_auth_cookie' ) ) {
		return;
	}

	$secure = function_exists( 'is_ssl' ) && is_ssl();
	$order  = array(
		$secure ? array( 'SECURE_AUTH_COOKIE', 'secure_auth' ) : array( 'AUTH_COOKIE', 'auth' ),
	);

	// Core skips the logged-in cookie check in the blog and network admin.
	$in_admin = ( function_exists( 'is_blog_admin' ) && is_blog_admin() ) || ( function_exists( 'is_network_admin' ) && is_network_admin() );

	if ( ! $in_admin ) {
		$order[] = array( 'LOGGED_IN_COOKIE', 'logged_in' );
	}

	foreach ( $order as $candidate ) {
		list( $constant, $scheme ) = $candidate;

		if ( ! defined( $constant ) ) {
			continue;
		}

		$name = constant( $constant );

		if ( empty( $_COOKIE[ $name ] ) ) { // phpcs:ignore WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___COOKIE -- the request's own auth cookie, validated by core; a logged-in request is never served from cache.
			continue;
		}

		wp_validate_auth_cookie( wp_unslash( $_COOKIE[ $name ] ), $scheme ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___COOKIE -- as above: core validates it.

		if ( ! empty( $GLOBALS['vip_sso_cookie_tokens'][ $user_id ] ) ) {
			return;
		}
	}
}

/**
 * Action callback for `init` at priority 0 (item 7A): the
 * catch-up for a request whose current user was resolved before VIP SSO
 * hooked `determine_current_user` (an earlier mu-plugin called
 * wp_get_current_user()). Neither the gate nor the cookie recorder saw that
 * resolution, and WordPress does not resolve the user again, so nothing would
 * ever judge it. Re-validate the cookie core already accepted (the auth
 * cookie, else the logged-in cookie; see revalidate_early_resolved_cookie()),
 * which records its token, then judge it as set_current_user does.
 *
 * Does nothing when the gate ran for this request, when no user is set yet
 * (reading $current_user directly: wp_get_current_user() would resolve the
 * user now, before other plugins hooked their auth filters), or when there is
 * no sign-in cookie to judge (token auth).
 *
 * @action init
 */
function judge_user_resolved_before_hooks() {
	if ( ! empty( $GLOBALS['vip_sso_determine_ran'] ) ) {
		return;
	}

	// The per-site gate is multisite only; the second-factor gate is not, but
	// costs nothing while the option is off.
	if ( ! is_multisite() && ! \WPVIP\SSO\TwoFactor\required() ) {
		return;
	}

	$current = $GLOBALS['current_user'] ?? null;
	$user_id = is_object( $current ) ? (int) ( $current->ID ?? 0 ) : 0;

	if ( ! $user_id ) {
		return;
	}

	if ( empty( $GLOBALS['vip_sso_cookie_tokens'][ $user_id ] ) ) {
		revalidate_early_resolved_cookie( $user_id );
	}

	refuse_non_saml_session_when_user_set();
}

/**
 * Action callback for `auth_redirect` at priority 1. auth_redirect() (every
 * wp-admin request) validates the cookie itself, so without this a refused
 * session would reach wp-admin as user 0 and get a capability error instead
 * of a sign-in. Send it to the login screen, which on a forced site goes to
 * the IdP.
 *
 * @param int $user_id User the cookie validated as.
 */
function redirect_refused_session_to_sign_in( $user_id ) {
	if ( ! should_refuse_session( (int) $user_id ) ) {
		return;
	}

	$scheme = is_ssl() ? 'https://' : 'http://';
	$url    = $scheme . ( $_SERVER['HTTP_HOST'] ?? '' ) . ( $_SERVER['REQUEST_URI'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only the redirect_to value of this site's own login URL, which core validates with wp_validate_redirect().

	wp_redirect( wp_login_url( $url, true ) ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the target is this site's own login URL.
	exit;
}

/**
 * Whether the current request runs under a session that authenticated
 * through SAML (or is the SAML sign-on request itself).
 *
 * @return bool
 */
function is_saml_session() {
	return ! empty( $GLOBALS['vip_simple_saml_authenticating'] ) || null !== current_saml_session();
}

/**
 * Filter callback for the platform's `wpcom_vip_use_custom_sso`.
 *
 * @param bool|null $use_custom_sso Decision from an earlier callback, or null.
 * @return bool|null
 */
function custom_sso_for_platform_2fa( $use_custom_sso ) {
	// No SSO exemption without SSO: the kill switch revokes it for every
	// session, whatever an earlier callback decided.
	if ( \WPVIP\SSO\kill_switch_on() ) {
		return false;
	}

	if ( null !== $use_custom_sso ) {
		return $use_custom_sso;
	}

	// With the second factor required (VIP_SAML_REQUIRE_2FA), a SAML session
	// is not exempt: the platform treats it like a password session (D9).
	return is_saml_session() && ! \WPVIP\SSO\TwoFactor\required();
}

/**
 * Single logout, SP-initiated, step 1. wp-login.php fires login_form_logout
 * before wp_logout() destroys the session, so this is the last moment the
 * SAML session data (NameID, SessionIndex) can be read.
 */
function remember_saml_session_for_logout() {
	$session = current_saml_session();

	if ( $session ) {
		$GLOBALS['vip_simple_saml_logout_session'] = $session;
	}
}

/**
 * Single logout, SP-initiated, step 2. Action callback for `wp_logout` at
 * priority 5, ahead of upstream's go_home(). The local session is already
 * gone; if it was a SAML session and the IdP advertises a single logout
 * URL, send it a LogoutRequest so the IdP session ends too. The IdP answers
 * with a LogoutResponse at /sso/sls (action_sls()), which lands on home.
 * Anything short of that (no SAML session, IdP without SLO, builder error)
 * leaves upstream's local logout untouched.
 *
 * When the LogoutRequest is sent, the user's other sessions end first, by
 * the same rule as a LogoutRequest from the IdP (end_logout_sessions(),
 * scoped by the IdP this site's configuration names): every session on a
 * single site or in network mode, so a subsite on another host does not
 * stay signed in; with per-site SSO configs, only this site's SAML sessions
 * unless the account is bound under that IdP. The
 * LogoutResponse would otherwise end only the session on the host it lands
 * on.
 *
 * @param int $user_id User that logged out.
 */
function single_logout_at_idp( $user_id = 0 ) {
	$session = $GLOBALS['vip_simple_saml_logout_session'] ?? null;
	unset( $GLOBALS['vip_simple_saml_logout_session'] );

	$url = idp_logout_url( $session, (int) $user_id );

	if ( ! $url ) {
		return;
	}

	$user = $user_id ? get_userdata( (int) $user_id ) : false;

	if ( $user && $user->ID ) {
		end_logout_sessions( $user, \WPVIP\SSO\Identity\verified_idp() );
	}

	log_event( 'slo_request_sent', array( 'user_id' => (int) $user_id ) );
	wp_redirect( $url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the configured IdP's own SLO endpoint, built by php-saml, never user input.
	exit;
}

/**
 * The IdP LogoutRequest URL for a remembered SAML session, or null when
 * single logout does not apply.
 *
 * @param array|null $session Session data from remember_saml_session_for_logout().
 * @param int        $user_id The user signing out, recorded with the request.
 * @return string|null
 */
function idp_logout_url( $session, $user_id = 0 ) {
	if ( empty( $session['vip_saml'] ) ) {
		return null;
	}

	// Single logout is the primary's only (phase 1): a session another IdP
	// started ends locally, and so does any logout whose request selected
	// another IdP (a `vip_sso_idp` argument on wp-login.php). A LogoutRequest
	// there would name the session's NameID to the wrong IdP.
	$active = \WPVIP\SSO\Idps\active();

	if ( \WPVIP\SSO\Idps\PRIMARY !== ( $session['vip_saml_idp'] ?? \WPVIP\SSO\Idps\PRIMARY ) || ( null !== $active && \WPVIP\SSO\Idps\PRIMARY !== $active['key'] ) ) {
		return null;
	}

	// No LogoutRequest to an IdP while the kill switch is on, even when a
	// late filter supplied a config: the WordPress session still ends.
	if ( \WPVIP\SSO\kill_switch_on() ) {
		log_event( 'kill_switch_blocked', array( 'action' => 'idp_logout' ) );
		return null;
	}

	$auth = saml_auth();

	if ( ! $auth || ! $auth->getSLOurl() ) {
		return null;
	}

	try {
		// Signed with the managed signing key unless an operator keypair
		// signs, or request signing is off.
		\WPVIP\SSO\SpSigningKey\sign_with( $auth );

		$url = (string) $auth->logout(
			home_url( '/' ),
			array(),
			$session['vip_saml_name_id'] ? $session['vip_saml_name_id'] : null,
			$session['vip_saml_session_index'] ? $session['vip_saml_session_index'] : null,
			true,
			$session['vip_saml_name_id_format'] ? $session['vip_saml_name_id_format'] : null
		);

		// action_sls_redirect() accepts only a response that answers this.
		record_outgoing_logout_request( (string) $auth->getLastRequestID(), $user_id );

		return $url;
	} catch ( \Throwable $e ) {
		// A fixed code, never php-saml's text, like every other SSO line (SEC-F4).
		log_event( 'slo_request_failed', array( 'error' => logout_refusal_code( $e ) ) );
		return null;
	}
}

/**
 * Single logout endpoint (/sso/sls). Action callback for
 * `wpsimplesaml_action_sls`, upstream's dynamic endpoint dispatch. Upstream
 * advertises this URL in SP metadata and never handled it, so an IdP-side
 * logout used to leave the WordPress session alive.
 *
 * Routing: a SOAP envelope goes to action_sls_soap(); a POST whose form
 * body carries SAMLRequest or SAMLResponse goes to action_sls_post() (the
 * HTTP-POST binding); everything else to
 * action_sls_redirect(). php-saml itself supports only HTTP-Redirect for
 * SLO. Each handles:
 * - a LogoutRequest from the IdP: must carry a Signature (fail closed;
 *   php-saml validates one only when present), ends every session of the
 *   user it names, then answers the IdP with a LogoutResponse;
 * - a LogoutResponse from the IdP closing an SP-initiated logout: lands
 *   on the home page.
 *
 * This is an unauthenticated endpoint that terminates sessions, which is
 * why an unsigned request is refused before php-saml sees it. A SOAP
 * (back-channel) POST is further limited to a site whose identity provider
 * metadata lists a SOAP SingleLogoutService (dispatch_soap_logout());
 * the cheap ':Envelope' marker below only routes.
 */
function action_sls() {
	$auth = saml_auth();

	if ( ! $auth ) {
		wp_die( esc_html__( 'Single sign-on is not configured.', 'vip-sso' ), '', array( 'response' => 503 ) );
	}

	$raw_body = file_get_contents( 'php://input' ); // phpcs:ignore WordPressVIPMinimum.Performance.FetchingRemoteData.FileGetContentsRemoteFile -- the request body stream, not a remote fetch.

	if ( false !== stripos( (string) $raw_body, ':Envelope' ) ) {
		action_sls_soap( $auth, (string) $raw_body );
		return;
	}

	if ( is_post_logout_message() ) {
		action_sls_post( $auth, (string) $raw_body );
		return;
	}

	action_sls_redirect( $auth );
}

/**
 * SLS over the HTTP-Redirect binding (the browser-facing front channel):
 * a signed LogoutRequest query-string parameter from the IdP, or the
 * LogoutResponse closing a logout this site initiated.
 *
 * @param \OneLogin\Saml2\Auth $auth
 */
function action_sls_redirect( $auth ) {
	// phpcs:disable WordPress.Security.NonceVerification.Recommended -- SAML messages are authenticated by their XML signature, not a nonce.
	// A request that carries both messages is neither a LogoutRequest nor a
	// LogoutResponse, and the plugin and the SAML library would pick different
	// ones. Refuse it first, on key presence alone, whether or not it is signed.
	//No session is ended and nothing is recorded as used.
	if ( isset( $_GET['SAMLRequest'] ) && isset( $_GET['SAMLResponse'] ) ) {
		log_event( 'slo_rejected', array( 'reason' => 'ambiguous_message' ) );
		wp_die( esc_html__( 'Could not process the logout message.', 'vip-sso' ), '', array( 'response' => 400 ) );
	}

	if ( isset( $_GET['SAMLRequest'] ) && empty( $_GET['Signature'] ) ) {
		log_event( 'slo_request_rejected', array( 'reason' => 'unsigned' ) );
		wp_die( esc_html__( 'Logout requests must be signed.', 'vip-sso' ), '', array( 'response' => 400 ) );
	}

	// processSLO() runs the delete-session callback for a LogoutResponse too,
	// and that callback can end the session of the user who signed out
	// (end_session_answered_by_response()), so an unsigned response would be
	// a forgeable forced logout (CSRF) for that user.
	// Require the detached signature here, exactly as the request branch does;
	// php-saml then validates it against the IdP cert.
	if ( isset( $_GET['SAMLResponse'] ) && empty( $_GET['Signature'] ) ) {
		log_event( 'slo_response_rejected', array( 'reason' => 'unsigned' ) );
		wp_die( esc_html__( 'Logout responses must be signed.', 'vip-sso' ), '', array( 'response' => 400 ) );
	}

	if ( ! isset( $_GET['SAMLRequest'] ) && ! isset( $_GET['SAMLResponse'] ) ) {
		wp_die( esc_html__( 'No logout message received.', 'vip-sso' ), '', array( 'response' => 400 ) );
	}
	// phpcs:enable

	// The signature is checked over the raw query string and the message is
	// parsed from $_GET. Refuse any query where those two can differ, before
	// either is read.
	refuse_ambiguous_redirect_parameters();

	// Algorithm identifier (SigAlg) only, before the signature is verified.
	refuse_weak_redirect_signature_algorithm();

	// Verify the detached signature BEFORE processSLO(): in strict mode
	// php-saml's LogoutRequest::isValid() decrypts an EncryptedID (with
	// whatever key transport it names, RSA-1.5 included) before it checks
	// the signature, which made this unauthenticated endpoint a decryption
	// oracle. This check reads the signed string from the raw QUERY_STRING
	// (the final true argument), and processSLO() below is told to do the
	// same (its retrieveParametersFromServer argument is true), so both
	// judge the same bytes. Without that, php-saml would rebuild the string
	// from $_GET with urlencode(), and an IdP that percent-encodes in
	// lowercase would pass this check and fail there.
	$type = isset( $_GET['SAMLRequest'] ) ? 'SAMLRequest' : 'SAMLResponse'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

	try {
		$signed_by_idp = \OneLogin\Saml2\Utils::validateBinarySign( $type, $_GET, $auth->getSettings()->getIdPData(), true ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
	} catch ( \Throwable $e ) {
		$signed_by_idp = false;
	}

	if ( ! $signed_by_idp ) {
		log_event( 'slo_rejected', array( 'reason' => 'invalid_signature' ) );
		wp_die( esc_html__( 'Could not process the logout message.', 'vip-sso' ), '', array( 'response' => 400 ) );
	}

	// Each verified message is accepted once, and a response only if it
	// answers a request this site sent. Before processSLO(): php-saml sets
	// getLastMessageId() only after the delete-session callback has run.
	$refusal = claim_redirect_logout_message( $auth, $type );

	if ( $refusal ) {
		log_event( $refusal[0], $refusal[1] );
		wp_die( esc_html__( 'Could not process the logout message.', 'vip-sso' ), '', array( 'response' => 400 ) );
	}

	// A verified LogoutRequest is answered at the IdP's SLO (response) URL
	// only. php-saml's redirectTo() falls back to $_REQUEST['RelayState']
	// when that URL is empty, and a POST value overrides the signed GET one,
	// so with no URL configured the redirect target would be attacker
	// chosen. Hide RelayState from it for the call and fail closed after
	// (ASR-03). The sessions the request names still end.
	$no_response_url = isset( $_GET['SAMLRequest'] ) && '' === trim( (string) $auth->getSettings()->getIdPSLOResponseUrl() ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
	$had_relay_state = array_key_exists( 'RelayState', $_REQUEST ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only saved and restored around php-saml's call; the signed SAML message is what authenticates.
	$saved_relay     = $had_relay_state ? $_REQUEST['RelayState'] : null; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- saved and restored verbatim, never used.

	if ( $no_response_url ) {
		unset( $_REQUEST['RelayState'] );
	}

	$sessions_ended = false;

	try {
		$response_url = $auth->processSLO(
			false,
			null,
			true,
			function () use ( $auth, $type, &$sessions_ended ) {
				end_sessions_named_in( $auth );
				$sessions_ended = true;

				// The NameID is read: the encryption key's job is done. php-saml
				// signs the LogoutResponse next, with the managed signing key in
				// its place, or unsigned, never with that key.
				if ( 'SAMLRequest' === $type ) {
					\WPVIP\SSO\SpSigningKey\sign_with( $auth );
				}
			},
			true
		);
	} catch ( \Throwable $e ) {
		// With no URL to go to, php-saml's redirect step throws (an Error, or
		// an AssertionError or TypeError for the null URL, by PHP settings)
		// after the callback has ended the sessions and before it records
		// any error. Anything thrown before that is a refusal as before.
		if ( $no_response_url && $sessions_ended && ! $auth->getErrors() ) {
			$response_url = '';
		} else {
			log_event( 'slo_rejected', array( 'error' => logout_refusal_code( $e ) ) );
			wp_die( esc_html__( 'Could not process the logout message.', 'vip-sso' ), '', array( 'response' => 400 ) );
		}
	} finally {
		if ( $no_response_url && $had_relay_state ) {
			$_REQUEST['RelayState'] = $saved_relay;
		}
	}

	// php-saml refuses a valid response whose status is not Success with this
	// one error, after every check, ours and its own, has passed and the
	// response is claimed. Land it like a Success one, with a warning:
	//the site session already ended at sign-out.
	$not_success = ( 'SAMLResponse' === $type && array( 'logout_not_success' ) === $auth->getErrors() )
		? logout_response_not_success_fields( (string) $auth->getLastResponseXML() )
		: null;

	if ( $not_success ) {
		log_event( 'slo_response_warning', $not_success );
		end_session_answered_by_response( (string) $auth->getLastResponseXML() );
		wp_safe_redirect( home_url( '/' ) );
		exit;
	}

	if ( $auth->getErrors() ) {
		// php-saml's error list holds fixed names (invalid_logout_request,
		// logout_not_success); its reason is message text, so log a code.
		log_event(
			'slo_rejected',
			array(
				'errors' => implode( ',', array_map( 'sanitize_key', $auth->getErrors() ) ),
				'reason' => logout_refusal_code( $auth->getLastErrorException() ),
			)
		);
		wp_die( esc_html__( 'Could not process the logout message.', 'vip-sso' ), '', array( 'response' => 400 ) );
	}

	if ( $no_response_url ) {
		// LogoutRequest handled, nowhere to send the LogoutResponse: land on
		// home. Never the RelayState.
		log_event( 'slo_response_not_sent', array( 'reason' => 'no_idp_slo_url' ) );
		wp_safe_redirect( home_url( '/' ) );
		exit;
	}

	if ( $response_url ) {
		// LogoutRequest handled: hand the LogoutResponse back to the IdP.
		wp_redirect( $response_url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the configured IdP's own SLO endpoint, built by php-saml.
		exit;
	}

	// LogoutResponse handled: the SP-initiated logout is complete.
	wp_safe_redirect( home_url( '/' ) );
	exit;
}

/**
 * The replay and binding checks for a signature-verified HTTP-Redirect
 * logout message, run before processSLO() so nothing is destroyed by a
 * message that was already used or that answers nothing this site sent.
 * Nothing is written for a message that is refused for another reason.
 *
 * - LogoutRequest: bounded by IssueInstant when it has no NotOnOrAfter
 *   (php-saml checks neither), then its ID is claimed, as on the SOAP path.
 * - LogoutResponse: must carry an InResponseTo that names a LogoutRequest
 *   this site sent (php-saml skips its own comparison when the attribute is
 *   absent, and VIP passes it no request ID), and answers it once. The claim
 *   is on that request ID, so a second, differently identified response to
 *   the same request is refused too. Before that, it must pass
 *   post_logout_response_refusal(), as on the HTTP-POST binding: an Issuer
 *   equal to the IdP entity ID, a Destination equal to the SLS URL, and a
 *   status code. A status other than Success is not refused
 *   (action_sls_redirect() lands it with a warning).
 *
 * The message is parsed by php-saml's own constructors from the same
 * `$_GET` bytes processSLO() will read, without wp_unslash(): WordPress
 * adds slashes to `$_GET`, and php-saml reads it that way.
 *
 * @param \OneLogin\Saml2\Auth $auth
 * @param string                $type 'SAMLRequest' or 'SAMLResponse', the parameter whose signature was verified.
 * @return array{0: string, 1: array}|null Audit event and fields when the message is refused, null when it is claimed.
 */
function claim_redirect_logout_message( $auth, $type ) {
	$is_request = 'SAMLRequest' === $type;
	$raw        = $_GET[ $type ] ?? ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- authenticated by its XML signature; unslashing would change the bytes php-saml reads.

	try {
		// php-saml builds a fresh message of its own from an empty value.
		if ( ! is_string( $raw ) || empty( $raw ) ) {
			throw new \UnexpectedValueException( 'empty' );
		}

		$settings = $auth->getSettings();
		$message  = $is_request ? new \OneLogin\Saml2\LogoutRequest( $settings, $raw ) : new \OneLogin\Saml2\LogoutResponse( $settings, $raw );
		$dom      = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), $message->getXML() );

		if ( ! $dom instanceof \DOMDocument ) {
			throw new \UnexpectedValueException( 'unparsable' );
		}
	} catch ( \Throwable $e ) {
		return array( 'slo_rejected', array( 'error' => logout_refusal_code( $e ) ) );
	}

	// The HTTP-POST path's Issuer, exact Destination and status code rule, so a
	// response is judged the same on both bindings. Before
	// the claim, so a refused response leaves the outgoing request unanswered.
	if ( ! $is_request ) {
		$refusal = post_logout_response_refusal( $message, $dom, $settings );

		if ( $refusal ) {
			return array( 'slo_response_rejected', array( 'reason' => $refusal ) );
		}
	}

	return claim_logout_message( $message, $dom, $is_request );
}

/**
 * The replay and binding checks every front-channel logout message passes
 * once its signature is verified, whichever binding carried it
 * (claim_redirect_logout_message(), process_post_logout()). See
 * claim_redirect_logout_message() for the rules. Writes a record only for a
 * message it accepts.
 *
 * @param \OneLogin\Saml2\LogoutRequest|\OneLogin\Saml2\LogoutResponse $message    The verified message, parsed by php-saml.
 * @param \DOMDocument                                                $dom        The same message as a document.
 * @param bool                                                        $is_request Whether it is a LogoutRequest.
 * @return array{0: string, 1: array}|null Audit event and fields when the message is refused, null when it is claimed.
 */
function claim_logout_message( $message, \DOMDocument $dom, bool $is_request ) {
	$event = $is_request ? 'slo_request_rejected' : 'slo_response_rejected';

	if ( $is_request ) {
		$not_on_or_after = logout_request_not_on_or_after( $dom );

		// Before the claim, so a stale request writes no row.
		if ( ! $not_on_or_after ) {
			$age_refusal = unbounded_logout_request_age_refusal( $dom );

			if ( $age_refusal ) {
				return array( $event, array( 'reason' => $age_refusal ) );
			}
		}

		$id = (string) $message->id;

		if ( '' === $id ) {
			return array( $event, array( 'reason' => 'no_request_id' ) );
		}

		if ( is_replayed_logout_request( $id, $not_on_or_after ) ) {
			return array(
				$event,
				array(
					'reason'  => 'replayed',
					'request' => substr( md5( $id ), 0, 12 ),
				),
			);
		}

		return null;
	}

	$in_response_to = (string) $dom->documentElement->getAttribute( 'InResponseTo' );

	if ( '' === $in_response_to ) {
		return array( $event, array( 'reason' => 'no_in_response_to' ) );
	}

	$short = substr( md5( $in_response_to ), 0, 12 );

	if ( ! is_outgoing_logout_request( $in_response_to ) ) {
		return array(
			$event,
			array(
				'reason'  => 'unknown_request',
				'request' => $short,
			),
		);
	}

	// Its own claim kind, so an IdP-chosen request ID can never collide with ours.
	if ( is_replayed_logout_response( $in_response_to ) ) {
		return array(
			$event,
			array(
				'reason'  => 'replayed',
				'request' => $short,
			),
		);
	}

	return null;
}

/**
 * Largest HTTP-POST logout message accepted, as posted (base64), in bytes.
 * A signed LogoutRequest or LogoutResponse with its certificate is a few
 * kilobytes; anything near this is not one, and is refused before it is
 * decoded or parsed.
 */
const POST_LOGOUT_MAX_BYTES = 65536;

/** Longest RelayState echoed back to the IdP: SAML caps it at 80 bytes. */
const RELAY_STATE_MAX_BYTES = 80;

/**
 * Whether this /sso/sls request is a logout message over the HTTP-POST
 * binding: a POST whose form body carries SAMLRequest or SAMLResponse under
 * any spelling PHP decodes to that name. action_sls() has already routed a
 * SOAP envelope away; a GET, and a POST without either message in its body,
 * stay on action_sls_redirect() as before.
 *
 * @return bool
 */
function is_post_logout_message() {
	// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput -- SAML HTTP-POST binding; routing on key presence only.
	$method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( $_SERVER['REQUEST_METHOD'] ) : '';
	$post   = is_array( $_POST ) ? $_POST : array();
	// phpcs:enable

	return 'POST' === $method && ( array_key_exists( 'SAMLRequest', $post ) || array_key_exists( 'SAMLResponse', $post ) );
}

/**
 * SLS over the HTTP-POST binding: an IdP that answers a
 * logout, or starts one, by posting the message from the browser (Okta, for
 * one). Emits the outcome and exits; process_post_logout() holds the
 * decision logic and is what is unit tested.
 *
 * @param \OneLogin\Saml2\Auth $auth
 * @param string                $raw_body Raw request body, as action_sls() read it.
 */
function action_sls_post( $auth, $raw_body ) {
	$outcome = process_post_logout( $auth, (string) $raw_body );

	if ( 'redirect' === $outcome['action'] ) {
		// LogoutRequest handled: hand the LogoutResponse back to the IdP.
		wp_redirect( $outcome['url'] ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the configured IdP's own SLO endpoint, built by php-saml.
		exit;
	}

	if ( 'post' === $outcome['action'] ) {
		emit_post_logout_response( $outcome['url'], $outcome['fields'] );
	}

	if ( 'home' === $outcome['action'] ) {
		wp_safe_redirect( home_url( '/' ) );
		exit;
	}

	wp_die( esc_html__( 'Could not process the logout message.', 'vip-sso' ), '', array( 'response' => 400 ) );
}

/**
 * The HTTP-POST SLS decision: validate, end sessions, choose the answer. No
 * output and no exit, so it runs under PHPUnit; PHP warnings and libxml
 * errors raised on the way are swallowed and counted, as on the SOAP path.
 *
 * @param \OneLogin\Saml2\Auth $auth
 * @param string                $raw_body Raw request body.
 * @return array{action: string, url?: string, fields?: array<string, string>}
 *         `refuse` (400), `home` (land on the home page), `redirect` (to `url`),
 *         or `post` (an auto-submitting form of `fields` to `url`).
 */
function process_post_logout( $auth, $raw_body ) {
	$warnings = 0;

	return with_warnings_swallowed(
		static function () use ( $auth, $raw_body, &$warnings ) {
			return decide_post_logout( $auth, (string) $raw_body, $warnings );
		},
		$warnings
	);
}

/**
 * process_post_logout()'s body, run inside its warning and libxml scope.
 *
 * php-saml has no HTTP-POST support for logout: `Auth::processSLO()` reads
 * only `$_GET`, and `isValid()` checks only the HTTP-Redirect binding's
 * detached signature. So the message's own enveloped signature is checked
 * here, with the rules of the SOAP path (verified_root_signature(), bound
 * to the root, with the IdP certificates the sign-in path trusts), and only
 * then is php-saml given exactly the verified bytes, as on the SOAP path.
 * The rest is the HTTP-Redirect path's: its claim
 * (claim_logout_message()), its session ending, its landing.
 *
 * Order, each refusal one audit line and a 400, before any session ends or
 * any record is written:
 * 1. Parameter parity (post_logout_parameters_ambiguous()): `slo_rejected`
 *    `ambiguous_message`.
 * 2. Size, strict base64 (never inflated), and php-saml's XML loader (no
 *    DOCTYPE, no entity expansion): `slo_rejected` `malformed_message`.
 * 3. No `ds:Signature` anywhere: `unsigned`.
 * 4. A signature or digest algorithm below the floor: `weak_algorithm`
 *    (VIP_SAML_ALLOW_SHA1 lets SHA-1 through, audited).
 * 5. Any XML encryption, never decrypted: `encrypted_name_id`, the SOAP
 *    path's rule for an embedded signature.
 * 6. The root-bound signature, Reference `#` plus the root ID only
 *    (post_logout_reference_uri()):
 *    `slo_rejected` `invalid_signature` with the failure as `detail`.
 * 7. A LogoutResponse: Issuer present and the IdP's (`wrong_issuer`), a
 *    Destination present and equal to this site's SLS URL (`wrong_destination`), a
 *    status code (`missing_status`), before php-saml's checks as on the
 *    Redirect path.
 * 8. php-saml's own checks on exactly those bytes (Issuer, Destination,
 *    NotOnOrAfter, schema): `slo_rejected` with an `error` code.
 * 9. The claim: replay, InResponseTo, request age (claim_logout_message()).
 *
 * A LogoutResponse that passes all of them lands on home whatever its
 * status; one that is not Success also writes `slo_response_warning`
 * `logout_not_success`.
 *
 * Events: `slo_rejected` for 1, 2, 6 and 8 (as on the Redirect path),
 * otherwise `slo_request_rejected` or `slo_response_rejected`.
 *
 * @param \OneLogin\Saml2\Auth $auth
 * @param string                $raw_body Raw request body.
 * @param int                   $warnings Running count of swallowed PHP warnings.
 * @return array See process_post_logout().
 */
function decide_post_logout( $auth, string $raw_body, int &$warnings ): array {
	// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput -- SAML HTTP-POST binding; authenticated by the message's XML signature, compared and decoded only.
	$post  = is_array( $_POST ) ? $_POST : array();
	$get   = is_array( $_GET ) ? $_GET : array();
	$query = isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] ) ? $_SERVER['QUERY_STRING'] : '';
	// phpcs:enable

	if ( post_logout_parameters_ambiguous( $raw_body, $post, $query, $get ) ) {
		return post_logout_refused( 'slo_rejected', array( 'reason' => 'ambiguous_message' ), $warnings );
	}

	$is_request = array_key_exists( 'SAMLRequest', $post );
	$event      = $is_request ? 'slo_request_rejected' : 'slo_response_rejected';
	$root_name  = $is_request ? 'LogoutRequest' : 'LogoutResponse';
	// A string: post_logout_parameters_ambiguous() refuses anything else.
	$raw = (string) $post[ $is_request ? 'SAMLRequest' : 'SAMLResponse' ];

	if ( strlen( $raw ) > POST_LOGOUT_MAX_BYTES ) {
		return post_logout_refused(
			'slo_rejected',
			array(
				'reason' => 'malformed_message',
				'detail' => 'too_large',
			),
			$warnings
		);
	}

	// Strict base64, never inflated: the HTTP-POST binding does not deflate.
	$xml = base64_decode( $raw, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- SAML HTTP-POST binding.

	if ( false === $xml || '' === $xml ) {
		return post_logout_refused(
			'slo_rejected',
			array(
				'reason' => 'malformed_message',
				'detail' => 'base64',
			),
			$warnings
		);
	}

	// The sign-in path's loader: refuses a DOCTYPE, substitutes no entity.
	try {
		$dom = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), $xml );
	} catch ( \Throwable $e ) {
		$dom = false;
	}

	if ( ! $dom instanceof \DOMDocument || ! $dom->documentElement ) {
		return post_logout_refused(
			'slo_rejected',
			array(
				'reason' => 'malformed_message',
				'detail' => 'xml',
			),
			$warnings
		);
	}

	if ( 0 === $dom->getElementsByTagNameNS( XMLDSIG_NS, 'Signature' )->length ) {
		return post_logout_refused( $event, array( 'reason' => 'unsigned' ), $warnings );
	}

	// Algorithm identifiers only, before the signature is verified.
	$finding = weak_algorithm_finding( signature_algorithms_in( $dom ) );

	if ( null !== $finding ) {
		$fields = array(
			'detail'    => $finding['detail'],
			'algorithm' => $finding['algorithm'],
			'binding'   => 'post',
		);

		if ( ! $finding['allowed'] ) {
			return post_logout_refused( $event, array( 'reason' => 'weak_algorithm' ) + $fields, $warnings );
		}

		// Literal event names, one call each, so the audit-log docs check sees them.
		if ( $is_request ) {
			log_event( 'slo_request_warning', array( 'reason' => 'weak_algorithm_allowed' ) + $fields );
		} else {
			log_event( 'slo_response_warning', array( 'reason' => 'weak_algorithm_allowed' ) + $fields );
		}
	}

	// Never decrypted on this path, whoever signed it: a presence check, so
	// nothing here touches the SP private key (the SOAP logout rule in docs/SECURITY-REVIEW.md).
	if ( has_xml_encryption( $dom ) ) {
		return post_logout_refused( $event, array( 'reason' => 'encrypted_name_id' ), $warnings );
	}

	$settings = $auth->getSettings();

	$signature = verified_root_signature( $dom, '/samlp:' . $root_name . '/ds:Signature', $settings->getIdPData(), $failure );

	// verified_root_signature() also accepts an empty or absent Reference URI
	// (the whole document, which still covers the root); this binding asks
	// for `#` plus the root ID and nothing else.
	if ( $signature && '' === post_logout_reference_uri( $signature ) ) {
		$signature = null;
		$failure   = 'reference_not_root';
	}

	if ( ! $signature ) {
		return post_logout_refused(
			'slo_rejected',
			array(
				'reason' => 'invalid_signature',
				'detail' => (string) $failure,
			),
			$warnings
		);
	}

	// The root-bound signature is the message signature, so it satisfies
	// wantMessagesSigned; php-saml would otherwise look for the Redirect
	// binding's detached signature, which parameter parity has ruled out.
	try {
		$verified = settings_with_message_signature_verified( $settings );
		$message  = $is_request ? new \OneLogin\Saml2\LogoutRequest( $verified, base64_encode( $xml ) ) : new \OneLogin\Saml2\LogoutResponse( $verified, base64_encode( $xml ) );

		// php-saml's constructors try to inflate first; act only on the verified bytes.
		if ( $message->getXML() !== $xml ) {
			return post_logout_refused(
				'slo_rejected',
				array(
					'reason' => 'invalid_signature',
					'detail' => 'processed_bytes_mismatch',
				),
				$warnings
			);
		}

		// A response's Issuer, Destination and Status rule before php-saml's
		// own checks, as on the Redirect path, so a fault
		// has one audit shape on both bindings: `slo_response_rejected`
		// `wrong_issuer`, never `slo_rejected` `error` `wrong_issuer`.
		$refusal = $is_request ? '' : post_logout_response_refusal( $message, $dom, $settings );

		if ( '' !== $refusal ) {
			return post_logout_refused( $event, array( 'reason' => $refusal ), $warnings );
		}

		$valid     = $message->isValid();
		$exception = $valid ? null : $message->getErrorException();
	} catch ( \Throwable $e ) {
		$valid     = false;
		$exception = $e;
	}

	if ( ! $valid ) {
		// A code, never php-saml's text, which quotes values the sender chose.
		return post_logout_refused( 'slo_rejected', array( 'error' => logout_refusal_code( $exception ) ), $warnings );
	}

	// Last check, so no refusal burns an ID or answers a request.
	$refusal = claim_logout_message( $message, $dom, $is_request );

	if ( $refusal ) {
		return post_logout_refused( $refusal[0], $refusal[1], $warnings );
	}

	if ( ! $is_request ) {
		// Every check passed and the claim is made: a status other than
		// Success lands the same way, with a warning.
		$not_success = logout_response_not_success_fields( $xml );

		if ( $not_success ) {
			log_event( 'slo_response_warning', $not_success );
		}

		// The SP-initiated logout is complete; the Redirect path's landing.
		end_session_answered_by_response( $xml );

		return array( 'action' => 'home' );
	}

	end_sessions_named_in_front_channel_request( $xml, $auth );

	// As the Redirect path: the LogoutResponse is signed with the managed
	// signing key, after the NameID was read.
	\WPVIP\SSO\SpSigningKey\sign_with( $auth );

	return post_logout_answer( $auth, (string) $message->id, $post['RelayState'] ?? null );
}

/**
 * The URI of the one Reference in a signature verified_root_signature()
 * returned (it has already required exactly one).
 *
 * @param \DOMElement $signature The verified `ds:Signature`.
 * @return string '' for an empty or absent URI.
 */
function post_logout_reference_uri( \DOMElement $signature ): string {
	$signed_info = child_elements( $signature, XMLDSIG_NS, 'SignedInfo' );
	$references  = $signed_info ? child_elements( $signed_info[0], XMLDSIG_NS, 'Reference' ) : array();

	return $references ? $references[0]->getAttribute( 'URI' ) : '';
}

/**
 * The parameter parity rule for an HTTP-POST logout message:'s
 * rule (saml_parameters_agree()) applied to the body, and stricter. True,
 * so refused, when:
 *
 * - the body carries both SAMLRequest and SAMLResponse, or neither;
 * - a key in the body decodes to a SAML binding parameter without being
 *   spelled literally, or `$_POST` disagrees with the raw body (a body PHP
 *   parsed that php://input does not hold, multipart included, disagrees);
 * - a SAML binding parameter occurs in the body more than once, even with
 *   the same value;
 * - any SAML binding parameter, under any spelling, is in the query string
 *   too (php-saml would read a `Signature` or message there).
 *
 * @param string $raw_body Raw request body.
 * @param array  $post     `$_POST`.
 * @param string $query    Raw query string.
 * @param array  $get      `$_GET`.
 * @return bool
 */
function post_logout_parameters_ambiguous( string $raw_body, array $post, string $query, array $get ): bool {
	// Exactly one of the two messages: both is ambiguous, neither is not a POST message at all.
	if ( array_key_exists( 'SAMLRequest', $post ) === array_key_exists( 'SAMLResponse', $post ) ) {
		return true;
	}

	$body = saml_parameter_occurrences( $raw_body );

	if ( ! saml_parameters_agree( $body, $post ) ) {
		return true;
	}

	foreach ( $body as $name => $values ) {
		if ( count( $values ) > 1 || ! array_key_exists( $name, $post ) ) {
			return true;
		}
	}

	if ( array() !== ( saml_parameter_occurrences( $query ) ?? array( 'ambiguous' ) ) ) {
		return true;
	}

	foreach ( SAML_BINDING_PARAMETERS as $name ) {
		if ( array_key_exists( $name, $get ) ) {
			return true;
		}
	}

	return false;
}

/**
 * The LogoutResponse checks php-saml's isValid() leaves open: it accepts a
 * response with no Issuer or no Destination, and compares Destination as a
 * prefix. One rule
 * for both bindings: process_post_logout() and
 * claim_redirect_logout_message() call it before the claim.
 *
 * A status other than Success is not refused here: the
 * site session already ended at sign-out, so such a response is claimed
 * and landed like a Success one, with a warning
 * (logout_response_not_success_fields()). Only a response with no status
 * code at all is refused, as malformed.
 *
 * @param \OneLogin\Saml2\LogoutResponse $response The verified response.
 * @param \DOMDocument                   $dom      The same response as a document.
 * @param \OneLogin\Saml2\Settings       $settings The verifying configuration.
 * @return string '' when it passes, else `wrong_issuer`, `wrong_destination` or `missing_status`.
 */
function post_logout_response_refusal( $response, \DOMDocument $dom, $settings ): string {
	$idp    = $settings->getIdPData();
	$issuer = $response->getIssuer();

	if ( ! is_string( $issuer ) || '' === $issuer || ( $idp['entityId'] ?? null ) !== $issuer ) {
		return 'wrong_issuer';
	}

	$root = $dom->documentElement;
	$sp   = $settings->getSPData();

	// Required, not only matched when present: a signed LogoutResponse over
	// HTTP-Redirect or HTTP-POST MUST carry Destination (SAML bindings
	// 3.4.5.2, 3.5.5.2). php-saml checks it only when present.
	if ( ! $root->hasAttribute( 'Destination' ) || (string) ( $sp['singleLogoutService']['url'] ?? '' ) !== $root->getAttribute( 'Destination' ) ) {
		return 'wrong_destination';
	}

	$status = $response->getStatus();

	if ( ! is_string( $status ) || '' === $status ) {
		return 'missing_status';
	}

	return '';
}

/**
 * The `slo_response_warning` fields for a LogoutResponse whose top-level
 * status is not Success, for a response that has passed
 * every check and been claimed: Okta, for one, answers with a non-Success
 * status when its own session has already ended. The site session ended at
 * sign-out, so the response lands like a Success one.
 *
 * Only the top-level and second-level StatusCode values are read, never
 * StatusMessage (text the IdP chose). A value that is not a SAML 2.0 status
 * URN is logged as `other`.
 *
 * @param string $response_xml The verified, claimed LogoutResponse XML.
 * @return array<string, string>|null `reason`, `status` and, when present,
 *         `sub_status`; null when the status is Success or cannot be read.
 */
function logout_response_not_success_fields( string $response_xml ): ?array {
	try {
		$dom = '' === $response_xml ? false : \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), $response_xml );
	} catch ( \Throwable $e ) {
		$dom = false;
	}

	if ( ! $dom instanceof \DOMDocument || ! $dom->documentElement ) {
		return null;
	}

	$xpath = new \DOMXPath( $dom );
	$xpath->registerNamespace( 'samlp', \OneLogin\Saml2\Constants::NS_SAMLP );
	$top = $xpath->query( '/samlp:LogoutResponse/samlp:Status/samlp:StatusCode' );

	if ( ! $top || 1 !== $top->length ) {
		return null;
	}

	$status = (string) $top->item( 0 )->getAttribute( 'Value' );

	if ( '' === $status || \OneLogin\Saml2\Constants::STATUS_SUCCESS === $status ) {
		return null;
	}

	$code   = static fn( string $value ): string => preg_match( '/^urn:oasis:names:tc:SAML:2\.0:status:[A-Za-z]{1,64}$/', $value ) ? $value : 'other';
	$fields = array(
		'reason' => 'logout_not_success',
		'status' => $code( $status ),
	);
	$sub    = $xpath->query( 'samlp:StatusCode', $top->item( 0 ) );

	if ( $sub && $sub->length > 0 ) {
		$fields['sub_status'] = $code( (string) $sub->item( 0 )->getAttribute( 'Value' ) );
	}

	return $fields;
}

/**
 * The LogoutResponse answering a verified, claimed HTTP-POST LogoutRequest,
 * over the binding the IdP's metadata lists for its SingleLogoutService:
 * php-saml's settings keep one, HTTP-Redirect when listed
 * (IdPMetadataParser), so an IdP that lists only HTTP-POST is answered with
 * an auto-submitting form and every other one by redirect, as today. Signed
 * as the Redirect path signs (`logoutResponseSigned`, with the SP keypair):
 * the detached signature for a redirect, an enveloped one for a form.
 *
 * Sent only to the IdP's configured SLO (response) URL, never to RelayState,
 * which is only echoed back as a parameter (at most RELAY_STATE_MAX_BYTES,
 * otherwise dropped). With no URL, an IdP binding this site cannot answer
 * on, or a response that cannot be built, the sessions stay ended and the
 * browser lands on home (`slo_response_not_sent`).
 *
 * @param \OneLogin\Saml2\Auth $auth
 * @param string                $request_id  The LogoutRequest's ID.
 * @param mixed                 $relay_state The posted RelayState, as WordPress slashed it.
 * @return array See process_post_logout().
 */
function post_logout_answer( $auth, string $request_id, $relay_state ): array {
	$settings = $auth->getSettings();
	$url      = trim( (string) $settings->getIdPSLOResponseUrl() );

	if ( '' === $url ) {
		log_event( 'slo_response_not_sent', array( 'reason' => 'no_idp_slo_url' ) );

		return array( 'action' => 'home' );
	}

	$idp      = $settings->getIdPData();
	$binding  = (string) ( $idp['singleLogoutService']['binding'] ?? '' );
	$security = $settings->getSecurityData();
	$sign     = ! empty( $security['logoutResponseSigned'] );
	$relay    = is_string( $relay_state ) ? wp_unslash( $relay_state ) : null;
	$relay    = ( null !== $relay && '' !== $relay && strlen( $relay ) <= RELAY_STATE_MAX_BYTES ) ? $relay : null;

	if ( '' !== $binding && \OneLogin\Saml2\Constants::BINDING_HTTP_POST !== $binding && \OneLogin\Saml2\Constants::BINDING_HTTP_REDIRECT !== $binding ) {
		log_event( 'slo_response_not_sent', array( 'reason' => 'unsupported_binding' ) );

		return array( 'action' => 'home' );
	}

	try {
		$response = new \OneLogin\Saml2\LogoutResponse( $settings );
		$response->build( $request_id );

		if ( \OneLogin\Saml2\Constants::BINDING_HTTP_POST === $binding ) {
			$xml = $response->getXML();

			if ( $sign ) {
				$xml = \OneLogin\Saml2\Utils::addSign( $xml, $settings->getSPkey(), $settings->getSPcert(), $security['signatureAlgorithm'], $security['digestAlgorithm'] );
			}

			return array(
				'action' => 'post',
				'url'    => $url,
				'fields' => array( 'SAMLResponse' => base64_encode( $xml ) ) + ( null === $relay ? array() : array( 'RelayState' => $relay ) ),
			);
		}

		$parameters = array( 'SAMLResponse' => $response->getResponse() ) + ( null === $relay ? array() : array( 'RelayState' => $relay ) );

		if ( $sign ) {
			$parameters['SigAlg']    = $security['signatureAlgorithm'];
			$parameters['Signature'] = $auth->buildResponseSignature( $parameters['SAMLResponse'], $relay, $security['signatureAlgorithm'] );
		}

		return array(
			'action' => 'redirect',
			'url'    => (string) \OneLogin\Saml2\Utils::redirect( $url, $parameters, true ),
		);
	} catch ( \Throwable $e ) {
		log_event(
			'slo_response_not_sent',
			array(
				'reason' => 'build_failed',
				'error'  => logout_refusal_code( $e ),
			)
		);

		return array( 'action' => 'home' );
	}
}

/**
 * Log why an HTTP-POST logout message was refused and return the refusal.
 * The only way decide_post_logout() refuses, so every refusal is the same
 * 400 and message.
 *
 * @param string $event    Audit event.
 * @param array  $data     Audit fields (never the message, a NameID, a key or a certificate).
 * @param int    $warnings Swallowed PHP warnings so far; logged as a count only.
 * @return array{action: string}
 */
function post_logout_refused( $event, array $data, $warnings ): array {
	if ( $warnings > 0 ) {
		$data['php_warnings'] = (int) $warnings;
	}

	log_event( $event, $data );

	return array( 'action' => 'refuse' );
}

/**
 * The page that posts a LogoutResponse to the IdP: a form that submits
 * itself, with a button for a browser that runs no script.
 *
 * @param string                $url    The IdP's SLO (response) URL.
 * @param array<string, string> $fields Form fields.
 * @return string
 */
function post_logout_response_form( string $url, array $fields ): string {
	$inputs = '';

	foreach ( $fields as $name => $value ) {
		$inputs .= '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
	}

	$lang = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'language' ) : '';

	return '<!DOCTYPE html><html lang="' . esc_attr( '' !== $lang ? $lang : 'en' ) . '"><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>' . esc_html__( 'Signing out', 'vip-sso' ) . '</title></head><body>'
		. '<form id="vip-sso-slo-response" method="post" action="' . esc_url( $url ) . '">' . $inputs
		. '<p>' . esc_html__( 'Finishing sign-out at your identity provider.', 'vip-sso' ) . '</p>'
		. '<button type="submit">' . esc_html__( 'Continue', 'vip-sso' ) . '</button></form>'
		. '<script>document.getElementById("vip-sso-slo-response").submit();</script></body></html>';
}

/**
 * Write the LogoutResponse form and end the request. The only output of the
 * HTTP-POST SLS path.
 *
 * @param string                $url    The IdP's SLO (response) URL.
 * @param array<string, string> $fields Form fields.
 */
function emit_post_logout_response( $url, array $fields ) {
	if ( function_exists( 'nocache_headers' ) ) {
		nocache_headers();
	}

	header( 'Content-Type: text/html; charset=utf-8' );
	echo post_logout_response_form( (string) $url, $fields ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- post_logout_response_form() escapes every value.
	exit;
}

/**
 * SLS over the SOAP binding: a server-to-server call the IdP makes with no
 * browser involved (back-channel logout - Keycloak's default for a SAML
 * client, and how an administrator ending a session from the IdP console
 * reaches the SP). Emits the response and exits; `process_soap_logout()`
 * holds the actual decision logic and is what's unit tested.
 *
 * @param \OneLogin\Saml2\Auth $auth
 * @param string                $envelope Raw SOAP request body.
 */
function action_sls_soap( $auth, $envelope ) {
	[ $status, $body ] = dispatch_soap_logout( $auth, $envelope );
	emit_soap_response( $status, $body );
}

/**
 * The SOAP branch's policy gate, then its decision logic. The gate runs
 * first and reads only the IdP metadata the site already holds (policy
 * before parsing, / ASR-02): a site whose identity provider
 * does not list a SOAP SingleLogoutService never reaches the envelope parse,
 * the transform screen or the signature check. It answers with the same
 * SOAP fault as every other refusal, so the reply tells a caller nothing
 * about which check refused it; the reason goes to the audit log only.
 *
 * @param \OneLogin\Saml2\Auth $auth
 * @param string                $envelope Raw SOAP request body.
 * @return array{0: int, 1: string} HTTP status and response body.
 */
function dispatch_soap_logout( $auth, $envelope ) {
	$advertised = soap_logout_advertisement();

	if ( ! $advertised['advertised'] ) {
		log_event(
			'slo_rejected',
			array(
				'reason'   => 'soap_not_advertised',
				'metadata' => $advertised['reason'],
			)
		);

		return soap_fault_response( 'Client', SOAP_LOGOUT_REFUSED );
	}

	return process_soap_logout( $auth, $envelope );
}

/**
 * The one public refusal for every SOAP logout failure. Byte-identical for
 * every cause, so the reply never tells a caller which check it failed (the
 * distinction a ciphertext or signature oracle needs). The cause goes to the
 * audit log only.
 */
const SOAP_LOGOUT_REFUSED = 'The logout request was refused. It must be a SAML LogoutRequest carrying a valid identity provider signature.';

/** XML-DSig namespace. */
const XMLDSIG_NS = 'http://www.w3.org/2000/09/xmldsig#';

/**
 * Namespaces a root XPath passed to verified_root_signature() may use for
 * its root step, matching the prefixes php-saml's `Utils::query()` registers
 * (and therefore what `Utils::validateSign()` resolves the XPath with).
 */
const ROOT_SIGNATURE_NAMESPACES = array(
	'samlp' => 'urn:oasis:names:tc:SAML:2.0:protocol',
	'saml'  => 'urn:oasis:names:tc:SAML:2.0:assertion',
);

/**
 * The IdP signature on a SAML message's root element, verified and bound to
 * that root, or null.
 *
 * `Utils::validateSign()` with no XPath checks the first `ds:Signature`
 * anywhere in the document, and nothing ties that signature to the element
 * that is then processed: any IdP-signed element (an attacker's own signed
 * assertion) wrapped inside a message the attacker wrote passes. This
 * accepts only a signature that is a direct child of the expected root and
 * whose single Reference resolves, the way xmlseclibs resolves it, to that
 * root. Steps, in order ( plan, section 6.2):
 *
 * 1. The root is the element `$root_xpath` names and has a non-empty `ID`.
 * 2. Exactly one `ds:Signature` is a direct child of the root.
 * 3. Its `SignedInfo` has exactly one `Reference`, whose `URI` is `#` plus
 *    the root ID, or empty or absent (`getAttribute()` returns '' for both;
 *    xmlseclibs and php-saml both read either as the whole document, so the
 *    signature still covers the root). SoapLogoutWrappingTest pins both.
 * 4. No other element carries `ID` or `Id` equal to the root ID (xmlseclibs
 *    takes the first match, which is the root, but nothing here relies on it).
 * 5. `Utils::validateSign()` with the root XPath returns strictly `true`,
 *    with certificate arguments built as php-saml's `Response::isValid()`
 *    builds them (rotation cert in `x509certMulti['signing']` included).
 *
 * Steps 1 to 4 are structural and do no RSA work. Before any of them, a
 * document carrying a signature transform outside SAFE_SIGNATURE_TRANSFORMS
 * is refused (`unsafe_transform`): step 5 applies the Reference transforms,
 * and an XPath transform is attacker-controlled CPU on an unauthenticated
 * endpoint (has_unsafe_signature_transform()). Callers refuse those earlier
 * too; the helper no longer relies on it. No filter can relax any step.
 *
 * Reused for the sign-in Response, so the root XPath is a
 * parameter: `/samlp:LogoutRequest/ds:Signature`, `/samlp:Response/ds:Signature`.
 *
 * @param \DOMDocument $dom        Parsed message.
 * @param string       $root_xpath XPath of the root's signature, `/<prefix>:<Root>/ds:Signature`.
 * @param array        $idp_data   php-saml `Settings::getIdPData()`.
 * @param string|null  $failure    Set to the reason on failure: `unsafe_transform`,
 *                                 `wrong_root`, `no_root_signature`, `multiple_root_signatures`,
 *                                 `reference_not_root`, `duplicate_id`, `signature_invalid`.
 * @return \DOMElement|null The verified `ds:Signature` element.
 */
function verified_root_signature( \DOMDocument $dom, string $root_xpath, array $idp_data, ?string &$failure = null ): ?\DOMElement {
	$failure = null;
	$root    = $dom->documentElement;

	// 0. Never hand validateSign() a transform outside the allowlist.
	if ( has_unsafe_signature_transform( $dom ) ) {
		$failure = 'unsafe_transform';
		return null;
	}

	// 1. The expected root, with an ID.
	if ( ! preg_match( '#^/([A-Za-z][\w.-]*):([A-Za-z][\w.-]*)/ds:Signature$#', $root_xpath, $m ) || ! isset( ROOT_SIGNATURE_NAMESPACES[ $m[1] ] ) ) {
		$failure = 'wrong_root';
		return null;
	}

	if ( ! $root || ROOT_SIGNATURE_NAMESPACES[ $m[1] ] !== $root->namespaceURI || $m[2] !== $root->localName ) {
		$failure = 'wrong_root';
		return null;
	}

	$root_id = $root->getAttribute( 'ID' );

	// ID `0`: xmlseclibs resolves Reference `#0` to the whole document (red team 0.15.0 V-I3).
	if ( '' === $root_id || '0' === $root_id ) {
		$failure = 'wrong_root';
		return null;
	}

	// 2. Exactly one signature directly on the root.
	$signatures = child_elements( $root, XMLDSIG_NS, 'Signature' );

	if ( ! $signatures ) {
		$failure = 'no_root_signature';
		return null;
	}

	if ( count( $signatures ) > 1 ) {
		$failure = 'multiple_root_signatures';
		return null;
	}

	$signature = $signatures[0];

	// 3. Exactly one Reference, and it resolves to the root. xmlseclibs reads
	// `./SignedInfo[1]/Reference`, takes the identifier from parse_url()'s
	// fragment, and strips double quotes from it before its XPath lookup
	// (XMLSecurityDSig::processRefNode()). Require each of those to land on
	// the root ID unchanged, rather than trusting a look-alike string match.
	$signed_info = child_elements( $signature, XMLDSIG_NS, 'SignedInfo' );
	$references  = 1 === count( $signed_info ) ? child_elements( $signed_info[0], XMLDSIG_NS, 'Reference' ) : array();

	if ( 1 !== count( $references ) ) {
		$failure = 'reference_not_root';
		return null;
	}

	$uri = $references[0]->getAttribute( 'URI' );

	if ( '' !== $uri ) {
		$parsed   = parse_url( $uri ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- must match xmlseclibs, which calls parse_url() itself.
		$fragment = is_array( $parsed ) && empty( $parsed['path'] ) ? (string) ( $parsed['fragment'] ?? '' ) : null;

		if ( '#' . $root_id !== $uri || $root_id !== $fragment || false !== strpos( $root_id, '"' ) ) {
			$failure = 'reference_not_root';
			return null;
		}
	}

	// 4. The root ID is unique in the document. One XPath pass.
	$xpath = new \DOMXPath( $dom );

	// `id` too: xmlseclibs resolves a Reference by ID, Id or id (verify 0.15.0 r1 I-02).
	foreach ( xpath_nodes( $xpath, '//*[@ID or @Id or @id]' ) as $element ) {
		if ( ! $element->isSameNode( $root ) && in_array( $root_id, array( $element->getAttribute( 'ID' ), $element->getAttribute( 'Id' ), $element->getAttribute( 'id' ) ), true ) ) {
			$failure = 'duplicate_id';
			return null;
		}
	}

	// 5. The cryptographic check, on exactly that signature. Arguments as
	// php-saml's Response::isValid() builds them (Response.php:405-418).
	$multi = ! empty( $idp_data['x509certMulti']['signing'] ) ? $idp_data['x509certMulti']['signing'] : null;

	try {
		// validateSign() returns false, it does not throw, for a well-formed
		// signature made with the wrong key; it throws for structural
		// problems. Both are a refusal; only a strict true is acceptance.
		$valid = \OneLogin\Saml2\Utils::validateSign(
			$dom,
			$idp_data['x509cert'] ?? null,
			$idp_data['certFingerprint'] ?? null,
			$idp_data['certFingerprintAlgorithm'] ?? 'sha1',
			$root_xpath,
			$multi
		);
	} catch ( \Throwable $e ) {
		$valid = false;
	}

	if ( true !== $valid ) {
		$failure = 'signature_invalid';
		return null;
	}

	return $signature;
}

/** XPath of the IdP signature on an assertion inside a sign-in Response. */
const ASSERTION_SIGNATURE_XPATH = '/samlp:Response/saml:Assertion/ds:Signature';

/**
 * SHA-256 fingerprint of an X.509 certificate: lowercase hex of the DER.
 * Accepts a PEM or the bare base64 body php-saml also takes.
 *
 * @param mixed $cert Certificate as configured.
 * @return string 64 hex characters, or '' when it is not a decodable certificate.
 */
function signing_cert_fingerprint( $cert ): string {
	if ( ! is_string( $cert ) ) {
		return '';
	}

	$body = (string) preg_replace( '/-----(?:BEGIN|END) CERTIFICATE-----|\s+/', '', $cert );
	$der  = '' === $body ? false : base64_decode( $body, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- certificate body, not obfuscation.

	return ( false === $der || '' === $der ) ? '' : hash( 'sha256', $der );
}

/**
 * The IdP signing certificates a Settings object is configured with, in
 * order: `x509cert` first, then every `x509certMulti['signing']` entry (what
 * idp_from_env() builds from VIP_SAML_IDP_CERT and VIP_SAML_IDP_CERT_NEW).
 *
 * @param array $idp_data php-saml `Settings::getIdPData()`.
 * @return array<string, string> Fingerprint => certificate as configured, first-seen order, no duplicates.
 */
function configured_signing_certs( array $idp_data ): array {
	$certs = array();
	$all   = array_merge( array( $idp_data['x509cert'] ?? '' ), (array) ( $idp_data['x509certMulti']['signing'] ?? array() ) );

	foreach ( $all as $cert ) {
		$fingerprint = signing_cert_fingerprint( $cert );

		if ( '' !== $fingerprint && ! isset( $certs[ $fingerprint ] ) ) {
			$certs[ $fingerprint ] = $cert;
		}
	}

	return $certs;
}

/**
 * Which configured IdP certificate verified a sign-in response, without
 * touching php-saml's verification.
 *
 * php-saml has already accepted the response; this only labels it. Each
 * configured certificate is tried alone, through the public
 * Utils::validateSign() that verified_root_signature() already calls, on
 * every signature place php-saml accepts (the Response root, through
 * verified_root_signature(), and the Assertion) in every document given. A
 * certificate counts only when its own key verifies a signature.
 *
 * @param array        $idp_data  php-saml `Settings::getIdPData()` of the verifying configuration.
 * @param \DOMDocument[] $documents The posted response and the processed (decrypted) one.
 * @return array{signers: string[], rotation: string[]} `signers`: fingerprints of the configured
 *         certificates that verify, in configured order. `rotation`: fingerprints of the configured
 *         certificates after the first (VIP_SAML_IDP_CERT_NEW).
 */
function response_signing_certs( array $idp_data, array $documents ): array {
	$certs    = configured_signing_certs( $idp_data );
	$rotation = array_slice( array_keys( $certs ), 1 );
	$signers  = array();

	foreach ( $certs as $fingerprint => $cert ) {
		$single = array( 'x509cert' => $cert );

		foreach ( $documents as $dom ) {
			if ( ! $dom instanceof \DOMDocument ) {
				continue;
			}

			if ( null !== verified_root_signature( $dom, RESPONSE_SIGNATURE_XPATH, $single ) || assertion_signature_verifies( $dom, $single ) ) {
				$signers[] = $fingerprint;
				break;
			}
		}
	}

	return array(
		'signers'  => $signers,
		'rotation' => $rotation,
	);
}

/**
 * Whether the one signature directly on the Response's Assertion verifies
 * with the single certificate in $idp_data. A document with a transform
 * outside the allowlist, or with other than exactly one such signature,
 * verifies nothing here.
 *
 * @param \DOMDocument $dom      Parsed response.
 * @param array        $idp_data One certificate, no fingerprint.
 * @return bool
 */
function assertion_signature_verifies( \DOMDocument $dom, array $idp_data ): bool {
	if ( has_unsafe_signature_transform( $dom ) ) {
		return false;
	}

	$xpath = new \DOMXPath( $dom );
	$xpath->registerNamespace( 'samlp', 'urn:oasis:names:tc:SAML:2.0:protocol' );
	$xpath->registerNamespace( 'saml', 'urn:oasis:names:tc:SAML:2.0:assertion' );
	$xpath->registerNamespace( 'ds', XMLDSIG_NS );
	$found = $xpath->query( ASSERTION_SIGNATURE_XPATH );

	if ( ! $found || 1 !== $found->length ) {
		return false;
	}

	try {
		return true === \OneLogin\Saml2\Utils::validateSign( $dom, $idp_data['x509cert'] ?? null, null, 'sha1', ASSERTION_SIGNATURE_XPATH, null );
	} catch ( \Throwable $e ) {
		return false;
	}
}

/**
 * The sign-in response as the browser posted it, parsed the way php-saml
 * parses it (screen_sign_in_response()), or null.
 *
 * @return \DOMDocument|null
 */
function posted_response_document(): ?\DOMDocument {
	// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- SAML POST binding; read-only, same bytes php-saml reads.
	return parsed_response( isset( $_POST['SAMLResponse'] ) && is_string( $_POST['SAMLResponse'] ) ? $_POST['SAMLResponse'] : '' );
}

/**
 * A posted SAMLResponse parsed the way php-saml parses it, once: the IdP
 * selection (Idps\response_issuer()) and the covering-signature and binding
 * checks read this one document instead of each parsing the same bytes. Only
 * the last text is kept, so the document is for reading and verifying, never
 * edited. libxml's own warnings are not raised for text an unauthenticated
 * sender chose.
 *
 * @param string $raw The posted value, not unslashed (the bytes php-saml reads).
 * @return \DOMDocument|null Null for empty text, a parse failure or a DOCTYPE.
 */
function parsed_response( $raw ): ?\DOMDocument {
	static $memo = array(
		'raw' => null,
		'dom' => null,
	);

	$raw = (string) $raw;

	if ( '' === $raw ) {
		return null;
	}

	if ( $memo['raw'] === $raw ) {
		return $memo['dom'];
	}

	$previous = libxml_use_internal_errors( true );

	try {
		$dom = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), base64_decode( $raw ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- SAML POST binding; must match php-saml.
	} catch ( \Throwable $e ) {
		$dom = null;
	}

	libxml_clear_errors();
	libxml_use_internal_errors( $previous );

	$memo = array(
		'raw' => $raw,
		'dom' => $dom instanceof \DOMDocument ? $dom : null,
	);

	return $memo['dom'];
}

/**
 * The nodes an XPath expression selects, or none when the query itself fails
 * (DOMXPath::query() returns false for an invalid expression or context).
 *
 * @param \DOMXPath     $xpath      The XPath with its namespaces registered.
 * @param string        $expression XPath expression.
 * @param \DOMNode|null $context    Context node; the document when omitted.
 * @return \DOMNodeList|array
 */
function xpath_nodes( \DOMXPath $xpath, $expression, ?\DOMNode $context = null ) {
	$nodes = $xpath->query( $expression, $context );

	return false === $nodes ? array() : $nodes;
}

/**
 * The element children of $parent_element with the given namespace and local name.
 *
 * @param \DOMElement $parent_element
 * @param string      $namespace_uri
 * @param string      $local_name
 * @return \DOMElement[]
 */
function child_elements( \DOMElement $parent_element, $namespace_uri, $local_name ) {
	$found = array();

	foreach ( $parent_element->childNodes as $node ) {
		if ( $node instanceof \DOMElement && $namespace_uri === $node->namespaceURI && $local_name === $node->localName ) {
			$found[] = $node;
		}
	}

	return $found;
}

/** XPath of the IdP signature on a sign-in Response's root (verified_root_signature()). */
const RESPONSE_SIGNATURE_XPATH = '/samlp:Response/ds:Signature';

/** XML Encryption namespaces: 1.0 (xmlseclibs' XMLSecEnc::XMLENCNS) and 1.1. */
const XMLENC_NAMESPACES = array(
	'http://www.w3.org/2001/04/xmlenc#',
	'http://www.w3.org/2009/xmlenc11#',
);

/**
 * How an encrypted sign-in response's ciphertext is authenticated, decided
 * before anything is decrypted, or null when it is not
 * (policy D).
 *
 * xmlseclibs 3.1 strips AES-CBC padding without checking it, and CBC has no
 * integrity of its own, so decrypting attacker-altered CBC ciphertext and
 * then refusing it leaks, through how long the refusal takes, whether the
 * altered plaintext still parsed (the XML Encryption CBC attack). php-saml
 * decrypts before it verifies any signature. The ciphertext is therefore
 * decrypted only when one of these holds, checked with no plaintext in
 * existence:
 *
 * - `signature`: the IdP signature on the samlp:Response root verifies
 *   (verified_root_signature(), php-saml's own Utils::validateSign() and
 *   certificate set, rotation included) and covers the ciphertext and key
 *   that will be decrypted (encrypted_nodes_outside()). Altered ciphertext
 *   then fails the signature without being decrypted.
 * - `aead`: every EncryptedData is AES-GCM, resolved as xmlseclibs resolves
 *   it (has_non_aead_content_encryption()). GCM checks its tag before
 *   releasing any plaintext. The caller must hold any EncryptedID found
 *   after decrypting to the same rule.
 *
 * The signature is tried first, so a Response-signed GCM response counts as
 * `signature`. Relabeling GCM ciphertext as CBC (XML Encryption does not
 * authenticate the algorithm) lands in neither branch.
 *
 * @param \DOMDocument $dom      Parsed SAMLResponse, still encrypted.
 * @param array        $idp_data php-saml `Settings::getIdPData()`.
 * @param string|null  $detail   Set when null is returned: `no_response_signature`,
 *                               `response_signature_invalid`, `signature_not_root_bound`,
 *                               or `encrypted_data_outside_signature`.
 * @return string|null `signature`, `aead`, or null.
 */
function ciphertext_authentication( \DOMDocument $dom, array $idp_data, ?string &$detail = null ): ?string {
	$detail    = null;
	$signature = verified_root_signature( $dom, RESPONSE_SIGNATURE_XPATH, $idp_data, $failure );

	if ( $signature && encrypted_nodes_outside( $dom, $signature ) ) {
		return 'signature';
	}

	if ( ! has_non_aead_content_encryption( $dom ) ) {
		return 'aead';
	}

	if ( $signature ) {
		$detail = 'encrypted_data_outside_signature';
	} elseif ( 'no_root_signature' === $failure ) {
		$detail = 'no_response_signature';
	} elseif ( 'signature_invalid' === $failure ) {
		$detail = 'response_signature_invalid';
	} else {
		// wrong_root, multiple_root_signatures, reference_not_root,
		// duplicate_id, unsafe_transform.
		$detail = 'signature_not_root_bound';
	}

	return null;
}

/**
 * Whether the ciphertext a verified root signature is meant to protect is
 * really covered by it: the signature is enveloped over the whole root, so
 * everything outside the `ds:Signature` element is signed and everything
 * inside it (ds:Object, ds:KeyInfo) is not.
 *
 * - No element in an XML Encryption namespace, and no element whose local
 *   name starts with `Encrypted` in any namespace, sits inside the
 *   signature. That covers every node xmlseclibs could resolve: the first
 *   xenc:EncryptedData (locateEncryptedData()), an EncryptedKey taken by
 *   local name from KeyInfo, and one reached by RetrievalMethod, which
 *   xmlseclibs looks up document-wide by `@Id` (staticLocateKeyInfo()).
 * - The EncryptedData xmlseclibs and php-saml will decrypt, located the way
 *   they locate it, is the child of the root's saml:EncryptedAssertion.
 *
 * @param \DOMDocument $dom       Parsed SAMLResponse.
 * @param \DOMElement  $signature The verified root `ds:Signature`.
 * @return bool
 */
function encrypted_nodes_outside( \DOMDocument $dom, \DOMElement $signature ): bool {
	foreach ( $signature->getElementsByTagName( '*' ) as $element ) {
		if ( in_array( $element->namespaceURI, XMLENC_NAMESPACES, true ) || 0 === strpos( (string) $element->localName, 'Encrypted' ) ) {
			return false;
		}
	}

	try {
		$data = ( new \RobRichards\XMLSecLibs\XMLSecEnc() )->locateEncryptedData( $dom );
	} catch ( \Throwable $e ) {
		return false;
	}

	$assertion = $data ? $data->parentNode : null;

	return $assertion instanceof \DOMElement
		&& ROOT_SIGNATURE_NAMESPACES['saml'] === $assertion->namespaceURI
		&& 'EncryptedAssertion' === $assertion->localName
		&& $assertion->parentNode instanceof \DOMElement
		&& $assertion->parentNode->isSameNode( $dom->documentElement );
}

/**
 * Whether the escape hatch VIP_SAML_ALLOW_UNAUTHENTICATED_CBC
 * (`WPVIP_SSO_ALLOW_UNAUTHENTICATED_CBC` on VIP) is on: decrypt an
 * encrypted sign-in response even when its ciphertext is neither covered by
 * a Response signature nor AES-GCM, the 0.5.x behavior, accepting the CBC
 * timing residual. Off unless set to exactly `true` (boolean, or the string
 * `true` or `1`, case and surrounding space ignored): the dangerous value is
 * the enabled one, so a typo, `yes`, or `on` stays off. Read per request
 * from a constant, VIP_SSO_CONFIG, or an environment variable (including a
 * VIP Dashboard one). env() never asks the `vip_simple_saml_config_source`
 * filter for it, and there is no settings-screen control.
 *
 * @return bool
 */
function allows_unauthenticated_cbc() {
	$value = env( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC' );

	if ( is_bool( $value ) ) {
		return $value;
	}

	return is_scalar( $value ) && in_array( strtolower( trim( (string) $value ) ), array( 'true', '1' ), true );
}

/**
 * Signature algorithms accepted on an inbound SAML message:
 * RSA and ECDSA with SHA-256, SHA-384 or SHA-512. php-saml accepts RSA-SHA1
 * on every binding (and resolves some unrelated URIs to it), so anything
 * else is refused by its identifier, before php-saml verifies anything.
 * Escape hatch for RSA-SHA1 only: VIP_SAML_ALLOW_SHA1 (allows_sha1()).
 */
const SAFE_SIGNATURE_METHODS = array(
	'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
	'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
	'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
	'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256',
	'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384',
	'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512',
);

/** Reference digests accepted on an inbound signed SAML message: SHA-256, SHA-384, SHA-512. */
const SAFE_DIGEST_METHODS = array(
	'http://www.w3.org/2001/04/xmlenc#sha256',
	'http://www.w3.org/2001/04/xmldsig-more#sha384',
	'http://www.w3.org/2001/04/xmlenc#sha512',
);

/**
 * The only algorithms VIP_SAML_ALLOW_SHA1 lets through, each with the fixed
 * name the audit log uses for it. Anything else outside the safe lists
 * (DSA, HMAC, MD5, an empty or unknown URI) stays refused with the hatch on.
 */
const SHA1_ALGORITHMS = array(
	'http://www.w3.org/2000/09/xmldsig#rsa-sha1' => 'rsa_sha1',
	'http://www.w3.org/2000/09/xmldsig#sha1'     => 'sha1',
);

/**
 * Whether the escape hatch VIP_SAML_ALLOW_SHA1 (`WPVIP_SSO_ALLOW_SHA1` on
 * VIP) is on: let an inbound message signed with RSA-SHA1, or with SHA-1
 * reference digests, through to php-saml's verification as before 0.8.0.
 * Same rules as allows_unauthenticated_cbc(): on only for `true` (boolean,
 * or the string `true` or `1`, case and surrounding space ignored), read per
 * request from a constant, VIP_SSO_CONFIG, or an environment variable,
 * never from the `vip_simple_saml_config_source` filter, and no settings
 * screen control. Every use is audited.
 *
 * @return bool
 */
function allows_sha1() {
	$value = env( 'VIP_SAML_ALLOW_SHA1' );

	if ( is_bool( $value ) ) {
		return $value;
	}

	return is_scalar( $value ) && in_array( strtolower( trim( (string) $value ) ), array( 'true', '1' ), true );
}

/**
 * Judge the algorithm identifiers a message names against the inbound
 * floor. Reads identifiers only; nothing here verifies or hashes anything.
 *
 * @param array<int, array{0: string, 1: mixed}> $found [ kind, URI ] pairs;
 *        kind is `signature_method` or `digest_method`; a null or empty URI
 *        counts as missing, anything else that is not a string as unlisted.
 * @return array{detail: string, algorithm: string, allowed: bool}|null Null
 *         when every identifier is safe. Otherwise the first offender that
 *         is not SHA-1 if there is one (the hatch never covers it), else the
 *         first SHA-1 one; `allowed` is true only when every offender is
 *         SHA-1 and VIP_SAML_ALLOW_SHA1 is on. `algorithm` is a fixed name
 *         (`rsa_sha1`, `sha1`, `missing`, `unlisted`), never the URI the
 *         sender chose.
 */
function weak_algorithm_finding( array $found ) {
	$sha1 = null;

	foreach ( $found as [ $kind, $uri ] ) {
		$safe = 'digest_method' === $kind ? SAFE_DIGEST_METHODS : SAFE_SIGNATURE_METHODS;

		if ( is_string( $uri ) && in_array( $uri, $safe, true ) ) {
			continue;
		}

		// A SHA-1 identifier in the slot it belongs to: rsa-sha1 as a
		// SignatureMethod, sha1 as a DigestMethod.
		$name = is_string( $uri ) ? ( SHA1_ALGORITHMS[ $uri ] ?? null ) : null;

		if ( null !== $name && ( 'digest_method' === $kind ) === ( 'sha1' === $name ) ) {
			$sha1 = $sha1 ?? array(
				'detail'    => $kind,
				'algorithm' => $name,
			);
			continue;
		}

		return array(
			'detail'    => $kind,
			'algorithm' => ( null === $uri || '' === $uri ) ? 'missing' : 'unlisted',
			'allowed'   => false,
		);
	}

	return null === $sha1 ? null : $sha1 + array( 'allowed' => allows_sha1() );
}

/**
 * Every SignatureMethod and every Reference DigestMethod in a document, as
 * weak_algorithm_finding() input. By local name in any namespace, so a
 * look-alike namespace cannot hide one; DigestMethod only under a
 * Reference, because XML Encryption's RSA-OAEP names its own (mask) digest
 * in an EncryptionMethod, which is not a signature digest.
 *
 * @param \DOMDocument $dom Parsed message (decrypted, if it was encrypted).
 * @return array<int, array{0: string, 1: string}>
 */
function signature_algorithms_in( \DOMDocument $dom ) {
	$xpath = new \DOMXPath( $dom );
	$found = array();

	foreach ( xpath_nodes( $xpath, '//*[local-name()="SignatureMethod"]' ) as $method ) {
		$found[] = array( 'signature_method', $method->getAttribute( 'Algorithm' ) );
	}

	foreach ( xpath_nodes( $xpath, '//*[local-name()="Reference"]/*[local-name()="DigestMethod"]' ) as $method ) {
		$found[] = array( 'digest_method', $method->getAttribute( 'Algorithm' ) );
	}

	return $found;
}

/**
 * The sign-in screen's algorithm floor (screen_sign_in_response()): refuse a
 * document that names a signature or digest algorithm outside the safe
 * lists, as `weak_algorithm`. Under VIP_SAML_ALLOW_SHA1 a SHA-1-only
 * document continues to php-saml and writes `sign_in_response_warning`.
 *
 * @param \DOMDocument $dom Parsed response, or the decrypted assertion.
 */
function screen_signature_algorithms( \DOMDocument $dom ) {
	$finding = weak_algorithm_finding( signature_algorithms_in( $dom ) );

	if ( null === $finding ) {
		return;
	}

	$fields = array(
		'detail'    => $finding['detail'],
		'algorithm' => $finding['algorithm'],
	);

	if ( ! $finding['allowed'] ) {
		refuse_sign_in( 'weak_algorithm', $fields );
	}

	log_event( 'sign_in_response_warning', array( 'reason' => 'weak_algorithm_allowed' ) + $fields );
}

/**
 * The SOAP logout path's algorithm floor (decide_soap_logout()), before the
 * root-bound signature is verified.
 *
 * @param \DOMDocument $dom      Parsed LogoutRequest.
 * @param int          $warnings Swallowed PHP warnings so far.
 * @return array{0: int, 1: string}|null The SOAP fault, or null to continue.
 */
function soap_logout_algorithm_refusal( \DOMDocument $dom, $warnings ) {
	$finding = weak_algorithm_finding( signature_algorithms_in( $dom ) );

	if ( null === $finding ) {
		return null;
	}

	$fields = array(
		'detail'    => $finding['detail'],
		'algorithm' => $finding['algorithm'],
		'binding'   => 'soap',
	);

	if ( ! $finding['allowed'] ) {
		return soap_logout_refused( 'slo_request_rejected', array( 'reason' => 'weak_algorithm' ) + $fields, $warnings );
	}

	log_event( 'slo_request_warning', array( 'reason' => 'weak_algorithm_allowed' ) + $fields );

	return null;
}

/**
 * The HTTP-Redirect logout path's parameter parity check (action_sls_redirect()),
 * before anything is judged. The detached signature is verified over the raw
 * query string, at the first occurrence of each parameter, while the message
 * is parsed from `$_GET`, where PHP decodes key names and keeps the last
 * occurrence. One IdP-signed message could otherwise carry a different,
 * unsigned one under a second spelling of the name (`SAML%52equest`) and have
 * that one acted on. For SAMLRequest, SAMLResponse, RelayState, SigAlg and
 * Signature, the query is refused unless:
 *
 * - no key in it decodes to one of those names unless it is spelled literally
 *   (no percent escapes, no `+`, no leading space, no array brackets), and
 * - the first raw occurrence of each, URL-decoded, is exactly the value in
 *   `$_GET`, which also refuses a literal name repeated with a different value,
 *   and a name present in `$_GET` that the raw string does not spell.
 *
 * A legitimate message, in upper or lower case percent-encoding, passes: the
 * values are compared after decoding, never as bytes. Refused as
 * `slo_rejected` with `reason` `ambiguous_message`, the same 400 as every
 * other refusal here, before the signature check and before any session or
 * record changes. The SOAP path reads a POST body and has no query parameters.
 */
function refuse_ambiguous_redirect_parameters() {
	// phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput -- SAML HTTP-Redirect binding; compared only, never output or stored.
	$raw = isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] ) ? $_SERVER['QUERY_STRING'] : '';
	$get = is_array( $_GET ) ? $_GET : array();
	// phpcs:enable

	$ambiguous = ! saml_parameters_agree( saml_parameter_occurrences( $raw ), $get );

	if ( $ambiguous ) {
		log_event( 'slo_rejected', array( 'reason' => 'ambiguous_message' ) );
		wp_die( esc_html__( 'Could not process the logout message.', 'vip-sso' ), '', array( 'response' => 400 ) );
	}
}

/** The SAML binding parameter names the logout parity checks judge. */
const SAML_BINDING_PARAMETERS = array( 'SAMLRequest', 'SAMLResponse', 'RelayState', 'SigAlg', 'Signature' );

/**
 * Every raw occurrence of a SAML binding parameter in a form-encoded string
 * (a query string, or an `application/x-www-form-urlencoded` body), in order,
 * or null when a key decodes, the way PHP decodes key names, to one of
 * SAML_BINDING_PARAMETERS without being spelled literally (percent escapes,
 * `+`, a leading space, a NUL, array brackets). PHP drops leading spaces from
 * a name, stops at a NUL, and takes an array key's name from before the first
 * bracket. The values are returned raw, not decoded.
 *
 * @param string $raw The form-encoded string as received.
 * @return array<string, string[]>|null Name => raw values; names that do not occur are absent.
 */
function saml_parameter_occurrences( string $raw ): ?array {
	$found = array();

	foreach ( explode( '&', $raw ) as $pair ) {
		$parts = explode( '=', $pair, 2 );
		$key   = ltrim( urldecode( $parts[0] ), ' ' );
		$base  = substr( $key, 0, strcspn( $key, "\0[" ) );

		if ( ! in_array( $base, SAML_BINDING_PARAMETERS, true ) ) {
			continue;
		}

		if ( $parts[0] !== $base ) {
			return null;
		}

		$found[ $base ][] = (string) ( $parts[1] ?? '' );
	}

	return $found;
}

/**
 * Whether the parsed SAML binding parameters (`$_GET` or `$_POST`) are
 * exactly what the raw string spells: no ambiguous spelling of a name
 * (saml_parameter_occurrences() returned an array), and for each name PHP
 * parsed, the first raw occurrence, URL-decoded, equals the parsed value
 * (as WordPress slashed it, or unslashed). A name PHP parsed that the raw
 * string does not spell, or a value that is not a string, disagrees.
 *
 * @param array<string, string[]>|null $occurrences saml_parameter_occurrences() of the raw string.
 * @param array                        $parsed      What PHP parsed from it.
 * @return bool
 */
function saml_parameters_agree( ?array $occurrences, array $parsed ): bool {
	if ( null === $occurrences ) {
		return false;
	}

	foreach ( SAML_BINDING_PARAMETERS as $name ) {
		if ( ! array_key_exists( $name, $parsed ) ) {
			continue;
		}

		$value = $parsed[ $name ];

		if ( ! is_string( $value ) || ! isset( $occurrences[ $name ][0] ) ) {
			return false;
		}

		$first = urldecode( $occurrences[ $name ][0] );

		if ( ! in_array( $first, array( $value, wp_unslash( $value ) ), true ) ) {
			return false;
		}
	}

	return true;
}

/**
 * The HTTP-Redirect logout path's algorithm floor (action_sls_redirect()),
 * before the detached signature is verified. The algorithm is the `SigAlg`
 * parameter. Every `SigAlg` in the raw query string is judged as well as
 * the parsed one, so a repeated parameter cannot put a different value in
 * front of php-saml than the one judged here. A missing SigAlg is refused
 * as `missing`, escape hatch or not: the binding requires the parameter, and
 * SAML libraries commonly fall back to RSA-SHA1 without it.
 */
function refuse_weak_redirect_signature_algorithm() {
	// phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput -- SAML HTTP-Redirect binding; only compared against fixed lists, never output or stored.
	$is_request = isset( $_GET['SAMLRequest'] );
	$sig_alg    = $_GET['SigAlg'] ?? null;
	$raw        = isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] ) ? $_SERVER['QUERY_STRING'] : '';
	// phpcs:enable

	$found = array( array( 'signature_method', $sig_alg ) );

	foreach ( explode( '&', $raw ) as $pair ) {
		$parts = explode( '=', $pair, 2 );

		if ( 'SigAlg' === urldecode( $parts[0] ) ) {
			$found[] = array( 'signature_method', urldecode( $parts[1] ?? '' ) );
		}
	}

	$finding = weak_algorithm_finding( $found );

	if ( null === $finding ) {
		return;
	}

	$fields = array(
		'detail'    => $finding['detail'],
		'algorithm' => $finding['algorithm'],
		'binding'   => 'redirect',
	);

	// Literal event names, one call each, so the audit-log docs check sees them.
	if ( $finding['allowed'] && $is_request ) {
		log_event( 'slo_request_warning', array( 'reason' => 'weak_algorithm_allowed' ) + $fields );
	} elseif ( $finding['allowed'] ) {
		log_event( 'slo_response_warning', array( 'reason' => 'weak_algorithm_allowed' ) + $fields );
	} elseif ( $is_request ) {
		log_event( 'slo_request_rejected', array( 'reason' => 'weak_algorithm' ) + $fields );
	} else {
		log_event( 'slo_response_rejected', array( 'reason' => 'weak_algorithm' ) + $fields );
	}

	if ( ! $finding['allowed'] ) {
		wp_die( esc_html__( 'Could not process the logout message.', 'vip-sso' ), '', array( 'response' => 400 ) );
	}
}

/**
 * Whether a parsed message carries XML encryption anywhere: any element in
 * the XML Encryption namespaces, or any element named `EncryptedID` in any
 * namespace. The SOAP logout path refuses these outright, before any
 * signature or decryption work: php-saml decrypts a LogoutRequest's
 * EncryptedID with the SP private key (forcing RSA-1.5 key transport), and
 * no private-key operation belongs on this unauthenticated endpoint.
 *
 * @param \DOMDocument $dom
 * @return bool
 */
function has_xml_encryption( \DOMDocument $dom ) {
	$xpath = new \DOMXPath( $dom );
	$found = $xpath->query( "//*[namespace-uri()='http://www.w3.org/2001/04/xmlenc#' or namespace-uri()='http://www.w3.org/2009/xmlenc11#' or local-name()='EncryptedID']" );

	return $found && $found->length > 0;
}

/**
 * Make php-saml decrypt this request's response with $pem: the previous
 * managed key, once the screen proved under a verified Response signature
 * that it is the key the response was encrypted to (verify 0.15.0 r1 F-03).
 * Changes the live Settings object the request's Auth holds, because
 * php-saml reads the key from it when it decrypts. `Settings` has no setter
 * for SP data, so its private `_sp` array is changed by reflection, as
 * settings_with_message_signature_verified() does for `_security`; the
 * upstream contract pins the property. False when that is not possible, and
 * the caller refuses.
 *
 * @param \OneLogin\Saml2\Settings $settings The request's settings.
 * @param string                   $pem      Private key, PEM.
 * @return bool
 */
function use_settings_private_key( \OneLogin\Saml2\Settings $settings, string $pem ): bool {
	try {
		$property = new \ReflectionProperty( \OneLogin\Saml2\Settings::class, '_sp' );
		$sp       = $property->getValue( $settings );

		if ( ! is_array( $sp ) ) {
			return false;
		}

		$sp['privateKey'] = \OneLogin\Saml2\Utils::formatPrivateKey( $pem );
		$property->setValue( $settings, $sp );
	} catch ( \Throwable $e ) {
		return false;
	}

	// The key swapped in is a managed encryption key (the overlap's previous
	// one), never an operator's: remembered as such, so the signing mode in
	// the reuse context reads the same here as at the start (red team 0.15.1
	// PR-03) and it can never sign.
	\WPVIP\SSO\SpKey\remember_managed_encryption_key( $pem );

	return (string) $settings->getSPkey() === $sp['privateKey'];
}

/**
 * A copy of php-saml settings with `wantMessagesSigned` off, for one
 * LogoutRequest whose embedded signature verified_root_signature() has
 * already checked and bound to the root.
 *
 * php-saml's strict LogoutRequest::isValid() satisfies `wantMessagesSigned`
 * only with the HTTP-Redirect binding's detached `$_GET['Signature']`, which
 * a SOAP message never has, so every genuine SOAP logout was refused while
 * the flag was on. On this path the root-bound signature is the message
 * signature. `Settings` has no setter for security data, so the clone's
 * private `_security` array is changed by reflection; the original object is
 * untouched (arrays copy on clone). Throws when php-saml no longer has that
 * property, so the caller refuses rather than silently skipping the check
 * (SoapLogoutWrappingTest pins this).
 *
 * @param \OneLogin\Saml2\Settings $settings
 * @return \OneLogin\Saml2\Settings
 * @throws \RuntimeException When the settings can't be copied that way.
 */
function settings_with_message_signature_verified( \OneLogin\Saml2\Settings $settings ) {
	$copy = clone $settings;

	try {
		$property = new \ReflectionProperty( \OneLogin\Saml2\Settings::class, '_security' );
	} catch ( \ReflectionException $e ) {
		throw new \RuntimeException( 'php-saml Settings has no _security property.' );
	}

	$security = $property->getValue( $copy );

	if ( ! is_array( $security ) || ! array_key_exists( 'wantMessagesSigned', $security ) ) {
		throw new \RuntimeException( 'php-saml Settings security data has an unexpected shape.' );
	}

	$security['wantMessagesSigned'] = false;
	$property->setValue( $copy, $security );

	return $copy;
}

/**
 * The SOAP SLS decision logic: validate, end sessions, build the reply.
 * No I/O beyond `log_event()` - a plain function of its inputs, returning
 * an [ HTTP status, response body ] tuple, so it can run under PHPUnit.
 *
 * php-saml has no SOAP support, and `LogoutRequest::isValid()` only ever
 * checks a signature delivered as the HTTP-Redirect binding's detached
 * `?Signature=` parameter, never an embedded `<ds:Signature>`. So the
 * embedded signature is checked here, bound to the LogoutRequest root
 * (verified_root_signature()): an unbound check accepted any IdP-signed
 * element wrapped into a request the attacker wrote (forced logout of any
 * user, and a decryption oracle on the SP key through EncryptedID).
 *
 * Order: extract the body; parse (malformed XML refused); refuse unsafe
 * transforms; refuse any XML encryption (never decrypted here); refuse a
 * signature or digest algorithm below the floor
 * (soap_logout_algorithm_refusal()); verify the root-bound signature; refuse unless php-saml holds exactly the verified
 * bytes (refuse_unless_verified_bytes_processed()), before php-saml's own
 * checks; php-saml's checks; with no NotOnOrAfter, refuse a stale or
 * future IssueInstant (unbounded_logout_request_age_refusal()); refuse a
 * request ID already accepted (is_replayed_logout_request()); end sessions;
 * reply. Every refusal is the same SOAP fault
 * (SOAP_LOGOUT_REFUSED); the reason goes to the audit log only. PHP
 * warnings and libxml errors raised on the way are swallowed and counted,
 * never printed (with display_errors on, openssl and libxml text would
 * otherwise describe the input byte by byte).
 *
 * @param \OneLogin\Saml2\Auth $auth
 * @param string                $envelope Raw SOAP request body.
 * @return array{0: int, 1: string}
 */
function process_soap_logout( $auth, $envelope ) {
	$warnings = 0;

	return with_warnings_swallowed(
		static function () use ( $auth, $envelope, &$warnings ) {
			return decide_soap_logout( $auth, (string) $envelope, $warnings );
		},
		$warnings
	);
}

/**
 * Run $decide with every non-fatal PHP warning and libxml error swallowed,
 * never printed (with display_errors on, openssl and libxml text would
 * otherwise describe unauthenticated input byte by byte), and restore both
 * afterwards, also after a throw. Counts only the warnings and notices
 * error_reporting() would have shown. Not counted: errors php-saml already
 * silences with @ (its gzinflate() probe of every message) and deprecations
 * from vendor code, neither of which says anything about the input. Shared
 * by the SOAP and HTTP-POST logout paths.
 *
 * @param callable $decide   The decision, called with no arguments.
 * @param int      $warnings Running count of swallowed warnings, updated in place.
 * @return mixed What $decide returns.
 */
function with_warnings_swallowed( callable $decide, int &$warnings ) {
	$previous_libxml = libxml_use_internal_errors( true );

	set_error_handler( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- swallows and counts warnings so none reach the response; restored below.
		static function ( $errno ) use ( &$warnings ) {
			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_error_reporting -- read only: counts what the active level would have shown.
			if ( ( error_reporting() & $errno ) && ( $errno & ( E_WARNING | E_NOTICE | E_USER_WARNING | E_USER_NOTICE ) ) ) {
				++$warnings;
			}
			return true;
		},
		E_WARNING | E_NOTICE | E_DEPRECATED | E_USER_WARNING | E_USER_NOTICE | E_USER_DEPRECATED
	);

	try {
		return $decide();
	} finally {
		restore_error_handler();
		libxml_clear_errors();
		libxml_use_internal_errors( $previous_libxml );
	}
}

/**
 * process_soap_logout()'s body, run inside its warning and libxml scope.
 *
 * @param \OneLogin\Saml2\Auth $auth
 * @param string                $envelope Raw SOAP request body.
 * @param int                   $warnings Running count of swallowed PHP warnings.
 * @return array{0: int, 1: string}
 */
function decide_soap_logout( $auth, $envelope, &$warnings ) {
	// extract_soap_body_xml() handles an empty body and its own ValueError.
	$xml = extract_soap_body_xml( $envelope );

	if ( ! $xml ) {
		return soap_logout_refused( 'slo_request_rejected', array( 'reason' => 'no_message' ), $warnings );
	}

	// A message that does not parse on its own (it is re-parsed without the
	// envelope, so an entity the envelope declared is undefined here) is
	// audited apart from a transform attempt, so a detection rule on
	// saml_transform_refused sees only real transform refusals.
	$dom = new \DOMDocument();

	try {
		$parsed = $dom->loadXML( $xml, LIBXML_NONET );
	} catch ( \ValueError $e ) {
		$parsed = false;
	}

	if ( ! $parsed ) {
		return soap_logout_refused( 'slo_request_rejected', array( 'reason' => 'malformed_xml' ), $warnings );
	}

	// Before any signature work: validateSign() applies the Reference
	// transforms (the attacker's, on this unauthenticated endpoint) before
	// checking any signature. See has_unsafe_signature_transform().
	if ( has_unsafe_signature_transform( $dom ) ) {
		return soap_logout_refused( 'saml_transform_refused', array( 'binding' => 'soap' ), $warnings );
	}

	// Never decrypted on this path, whoever signed it. A presence check, so
	// nothing here touches the SP private key.
	if ( has_xml_encryption( $dom ) ) {
		return soap_logout_refused( 'slo_request_rejected', array( 'reason' => 'encrypted_name_id' ), $warnings );
	}

	// Algorithm identifiers only, before the signature is verified.
	$weak = soap_logout_algorithm_refusal( $dom, $warnings );

	if ( $weak ) {
		return $weak;
	}

	$settings = $auth->getSettings();

	if ( ! verified_root_signature( $dom, '/samlp:LogoutRequest/ds:Signature', $settings->getIdPData(), $failure ) ) {
		return soap_logout_refused(
			'slo_request_rejected',
			array(
				'reason' => 'unsigned_or_invalid_soap_signature',
				'detail' => (string) $failure,
			),
			$warnings
		);
	}

	// The root-bound signature verified above is the message signature, so
	// it satisfies wantMessagesSigned; php-saml would otherwise look for the
	// redirect binding's detached signature and refuse every SOAP request.
	try {
		$request = new \OneLogin\Saml2\LogoutRequest( settings_with_message_signature_verified( $settings ), base64_encode( $xml ) );

		// Before isValid(): php-saml never parses bytes whose signature was
		// not checked, and every mismatch is audited the same way.
		$mismatch = refuse_unless_verified_bytes_processed( $request, $xml, $warnings );

		if ( $mismatch ) {
			return $mismatch;
		}

		$valid     = $request->isValid();
		$exception = $valid ? null : $request->getErrorException();
	} catch ( \Throwable $e ) {
		$valid     = false;
		$exception = $e;
	}

	if ( ! $valid ) {
		// A code, never php-saml's text, which quotes values the sender chose.
		return soap_logout_refused( 'slo_rejected', array( 'error' => logout_refusal_code( $exception ) ), $warnings );
	}

	$not_on_or_after = logout_request_not_on_or_after( $dom );

	// php-saml has no IssueInstant check, so a request with no NotOnOrAfter
	// is bounded here, before the claim, so a stale one writes no row.
	if ( ! $not_on_or_after ) {
		$age_refusal = unbounded_logout_request_age_refusal( $dom );

		if ( $age_refusal ) {
			return soap_logout_refused( 'slo_request_rejected', array( 'reason' => $age_refusal ), $warnings );
		}
	}

	// Each request ID is accepted once. Last, so no refusal burns an ID.
	$request_id = (string) $request->id;

	// Defense in depth only: verified_root_signature() already requires a
	// non-empty root ID, so this is not reachable through this function.
	if ( '' === $request_id ) {
		return soap_logout_refused( 'slo_request_rejected', array( 'reason' => 'no_request_id' ), $warnings );
	}

	if ( is_replayed_logout_request( $request_id, $not_on_or_after ) ) {
		return soap_logout_refused(
			'slo_request_rejected',
			array(
				'reason'  => 'replayed',
				'request' => substr( md5( $request_id ), 0, 12 ),
			),
			$warnings
		);
	}

	end_sessions_named_in_request( $request->getXML(), \WPVIP\SSO\Identity\verified_idp( $settings ) );

	// The answer is signed whenever the settings hold a key and a
	// certificate (the managed signing pair, or the operator's) and
	// VIP_SAML_SIGN_REQUESTS is not false: with it false, unsigned, with any
	// key (red team 0.15.1 CH-03). Never with a managed encryption key,
	// whatever certificate php-saml finds beside it (CH-02, PR-05). Never a
	// fault after the sessions ended (CH-04).
	\WPVIP\SSO\SpSigningKey\sign_settings( $settings );

	$response = new \OneLogin\Saml2\LogoutResponse( $settings );
	$response->build( $request->id );
	$response_xml = $response->getXML();

	$sp_key  = $settings->getSPkey();
	$sp_cert = $settings->getSPcert();

	if ( $sp_key && $sp_cert && \WPVIP\SSO\SpSigningKey\requested() && \WPVIP\SSO\SpSigningKey\key_may_sign( $settings ) ) {
		$response_xml = \OneLogin\Saml2\Utils::addSign( $response_xml, $sp_key, $sp_cert );
	}

	log_event( 'slo_sessions_ended_via_soap', array( 'signature' => 'root_bound' ) );

	return array( 200, soap_envelope( $response_xml ) );
}

/**
 * The uniform fault when php-saml holds a document other than the exact
 * bytes whose signature was verified, or null when they are the same.
 *
 * `new LogoutRequest( $settings, base64_encode( $xml ) )` first tries
 * `@gzinflate()` on the decoded bytes and, if that succeeds, acts on the
 * inflated document. The verified bytes start with the IdP's own start tag,
 * so this is not practically reachable, but requiring equality removes the
 * parse differential outright.
 *
 * @param \OneLogin\Saml2\LogoutRequest $request      What php-saml will act on.
 * @param string                        $verified_xml The bytes the signature was verified on.
 * @param int                           $warnings     Swallowed PHP warnings so far.
 * @return array{0: int, 1: string}|null
 */
function refuse_unless_verified_bytes_processed( \OneLogin\Saml2\LogoutRequest $request, $verified_xml, $warnings ) {
	if ( $request->getXML() === $verified_xml ) {
		return null;
	}

	return soap_logout_refused( 'slo_request_rejected', array( 'reason' => 'processed_bytes_mismatch' ), $warnings );
}

/**
 * A LogoutRequest's NotOnOrAfter as a timestamp, parsed as php-saml parses
 * it in LogoutRequest::isValid() (which has already accepted it), or 0 when
 * the root has none.
 *
 * @param \DOMDocument $dom The verified LogoutRequest.
 * @return int
 */
function logout_request_not_on_or_after( \DOMDocument $dom ) {
	$root = $dom->documentElement;

	if ( ! $root || ! $root->hasAttribute( 'NotOnOrAfter' ) ) {
		return 0;
	}

	try {
		return (int) \OneLogin\Saml2\Utils::parseSAML2Time( $root->getAttribute( 'NotOnOrAfter' ) );
	} catch ( \Throwable $e ) {
		return 0;
	}
}

/**
 * Why a LogoutRequest with no NotOnOrAfter is refused for its IssueInstant,
 * or '' when its age is acceptable.
 *
 * is_replayed_logout_request() remembers such a request for
 * SOAP_LOGOUT_REPLAY_TTL from acceptance, and php-saml checks no
 * IssueInstant, so without this bound the same captured request is
 * accepted again once a day, indefinitely. The bound is chosen so the
 * record always outlives it: a request may be dated up to
 * ALLOWED_CLOCK_DRIFT ahead of this server (an IdP clock running fast),
 * and is accepted until SOAP_LOGOUT_REPLAY_TTL - ALLOWED_CLOCK_DRIFT -
 * REPLAY_MARGIN after its IssueInstant, which is at least REPLAY_MARGIN
 * before its record can expire. An IssueInstant this site cannot parse
 * fails closed.
 *
 * @param \DOMDocument $dom The verified LogoutRequest.
 * @return string '', 'stale', 'issued_in_future', or 'bad_issue_instant'.
 */
function unbounded_logout_request_age_refusal( \DOMDocument $dom ) {
	$root  = $dom->documentElement;
	$drift = \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT;

	try {
		$issued = $root ? \OneLogin\Saml2\Utils::parseSAML2Time( $root->getAttribute( 'IssueInstant' ) ) : null;
	} catch ( \Throwable $e ) {
		$issued = null;
	}

	if ( ! $issued ) {
		return 'bad_issue_instant';
	}

	$now = time();

	if ( $issued > $now + $drift ) {
		return 'issued_in_future';
	}

	if ( $now - $issued > SOAP_LOGOUT_REPLAY_TTL - $drift - REPLAY_MARGIN ) {
		return 'stale';
	}

	return '';
}

/**
 * Log why a SOAP logout was refused and return the uniform fault. The only
 * way process_soap_logout() refuses, so no other fault text is reachable.
 *
 * @param string $event    Audit event.
 * @param array  $data     Audit fields (never ciphertext, NameIDs, keys, or certificates).
 * @param int    $warnings Swallowed PHP warnings so far; logged as a count only.
 * @return array{0: int, 1: string}
 */
function soap_logout_refused( $event, array $data, $warnings ) {
	if ( $warnings > 0 ) {
		$data['php_warnings'] = (int) $warnings;
	}

	log_event( $event, $data );

	return soap_fault_response( 'Client', SOAP_LOGOUT_REFUSED );
}

/**
 * Write the SOAP response and terminate the request. The only I/O in the
 * SOAP SLS path; kept separate from `process_soap_logout()` so the
 * decision logic runs under PHPUnit without a process-terminating `exit`.
 *
 * @param int    $status HTTP status.
 * @param string $body   Response body (a full SOAP envelope).
 */
function emit_soap_response( $status, $body ) {
	header( 'Content-Type: text/xml; charset=utf-8' );

	if ( 200 !== $status ) {
		status_header( $status );
	}

	echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- soap_envelope()/soap_fault_response() escape their inputs.
	exit;
}

/**
 * php-saml's SLO callback shares a signature with `action_sls_redirect()`'s
 * use (works from an active `Auth::processSLO()` call, `getLastRequestXML()`
 * reads from `$auth`); the SOAP path already has the parsed request in hand
 * and ends sessions directly from it instead.
 *
 * @param string $request_xml The (already signature-validated) LogoutRequest XML.
 * @param string $idp         entityId of the IdP configuration that verified it
 *                            (scopes the lookup with per-site SSO configs).
 */
function end_sessions_named_in_request( $request_xml, $idp = '' ) {
	[ $name_id, $format ] = logout_request_name_id( $request_xml );

	if ( '' === $name_id ) {
		return;
	}

	$user = find_user_by_name_id( $name_id, $format, (string) $idp );

	if ( $user && $user->ID ) {
		end_logout_sessions( $user, (string) $idp );
	}
}

/**
 * Which of an account's sessions a verified LogoutRequest ends, and ending
 * them (red-team 0.9.2 C-02).
 *
 * Every session, unless per-site SSO configs are in play (Identity\idp_scoped())
 * and the account is not bound under the IdP that verified the message. That
 * IdP's operator can name any account by email or login, so for an account
 * bound under no IdP (a password-only Super Admin, say) or recorded under no
 * IdP yet, the message ends only the sessions a SAML sign-in on this site
 * started (the `vip_saml_site` flag): password sessions and
 * sessions from other sites survive. A session flagged before 0.9.1 has no
 * site and is left alone. An unknown IdP ('') narrows too. Network mode and
 * single sites, and an account bound under the verifying IdP, are unchanged.
 * A sign-out on this site that sends the IdP a LogoutRequest ends sessions
 * through this too (single_logout_at_idp()), with this site's configured IdP.
 *
 * @param \WP_User $user The account the NameID resolved to.
 * @param string   $idp  entityId of the IdP configuration that verified the message.
 * @return int|null Sessions ended when narrowed; null when every session ended.
 */
function end_logout_sessions( $user, $idp ) {
	$user_id = (int) $user->ID;
	$idp     = (string) $idp;
	$manager = \WP_Session_Tokens::get_instance( $user_id );

	if ( ! \WPVIP\SSO\Identity\idp_scoped() || \WPVIP\SSO\Identity\bound_under_idp( $user_id, $idp ) ) {
		$manager->destroy_all();
		\WPVIP\SSO\TwoFactor\end_challenge( $user_id );
		log_event( 'slo_sessions_ended', array( 'user_id' => $user_id ) );

		return null;
	}

	$ended = end_site_saml_sessions( $manager, (int) get_current_blog_id() );
	\WPVIP\SSO\TwoFactor\end_challenge( $user_id, (int) get_current_blog_id() );

	log_event(
		'slo_sessions_ended',
		array(
			'user_id' => $user_id,
			'scope'   => 'site',
			'count'   => $ended,
		)
	);

	return $ended;
}

/**
 * End the sessions a SAML sign-in on one site started, leaving every other
 * session of the account. Works on the session handler's own storage
 * (get_sessions() and update_sessions(), which every handler implements, keyed
 * by token verifier), because WP_Session_Tokens has no public call to end a
 * subset. Fails closed: a handler that cannot be read ends nothing.
 *
 * @param \WP_Session_Tokens $manager The account's session manager.
 * @param int                $site_id Site whose SAML sessions end.
 * @return int Sessions ended.
 */
function end_site_saml_sessions( $manager, $site_id ) {
	try {
		$read  = new \ReflectionMethod( $manager, 'get_sessions' );
		$write = new \ReflectionMethod( $manager, 'update_sessions' );

		$sessions = $read->invoke( $manager );
	} catch ( \Throwable $e ) {
		return 0;
	}

	if ( ! is_array( $sessions ) ) {
		return 0;
	}

	$kept = array();

	foreach ( $sessions as $key => $session ) {
		if ( is_array( $session ) && ! empty( $session['vip_saml'] ) && isset( $session['vip_saml_site'] ) && (int) $session['vip_saml_site'] === $site_id ) {
			continue;
		}

		$kept[ $key ] = $session;
	}

	$ended = count( $sessions ) - count( $kept );

	if ( $ended > 0 ) {
		$write->invoke( $manager, $kept );
	}

	return $ended;
}

/**
 * The first SAML protocol message inside a SOAP envelope's Body, as a raw
 * XML string suitable for php-saml (which always base64-decodes what it is
 * given, so the caller re-encodes it). Namespace-agnostic: a `soap:Body`
 * with any prefix (or none) is accepted, since the prefix is not part of
 * the wire contract.
 *
 * @param string $envelope Raw SOAP request body.
 * @return string Empty when no message was found.
 */
function extract_soap_body_xml( $envelope ) {
	// DOMDocument::loadXML() throws a ValueError for an empty string; an
	// empty envelope is simply one with no message.
	if ( '' === trim( (string) $envelope ) ) {
		return '';
	}

	$dom      = new \DOMDocument();
	$previous = libxml_use_internal_errors( true );
	// LIBXML_NONET blocks external (http/file) fetches; NOENT is deliberately
	// NOT set - this is unauthenticated, pre-signature input, and entity
	// substitution here is a local-file-read XXE (and a billion-laughs DoS)
	// vector. The extractor only needs to find the first body child element,
	// which requires no entity expansion. See tests/XxeSoapTest.php.
	try {
		$loaded = $dom->loadXML( $envelope, LIBXML_NONET );
	} catch ( \ValueError $e ) {
		$loaded = false;
	} finally {
		libxml_use_internal_errors( $previous );
	}

	if ( ! $loaded ) {
		return '';
	}

	$xpath = new \DOMXPath( $dom );
	$xpath->registerNamespace( 'soap', 'http://schemas.xmlsoap.org/soap/envelope/' );
	$body = $xpath->query( '//soap:Envelope/soap:Body' )->item( 0 );

	if ( ! $body ) {
		return '';
	}

	foreach ( $body->childNodes as $node ) {
		if ( XML_ELEMENT_NODE === $node->nodeType ) {
			return $dom->saveXML( $node );
		}
	}

	return '';
}

/**
 * Wrap a SAML protocol message (or a fault fragment) XML string in a SOAP
 * envelope, for the SLS SOAP binding's synchronous reply. Built via DOM,
 * not string concatenation: `Utils::addSign()` returns a full document
 * complete with its own XML declaration prolog, and a second declaration
 * embedded mid-document is not valid XML - concatenating it straight into
 * a `<soap:Body>` would hand back a signed reply no SOAP client can parse.
 *
 * @param string $message_xml
 * @return string
 */
function soap_envelope( $message_xml ) {
	$envelope = new \DOMDocument( '1.0', 'UTF-8' );
	$root     = $envelope->createElementNS( 'http://schemas.xmlsoap.org/soap/envelope/', 'soap:Envelope' );
	$envelope->appendChild( $root );
	$body = $envelope->createElementNS( 'http://schemas.xmlsoap.org/soap/envelope/', 'soap:Body' );
	$root->appendChild( $body );

	$message  = new \DOMDocument();
	$previous = libxml_use_internal_errors( true );
	// Defence in depth: this wraps our own generated message, but there is no
	// reason to substitute entities on the way out either. Matches the
	// attacker-facing parse in extract_soap_body_xml().
	$loaded = $message->loadXML( $message_xml, LIBXML_NONET );
	libxml_use_internal_errors( $previous );

	if ( $loaded ) {
		$body->appendChild( $envelope->importNode( $message->documentElement, true ) );
	}

	return $envelope->saveXML();
}

/**
 * A minimal SOAP 1.1 Fault as a [ status, body ] tuple. A SOAP client
 * parses the reply as XML; `wp_die()`'s HTML page would not be valid here.
 *
 * @param string $code    'Client' or 'Server' (SOAP 1.1 fault code).
 * @param string $message Human-readable reason.
 * @return array{0: int, 1: string}
 */
function soap_fault_response( $code, $message ) {
	return array(
		400,
		soap_envelope(
			sprintf(
				'<soap:Fault><faultcode>soap:%s</faultcode><faultstring>%s</faultstring></soap:Fault>',
				esc_html( $code ),
				esc_html( $message )
			)
		),
	);
}

/**
 * php-saml's "delete the local session" callback: end every WordPress
 * session of the user named in the LogoutRequest (all devices, since the
 * IdP is ending the identity's session, not one browser's), and clear this
 * browser's cookie when it belongs to that user. A NameID that maps to no
 * user by email or login is matched against the current SAML session's
 * stored NameID, which covers non-email NameID formats for the
 * front-channel case. A request naming someone else does not log this
 * browser out.
 *
 * php-saml calls this for a LogoutResponse too (no request XML), already
 * claimed by claim_redirect_logout_message(): see
 * end_session_answered_by_response().
 *
 * @param \OneLogin\Saml2\Auth $auth Auth instance mid processSLO().
 */
function end_sessions_named_in( $auth ) {
	$xml = $auth->getLastRequestXML();

	if ( ! $xml ) {
		end_session_answered_by_response( (string) $auth->getLastResponseXML() );
		return;
	}

	end_sessions_named_in_front_channel_request( (string) $xml, $auth );
}

/**
 * The browser-facing half of end_sessions_named_in(), for a verified
 * LogoutRequest in hand: the HTTP-Redirect binding (through php-saml's
 * callback) and the HTTP-POST binding (process_post_logout()) end sessions
 * through exactly this.
 *
 * @param string               $xml  The verified LogoutRequest XML.
 * @param \OneLogin\Saml2\Auth $auth The configuration that verified it.
 */
function end_sessions_named_in_front_channel_request( string $xml, $auth ) {
	[ $name_id, $format ] = logout_request_name_id( $xml, $auth->getSettings()->getSPkey() );

	$idp     = \WPVIP\SSO\Identity\verified_idp( $auth );
	$user    = ( '' !== $name_id ) ? find_user_by_name_id( $name_id, $format, $idp ) : false;
	$current = current_saml_session();

	// This browser's own record of its NameID. Its Format must agree when the
	// request names one, like the index lookup: a value is only an identity
	// together with its Format. Its binding's IdP must too, with per-site
	// SSO configs (the same scope as the lookup).
	if (
		! $user && $current && '' !== $name_id
		&& ( $current['vip_saml_name_id'] ?? '' ) === $name_id
		&& ( '' === $format || ( $current['vip_saml_name_id_format'] ?? '' ) === $format )
		&& ! \WPVIP\SSO\Identity\bound_to_other_idp( (int) get_current_user_id(), $idp )
	) {
		$user = wp_get_current_user();
	}

	if ( $user && $user->ID ) {
		end_logout_sessions( $user, (string) $idp );
	}

	// This browser's cookie only when it belongs to the user the request names
	// and its own session was one the request could end (a password session
	// the narrowed per-site logout left alone keeps its cookie).
	$named_is_current = $user && (int) get_current_user_id() === (int) $user->ID
		&& null === \WP_Session_Tokens::get_instance( (int) $user->ID )->get( authenticating_token( (int) $user->ID ) );

	if ( is_user_logged_in() && $named_is_current ) {
		wp_destroy_current_session();
		wp_clear_auth_cookie();
		wp_set_current_user( 0 );
	}
}

/**
 * A LogoutResponse closing a logout this site started: end this browser's
 * session only when it belongs to the user who signed out. wp_logout()
 * destroyed the session that started the logout, and single_logout_at_idp()
 * already ended the sessions an IdP logout would end before it sent the
 * browser to the IdP: on a single site and in network mode
 * every session of the user, the main site's (sp_home_url()) included. So
 * the response usually ends nothing; this stays as a backstop for a session
 * of that same user that is still open in this browser. The response
 * answers a request this site sent, but not a browser, so
 * it is matched to the user recorded with the request: someone else who
 * opens a response kept by the user who signed out stays signed in (V-04).
 * A record without a user (written by 0.7.0) ends nothing.
 *
 * @param string $response_xml The LogoutResponse XML, validated and claimed.
 */
function end_session_answered_by_response( $response_xml ) {
	if ( ! is_user_logged_in() || '' === $response_xml ) {
		return;
	}

	$dom = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), $response_xml );

	if ( ! $dom instanceof \DOMDocument || ! $dom->documentElement ) {
		return;
	}

	$signed_out = outgoing_logout_request_user( (string) $dom->documentElement->getAttribute( 'InResponseTo' ) );

	if ( $signed_out && get_current_user_id() === $signed_out ) {
		wp_destroy_current_session();
		wp_clear_auth_cookie();
		wp_set_current_user( 0 );
	}
}

/**
 * Meta key holding the hash a sign-in's NameID is indexed under
 * (name_id_hash()). Not the NameID itself: the index only needs to answer
 * "which account does this exact NameID belong to", and a hash avoids
 * keeping a second, permanent copy of what can be PII (an email NameID) or
 * an IdP-internal opaque identifier.
 */
const NAME_ID_META_KEY = '_vip_saml_name_id_hash';

/**
 * Indexed form of the same record: the hash is in the meta *key*
 * (`_vip_saml_nid_<sha256>`, value '1'). Core indexes usermeta.meta_key, not
 * meta_value, so a lookup by NAME_ID_META_KEY's value read every row that
 * carries the key: 0.92 s per back-channel logout at 1M users, which
 * collapsed under 5 logouts a second (load test S4). NAME_ID_META_KEY stays
 * as each user's current hash, so a changed NameID can drop its old key.
 */
const NAME_ID_KEY_PREFIX = '_vip_saml_nid_';

/**
 * The entityId of the identity provider configuration that verified the
 * sign-in an account's binding was made under (src/identity.php). Read with
 * the account's other meta, so a sign-in costs no query for it. On a
 * multisite with per-site SSO configs (VIP_SAML_NETWORK_MODE=false) a sign-in
 * or a logout message verified by another site's IdP configuration does not
 * reach the account. The NameID index above is unchanged: this row scopes it.
 */
const NAME_ID_IDP_META_KEY = '_vip_saml_name_id_idp';

/**
 * SHA-256 fingerprints (lowercase hex of the DER) of the IdP signing
 * certificates the site configured for the entityId an account's binding was
 * made under, one row each, at most four, oldest dropped. A
 * 0.9.0 binding's single row is a set of one. Written beside the IdP row,
 * cleared with the binding. A sign-in verified by a certificate outside the
 * set is refused unless it is the rotation certificate (VIP_SAML_IDP_CERT_NEW),
 * never a metadata extra.
 * 0.8.0 does not read this key.
 */
const NAME_ID_CERT_META_KEY = '_vip_saml_name_id_cert';

/**
 * A NameID's value together with its Format collapsed to one lookup key.
 * The Format matters: two different IdPs (or the same IdP before/after a
 * NameID Format change) could otherwise collide on the same bare string.
 *
 * @param string $name_id        NameID value.
 * @param string $name_id_format NameID Format URI.
 * @return string
 */
function name_id_hash( $name_id, $name_id_format ) {
	return hash( 'sha256', $name_id_format . '|' . $name_id );
}

/**
 * The binding hash of a subject attribute value: the stand-in
 * for a transient or absent NameID. Its own namespace: the preimage starts
 * with a NUL byte, which XML 1.0 forbids in any NameID value or Format and
 * which `wp vip-sso bind` refuses, so name_id_hash() can never produce the
 * same hash, whatever Format a NameID names (a Format of `attr:<name>` still
 * hashes to something else). The attribute Name is part of the preimage, so
 * the same value under another attribute is another subject.
 *
 * Rows keyed by this hash (`_vip_saml_name_id_hash`, the `_vip_saml_nid_`
 * index key, the claim) are therefore never found by a logout lookup, which
 * hashes the NameID of the message (find_user_by_name_id()).
 *
 * @param string $attribute The attribute Name.
 * @param string $value     The canonical value (Identity\canonical_subject_value()).
 * @return string
 */
function subject_hash( $attribute, $value ) {
	return hash( 'sha256', "\0subject\0" . $attribute . "\0" . $value );
}

/**
 * Action callback for `set_logged_in_cookie`. Keeps the persistent
 * NameID -> account index, keyed by hash, so a back-channel logout - no
 * browser, no session to read a stored NameID from - can still find the
 * right account regardless of NameID Format (persistent, transient,
 * unspecified; not just email). Runs after sign-on, while php-saml's Auth
 * instance for this request still holds the NameID that was just verified.
 *
 * `_vip_saml_name_id_hash` is also the account's binding (src/identity.php),
 * written by the sign-in check once it has accepted the NameID, so outside
 * VIP_SAML_IDENTITY_BINDING=off this writes nothing: the index row is written
 * with the binding, and a bound account whose index row is missing gets it
 * back from the sign-in check itself, under the account lock
 * (Identity\refresh_bound_account()). With `off` it is the
 * 0.6.0 behavior: the stored hash follows every sign-in, and so does the IdP
 * it was verified by (NAME_ID_IDP_META_KEY), through
 * Identity\follow_sign_in(), which takes the account lock when a row would
 * change.
 *
 * @param string $logged_in_cookie Unused.
 * @param int    $expire           Unused.
 * @param int    $expiration       Unused.
 * @param int    $user_id          User signing in.
 */
function index_name_id( $logged_in_cookie, $expire, $expiration, $user_id ) {
	if ( ! is_fresh_login( $user_id ) || ! is_saml_session() ) {
		return;
	}

	if ( \WPVIP\SSO\Identity\MODE_OFF !== \WPVIP\SSO\Identity\binding_mode( false ) ) {
		return;
	}

	$auth    = saml_auth();
	$name_id = $auth ? (string) $auth->getNameId() : '';

	if ( '' === $name_id ) {
		return;
	}

	\WPVIP\SSO\Identity\follow_sign_in(
		(int) $user_id,
		name_id_hash( $name_id, (string) $auth->getNameIdFormat() ),
		\WPVIP\SSO\Identity\verified_idp( $auth )
	);
}

/**
 * The account a NameID belongs to. Tries the persistent index first (any
 * Format, works for a request with no browser session - e.g. a SOAP
 * back-channel logout); falls back to matching by email or login, which
 * covers an email-format NameID for an account that signed in before this
 * index existed. A NameID naming nobody returns false, deliberately: a
 * back-channel LogoutRequest for an unknown identity ends no session
 * rather than guessing.
 *
 * A NameID is its value together with its Format (name_id_hash()), so the
 * lookup is made under the Format the logout message names: one indexed
 * key per Format, exact hash match only. The same value under another
 * Format is another identity and finds nobody. When the message names no
 * Format, logout_name_id_formats() lists what it can mean.
 *
 * With per-site SSO configs (Identity\idp_scoped()) an account is found only
 * when its binding was made under the IdP configuration that verified the
 * message, or records no IdP yet (a binding written before 0.8.0), so one
 * site's IdP cannot end the sessions of an account bound through another's.
 *
 * The email and login fallback (red team 0.15.0 V-06) holds an account to the
 * sign-in rules: the address must be the account's under
 * Identity\email_differs() (the database collation folds case, accents and
 * trailing spaces), and an account that holds a binding is never found by its
 * address or login, only by its binding: the fallback returns it when one of
 * its binding rows is this NameID's hash under a Format the message can mean
 * (an account bound before the index existed), and otherwise ends nothing.
 *
 * @param string      $name_id NameID value from an incoming logout message.
 * @param string|null $format  The NameID's Format from that message; null or '' when it has none.
 * @param string|null $idp     entityId of the IdP configuration that verified the message
 *                             (Identity\verified_idp()); null for an unscoped lookup.
 * @return \WP_User|false
 */
function find_user_by_name_id( $name_id, $format = null, $idp = null ) {
	$format  = (string) $format;
	$formats = logout_name_id_formats( $format );

	// Per-site SSO configs: only an account bound under the IdP that signed
	// the message, or one with no IdP recorded yet (bound before 0.8.0).
	$scope = ( null !== $idp && \WPVIP\SSO\Identity\idp_scoped() ) ? (string) $idp : null;

	foreach ( $formats as $try ) {
		$key  = NAME_ID_KEY_PREFIX . name_id_hash( $name_id, $try );
		$args = array(
			'number'  => 1,
			'blog_id' => 0, // user meta is global; avoid a per-site restriction on multisite.
		);

		if ( null === $scope ) {
			$args['meta_key'] = $key; // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- indexed column, one row.
		} else {
			$args['meta_query'] = name_id_idp_scope_query( $key, $scope ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query -- driven by the indexed key, one row.
		}

		$users = get_users( $args );

		if ( $users ) {
			return $users[0];
		}
	}

	// An account that signed in before any index existed has no row to find.
	// Its address or login is the NameID only where the Format says the value
	// is one (or says nothing); a persistent or other opaque identifier is
	// never matched against addresses.
	if ( '' !== $format && ! in_array( $format, array_merge( name_id_formats_to_try(), array( NAME_ID_FORMAT_UNSPECIFIED ) ), true ) ) {
		return false;
	}

	$user = get_user_by( 'email', $name_id );

	if ( $user && \WPVIP\SSO\Identity\email_differs( $user, (string) $name_id ) ) {
		$user = false;
	}

	if ( ! $user ) {
		$user = get_user_by( 'login', $name_id );
	}

	if ( ! $user || ( null !== $scope && \WPVIP\SSO\Identity\bound_to_other_idp( (int) $user->ID, $scope ) ) ) {
		return false;
	}

	$bindings = \WPVIP\SSO\Identity\binding_rows( (int) $user->ID );

	if ( array() === $bindings ) {
		return $user;
	}

	foreach ( $formats as $try ) {
		if ( in_array( name_id_hash( $name_id, $try ), $bindings, true ) ) {
			return $user;
		}
	}

	return false;
}

/**
 * The meta query for one NameID index key, limited to accounts bound under
 * $idp or, where an unrecorded binding is read as this IdP's
 * (Identity\unrecorded_binding_is_for()), with no IdP recorded. The index key drives the query (one row), so
 * it costs what the unscoped lookup costs: one query. The IdP is compared as
 * bytes (BINARY): the usermeta collation would otherwise treat two entityIds
 * that differ only in case, accents or trailing spaces as one.
 *
 * @param string $key NAME_ID_KEY_PREFIX row key.
 * @param string $idp entityId of the IdP configuration that verified the message.
 * @return array
 */
function name_id_idp_scope_query( $key, $idp ) {
	$under_idp = array(
		'key'     => NAME_ID_IDP_META_KEY,
		'value'   => (string) $idp,
		'compare' => '=',
		'type'    => 'BINARY',
	);

	// An account with no IdP recorded is found by the IdP it is read as: every IdP per site, only the primary when
	// several IdPs share a scope (an additional IdP finds only what was recorded under it).
	if ( \WPVIP\SSO\Identity\unrecorded_binding_is_for( (string) $idp ) ) {
		$under_idp = array(
			'relation' => 'OR',
			$under_idp,
			array(
				'key'     => NAME_ID_IDP_META_KEY,
				'compare' => 'NOT EXISTS',
			),
		);
	}

	return array(
		'relation' => 'AND',
		array(
			'key'     => $key,
			'compare' => 'EXISTS',
		),
		$under_idp,
	);
}

/**
 * The NameID value and Format of a verified LogoutRequest, as php-saml
 * exposes them (LogoutRequest::getNameIdData()). A message with no NameID, an
 * encrypted one this caller has no key for, or one php-saml cannot read gives
 * an empty value. A NameID with no Format attribute gives an empty Format.
 *
 * @param string      $request_xml The (already signature-validated) LogoutRequest XML.
 * @param string|null $sp_key      The SP private key, to read an encrypted NameID.
 * @return array{0: string, 1: string} [ value, format ].
 */
function logout_request_name_id( $request_xml, $sp_key = null ) {
	try {
		$data = \OneLogin\Saml2\LogoutRequest::getNameIdData( $request_xml, $sp_key );
	} catch ( \Throwable $e ) {
		return array( '', '' );
	}

	return array( (string) ( $data['Value'] ?? '' ), (string) ( $data['Format'] ?? '' ) );
}

/**
 * The Format a SAML NameID with no Format attribute is taken to have
 * (SAML 2.0 core, section 8.3.1).
 */
const NAME_ID_FORMAT_UNSPECIFIED = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';

/**
 * The Formats a logout lookup tries. A message that names a Format gets
 * that one only. A message that names none gets the Formats a sign-in
 * under this configuration can have recorded: name_id_formats_to_try(), no
 * Format at all (an assertion without the attribute, or an account bound
 * with `--format=none`) and the unspecified default. The account is not
 * known before the lookup, so a Format recorded for an account cannot be
 * added to the list; a persistent NameID needs its Format on the message
 * (or VIP_SAML_NAMEID_FORMAT set to it).
 *
 * @param string $format The message's NameID Format, '' when it has none.
 * @return string[] At most three when VIP_SAML_NAMEID_FORMAT is unset or the email Format, four otherwise.
 */
function logout_name_id_formats( $format ) {
	if ( '' !== (string) $format ) {
		return array( (string) $format );
	}

	return array_values( array_unique( array_merge( name_id_formats_to_try(), array( '', NAME_ID_FORMAT_UNSPECIFIED ) ) ) );
}

/**
 * NameID Formats worth trying an index lookup under, most specific first.
 *
 * @return string[]
 */
function name_id_formats_to_try() {
	$formats    = array( 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' );
	$configured = env( 'VIP_SAML_NAMEID_FORMAT' );

	if ( $configured && ! in_array( $configured, $formats, true ) ) {
		array_unshift( $formats, $configured );
	}

	return $formats;
}

/**
 * Audit log: user provisioned via SSO (JIT creation).
 *
 * Emits a single structured line to PHP error output, which lands in VIP
 * Logstash. Intentionally excludes SAML attributes; they can carry PII.
 *
 * @param \WP_User $user       Newly created user.
 * @param array    $attributes SAML attributes (not logged).
 */
function audit_user_created( $user, array $attributes = array() ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	log_event(
		'user_provisioned',
		array(
			'user_id'    => $user->ID,
			'user_login' => $user->user_login,
		)
	);
}

/**
 * Whether a set_logged_in_cookie dispatch is a fresh sign-in rather than a
 * cookie refresh for the already-signed-in user (password change, session
 * extension). Both paths call wp_set_auth_cookie(); only the fresh one has
 * no current user yet.
 *
 * @param int $user_id User the cookie is being set for.
 * @return bool
 */
function is_fresh_login( $user_id ) {
	return (int) get_current_user_id() !== (int) $user_id;
}

/**
 * Audit log: any login, SSO or local. Hooked on `set_logged_in_cookie`, not
 * `wp_login`: upstream's SSO sign-on calls wp_set_auth_cookie() directly and
 * never fires wp_login, so wp_login only ever sees local password logins.
 *
 * @param string $logged_in_cookie Cookie value (never logged).
 * @param int    $expire           Unused.
 * @param int    $expiration       Unused.
 * @param int    $user_id          User being signed in.
 */
function audit_login( $logged_in_cookie, $expire, $expiration, $user_id, $scheme = '', $token = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found -- hook callback: the cookie and the lifetimes are never read or logged.
	// A sign-in held for the second factor is audited when the code passes.
	if ( ! is_fresh_login( $user_id ) || \WPVIP\SSO\TwoFactor\session_held( $user_id ) ) {
		return;
	}

	$user = get_userdata( $user_id );
	$data = array(
		'user_id'    => (int) $user_id,
		'user_login' => $user ? $user->user_login : '',
		'forced_sso' => (bool) apply_filters( 'wpsimplesaml_force', false ),
	);

	if ( \WPVIP\SSO\TwoFactor\completing( $user_id ) ) {
		$data['two_factor'] = true;
	}

	// The IdP the session was started through: the challenge that completes a
	// held sign-in is a later request, so the session says, not the request.
	$idp = session_idp( $user_id, (string) $token );

	if ( '' !== $idp ) {
		$data['idp'] = $idp;
	}

	log_event( 'login', $data );
}

/**
 * Whether an audit line with this key was already written on this site in
 * the last hour, claiming the hour when it was not (verify 0.12.1 V1-05).
 *
 * For lines that report a standing condition (a configuration downgrade, a
 * setting that is ignored) from code an anonymous /sso/* request reaches:
 * without a limit across requests such a line is written at request rate.
 * The claim is one object cache add with a one hour TTL, atomic on a
 * persistent cache, and never an option or transient write, so an anonymous
 * request still writes nothing to the database. Without a persistent object
 * cache the add only lasts for the request and the caller's own once per
 * request guard is the limit, as before 0.12.1. A cache that drops the key
 * early costs one more line, never a missing first one.
 *
 * @param string $key What the line is about: site, event and setting name.
 *                    Hashed into the cache key, never logged.
 * @return bool True when the caller should not write the line.
 */
function audit_line_recently_written( $key ) {
	if ( ! function_exists( 'wp_cache_add' ) ) {
		return false;
	}

	return ! wp_cache_add( hash( 'sha256', (string) $key ), 1, 'vip_sso_audit_rate', HOUR_IN_SECONDS );
}

/**
 * The audit events that name the identity provider (`idp`, its key) once more
 * than one is loaded.
 */
const IDP_AUDITED_EVENTS = array( 'sign_in_response_refused', 'sign_in_start_refused', 'identity_refused', 'login', 'user_provisioned' );

/**
 * Emit one structured audit line.
 *
 * @param string $event Event name.
 * @param array  $data  Scalar context values only.
 */
function log_event( $event, array $data ) {
	// Which IdP, on the sign-in lines, once more than one is loaded. A site
	// with one IdP writes the lines it always has.
	if ( in_array( $event, IDP_AUDITED_EVENTS, true ) && ! isset( $data['idp'] ) && count( \WPVIP\SSO\Idps\all() ) > 1 ) {
		$idp         = \WPVIP\SSO\Idps\active();
		$data['idp'] = null === $idp ? 'none' : $idp['key'];
	}

	error_log( 'vip-sso audit ' . wp_json_encode( array_merge( array( 'event' => $event ), $data ) ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- the plugin's single audit sink; VIP ships PHP error_log output to its log service.
}
