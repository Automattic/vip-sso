<?php
/**
 * The managed SP encryption keypair (0.15.0 plan section 3.5).
 *
 * THE PROBLEM. An identity provider with default settings encrypts assertions
 * (Shibboleth does) and can only do so to a key published in the SP metadata.
 * With no `VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY` the metadata held none, so
 * the operator had to generate a keypair, deploy it and re-send the metadata
 * before the first sign-in could work.
 *
 * THE ANSWER. When no operator keypair is set, VIP SSO makes one:
 *
 * - RSA-3072 and a self-signed certificate (10 years), generated with OpenSSL
 *   the first time SP metadata is requested (wp vip-sso sp-key rotate does it
 *   by hand). Never from a sign-in: an encrypted response cannot name a key
 *   nobody has published.
 * - Stored in one option, `vip_sso_sp_keypair`, not autoloaded (a site option
 *   in network mode, a site's own option otherwise; the options API is in
 *   src/store.php, R13). The record holds the certificate and the private key
 *   sealed with sodium_crypto_secretbox (XSalsa20-Poly1305, authenticated)
 *   under a key derived from wp_salt( 'auth' ) and the certificate's
 *   fingerprint: no new secret to keep, the same derivation as the sign-in
 *   cookie token (Security\sign_in_token_key()), and a sealed key cannot be
 *   moved under another certificate. Whoever holds the salts can already forge
 *   an auth cookie; whoever reads the database alone learns nothing from the
 *   row.
 * - DECRYPT ONLY. The private key is put into the SAML settings (as
 *   `sp.privateKey`, never `sp.x509cert`) only on a request to /sso/verify or
 *   /sso/sls, and the signing flags are forced off there. Without the
 *   certificate in the settings nothing can sign with it: php-saml's SOAP
 *   logout answer signs only with a key and a certificate, and the SP
 *   metadata publishes the certificate as use="encryption" only, so an IdP
 *   never expects a signature from it.
 * - AN OPERATOR KEYPAIR ALWAYS WINS. Any of VIP_SAML_SP_CERT or VIP_SAML_SP_KEY
 *   set (even one half: preflight fails that), or a certificate or key in the
 *   final settings from a vip_simple_saml_settings filter, turns the managed
 *   keypair off: not generated, not published, not used.
 * - ROTATION. `wp vip-sso sp-key rotate` makes a new keypair and keeps the old
 *   one as `previous` for an overlap window (30 days by default). SP metadata
 *   publishes both, new first. A sign-in response gets the previous key when
 *   its EncryptedKey names it by public information (KeyInfo certificate,
 *   digest or fingerprint, live_pem()); otherwise the current key, and the
 *   previous one is tried only after a verified Response signature covers the
 *   ciphertext. An assertion-only-signed response encrypted to the previous
 *   key with no KeyInfo hint is refused `decryption_failed` (verify 0.15.0 r1
 *   F-03).
 * - SALT ROTATION. The sealed key no longer opens. Nothing regenerates by
 *   itself (the published key would change under the IdP's feet): preflight
 *   fails, an encrypted sign-in is refused `decryption_failed`, and the
 *   operator runs `wp vip-sso sp-key rotate` and re-sends the metadata.
 *
 * NEVER LOGGED. The private key exists unsealed only inside a request that
 * decrypts, and in the memory of `sp-key` commands that check it matches. No
 * audit line, status field, ability output, preflight detail or metadata
 * carries it, or the sealed form of it. Audit lines carry fixed codes.
 *
 * THE SIGNING KEYPAIR. Keycloak's default client requires
 * signed requests, so VIP SSO also manages a second keypair that only signs.
 * This module stores both, by the same rules: generation (USE_SIGNING), a
 * sealed record in its own option (Store\SP_SIGNING_KEYPAIR_OPTION), its own
 * generation marker, rotation with an overlap, deletion and status. Each record
 * is sealed under its own label (seal_label()), so a sealed key moved from one
 * record into the other does not open. What uses each key is kept apart:
 *
 * - the encryption key decrypts only, and reaches the settings from
 *   apply_to_config() alone; keep_decrypt_only() turns every signing flag off
 *   again at the end of config building whenever it is there (red team 0.15.0
 *   V-I1).
 * - the signing key signs only, and reaches php-saml from
 *   src/sp-signing-key.php alone, just before a request or a LogoutResponse is
 *   signed, never while anything is decrypted.
 * - the SP metadata publishes the encryption certificates as use="encryption"
 *   and the signing certificates as use="signing", and never one certificate
 *   in both roles (publish_in_metadata()).
 *
 * This module never signs anything.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\SpKey;

use WPVIP\SSO\Store;

use function WPVIP\SSO\env;
use function WPVIP\SSO\normalize_pem;

/** RSA modulus size of a generated key. */
const KEY_BITS = 3072;

/** Days the self-signed certificate is valid. */
const CERT_DAYS = 3650;

/** Default days the previous keypair stays published and usable after a rotation. */
const OVERLAP_DAYS = 30;

/** Most days a rotation may keep the previous keypair. */
const OVERLAP_MAX_DAYS = 90;

/** The record's format. */
const RECORD_VERSION = 1;

/**
 * Transient marking a managed keypair generation in this scope (the site, or
 * the network in network mode): `generating` while a request makes one,
 * `failed` after generation or sealing failed (red team 0.15.0 V-05).
 */
const GENERATION_MARKER = Store\SP_KEYPAIR_GENERATION_TRANSIENT;

/** Seconds a request generating a keypair holds the marker; other requests publish without the key meanwhile. */
const GENERATION_LOCK_SECONDS = 60;

/** Seconds after a failed generation before an SP metadata request tries again; `sp-key rotate` clears it. */
const GENERATION_BACKOFF_SECONDS = 3600;

/** Label of the sealing key's derivation. */
const SEAL_LABEL = 'vip-sso sp encryption key seal v1';

/** Label of the signing keypair's sealing key: never the encryption one's. */
const SIGNING_SEAL_LABEL = 'vip-sso sp signing key seal v1';

/** The decrypt-only keypair (0.15.0). */
const USE_ENCRYPTION = 'encryption';

/** The sign-only keypair (0.15.1). */
const USE_SIGNING = 'signing';

/** Longest posted SAMLResponse read for a key hint during an overlap. */
const SELECT_MAX_RESPONSE = 2097152;

/**
 * The EncryptionMethod entries SP metadata publishes, in the order an IdP
 * should prefer them: AES-GCM first, AES-CBC second, then the one key transport
 * the plugin accepts (Security\SAFE_KEY_TRANSPORTS).
 */
const ENCRYPTION_METHODS = array(
	'http://www.w3.org/2009/xmlenc11#aes256-gcm',
	'http://www.w3.org/2009/xmlenc11#aes128-gcm',
	'http://www.w3.org/2001/04/xmlenc#aes256-cbc',
	'http://www.w3.org/2001/04/xmlenc#aes128-cbc',
	'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p',
);

const NS_MD  = 'urn:oasis:names:tc:SAML:2.0:metadata';
const NS_DS  = 'http://www.w3.org/2000/09/xmldsig#';
const NS_ENC = 'http://www.w3.org/2001/04/xmlenc#';

/**
 * Hook the metadata answer for a site that has an identity provider.
 */
function bootstrap() {
	// One ahead of upstream's action_metadata() (10): add the encryption key to its document.
	add_action( 'wpsimplesaml_action_metadata', __NAMESPACE__ . '\\serve_managed_metadata', 9 );
}

// ---- operator keypair, request context ----

/**
 * Whether the operator set a keypair of their own through VIP_SAML_SP_CERT or
 * VIP_SAML_SP_KEY. Either half counts: the operator is configuring their own
 * key (preflight fails the missing half), and the managed one stays out of it.
 *
 * @return bool
 */
function operator_keypair_configured(): bool {
	return '' !== trim( normalize_pem( env( 'VIP_SAML_SP_CERT' ) ) ) || '' !== trim( normalize_pem( env( 'VIP_SAML_SP_KEY' ) ) );
}

/**
 * Whether the SAML settings array carries an SP certificate or key of the
 * operator's (from the environment through harden(), or a filter).
 *
 * @param mixed $config php-saml settings.
 * @return bool
 */
function config_has_keypair( $config ): bool {
	$sp = is_array( $config ) && is_array( $config['sp'] ?? null ) ? $config['sp'] : array();

	return ! empty( $sp['x509cert'] ) || ! empty( $sp['privateKey'] );
}

/**
 * The /sso/ action this request is for: the first segment of the `sso` query
 * var, as Config\sp_metadata_response() reads it; `login` when it is empty
 * (`/sso/` alone), as upstream's endpoint() dispatches it.
 *
 * @return string '' when it is not an /sso/ request.
 */
function request_action(): string {
	$query = $GLOBALS['wp_query'] ?? null;
	$vars  = is_object( $query ) && isset( $query->query_vars ) && is_array( $query->query_vars ) ? $query->query_vars : array();

	if ( ! isset( $vars['sso'] ) || ! is_string( $vars['sso'] ) ) {
		return '';
	}

	// An empty value is the login action, as upstream's endpoint() reads it.
	return (string) current( explode( '/', '' !== $vars['sso'] ? $vars['sso'] : 'login' ) );
}

/**
 * Whether this request may decrypt: the sign-in answer (/sso/verify) and the
 * single logout endpoint (/sso/sls, an encrypted NameID). Everything else, the
 * status commands included, builds settings with no private key in them.
 *
 * @return bool
 */
function decrypt_context(): bool {
	return in_array( request_action(), array( 'verify', 'sls' ), true );
}

// ---- sealing ----

/**
 * The base64 body of a certificate, with no header, footer or whitespace.
 *
 * @param string $cert PEM or bare base64 body.
 * @return string '' when it is not one.
 */
function cert_body( $cert ): string {
	$body = preg_replace( '/-----(BEGIN|END) CERTIFICATE-----|\s+/', '', (string) $cert );

	return is_string( $body ) && 1 === preg_match( '/\A[A-Za-z0-9+\/]+={0,2}\z/', $body ) ? $body : '';
}

/**
 * SHA-256 fingerprint of a certificate, hex. Public information.
 *
 * @param string $cert PEM or bare body.
 * @return string '' when it is not a certificate body.
 */
function fingerprint( $cert ): string {
	$body = cert_body( $cert );
	$der  = '' === $body ? false : base64_decode( $body, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- a certificate body, not code.

	return is_string( $der ) ? hash( 'sha256', $der ) : '';
}

/**
 * The sealing label of a keypair: one per use, so a key sealed for one job
 * never opens as the other.
 *
 * @param string $purpose USE_ENCRYPTION or USE_SIGNING.
 * @return string
 */
function seal_label( string $purpose ): string {
	return USE_SIGNING === $purpose ? SIGNING_SEAL_LABEL : SEAL_LABEL;
}

/**
 * The key a record's private key is sealed with: HMAC-SHA-256 of the use's
 * fixed label and the certificate's fingerprint under wp_salt( 'auth' ). Never
 * stored. '' when libsodium or the salt is missing (core never returns an
 * empty salt; a key under one would be one anybody could compute).
 *
 * @param string $cert Certificate the sealed key belongs to.
 * @param string $purpose  USE_ENCRYPTION (the default) or USE_SIGNING.
 * @return string 32 bytes, or ''.
 */
function seal_secret( $cert, string $purpose = USE_ENCRYPTION ): string {
	if ( ! function_exists( 'sodium_crypto_secretbox' ) || ! function_exists( 'wp_salt' ) ) {
		return '';
	}

	$print = fingerprint( $cert );
	$salt  = (string) wp_salt( 'auth' );

	if ( '' === $print || '' === $salt ) {
		return '';
	}

	return hash_hmac( 'sha256', seal_label( $purpose ) . "\n" . $print, $salt, true );
}

/**
 * Seal a private key for a certificate: base64 of nonce and
 * sodium_crypto_secretbox().
 *
 * @param string $pem  Private key, PEM.
 * @param string $cert The certificate it belongs to.
 * @param string $purpose  USE_ENCRYPTION (the default) or USE_SIGNING.
 * @return string '' when it cannot be sealed.
 */
function seal_key( $pem, $cert, string $purpose = USE_ENCRYPTION ): string {
	$secret = seal_secret( $cert, $purpose );

	if ( '' === $secret || '' === (string) $pem ) {
		return '';
	}

	$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
	$box   = sodium_crypto_secretbox( (string) $pem, $nonce, $secret );

	sodium_memzero( $secret );

	return base64_encode( $nonce . $box ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- the sealed key's storage encoding.
}

/**
 * Open a sealed private key. Authenticated: a changed salt, a changed
 * certificate or any altered byte gives ''.
 *
 * @param string $sealed What seal_key() returned.
 * @param string $cert   The certificate the key was sealed for.
 * @param string $purpose    USE_ENCRYPTION (the default) or USE_SIGNING.
 * @return string The private key (PEM), or ''.
 */
function open_key( $sealed, $cert, string $purpose = USE_ENCRYPTION ): string {
	$secret = seal_secret( $cert, $purpose );
	$raw    = base64_decode( (string) $sealed, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- the sealed key's storage encoding, decoded strictly.

	if ( '' === $secret || ! is_string( $raw ) || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES ) {
		return '';
	}

	$pem = sodium_crypto_secretbox_open(
		substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ),
		substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ),
		$secret
	);

	sodium_memzero( $secret );

	return is_string( $pem ) ? $pem : '';
}

/**
 * Empty OpenSSL's error queue so a later caller does not read ours.
 */
function drain_openssl_errors(): void {
	while ( false !== openssl_error_string() ) {
		continue;
	}
}

/**
 * Whether a private key (PEM) belongs to a certificate.
 *
 * @param string $pem  Private key.
 * @param string $cert Certificate.
 * @return bool
 */
function key_matches( $pem, $cert ): bool {
	$body = cert_body( $cert );

	if ( '' === $body || '' === (string) $pem ) {
		return false;
	}

	// @ - OpenSSL warns about input that is not a certificate or key; here that is the answer, false.
	$x509 = @openssl_x509_read( "-----BEGIN CERTIFICATE-----\n" . chunk_split( $body, 64, "\n" ) . "-----END CERTIFICATE-----\n" ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	$pkey = @openssl_pkey_get_private( (string) $pem ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	$ok   = false !== $x509 && false !== $pkey && openssl_x509_check_private_key( $x509, $pkey );

	drain_openssl_errors();

	return $ok;
}

/**
 * Generate a keypair with OpenSSL: RSA-3072 and a self-signed SHA-256
 * certificate valid CERT_DAYS.
 *
 * @param string $purpose USE_ENCRYPTION (the default) or USE_SIGNING: only the certificate's name differs.
 * @return array{cert: string, key: string}|null PEM strings, null when OpenSSL fails.
 */
function generate( string $purpose = USE_ENCRYPTION ): ?array {
	$pkey = openssl_pkey_new(
		array(
			'private_key_bits' => KEY_BITS,
			'private_key_type' => OPENSSL_KEYTYPE_RSA,
		)
	);

	if ( false === $pkey ) {
		drain_openssl_errors();

		return null;
	}

	$csr  = openssl_csr_new( array( 'commonName' => USE_SIGNING === $purpose ? 'VIP SSO SP signing' : 'VIP SSO SP encryption' ), $pkey, array( 'digest_alg' => 'sha256' ) );
	$x509 = false === $csr ? false : openssl_csr_sign( $csr, null, $pkey, CERT_DAYS, array( 'digest_alg' => 'sha256' ), random_int( 1, PHP_INT_MAX ) );
	$cert = '';
	$key  = '';

	if ( false === $x509 || ! openssl_x509_export( $x509, $cert ) || ! openssl_pkey_export( $pkey, $key ) ) {
		drain_openssl_errors();

		return null;
	}

	drain_openssl_errors();

	return array(
		'cert' => $cert,
		'key'  => $key,
	);
}

// ---- the record ----

/**
 * A record entry for a keypair: the certificate and the sealed key.
 *
 * @param array{cert: string, key: string} $pair PEM strings.
 * @param int                              $now  Creation time.
 * @param string                           $purpose  USE_ENCRYPTION (the default) or USE_SIGNING.
 * @return array|null Null when the key cannot be sealed.
 */
function entry( array $pair, int $now, string $purpose = USE_ENCRYPTION ): ?array {
	$cert   = cert_body( $pair['cert'] );
	$sealed = '' === $cert ? '' : seal_key( $pair['key'], $cert, $purpose );

	if ( '' === $sealed ) {
		return null;
	}

	return array(
		'cert'       => $cert,
		'sealed_key' => $sealed,
		'created'    => $now,
	);
}

/**
 * The stored shape, checked: version, then each entry's certificate body,
 * sealed key and times. Anything else is not a record.
 *
 * @param mixed $value What the option holds.
 * @return array|null The record, null when it is not one.
 */
function valid_record( $value ): ?array {
	if ( ! is_array( $value ) || RECORD_VERSION !== ( $value['v'] ?? null ) ) {
		return null;
	}

	$entry = valid_entry( $value );

	if ( null === $entry ) {
		return null;
	}

	$record = array_merge( array( 'v' => RECORD_VERSION ), $entry );

	if ( array_key_exists( 'previous', $value ) ) {
		$previous = valid_entry( $value['previous'] );

		if ( null === $previous || ! is_int( $value['previous']['until'] ?? null ) ) {
			return null;
		}

		$record['previous'] = array_merge( $previous, array( 'until' => $value['previous']['until'] ) );
	}

	return $record;
}

/**
 * One entry of a record, checked.
 *
 * @param mixed $value Entry.
 * @return array|null
 */
function valid_entry( $value ): ?array {
	if ( ! is_array( $value ) || ! is_string( $value['cert'] ?? null ) || ! is_string( $value['sealed_key'] ?? null ) || ! is_int( $value['created'] ?? null ) ) {
		return null;
	}

	$body = cert_body( $value['cert'] );

	if ( '' === $body || $body !== $value['cert'] || strlen( $body ) > 8192 || strlen( $value['sealed_key'] ) > 16384 || '' === $value['sealed_key'] ) {
		return null;
	}

	return array(
		'cert'       => $body,
		'sealed_key' => $value['sealed_key'],
		'created'    => $value['created'],
	);
}

/**
 * Read the stored record.
 *
 * @param bool   $fresh Read the row from the database, not the cache.
 * @param string $purpose   USE_ENCRYPTION (the default) or USE_SIGNING.
 * @return array{state: string, record: array|null} `state` is `none` (no row), `invalid` (a row that is not a record) or `ok`.
 */
function load( bool $fresh = false, string $purpose = USE_ENCRYPTION ): array {
	$raw = Store\sp_keypair_read( $fresh, $purpose );

	if ( null === $raw || false === $raw || '' === $raw ) {
		return array(
			'state'  => 'none',
			'record' => null,
		);
	}

	$record = valid_record( $raw );

	return null === $record
		? array(
			'state'  => 'invalid',
			'record' => null,
		)
		: array(
			'state'  => 'ok',
			'record' => $record,
		);
}

/**
 * The previous entry while its overlap window is open.
 *
 * @param array $record A valid record.
 * @param int   $now    Current Unix time.
 * @return array|null
 */
function live_previous( array $record, int $now ): ?array {
	return isset( $record['previous']['until'] ) && $record['previous']['until'] > $now ? $record['previous'] : null;
}

/**
 * The certificates to publish: the current one, then the previous one while
 * its overlap window is open.
 *
 * @param array $record A valid record.
 * @param int   $now    Current Unix time.
 * @return string[] Certificate bodies.
 */
function published_certs( array $record, int $now ): array {
	$certs    = array( $record['cert'] );
	$previous = live_previous( $record, $now );

	if ( null !== $previous ) {
		$certs[] = $previous['cert'];
	}

	return $certs;
}

/**
 * Open an entry's private key and check it belongs to its certificate.
 *
 * @param array  $entry Record entry.
 * @param string $purpose   USE_ENCRYPTION (the default) or USE_SIGNING.
 * @return string PEM, '' when it cannot be opened (salt changed, libsodium missing, altered row).
 */
function unseal( array $entry, string $purpose = USE_ENCRYPTION ): string {
	$pem = open_key( $entry['sealed_key'], $entry['cert'], $purpose );

	if ( '' !== $pem && ! key_matches( $pem, $entry['cert'] ) ) {
		sodium_memzero( $pem );

		return '';
	}

	return $pem;
}

/**
 * The audit event of a keypair: `sp_key_<what>` for the encryption keypair (as
 * in 0.15.0), `sp_signing_key_<what>` for the signing one.
 *
 * @param string $what `created`, `rotated`, `deleted` or `unavailable`.
 * @param string $purpose  USE_ENCRYPTION or USE_SIGNING.
 * @return string
 */
function event_name( string $what, string $purpose ): string {
	$events = USE_SIGNING === $purpose
		? array(
			'created'     => 'sp_signing_key_created',
			'rotated'     => 'sp_signing_key_rotated',
			'deleted'     => 'sp_signing_key_deleted',
			'unavailable' => 'sp_signing_key_unavailable',
		)
		: array(
			'created'     => 'sp_key_created',
			'rotated'     => 'sp_key_rotated',
			'deleted'     => 'sp_key_deleted',
			'unavailable' => 'sp_key_unavailable',
		);

	return $events[ $what ] ?? 'sp_key_unavailable';
}

/**
 * Write a keypair's audit line (event_name()), each event named literally so
 * the audit log reference can be checked against the code.
 *
 * @param string $what    `created`, `rotated`, `deleted` or `unavailable`.
 * @param string $purpose USE_ENCRYPTION or USE_SIGNING.
 * @param array  $fields  Fixed fields: never key material.
 */
function log_key_event( string $what, string $purpose, array $fields ): void {
	$signing = USE_SIGNING === $purpose;

	if ( 'created' === $what ) {
		if ( $signing ) {
			\WPVIP\SSO\Security\log_event( 'sp_signing_key_created', $fields );
		} else {
			\WPVIP\SSO\Security\log_event( 'sp_key_created', $fields );
		}
	} elseif ( 'rotated' === $what ) {
		if ( $signing ) {
			\WPVIP\SSO\Security\log_event( 'sp_signing_key_rotated', $fields );
		} else {
			\WPVIP\SSO\Security\log_event( 'sp_key_rotated', $fields );
		}
	} elseif ( 'deleted' === $what ) {
		if ( $signing ) {
			\WPVIP\SSO\Security\log_event( 'sp_signing_key_deleted', $fields );
		} else {
			\WPVIP\SSO\Security\log_event( 'sp_key_deleted', $fields );
		}
	} elseif ( $signing ) {
		\WPVIP\SSO\Security\log_event( 'sp_signing_key_unavailable', $fields );
	} else {
		\WPVIP\SSO\Security\log_event( 'sp_key_unavailable', $fields );
	}
}

/**
 * Write the audit line for a managed key that cannot be used. At most one per
 * hour per reason, key and site, a fixed code and nothing from the record.
 *
 * @param string $reason `record_invalid`, `unseal_failed`, `generate_failed`, `seal_failed`, or for the signing key `shared_certificate`.
 * @param string $purpose    USE_ENCRYPTION (the default) or USE_SIGNING.
 */
function audit_unavailable( string $reason, string $purpose = USE_ENCRYPTION ): void {
	$event = event_name( 'unavailable', $purpose );

	if ( \WPVIP\SSO\Security\audit_line_recently_written( $event . '|' . get_current_blog_id() . '|' . $reason ) ) {
		return;
	}

	log_key_event( 'unavailable', $purpose, array( 'reason' => $reason ) );
}

/**
 * Keypair generations this request started from ensure(), per keypair: a
 * counter for the tests, like Identity\approved_accounts().
 *
 * @param bool   $bump  Count one more.
 * @param bool   $reset Start every keypair's count again from zero.
 * @param string $purpose   USE_ENCRYPTION (the default) or USE_SIGNING.
 * @return int
 */
function generation_attempts( $bump = false, $reset = false, string $purpose = USE_ENCRYPTION ): int {
	static $count = array();

	if ( $reset ) {
		$count = array();
	}

	if ( $bump ) {
		$count[ $purpose ] = ( $count[ $purpose ] ?? 0 ) + 1;
	}

	return $count[ $purpose ] ?? 0;
}

/**
 * The record, made when there is none.
 *
 * Race-safe: the keypair is generated first (the slow part), then the row is
 * read again past the cache and only added when it is still missing; add-only,
 * so a row that landed meanwhile is never replaced. The row is then read back
 * and what is stored is what this request publishes, whoever wrote it. A
 * record that exists but is not valid is never overwritten here.
 *
 * Bounded (red team 0.15.0 V-05): /sso/metadata is unauthenticated, and on a
 * site with or without an IdP every uncached request made an RSA-3072 key
 * while no row existed, forever when generation or sealing kept failing. A
 * request first sets the GENERATION_MARKER transient (`generating`, for
 * GENERATION_LOCK_SECONDS); while it is set, other requests generate nothing
 * and publish the document without the managed key, as for any unavailable
 * key. A failure turns it into `failed` for GENERATION_BACKOFF_SECONDS, so a
 * persistent failure costs one generation an hour, not one per request, until
 * `wp vip-sso sp-key rotate` (which clears it) or the marker expires. The
 * check and the set are not one atomic step: two requests that arrive in the
 * same instant can both generate, and the add-only write still keeps one.
 *
 * The signing keypair (USE_SIGNING) follows the same steps with its own
 * record, marker and counter.
 *
 * @param int    $now Current Unix time.
 * @param string $purpose USE_ENCRYPTION (the default) or USE_SIGNING.
 * @return array{state: string, record: array|null}
 */
function ensure( int $now, string $purpose = USE_ENCRYPTION ): array {
	$loaded = load( false, $purpose );

	if ( 'none' !== $loaded['state'] ) {
		return $loaded;
	}

	if ( false !== Store\sp_keypair_generation_marker( $purpose ) ) {
		return $loaded;
	}

	Store\sp_keypair_set_generation_marker( 'generating', GENERATION_LOCK_SECONDS, $purpose );
	generation_attempts( true, false, $purpose );

	$pair = generate( $purpose );

	if ( null === $pair ) {
		Store\sp_keypair_set_generation_marker( 'failed', GENERATION_BACKOFF_SECONDS, $purpose );
		audit_unavailable( 'generate_failed', $purpose );

		return $loaded;
	}

	$entry = entry( $pair, $now, $purpose );
	$pair  = null;

	if ( null === $entry ) {
		Store\sp_keypair_set_generation_marker( 'failed', GENERATION_BACKOFF_SECONDS, $purpose );
		audit_unavailable( 'seal_failed', $purpose );

		return $loaded;
	}

	$again = load( true, $purpose );

	if ( 'none' === $again['state'] ) {
		Store\sp_keypair_add( array_merge( array( 'v' => RECORD_VERSION ), $entry ), $purpose );
		$again = load( true, $purpose );
	}

	if ( 'ok' === $again['state'] && $again['record']['cert'] === $entry['cert'] ) {
		log_key_event( 'created', $purpose, array( 'scope' => audit_scope() ) );
	}

	if ( 'none' !== $again['state'] ) {
		Store\sp_keypair_clear_generation_marker( $purpose );
	}

	return $again;
}

/**
 * Rotate: a new keypair becomes current; the keypair it replaces stays as
 * `previous` for the overlap window (published, and tried on decrypt). A
 * rotation during an overlap drops the older previous. A current keypair that
 * cannot be opened (salts changed) is not kept: nothing could use it.
 *
 * For the signing keypair (USE_SIGNING) the replaced certificate stays
 * published for the overlap so an identity provider that reads the metadata
 * again trusts either; requests are signed with the new key at once, never the
 * previous one.
 *
 * @param int    $overlap_days Days the replaced keypair stays, 1 to OVERLAP_MAX_DAYS.
 * @param int    $now          Current Unix time.
 * @param string $purpose          USE_ENCRYPTION (the default) or USE_SIGNING.
 * @return array{ok: bool, reason: string} `reason` is `rotated`, `generate_failed`, `seal_failed`, `write_failed` or `bad_overlap`.
 */
function rotate( int $overlap_days, int $now, string $purpose = USE_ENCRYPTION ): array {
	if ( $overlap_days < 1 || $overlap_days > OVERLAP_MAX_DAYS ) {
		return array(
			'ok'     => false,
			'reason' => 'bad_overlap',
		);
	}

	$pair = generate( $purpose );

	if ( null === $pair ) {
		audit_unavailable( 'generate_failed', $purpose );

		return array(
			'ok'     => false,
			'reason' => 'generate_failed',
		);
	}

	$entry = entry( $pair, $now, $purpose );
	$pair  = null;

	if ( null === $entry ) {
		audit_unavailable( 'seal_failed', $purpose );

		return array(
			'ok'     => false,
			'reason' => 'seal_failed',
		);
	}

	$loaded = load( true, $purpose );
	$record = array_merge( array( 'v' => RECORD_VERSION ), $entry );

	if ( 'ok' === $loaded['state'] ) {
		$old    = $loaded['record'];
		$opened = unseal( $old, $purpose );

		if ( '' !== $opened ) {
			sodium_memzero( $opened );

			$record['previous'] = array(
				'cert'       => $old['cert'],
				'sealed_key' => $old['sealed_key'],
				'created'    => $old['created'],
				'until'      => $now + $overlap_days * 86400,
			);
		}
	}

	$stored = 'none' === $loaded['state'] ? Store\sp_keypair_add( $record, $purpose ) : Store\sp_keypair_replace( $record, $purpose );

	if ( ! $stored ) {
		return array(
			'ok'     => false,
			'reason' => 'write_failed',
		);
	}

	Store\sp_keypair_clear_generation_marker( $purpose );

	log_key_event(
		'rotated',
		$purpose,
		array(
			'scope'        => audit_scope(),
			'overlap_days' => isset( $record['previous'] ) ? $overlap_days : 0,
		)
	);

	return array(
		'ok'     => true,
		'reason' => 'rotated',
	);
}

/**
 * Delete a managed keypair. The next SP metadata request makes a new one.
 *
 * @param string $purpose USE_ENCRYPTION (the default) or USE_SIGNING.
 */
function delete_keypair( string $purpose = USE_ENCRYPTION ): void {
	Store\sp_keypair_delete( $purpose );
	Store\sp_keypair_clear_generation_marker( $purpose );

	log_key_event( 'deleted', $purpose, array( 'scope' => audit_scope() ) );
}

// ---- the settings: the private key, for decrypting ----

/**
 * Put the managed private key into the SAML settings, for a request that
 * decrypts, unless the operator has a keypair.
 *
 * Runs last in Config\finalize(), after vip_simple_saml_settings, so a keypair
 * from env, a constant or that filter is already in `sp` and wins. Reads only:
 * it never generates (preflight and the status commands build settings too).
 * It sets `sp.privateKey` and nothing else of the SP: no `x509cert` (so php-saml
 * cannot sign with the pair: it signs only when it has both), and it forces
 * the request and logout signing flags off.
 *
 * @param mixed $config php-saml settings.
 * @param int   $now    Current Unix time.
 * @return mixed The settings, changed only when the managed key applies.
 */
function apply_to_config( $config, int $now ) {
	if ( ! is_array( $config ) || operator_keypair_configured() || config_has_keypair( $config ) || ! decrypt_context() ) {
		return $config;
	}

	$loaded = load();

	if ( 'invalid' === $loaded['state'] ) {
		audit_unavailable( 'record_invalid' );

		return $config;
	}

	if ( 'ok' !== $loaded['state'] ) {
		return $config;
	}

	$pem = live_pem( $loaded['record'], $now );

	if ( '' === $pem ) {
		audit_unavailable( 'unseal_failed' );

		return $config;
	}

	$config['sp']               = is_array( $config['sp'] ?? null ) ? $config['sp'] : array();
	$config['sp']['privateKey'] = $pem;

	managed_encryption_key_fingerprint( key_fingerprint( $pem ) );

	return without_signing( $config );
}

/**
 * The settings with every signing flag off and no certificate beside the
 * private key, so nothing php-saml or VIP SSO does can sign with it.
 *
 * @param array $config php-saml settings.
 * @return array
 */
function without_signing( array $config ): array {
	unset( $config['sp']['x509cert'], $config['sp']['x509certNew'] );

	$config['security']                         = is_array( $config['security'] ?? null ) ? $config['security'] : array();
	$config['security']['authnRequestsSigned']  = false;
	$config['security']['logoutRequestSigned']  = false;
	$config['security']['logoutResponseSigned'] = false;
	$config['security']['signMetadata']         = false;

	return $config;
}

/**
 * Keep the managed encryption key decrypt-only at the very end of config
 * building (red team 0.15.0 V-I1): Config\observe_final() calls this after
 * every `wpsimplesaml_config` callback, so a callback above priority 20 that
 * turned a signing flag on, or put a certificate beside the key, cannot make
 * php-saml sign with it (a LogoutResponse signed by the Redirect path, the
 * SOAP answer that signs whenever it has a key and a certificate). Changes
 * nothing when the private key in the settings is not the managed encryption
 * key.
 *
 * @param mixed $config php-saml settings.
 * @return mixed
 */
function keep_decrypt_only( $config ) {
	if ( ! is_array( $config ) || ! is_array( $config['sp'] ?? null ) || ! is_string( $config['sp']['privateKey'] ?? null ) ) {
		return $config;
	}

	return is_managed_encryption_key( $config['sp']['privateKey'] ) ? without_signing( $config ) : $config;
}

/**
 * A private key's identity for comparison within this request: SHA-256 of its
 * base64 body, with no header, footer or whitespace, so the PEM given to the
 * settings and the one php-saml reformatted (Utils::formatPrivateKey())
 * compare equal. Never stored, never logged.
 *
 * @param string $pem Private key.
 * @return string Hex, '' for an empty key.
 */
function key_fingerprint( string $pem ): string {
	$body = preg_replace( '/-----[A-Z ]+-----|\s+/', '', $pem );

	return is_string( $body ) && '' !== $body ? hash( 'sha256', $body ) : '';
}

/**
 * The key_fingerprint() of the managed encryption key apply_to_config() last
 * put into settings in this request, kept so later code can tell that key
 * from an operator's: keep_decrypt_only(), and SpSigningKey, which never
 * treats it as an operator keypair and never signs with it.
 *
 * @param string|null $set A fingerprint to remember; '' forgets every managed
 *                         encryption key of this request (remember_managed_encryption_key()
 *                         included); null to read.
 * @return string '' when it has put none in.
 */
function managed_encryption_key_fingerprint( ?string $set = null ): string {
	static $fingerprint = '';

	if ( null !== $set ) {
		$fingerprint = $set;

		if ( '' === $set ) {
			managed_encryption_key_fingerprints( '' );
		}
	}

	return $fingerprint;
}

/**
 * Remember another managed encryption key put into the settings in this
 * request: the previous key the overlap retry swaps in on /sso/verify
 * (Security\screen_sign_in_response()). Without it that key would read as an
 * operator keypair, and the reuse context on /sso/verify would name another
 * signing mode than the start's (red team 0.15.1 PR-03).
 *
 * @param string $pem Private key.
 */
function remember_managed_encryption_key( string $pem ): void {
	$given = key_fingerprint( $pem );

	if ( '' !== $given ) {
		managed_encryption_key_fingerprints( $given );
	}
}

/**
 * The fingerprints remember_managed_encryption_key() added in this request.
 *
 * @param string|null $add A fingerprint to add; '' to forget them all; null to read.
 * @return string[]
 */
function managed_encryption_key_fingerprints( ?string $add = null ): array {
	static $known = array();

	if ( '' === $add ) {
		$known = array();
	} elseif ( null !== $add ) {
		$known[ $add ] = true;
	}

	return array_keys( $known );
}

/**
 * Whether a private key is a managed encryption key put into the settings in
 * this request: the one apply_to_config() put there, or the previous one the
 * overlap retry swapped in.
 *
 * @param string $pem Private key, any PEM layout php-saml accepts.
 * @return bool
 */
function is_managed_encryption_key( string $pem ): bool {
	$given = key_fingerprint( $pem );

	if ( '' === $given ) {
		return false;
	}

	foreach ( array_merge( array( managed_encryption_key_fingerprint() ), managed_encryption_key_fingerprints() ) as $known ) {
		if ( '' !== $known && hash_equals( $known, $given ) ) {
			return true;
		}
	}

	return false;
}

/**
 * The private key to decrypt this request with: the current one, or during an
 * overlap the previous one when the posted response names it by public
 * information (hinted_key()).
 *
 * No private-key operation happens here (verify 0.15.0 r1 F-03). This runs
 * while the SAML settings are built, which saml_auth() does on the first line
 * of the sign-in screen, before strict base64, the transform and algorithm
 * screen and any signature check: through 0.15.0 b9d0b57 it tried RSA-OAEP
 * with each key on the posted EncryptedKey to pick one, up to two private-key
 * operations on unauthenticated input, and a timing signal saying which key
 * opened it. Now a response with no hint gets the current key, the screen
 * makes its one decryption with it as it would with no rotation, and the
 * previous key is tried only after a verified Response signature covers the
 * ciphertext (overlap_retry_pem(), Security\screen_sign_in_response()).
 *
 * @param array $record A valid record.
 * @param int   $now    Current Unix time.
 * @return string PEM, '' when none can be opened.
 */
function live_pem( array $record, int $now ): string {
	$current  = unseal( $record );
	$previous = live_previous( $record, $now );

	if ( null === $previous || 'verify' !== request_action() ) {
		return $current;
	}

	// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- SAML POST binding; read only for a public key hint, and the bytes must be the ones php-saml reads.
	$posted = isset( $_POST['SAMLResponse'] ) && is_string( $_POST['SAMLResponse'] ) ? $_POST['SAMLResponse'] : '';

	if ( '' !== $current && 'previous' !== hinted_key( $posted, $record, $previous ) ) {
		return $current;
	}

	$old = unseal( $previous );

	return '' !== $old ? $old : $current;
}

/**
 * Which published keypair the first EncryptedKey of a posted response names
 * in its own ds:KeyInfo, by public information only: an X509Certificate equal
 * to a published certificate, an X509Digest of one (SHA-256 or SHA-1), or a
 * KeyName equal to its SHA-256 fingerprint (hex). Shibboleth and most IdPs
 * that encrypt put the certificate there. Never a key operation.
 *
 * @param string $posted   The SAMLResponse field.
 * @param array  $record   A valid record (its current certificate).
 * @param array  $previous The live previous entry.
 * @return string `current`, `previous`, or '' when there is no usable hint.
 */
function hinted_key( string $posted, array $record, array $previous ): string {
	if ( '' === $posted || strlen( $posted ) > SELECT_MAX_RESPONSE ) {
		return '';
	}

	$xml = base64_decode( $posted, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- the SAML POST binding's own encoding, decoded strictly.

	if ( ! is_string( $xml ) || '' === $xml ) {
		return '';
	}

	try {
		$dom = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), $xml );
	} catch ( \Throwable $e ) {
		return '';
	}

	if ( ! $dom instanceof \DOMDocument ) {
		return '';
	}

	$xpath = new \DOMXPath( $dom );
	$xpath->registerNamespace( 'xenc', NS_ENC );
	$xpath->registerNamespace( 'ds', NS_DS );

	$info = $xpath->query( '(//xenc:EncryptedKey)[1]/ds:KeyInfo' );

	if ( ! $info || 1 !== $info->length ) {
		return '';
	}

	$info = $info->item( 0 );

	$published = array(
		'current'  => (string) $record['cert'],
		'previous' => (string) $previous['cert'],
	);

	foreach ( $published as $which => $cert ) {
		$der = base64_decode( $cert, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- a certificate body, not code.

		if ( ! is_string( $der ) || '' === $der ) {
			continue;
		}

		foreach ( query_nodes( $xpath, 'ds:X509Data/ds:X509Certificate', $info ) as $node ) {
			if ( cert_body( (string) $node->textContent ) === $cert ) {
				return $which;
			}
		}

		foreach ( query_nodes( $xpath, 'ds:X509Data/*[local-name()="X509Digest"]', $info ) as $node ) {
			$algorithm = strtolower( (string) $node->getAttribute( 'Algorithm' ) );
			$hash      = str_ends_with( $algorithm, '#sha256' ) ? 'sha256' : ( str_ends_with( $algorithm, '#sha1' ) ? 'sha1' : '' );
			$digest    = base64_decode( preg_replace( '/\s+/', '', (string) $node->textContent ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- XML Signature's own encoding.

			if ( '' !== $hash && is_string( $digest ) && hash_equals( hash( $hash, $der, true ), $digest ) ) {
				return $which;
			}
		}

		foreach ( query_nodes( $xpath, 'ds:KeyName', $info ) as $node ) {
			if ( hash_equals( hash( 'sha256', $der ), strtolower( trim( (string) $node->textContent ) ) ) ) {
				return $which;
			}
		}
	}

	return '';
}

/**
 * The nodes an XPath query finds under $context, as a list; empty on a query
 * error.
 *
 * @param \DOMXPath $xpath   XPath over the document.
 * @param string    $query   Relative query.
 * @param \DOMNode  $context Context node.
 * @return \DOMNode[]
 */
function query_nodes( \DOMXPath $xpath, string $query, \DOMNode $context ): array {
	$found = $xpath->query( $query, $context );

	return $found ? iterator_to_array( $found ) : array();
}

/**
 * The previous managed key, for one more decryption attempt after the current
 * key failed, during an overlap, for a key the operator does not supply.
 * Security\screen_sign_in_response() asks only when a verified Response
 * signature covers the ciphertext (ciphertext_authentication() `signature`),
 * so this private-key operation never runs on unauthenticated input
 * (verify 0.15.0 r1 F-03). '' when there is nothing else to try: no overlap,
 * an operator keypair, or the key in use was already the previous one.
 *
 * @param int    $now  Current Unix time.
 * @param string $used The private key the first attempt used.
 * @return string PEM, or ''.
 */
function overlap_retry_pem( int $now, string $used ): string {
	if ( operator_keypair_configured() ) {
		return '';
	}

	$loaded = load();

	if ( 'ok' !== $loaded['state'] ) {
		return '';
	}

	$previous = live_previous( $loaded['record'], $now );

	if ( null === $previous || '' === $used || ! key_matches( $used, (string) $loaded['record']['cert'] ) ) {
		return '';
	}

	return unseal( $previous );
}

// ---- SP metadata ----

/**
 * Put the managed keys into an SP metadata document: one KeyDescriptor
 * use="encryption" per published encryption certificate (the new key first),
 * each with the EncryptionMethod list (AES-GCM first), and, while the managed
 * signing key is active (SpSigningKey\requested(), the record opens), one
 * KeyDescriptor use="signing" per published signing certificate (the new key
 * first) and AuthnRequestsSigned="true" (otherwise "false"). Every
 * KeyDescriptor php-saml wrote is replaced, so each managed certificate is
 * published for its own job only and nothing VIP SSO does not use (php-saml's
 * certs/ files) is published. A signing certificate that is also an encryption certificate
 * (an altered row) is not published at all: no certificate in both roles.
 *
 * Makes a keypair when there is none. When one cannot be made or read the
 * document comes back without it, with an `sp_key_unavailable` or
 * `sp_signing_key_unavailable` audit line: the identity provider keeps polling
 * this URL, and a refusal here would only stop a site that neither encrypts
 * nor needs signed requests. Preflight fails loudly instead.
 *
 * The caller has already decided the managed keys apply (no operator keypair).
 *
 * @param string $metadata SP metadata XML from php-saml.
 * @param int    $now      Current Unix time.
 * @return string The document.
 */
function publish_in_metadata( string $metadata, int $now ): string {
	if ( operator_keypair_configured() ) {
		return $metadata;
	}

	$loaded = ensure( $now );

	if ( 'invalid' === $loaded['state'] ) {
		audit_unavailable( 'record_invalid' );
	}

	$encryption = 'ok' === $loaded['state'] ? published_certs( $loaded['record'], $now ) : array();
	$signing    = publishable_signing_certs( $now, $encryption );

	if ( array() === $encryption && array() === $signing && false === strpos( $metadata, 'KeyDescriptor' ) ) {
		return $metadata;
	}

	try {
		$dom = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), $metadata );
	} catch ( \Throwable $e ) {
		return $metadata;
	}

	if ( ! $dom instanceof \DOMDocument ) {
		return $metadata;
	}

	$xpath = new \DOMXPath( $dom );
	$xpath->registerNamespace( 'md', NS_MD );
	$xpath->registerNamespace( 'ds', NS_DS );

	$sp = $xpath->query( '/md:EntityDescriptor/md:SPSSODescriptor' );

	if ( ! $sp || 1 !== $sp->length ) {
		return $metadata;
	}

	$sp = $sp->item( 0 );

	// With no operator keypair only the managed keys sign or decrypt, so the
	// document names only them, each for its own job: a KeyDescriptor php-saml
	// added (one of ours, or a certificate from its certs/ files, which VIP SSO
	// never uses, red team 0.15.1 CH-02) is replaced.
	foreach ( iterator_to_array( $xpath->query( 'md:KeyDescriptor', $sp ) ) as $descriptor ) {
		$sp->removeChild( $descriptor );
	}

	// KeyDescriptor comes first in an SPSSODescriptor; keep each new key ahead of its old one.
	$anchor = $sp->firstChild; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- DOMNode property.

	foreach ( $signing as $cert ) {
		$sp->insertBefore( key_descriptor( $dom, 'signing', $cert ), $anchor );
	}

	foreach ( $encryption as $cert ) {
		$descriptor = key_descriptor( $dom, 'encryption', $cert );

		foreach ( ENCRYPTION_METHODS as $algorithm ) {
			$method = $dom->createElementNS( NS_MD, 'md:EncryptionMethod' );
			$method->setAttribute( 'Algorithm', $algorithm );
			$descriptor->appendChild( $method );
		}

		$sp->insertBefore( $descriptor, $anchor );
	}

	// The promise is exact (0.15.1): every AuthnRequest VIP SSO causes is
	// signed with the managed key exactly when it opens, which is when it is
	// published here (SpSigningKey, EVERY START); otherwise none is.
	$sp->setAttribute( 'AuthnRequestsSigned', array() !== $signing ? 'true' : 'false' );

	$published = $dom->saveXML();

	return is_string( $published ) && '' !== $published ? $published : $metadata;
}

/**
 * A KeyDescriptor for one certificate.
 *
 * @param \DOMDocument $dom  The metadata document.
 * @param string       $purpose  `encryption` or `signing`.
 * @param string       $cert Certificate body.
 * @return \DOMElement
 */
function key_descriptor( \DOMDocument $dom, string $purpose, string $cert ): \DOMElement {
	$descriptor = $dom->createElementNS( NS_MD, 'md:KeyDescriptor' );
	$descriptor->setAttribute( 'use', $purpose );

	$info = $dom->createElementNS( NS_DS, 'ds:KeyInfo' );
	$data = $dom->createElementNS( NS_DS, 'ds:X509Data' );
	$data->appendChild( $dom->createElementNS( NS_DS, 'ds:X509Certificate', $cert ) );
	$info->appendChild( $data );
	$descriptor->appendChild( $info );

	return $descriptor;
}

/**
 * The signing certificates SP metadata publishes: the current one, then the
 * previous one during a rotation overlap, made first when there is none.
 * Empty when request signing is off (VIP_SAML_SIGN_REQUESTS false), when the
 * record is unreadable or its key does not open (requests then go out
 * unsigned, so the metadata does not say they are signed), or when one of
 * them is also an encryption certificate.
 *
 * @param int      $now        Current Unix time.
 * @param string[] $encryption The encryption certificates being published.
 * @return string[] Certificate bodies.
 */
function publishable_signing_certs( int $now, array $encryption ): array {
	if ( ! \WPVIP\SSO\SpSigningKey\requested() ) {
		return array();
	}

	$loaded = ensure( $now, USE_SIGNING );

	if ( 'invalid' === $loaded['state'] ) {
		audit_unavailable( 'record_invalid', USE_SIGNING );
	}

	if ( 'ok' !== $loaded['state'] ) {
		return array();
	}

	$certs = published_certs( $loaded['record'], $now );

	if ( array() !== array_intersect( $certs, array_merge( $encryption, all_encryption_certs() ) ) ) {
		audit_unavailable( 'shared_certificate', USE_SIGNING );

		return array();
	}

	$pem = unseal( $loaded['record'], USE_SIGNING );

	if ( '' === $pem ) {
		audit_unavailable( 'unseal_failed', USE_SIGNING );

		return array();
	}

	sodium_memzero( $pem );

	return $certs;
}

/**
 * Every certificate of the stored encryption record, the previous one
 * included whatever its window: what a signing certificate must never be.
 *
 * @return string[] Certificate bodies.
 */
function all_encryption_certs(): array {
	$loaded = load();

	if ( 'ok' !== $loaded['state'] ) {
		return array();
	}

	return array_values( array_filter( array( $loaded['record']['cert'], $loaded['record']['previous']['cert'] ?? '' ) ) );
}

/**
 * The SP metadata document of a site with an identity provider, with the
 * managed encryption key in it, or null when upstream's own document stands
 * (an operator keypair, nothing configured, the key unavailable, a document
 * that does not validate).
 *
 * @param int $now Current Unix time.
 * @return string|null
 */
function managed_metadata_response( int $now ): ?string {
	if ( \WPVIP\SSO\kill_switch_on() || operator_keypair_configured() ) {
		return null;
	}

	try {
		$auth = \WPVIP\SSO\Security\saml_auth();

		if ( ! $auth ) {
			return null;
		}

		$settings = $auth->getSettings();

		// A keypair in the final settings array (a filter) is the operator's.
		// php-saml's certs/ files are not configuration: VIP SSO never signs
		// or decrypts with them, so they never stand in for the managed keys
		// here either (red team 0.15.1 CH-02).
		if ( config_has_keypair( array( 'sp' => \WPVIP\SSO\SpSigningKey\configured_sp( $settings ) ) ) ) {
			return null;
		}

		$metadata  = $settings->getSPMetadata();
		$published = publish_in_metadata( $metadata, $now );

		if ( $published === $metadata || array() !== $settings->validateMetadata( $published ) ) {
			return null;
		}
	} catch ( \Throwable $e ) {
		// Upstream builds and reports its own.
		return null;
	}

	return $published;
}

/**
 * `wpsimplesaml_action_metadata` at priority 9: answer with the document that
 * carries the managed encryption key, and end the request; otherwise leave it
 * to upstream's action_metadata().
 */
function serve_managed_metadata() {
	$metadata = managed_metadata_response( time() );

	if ( null !== $metadata ) {
		\WPVIP\SSO\Config\emit_sp_metadata( $metadata );
	}
}

// ---- status, for the CLI, preflight and the abilities ----

/**
 * What a managed keypair is in this site's configuration, with public facts
 * only.
 *
 * `source`: `env` (VIP_SAML_SP_CERT or VIP_SAML_SP_KEY), `filter` (a keypair in
 * the final settings that the environment did not set), `managed`, `none`,
 * or for the signing keypair `disabled` (VIP_SAML_SIGN_REQUESTS false: requests
 * are not signed and no signing key is made or published). Reads the option
 * only when nothing else supplies a keypair.
 *
 * @param array|null $config The built settings, to see a filter's keypair; null to skip that.
 * @param int        $now    Current Unix time.
 * @param string     $purpose    USE_ENCRYPTION (the default) or USE_SIGNING.
 * @return array{source: string, state: string, openable: bool, matches: bool, created: int, not_after: int, fingerprint: string, previous_until: int, previous_fingerprint: string}
 */
function inspect( ?array $config, int $now, string $purpose = USE_ENCRYPTION ): array {
	$out = array(
		'source'               => 'none',
		'state'                => 'none',
		'openable'             => false,
		'matches'              => false,
		'created'              => 0,
		'not_after'            => 0,
		'fingerprint'          => '',
		'previous_until'       => 0,
		'previous_fingerprint' => '',
		'shared'               => false,
	);

	if ( operator_keypair_configured() ) {
		$out['source'] = 'env';

		return $out;
	}

	if ( null !== $config && config_has_keypair( $config ) && ! only_managed_encryption_key( $config ) ) {
		$out['source'] = 'filter';

		return $out;
	}

	if ( USE_SIGNING === $purpose && ! \WPVIP\SSO\SpSigningKey\requested() ) {
		$out['source'] = 'disabled';

		return $out;
	}

	$loaded = load( false, $purpose );

	$out['state'] = $loaded['state'];

	if ( 'ok' !== $loaded['state'] ) {
		$out['source'] = 'invalid' === $loaded['state'] ? 'managed' : 'none';

		// No row because the last attempt to make one failed (generate_failed,
		// seal_failed): not "not made yet" (red team 0.15.1 PR-02).
		if ( 'none' === $loaded['state'] && 'failed' === Store\sp_keypair_generation_marker( $purpose ) ) {
			$out['state'] = 'failed';
		}

		return $out;
	}

	$record = $loaded['record'];
	$pem    = unseal( $record, $purpose );

	// The refusal pair() and the metadata apply: a signing certificate that is
	// also an encryption certificate is never used (red team 0.15.1 CH-05).
	$out['shared'] = USE_SIGNING === $purpose && in_array( $record['cert'], all_encryption_certs(), true );

	$out['source']      = 'managed';
	$out['openable']    = '' !== $pem;
	$out['matches']     = $out['openable'];
	$out['created']     = $record['created'];
	$out['fingerprint'] = fingerprint( $record['cert'] );
	$out['not_after']   = cert_not_after( $record['cert'] );

	if ( '' !== $pem ) {
		sodium_memzero( $pem );
	}

	$previous = live_previous( $record, $now );

	if ( null !== $previous ) {
		$out['previous_until']       = $previous['until'];
		$out['previous_fingerprint'] = fingerprint( $previous['cert'] );
	}

	return $out;
}

/**
 * Whether the only SP key in the settings is the managed encryption key that
 * apply_to_config() put there (a status read during /sso/verify or /sso/sls),
 * which is not an operator keypair.
 *
 * @param array $config php-saml settings.
 * @return bool
 */
function only_managed_encryption_key( array $config ): bool {
	$sp = is_array( $config['sp'] ?? null ) ? $config['sp'] : array();

	return empty( $sp['x509cert'] ) && is_string( $sp['privateKey'] ?? null ) && is_managed_encryption_key( $sp['privateKey'] );
}

/**
 * The last moment a certificate is valid.
 *
 * @param string $cert Certificate body.
 * @return int Unix time, 0 when it does not parse.
 */
function cert_not_after( $cert ): int {
	$body   = cert_body( $cert );
	$parsed = '' === $body ? false : @openssl_x509_parse( "-----BEGIN CERTIFICATE-----\n" . chunk_split( $body, 64, "\n" ) . "-----END CERTIFICATE-----\n" ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a body that is not a certificate gives 0.

	drain_openssl_errors();

	return is_array( $parsed ) ? (int) ( $parsed['validTo_time_t'] ?? 0 ) : 0;
}

/**
 * The `scope` an sp_key_* audit line names: `network` when the keypair is the
 * network's (network mode on a multisite), otherwise `site`.
 *
 * @return string
 */
function audit_scope() {
	return Store\sp_keypair_is_network() ? 'network' : 'site';
}
