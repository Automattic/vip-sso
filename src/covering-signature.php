<?php
/**
 * The covering floor: an accepted sign-in response carries one assertion,
 * and an identity provider signature covers it (PA-vip-sso-177, plan 3.1).
 *
 * WHY. VIP_SAML_WANT_ASSERTIONS_SIGNED now has two modes. The default,
 * `covering`, accepts the IdP signature on the Response root or on the
 * Assertion, so an identity provider with its default configuration
 * (Shibboleth and Keycloak sign the Response, not the assertion) signs in
 * with no change on its side. php-saml 3.8.2 enforces what makes that safe
 * (Response.php: a signature on neither element is refused outside strict
 * mode too; one assertion counted document-wide before and after decryption;
 * each signature tied to its parent's ID at a fixed XPath), but those are the
 * dependency's controls and they depend on strict mode, on `getElementsByTagName()`
 * matching by qualified name, and on a signature whose Reference is empty
 * skipping the ID comparison. This floor is the plugin's own: it judges the
 * same two documents php-saml judged (the posted response and the validated,
 * decrypted one) with namespace-aware checks, and it is not configurable.
 *
 * THE CHECK (require_covering_signature()). On every sign-in response php-saml
 * accepted, in either mode:
 *
 * 1. Exactly one element named Assertion or EncryptedAssertion, in any
 *    namespace and at any depth (Extensions, Advice, ds:Object, another
 *    prefix), in each document: the posted one, and the validated one, where
 *    it must be a SAML 2.0 `Assertion`. In both it is a direct child of the
 *    samlp:Response root. Otherwise `assertion_count` or `assertion_position`.
 * 2. With no EncryptedAssertion, the validated document is the posted one,
 *    byte for byte as php-saml serializes it (`document_mismatch`): the
 *    signature is judged on the message that is acted on.
 * 3. Then, by what the settings require:
 *    - `covering` (default): a verified signature on the Response root
 *      (verified_root_signature(): direct child, one Reference to the root
 *      ID or the whole document, root ID unique, strict `true` from
 *      validateSign()) on the posted document, or a verified signature on
 *      the Assertion (verified_assertion_signature(): direct child of the one
 *      Assertion, one Reference to exactly `#` plus its ID, ID unique, strict
 *      `true`) on the validated document. A root signature covers an
 *      EncryptedAssertion's ciphertext, so an encrypted assertion inside a
 *      signed Response passes.
 *    - `assertion` (VIP_SAML_WANT_ASSERTIONS_SIGNED true, or php-saml's own
 *      wantAssertionsSigned on): the Assertion signature, as above.
 *    - VIP_SAML_WANT_MESSAGES_SIGNED on: also the Response signature.
 *    Certificates are the configured ones only (getIdPData()); a KeyInfo
 *    certificate in the message is trusted only by a fingerprint-only IdP
 *    configuration (certFingerprint, set in code), which php-saml compares
 *    against that fingerprint (red team 0.15.0 V-I4); php-saml's validateSign()
 *    arguments are reused as verified_root_signature() builds them.
 *
 * A refusal is refuse_sign_in( `signature_not_covering_assertion` ) with a
 * fixed `detail`: HTTP 400, the uniform sign-in message, no account touched.
 * The detail vocabulary is closed: `no_idp_settings`, `document_unreadable`,
 * `document_mismatch`, `wrong_root`, `assertion_count`, `assertion_position`,
 * `unsigned`, `signature_not_bound`, `signature_invalid`. Never a value from
 * the message.
 *
 * NOT CONFIGURABLE. No setting, constant, environment variable or filter
 * reads here, other than the mode that only ever adds a requirement. It runs
 * whatever any filter did to php-saml's settings, strict mode off included.
 * It is hooked on `wpsimplesaml_match_user` at priority 2, ahead of
 * require_assertion_binding() (2), replay protection (5) and the binding (8,
 * 19), so a refused response is never recorded as consumed and no account is
 * matched, created or signed in. Upstream applies that filter only after
 * processResponse() succeeded. Like every callback of this plugin, it cannot
 * stop code that removes it with remove_filter(); a test pins that it is
 * registered by the bootstrap, at that priority, first.
 */

namespace WPVIP\SSO\Security;

use function WPVIP\SSO\env;
use function WPVIP\SSO\env_bool;

/** SAML 2.0 assertion namespace. */
const SAML_ASSERTION_NS = 'urn:oasis:names:tc:SAML:2.0:assertion';

/** SAML 2.0 protocol namespace. */
const SAML_PROTOCOL_NS = 'urn:oasis:names:tc:SAML:2.0:protocol';

/**
 * `wpsimplesaml_match_user` callback at priority 2: refuse a sign-in whose
 * response does not carry exactly one assertion covered by a verified IdP
 * signature. See the file header for the rules.
 *
 * @param \WP_User|null|false $user       User resolved by an earlier callback, passed through.
 * @param string              $email      Unused.
 * @param array               $attributes Unused.
 * @param string              $name_id    Unused.
 * @return \WP_User|null|false Unchanged from $user.
 */
function require_covering_signature( $user, $email = '', $attributes = array(), $name_id = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	$auth   = saml_auth();
	$detail = $auth ? covering_signature_failure( $auth ) : 'no_idp_settings';

	if ( null !== $detail ) {
		refuse_sign_in( 'signature_not_covering_assertion', array( 'detail' => $detail ) );
	}

	return $user;
}

/**
 * Why the response php-saml just accepted does not meet the covering floor,
 * or null when it does. No audit line, no WordPress call besides the
 * setting reads; the cost is one XPath pass per document plus the signature
 * verification the mode needs, run at most once per signature place.
 *
 * @param object $auth php-saml Auth instance, or an object with getSettings() and getLastResponseXML().
 * @return string|null One of the detail codes in the file header; null when covered.
 */
function covering_signature_failure( $auth ): ?string {
	if ( ! is_object( $auth ) || ! method_exists( $auth, 'getSettings' ) || ! method_exists( $auth, 'getLastResponseXML' ) ) {
		return 'no_idp_settings';
	}

	$settings = $auth->getSettings();
	$idp_data = ( is_object( $settings ) && method_exists( $settings, 'getIdPData' ) ) ? $settings->getIdPData() : array();

	if ( ! is_array( $idp_data ) || empty( $idp_data ) ) {
		return 'no_idp_settings';
	}

	$posted    = posted_response_document();
	$processed = (string) $auth->getLastResponseXML();
	$validated = null;

	if ( '' !== $processed ) {
		try {
			$validated = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), $processed );
		} catch ( \Throwable $e ) {
			$validated = null;
		}
	}

	if ( ! $posted instanceof \DOMDocument || ! $validated instanceof \DOMDocument ) {
		return 'document_unreadable';
	}

	// One assertion, in the right place, in each document.
	$failure = lone_assertion_failure( $posted, true ) ?? lone_assertion_failure( $validated, false );

	if ( null !== $failure ) {
		return $failure;
	}

	// Without encryption the two documents are one message.
	$encrypted = $posted->getElementsByTagNameNS( SAML_ASSERTION_NS, 'EncryptedAssertion' )->length > 0;

	if ( ! $encrypted && $posted->saveXML() !== $validated->saveXML() ) {
		return 'document_mismatch';
	}

	if ( $encrypted && $posted->documentElement->getAttribute( 'ID' ) !== $validated->documentElement->getAttribute( 'ID' ) ) {
		return 'document_mismatch';
	}

	$security = $settings->getSecurityData();
	$security = is_array( $security ) ? $security : array();

	// What the settings add. The mode and the message requirement only ever
	// add a requirement: a filter that turned either off in php-saml's
	// settings does not lower this floor.
	$decided_assertion = \WPVIP\SSO\Config\SIGNATURE_MODE_COVERING !== \WPVIP\SSO\Config\parse_want_assertions_signed( env( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ) );
	$need_assertion    = $decided_assertion || ! empty( $security['wantAssertionsSigned'] );
	$need_root         = env_bool( 'VIP_SAML_WANT_MESSAGES_SIGNED', false ) || ! empty( $security['wantMessagesSigned'] );

	$failures = array();
	$root     = static function () use ( $posted, $idp_data, &$failures ): bool {
		$verified = verified_root_signature( $posted, RESPONSE_SIGNATURE_XPATH, $idp_data, $why );

		if ( null === $verified ) {
			$failures[] = covering_failure_detail( (string) $why, 'no_root_signature' );
		}

		return null !== $verified;
	};
	$assert   = static function () use ( $validated, $idp_data, &$failures ): bool {
		$verified = verified_assertion_signature( $validated, $idp_data, $why );

		if ( null === $verified ) {
			$failures[] = covering_failure_detail( (string) $why, 'no_assertion_signature' );
		}

		return null !== $verified;
	};

	if ( $need_root && ! $root() ) {
		return covering_worst_detail( $failures );
	}

	if ( $need_assertion && ! $assert() ) {
		return covering_worst_detail( $failures );
	}

	if ( ! $need_root && ! $need_assertion && ! $root() && ! $assert() ) {
		return covering_worst_detail( $failures );
	}

	return null;
}

/**
 * Whether a document holds exactly one assertion in the right place: one
 * element named Assertion or EncryptedAssertion in any namespace at any
 * depth, a SAML 2.0 one, a direct child of the samlp:Response root.
 *
 * @param \DOMDocument $dom               Parsed response.
 * @param bool         $allow_encrypted   Whether an EncryptedAssertion is the one allowed (the posted document).
 * @return string|null `wrong_root`, `assertion_count`, `assertion_position`, or null.
 */
function lone_assertion_failure( \DOMDocument $dom, bool $allow_encrypted ): ?string {
	$root = $dom->documentElement;

	if ( ! $root || SAML_PROTOCOL_NS !== $root->namespaceURI || 'Response' !== $root->localName ) {
		return 'wrong_root';
	}

	$found = xpath_nodes( new \DOMXPath( $dom ), '//*[local-name()="Assertion" or local-name()="EncryptedAssertion"]' );

	if ( 1 !== count( $found ) ) {
		return 'assertion_count';
	}

	$element = $found->item( 0 );
	$names   = $allow_encrypted ? array( 'Assertion', 'EncryptedAssertion' ) : array( 'Assertion' );

	if ( ! $element instanceof \DOMElement || SAML_ASSERTION_NS !== $element->namespaceURI || ! in_array( $element->localName, $names, true ) || ! $element->parentNode || ! $element->parentNode->isSameNode( $root ) ) {
		return 'assertion_position';
	}

	return null;
}

/**
 * The IdP signature on the Response's one Assertion, verified and bound to
 * that assertion, or null. The sibling of verified_root_signature() for the
 * Assertion place; `Utils::validateSign()` with the assertion XPath alone
 * trusts whatever its Reference resolves to. Steps, in order:
 *
 * 1. No signature transform outside the allowlist (has_unsafe_signature_transform()).
 * 2. The root is the samlp:Response, with exactly one saml:Assertion child
 *    that has a non-empty `ID`.
 * 3. Exactly one `ds:Signature` is a direct child of that Assertion.
 * 4. Its `SignedInfo` has exactly one `Reference`, whose `URI` is `#` plus
 *    the assertion ID exactly (an empty URI is refused here: on an assertion
 *    signature it would sign the whole message, not the assertion).
 * 5. No other element carries `ID` or `Id` equal to the assertion ID.
 * 6. Utils::validateSign() with the assertion XPath returns strictly `true`,
 *    with the certificate arguments php-saml's Response::isValid() builds.
 *
 * @param \DOMDocument $dom      Validated (decrypted) response.
 * @param array        $idp_data php-saml `Settings::getIdPData()`.
 * @param string|null  $failure  Set on failure: `unsafe_transform`, `wrong_root`,
 *                               `wrong_assertion`, `no_assertion_signature`,
 *                               `multiple_assertion_signatures`, `reference_not_assertion`,
 *                               `duplicate_id`, `signature_invalid`.
 * @return \DOMElement|null The verified `ds:Signature` element.
 */
function verified_assertion_signature( \DOMDocument $dom, array $idp_data, ?string &$failure = null ): ?\DOMElement {
	$failure = null;

	if ( has_unsafe_signature_transform( $dom ) ) {
		$failure = 'unsafe_transform';
		return null;
	}

	$root = $dom->documentElement;

	if ( ! $root || SAML_PROTOCOL_NS !== $root->namespaceURI || 'Response' !== $root->localName ) {
		$failure = 'wrong_root';
		return null;
	}

	$assertions = child_elements( $root, SAML_ASSERTION_NS, 'Assertion' );

	// ID `0`: xmlseclibs resolves Reference `#0` to the whole document (red team 0.15.0 V-I3).
	if ( 1 !== count( $assertions ) || in_array( $assertions[0]->getAttribute( 'ID' ), array( '', '0' ), true ) ) {
		$failure = 'wrong_assertion';
		return null;
	}

	$assertion    = $assertions[0];
	$assertion_id = $assertion->getAttribute( 'ID' );
	$signatures   = child_elements( $assertion, XMLDSIG_NS, 'Signature' );

	if ( ! $signatures ) {
		$failure = 'no_assertion_signature';
		return null;
	}

	if ( count( $signatures ) > 1 ) {
		$failure = 'multiple_assertion_signatures';
		return null;
	}

	$signature   = $signatures[0];
	$signed_info = child_elements( $signature, XMLDSIG_NS, 'SignedInfo' );
	$references  = 1 === count( $signed_info ) ? child_elements( $signed_info[0], XMLDSIG_NS, 'Reference' ) : array();

	if ( 1 !== count( $references ) || '#' . $assertion_id !== $references[0]->getAttribute( 'URI' ) || false !== strpos( $assertion_id, '"' ) ) {
		$failure = 'reference_not_assertion';
		return null;
	}

	// xmlseclibs resolves the Reference to the first element carrying the
	// ID; make that the assertion by making it the only one.
	$xpath = new \DOMXPath( $dom );

	// `id` too: xmlseclibs resolves a Reference by ID, Id or id (verify 0.15.0 r1 I-02).
	foreach ( xpath_nodes( $xpath, '//*[@ID or @Id or @id]' ) as $element ) {
		if ( ! $element->isSameNode( $assertion ) && in_array( $assertion_id, array( $element->getAttribute( 'ID' ), $element->getAttribute( 'Id' ), $element->getAttribute( 'id' ) ), true ) ) {
			$failure = 'duplicate_id';
			return null;
		}
	}

	$multi = ! empty( $idp_data['x509certMulti']['signing'] ) ? $idp_data['x509certMulti']['signing'] : null;

	try {
		$valid = \OneLogin\Saml2\Utils::validateSign(
			$dom,
			$idp_data['x509cert'] ?? null,
			$idp_data['certFingerprint'] ?? null,
			$idp_data['certFingerprintAlgorithm'] ?? 'sha1',
			ASSERTION_SIGNATURE_XPATH,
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

/**
 * Map a signature place's failure to the closed detail vocabulary.
 *
 * @param string $failure   verified_root_signature() or verified_assertion_signature() failure.
 * @param string $no_signed The failure that means "no signature on this element".
 * @return string `unsigned`, `signature_invalid` or `signature_not_bound`.
 */
function covering_failure_detail( string $failure, string $no_signed ): string {
	if ( $no_signed === $failure ) {
		return 'unsigned';
	}

	return 'signature_invalid' === $failure ? 'signature_invalid' : 'signature_not_bound';
}

/**
 * The most telling detail of the failures collected so far: an invalid
 * signature, then a signature not bound to its element, then none at all.
 *
 * @param string[] $failures Details from covering_failure_detail().
 * @return string
 */
function covering_worst_detail( array $failures ): string {
	foreach ( array( 'signature_invalid', 'signature_not_bound' ) as $detail ) {
		if ( in_array( $detail, $failures, true ) ) {
			return $detail;
		}
	}

	return 'unsigned';
}
