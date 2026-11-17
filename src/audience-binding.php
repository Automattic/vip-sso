<?php
/**
 * Every accepted sign-in assertion must be bound to this service provider
 * and this ACS (PA-vip-sso-038, review item I-8).
 *
 * THE GAP. php-saml checks an assertion's AudienceRestriction and its bearer
 * SubjectConfirmationData Recipient only when they are present. With
 * wantMessagesSigned off (the default) the Response envelope is unsigned, so
 * its Destination binds nothing; what ties an IdP-signed assertion to this
 * site is the Audience and the Recipient inside the signed assertion. An
 * assertion with neither, issued by the same IdP for another service, would
 * be accepted here.
 *
 * THE CHECK (require_assertion_binding()). On the document php-saml just
 * validated, decrypted when the assertion was encrypted:
 *
 * - At least one non-empty Audience under Conditions/AudienceRestriction,
 *   php-saml's own reading (getAudiences()); none is `missing_audience`.
 *   php-saml already refuses a set of Audience values that does not include
 *   this SP's entityId. It reads every AudienceRestriction as one list, so in
 *   addition each AudienceRestriction must name this SP's entityId itself
 *   (SAML core 2.5.1.4: every restriction must hold); one that does not is
 *   `wrong_audience`.
 * - Every SubjectConfirmationData php-saml could accept as the bearer
 *   confirmation (a SubjectConfirmation with no Method or the bearer Method,
 *   its first SubjectConfirmationData, as php-saml selects them) carries a
 *   non-empty Recipient; one that does not is `missing_recipient`. A
 *   Recipient that is not byte-for-byte equal to this site's ACS URL (the
 *   assertionConsumerService url of the php-saml instance that processed the
 *   response), or to that URL with exactly one trailing slash added or, when
 *   the configured URL ends in one, taken away (some IdPs normalize the ACS
 *   URL either way; same endpoint, verify r2 G-02, PA-vip-sso-152), is
 *   `recipient_mismatch` (PA-vip-sso-051, red-team 0.8.0 V-10). So exactly
 *   two strings are ever accepted (acceptable_recipients()): for the
 *   canonical `<site>/sso/verify`, that and `<site>/sso/verify/`.
 *   php-saml's own comparison is a substring test (`strpos( $recipient,
 *   $currentURL )`, Response.php), so a Recipient that merely contains the
 *   address passes it; this check is the exact one (plus the one trailing slash). On a multisite network
 *   the instance is the one on the site that consumes the forwarded
 *   response, so the Recipient is compared with that site's ACS URL.
 * - No php-saml instance, no document, or no assertion in it: refused,
 *   `assertion_unreadable`. The check cannot be skipped by its own blind spot.
 * - Only with VIP_SAML_REJECT_UNSOLICITED on, and after the checks above: the
 *   assertion's bearer SubjectConfirmationData must carry an InResponseTo
 *   equal to the Response's, or the refusal is `unbound_assertion`
 *   (assertion_is_bound_to_request(), src/sign-in-binding.php).
 *
 * A refusal is refuse_sign_in(): HTTP 400, the uniform sign-in message, and a
 * `sign_in_response_refused` audit line with the reason. It runs on
 * `wpsimplesaml_match_user` at priority 2. Upstream applies that filter only
 * after processResponse() succeeded and before it looks up or creates the
 * account, so no account is matched, created, or signed in. Priority 2 is
 * ahead of every callback that reads or writes state: replay protection (5)
 * would otherwise record the refused assertion as consumed. The one
 * callback before it, note_saml_authentication() at 1, only sets a flag for
 * this request.
 *
 * THE ESCAPE HATCH. VIP_SAML_ALLOW_MISSING_AUDIENCE
 * (`WPVIP_SSO_ALLOW_MISSING_AUDIENCE` on VIP) tolerates a missing Audience or
 * Recipient, and writes a `sign_in_response_warning` audit line every time it
 * does. It never tolerates `wrong_audience`, `recipient_mismatch` or
 * `assertion_unreadable`: a Recipient that is present must equal the ACS URL. Read
 * from a constant, VIP_SSO_CONFIG, or an environment variable only: env()
 * never asks the `vip_simple_saml_config_source` filter for it.
 */

namespace WPVIP\SSO\Security;

use function WPVIP\SSO\env;

/** SAML 2.0 bearer subject confirmation method. */
const BEARER_METHOD = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';

/**
 * `wpsimplesaml_match_user` callback at priority 2: refuse an assertion that
 * is not bound to this SP (Audience) and this ACS (Recipient). See the file
 * header for the rules.
 *
 * @param \WP_User|null|false $user       User resolved by an earlier callback, passed through.
 * @param string              $email      Unused.
 * @param array               $attributes Unused.
 * @param string              $name_id    Unused.
 * @return \WP_User|null|false Unchanged from $user.
 */
function require_assertion_binding( $user, $email = '', $attributes = array(), $name_id = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	$auth    = saml_auth();
	$sp_data = $auth ? (array) $auth->getSettings()->getSPData() : array();
	$xml     = $auth ? (string) $auth->getLastResponseXML() : '';
	$missing = assertion_binding_findings(
		$xml,
		(string) ( $sp_data['entityId'] ?? '' ),
		(string) ( $sp_data['assertionConsumerService']['url'] ?? '' )
	);

	foreach ( array( 'assertion_unreadable', 'wrong_audience', 'recipient_mismatch' ) as $always ) {
		if ( in_array( $always, $missing, true ) ) {
			refuse_sign_in( $always );
		}
	}

	foreach ( $missing as $reason ) {
		if ( ! allows_missing_audience() ) {
			refuse_sign_in( $reason );
		}

		log_event( 'sign_in_response_warning', array( 'reason' => $reason . '_allowed' ) );
	}

	// With VIP_SAML_REJECT_UNSOLICITED on, the signed assertion itself must
	// name the request it answers (src/sign-in-binding.php, PA-vip-sso-095).
	// Last, so every audience and recipient refusal keeps its own reason.
	if ( rejects_unsolicited() && ! assertion_is_bound_to_request( $xml ) ) {
		refuse_sign_in( 'unbound_assertion' );
	}

	return $user;
}

/**
 * What binds, or fails to bind, the assertion in a processed Response to
 * this SP. Pure: no WordPress calls, no audit line.
 *
 * @param string $xml       Response document as php-saml validated it (decrypted).
 * @param string      $entity_id This SP's entityId.
 * @param string|null $acs_url   This site's ACS URL. A present Recipient must be one
 *                               of acceptable_recipients(); null skips the comparison.
 * @return string[] Zero or more of `assertion_unreadable`, `wrong_audience`,
 *                  `missing_audience`, `missing_recipient`, `recipient_mismatch`,
 *                  in that order.
 */
function assertion_binding_findings( $xml, $entity_id, $acs_url = null ) {
	$dom = new \DOMDocument();

	if ( '' === $xml || ! @$dom->loadXML( $xml, LIBXML_NONET ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- unreadable input is refused below.
		return array( 'assertion_unreadable' );
	}

	$xpath = new \DOMXPath( $dom );
	$xpath->registerNamespace( 'samlp', 'urn:oasis:names:tc:SAML:2.0:protocol' );
	$xpath->registerNamespace( 'saml', 'urn:oasis:names:tc:SAML:2.0:assertion' );

	// php-saml accepts exactly one assertion, directly under the Response
	// root; check every one there so a future relaxation cannot hide one.
	$assertions = $xpath->query( '/samlp:Response/saml:Assertion' );

	if ( ! $assertions || 0 === $assertions->length ) {
		return array( 'assertion_unreadable' );
	}

	$findings   = array();
	$recipients = null === $acs_url ? array() : acceptable_recipients( (string) $acs_url );

	foreach ( $assertions as $assertion ) {
		$audiences    = 0;
		$restrictions = $xpath->query( 'saml:Conditions/saml:AudienceRestriction', $assertion );

		foreach ( false === $restrictions ? array() : $restrictions as $restriction ) {
			$names = array();

			foreach ( xpath_nodes( $xpath, 'saml:Audience', $restriction ) as $audience ) {
				$value = trim( $audience->textContent );

				if ( ! empty( $value ) ) {
					$names[] = $value;
				}
			}

			$audiences += count( $names );

			// php-saml compares the trimmed values strictly; so does this.
			if ( $names && ! in_array( (string) $entity_id, $names, true ) ) {
				$findings[] = 'wrong_audience';
			}
		}

		if ( 0 === $audiences ) {
			$findings[] = 'missing_audience';
		}

		foreach ( xpath_nodes( $xpath, 'saml:Subject/saml:SubjectConfirmation', $assertion ) as $confirmation ) {
			if ( $confirmation->hasAttribute( 'Method' ) && BEARER_METHOD !== $confirmation->getAttribute( 'Method' ) ) {
				continue;
			}

			// The element php-saml reads: the first by local name.
			$data = $confirmation->getElementsByTagName( 'SubjectConfirmationData' )->item( 0 );

			if ( ! $data instanceof \DOMElement ) {
				continue;
			}

			$recipient = $data->getAttribute( 'Recipient' );

			if ( empty( $recipient ) ) {
				$findings[] = 'missing_recipient';
			} elseif ( null !== $acs_url && ! in_array( $recipient, $recipients, true ) ) {
				// php-saml only tests that the Recipient contains the address.
				// The exact ACS URL, or that URL with or without its one
				// trailing slash (the same endpoint), is accepted; nothing
				// else (G-02, PA-vip-sso-152).
				$findings[] = 'recipient_mismatch';
			}
		}
	}

	$order = array( 'assertion_unreadable', 'wrong_audience', 'missing_audience', 'missing_recipient', 'recipient_mismatch' );

	return array_values( array_intersect( $order, $findings ) );
}

/**
 * The only Recipient values accepted for an ACS URL: the URL without its one
 * trailing slash, and that URL plus one slash. Byte-for-byte strings, never
 * parsed or normalized, so nothing else about the URL may differ.
 *
 * At most one slash is set aside, never a run of them: `/sso/verify` and
 * `/sso/verify/` both give that pair, and a configured `/sso/verify//` gives
 * `/sso/verify/` and `/sso/verify//`, not the bare URL. An empty ACS URL (a
 * broken config) gives nothing, so every present Recipient is refused.
 *
 * @param string $acs_url The configured ACS URL.
 * @return string[] Two strings, or none for an empty URL.
 */
function acceptable_recipients( string $acs_url ): array {
	$bare = '/' === substr( $acs_url, -1 ) ? substr( $acs_url, 0, -1 ) : $acs_url;

	if ( '' === $bare ) {
		return array();
	}

	return array( $bare, $bare . '/' );
}

/**
 * Whether the escape hatch VIP_SAML_ALLOW_MISSING_AUDIENCE
 * (`WPVIP_SSO_ALLOW_MISSING_AUDIENCE` on VIP) is on: accept a sign-in
 * assertion with no Audience or no bearer Recipient, audited on every use.
 * Off unless set to exactly `true` (boolean, or the string `true` or `1`,
 * case and surrounding space ignored), like VIP_SAML_ALLOW_UNAUTHENTICATED_CBC:
 * the dangerous value is the enabled one. Read per request from a constant,
 * VIP_SSO_CONFIG, or an environment variable (including a VIP Dashboard
 * one); env() never asks the `vip_simple_saml_config_source` filter for it,
 * and there is no settings-screen control.
 *
 * @return bool
 */
function allows_missing_audience() {
	$value = env( 'VIP_SAML_ALLOW_MISSING_AUDIENCE' );

	if ( is_bool( $value ) ) {
		return $value;
	}

	return is_scalar( $value ) && in_array( strtolower( trim( (string) $value ) ), array( 'true', '1' ), true );
}
