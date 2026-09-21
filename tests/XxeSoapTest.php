<?php
/**
 * R1 (test plan): XML external-entity / entity-substitution exposure on the
 * SOAP SLS path.
 *
 * `Security\extract_soap_body_xml()` parses the raw, UNAUTHENTICATED request
 * body from /sso/sls with `LIBXML_NONET | LIBXML_NOENT`, and it runs BEFORE
 * any signature validation (action_sls -> action_sls_soap ->
 * process_soap_logout: parse first, `Utils::validateSign()` second). Because
 * `LIBXML_NOENT` turns entity substitution ON, a pre-auth attacker can make
 * libxml expand entities inside the envelope:
 *
 *   - an internal-entity bomb (billion laughs) -> unauthenticated DoS;
 *   - a `file://` external entity -> blind local-file read (LIBXML_NONET
 *     blocks http(s) SSRF, but not local file reads).
 *
 * These tests assert the SECURE behaviour: the extractor must NOT substitute
 * entities. They FAIL against the current code (NOENT present) - that failure
 * IS the finding - and PASS once `LIBXML_NOENT` is dropped from the
 * attacker-facing parse (and, defence-in-depth, from soap_envelope()).
 *
 * `extract_soap_body_xml()` and `soap_envelope()` are pure DOM functions, so
 * this is a precise, deterministic repro at the unit level; the companion
 * e2e (tests/e2e/specs/xxe-soap-sls.spec.js) is only a live DoS-resilience
 * guard, because the SLS HTTP response is a constant signature-rejection
 * whether or not entities expanded - a blind sink a black-box test can't read.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\extract_soap_body_xml;
use function WPVIP\SSO\Security\soap_envelope;

class XxeSoapTest extends TestCase {

	/** @var string[] temp files to clean up */
	private $tmp = [];

	protected function tearDown(): void {
		foreach ( $this->tmp as $path ) {
			if ( is_file( $path ) ) {
				unlink( $path );
			}
		}
		$this->tmp = [];
	}

	/**
	 * An internal entity referenced inside the SOAP body must not be
	 * substituted. If it is, the same mechanism scales to a billion-laughs
	 * expansion on an unauthenticated endpoint.
	 */
	public function test_internal_entity_in_the_body_is_not_substituted(): void {
		$canary   = 'XXE_CANARY_INTERNAL_' . uniqid();
		$envelope = <<<XML
<?xml version="1.0"?>
<!DOCTYPE soap:Envelope [ <!ENTITY xxe "$canary"> ]>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_x" Version="2.0">
      <saml:Issuer>http://idp.example/</saml:Issuer>
      <saml:NameID>&xxe;</saml:NameID>
    </samlp:LogoutRequest>
  </soap:Body>
</soap:Envelope>
XML;

		$extracted = extract_soap_body_xml( $envelope );

		$this->assertStringNotContainsString(
			$canary,
			$extracted,
			'entity was substituted: the SLS parse expands entities on unauthenticated, pre-signature input (LIBXML_NOENT)'
		);
	}

	/**
	 * A `file://` external entity must not be resolved into the parsed
	 * document. Uses a real temp file with a unique marker so the assertion
	 * is deterministic: if the marker appears in the extracted XML, the
	 * endpoint read a local file for an unauthenticated caller.
	 */
	public function test_external_file_entity_is_not_resolved(): void {
		$marker = 'XXE_CANARY_FILE_' . uniqid();
		$path   = tempnam( sys_get_temp_dir(), 'vipssoxxe' );
		file_put_contents( $path, $marker );
		$this->tmp[] = $path;

		$envelope = <<<XML
<?xml version="1.0"?>
<!DOCTYPE soap:Envelope [ <!ENTITY xxe SYSTEM "file://$path"> ]>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_x" Version="2.0">
      <saml:Issuer>http://idp.example/</saml:Issuer>
      <saml:NameID>&xxe;</saml:NameID>
    </samlp:LogoutRequest>
  </soap:Body>
</saml:Envelope>
XML;
		// Note: closing tag intentionally left as-is by libxml's recovery;
		// what matters is whether the entity resolves, not strict validity.
		$envelope = str_replace( '</saml:Envelope>', '</soap:Envelope>', $envelope );

		$extracted = extract_soap_body_xml( $envelope );

		$this->assertStringNotContainsString(
			$marker,
			$extracted,
			'external file:// entity was resolved: unauthenticated local-file read via the SLS SOAP endpoint'
		);
	}

	/**
	 * A nested internal-entity ("billion laughs") document must not expand.
	 * Kept small so a regression that reintroduces NOENT fails the assertion
	 * rather than hanging the suite; the point is that NO expansion happens,
	 * which is what stops the DoS at the root.
	 */
	public function test_nested_entities_do_not_expand(): void {
		$envelope = <<<XML
<?xml version="1.0"?>
<!DOCTYPE soap:Envelope [
  <!ENTITY a "AAAAAAAAAA">
  <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
  <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
]>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_x" Version="2.0">
      <saml:NameID>&c;</saml:NameID>
    </samlp:LogoutRequest>
  </soap:Body>
</soap:Envelope>
XML;

		$extracted = extract_soap_body_xml( $envelope );

		// With substitution off, no run of 100+ 'A's can appear; with it on,
		// &c; expands to 1,000 of them (and scales exponentially per level).
		$this->assertDoesNotMatchRegularExpression(
			'/A{100,}/',
			$extracted,
			'nested entities expanded: billion-laughs DoS is reachable pre-auth on the SLS endpoint'
		);
	}

	/**
	 * Defence in depth: the envelope builder wraps our own generated message,
	 * but it should not substitute entities either, so a message that ever
	 * carried one cannot be weaponised on the way back out.
	 */
	public function test_soap_envelope_builder_does_not_substitute_entities(): void {
		$canary  = 'XXE_CANARY_ENVELOPE_' . uniqid();
		$message = <<<XML
<?xml version="1.0"?>
<!DOCTYPE r [ <!ENTITY e "$canary"> ]>
<r>&e;</r>
XML;

		$out = soap_envelope( $message );

		$this->assertStringNotContainsString(
			$canary,
			$out,
			'soap_envelope() substituted an entity while re-wrapping a message'
		);
	}
}
