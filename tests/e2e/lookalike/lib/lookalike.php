<?php
/**
 * Shared definitions for the look-alike IdP: the four IdPs, the
 * service providers that may use them, and the per-IdP "mode" a spec can switch.
 *
 * Test fixture only, never deployed. It runs inside the look-alike IdP container,
 * which only the e2e stack starts, and returns early unless that container was
 * started with VIP_SSO_E2E=1 (docker-compose.yml sets it).
 */
if ( '1' !== getenv( 'VIP_SSO_E2E' ) ) {
	return;
}

/** The fixed test tenant of the Entra-like IdP. A made-up GUID; it names nothing real. */
const LOOKALIKE_ENTRA_TENANT = '7c0b1a52-3d8e-4f6a-9b21-5e4d8c0a6f13';

/**
 * The hosted IdPs, keyed by short name. `host` is the virtual host SimpleSAMLphp
 * matches on (the browser reaches *.localhost with no DNS); `entity_id` is what the
 * vendor's own IdP puts in Issuer and metadata, so the plugin's profile detection
 * and issuer checks see the real shape.
 *
 * - entra:  sts.windows.net/<tenant>/ (Microsoft Learn, "Single sign-on SAML protocol" and
 *           "Customize claims").
 * - adfs:   http://<fqdn>/adfs/services/trust (Microsoft Learn, AD FS Federation Metadata).
 * - google: https://accounts.google.com/o/saml2?idpid=<id> (Google Workspace Admin Help,
 *           "Set up your own custom SAML application").
 * - auth0:  urn:<tenant>.auth0.com (Auth0 docs, "Configure Auth0 as SAML identity provider").
 */
const LOOKALIKE_IDPS = array(
	'entra'  => array(
		'host'      => 'entra.localhost',
		'entity_id' => 'https://sts.windows.net/' . LOOKALIKE_ENTRA_TENANT . '/',
	),
	'adfs'   => array(
		'host'      => 'adfs.localhost',
		'entity_id' => 'http://adfs.example.test/adfs/services/trust',
	),
	'google' => array(
		'host'      => 'google.localhost',
		'entity_id' => 'https://accounts.google.com/o/saml2?idpid=C0e2elook',
	),
	'auth0'  => array(
		'host'      => 'auth0.localhost',
		'entity_id' => 'urn:e2e-lookalike.auth0.com',
	),
	// Not a vendor: the "wrong key, right issuer" IdP of the 0.18.0 multi-IdP specs. It claims
	// Keycloak realm vip-e2e's entity ID and signs with its own key, so a response from it
	// is exactly what an attacker with an IdP of their own can produce (plan 10.2).
	'spoof'  => array(
		'host'      => 'spoof.localhost',
		'entity_id' => 'http://localhost:8091/realms/vip-e2e',
	),
);

/** The WordPress instances (service providers): one per IdP, entity ID = home URL with a slash. */
const LOOKALIKE_SPS = array(
	'entra'  => 8210,
	'adfs'   => 8211,
	'google' => 8212,
	'auth0'  => 8213,
	'spoof'  => 8107,
);

/** What a spec may switch for one IdP, and the values each switch accepts. Anything else is refused. */
const LOOKALIKE_MODE_KEYS = array(
	'sign'    => array( 'assertion', 'response', 'both' ),
	'encrypt' => array( 'yes', 'no' ),
	'algo'    => array( 'sha1', 'sha256' ),
	'nameid'  => array( 'default', 'transient' ),
	'slo'     => array( 'signed', 'unsigned' ),
);

/**
 * The mode a spec last set for one IdP (an empty array when none). Read on every
 * request: SimpleSAMLphp includes its metadata files per request, so a switch takes
 * effect on the next sign-in with no restart.
 *
 * @param string $name IdP short name.
 * @return array<string,string>
 */
function lookalike_mode( $name ) {
	$file = '/var/lookalike/modes/' . preg_replace( '/[^a-z0-9]/', '', (string) $name ) . '.json';
	$data = is_file( $file ) ? json_decode( (string) file_get_contents( $file ), true ) : array();

	return is_array( $data ) ? $data : array();
}

/**
 * Base64 body of a PEM certificate file, no header lines, as SimpleSAMLphp wants it.
 *
 * @param string $file Path.
 * @return string
 */
function lookalike_cert_body( $file ) {
	$pem = is_file( $file ) ? (string) file_get_contents( $file ) : '';

	return preg_replace( '/-----(BEGIN|END) CERTIFICATE-----|\s+/', '', $pem );
}

const LOOKALIKE_POST     = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
const LOOKALIKE_REDIRECT = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';
const LOOKALIKE_RSA_SHA1 = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
const LOOKALIKE_RSA_256  = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
const LOOKALIKE_EMAIL    = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
const LOOKALIKE_UNSPEC   = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';
const LOOKALIKE_TRANS    = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';
const LOOKALIKE_NAME     = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name';
const LOOKALIKE_MAIL     = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress';
const LOOKALIKE_NAMEID   = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier';

/**
 * What every entry shares: where the relying party takes responses and logout
 * messages, and which element is signed.
 *
 * @param string $name IdP short name.
 * @param int    $port The WordPress instance's port.
 * @param string $sign Default signing: assertion, response or both.
 * @return array
 */
function lookalike_sp_base( $name, $port, $sign ) {
	$mode = lookalike_mode( $name );
	$sign = $mode['sign'] ?? $sign;
	$base = 'http://localhost:' . $port . '/';

	return array(
		'AssertionConsumerService' => array( array( 'Binding' => LOOKALIKE_POST, 'Location' => $base . 'sso/verify', 'index' => 0 ) ),
		'SingleLogoutService'      => array( array( 'Binding' => LOOKALIKE_REDIRECT, 'Location' => $base . 'sso/sls' ) ),
		'saml20.sign.response'     => in_array( $sign, array( 'response', 'both' ), true ),
		'saml20.sign.assertion'    => in_array( $sign, array( 'assertion', 'both' ), true ),
		'signature.algorithm'      => LOOKALIKE_RSA_256,
		'validate.authnrequest'    => false,
	);
}

/**
 * A NameID built from one attribute of the user record, in one format, for this
 * relying party only.
 *
 * @param string $attribute Attribute name that holds the value.
 * @param string $format    NameID format.
 * @return array NameIDFormat and authproc options for a metadata entry.
 */
function lookalike_nameid( $attribute, $format ) {
	return array(
		'NameIDFormat' => $format,
		'authproc'     => array(
			10 => array(
				'class'                => 'saml:AttributeNameID',
				'identifyingAttribute' => $attribute,
				'Format'               => $format,
			),
		),
	);
}

