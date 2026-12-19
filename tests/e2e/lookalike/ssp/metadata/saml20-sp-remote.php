<?php
/**
 * The relying parties of the look-alike IdPs: the four WordPress
 * instances, one per vendor, each configured the way that vendor's IdP is configured
 * by default for a relying party (the vendor's documented default, cited per entry).
 * The file is evaluated on every request, so a spec switching a mode (see
 * web/mode.php) changes the next sign-in with no restart.
 *
 * Switches (lookalike_mode()): sign = assertion | response | both; encrypt = yes | no;
 * algo = sha1 | sha256; nameid = default | transient. Every entry's default is the
 * vendor's default.
 */
require_once '/var/lookalike/lib/lookalike.php';

if ( ! defined( 'LOOKALIKE_SPS' ) ) {
	return;
}

$mode = lookalike_mode( 'entra' );
// Entra: signs the assertion by default (Microsoft Learn, "Single sign-on SAML protocol"
// and the portal's "SAML Certificates" signing option, which offers response, assertion
// or both); NameID from the name identifier claim, whose source is the UPN by default
// ("Customize claims"); no encryption unless a token encryption certificate is uploaded;
// RSA-SHA256.
$entry = lookalike_sp_base( 'entra', LOOKALIKE_SPS['entra'], 'assertion' );
if ( 'transient' === ( $mode['nameid'] ?? 'default' ) ) {
	// Entra can send a transient NameID when the app is set to it: the case where the
	// stable subject has to come from the object identifier claim (plan 3.2).
	$entry['NameIDFormat'] = LOOKALIKE_TRANS;
} else {
	$entry += lookalike_nameid( LOOKALIKE_NAME, LOOKALIKE_EMAIL );
}
$metadata[ 'http://localhost:' . LOOKALIKE_SPS['entra'] . '/' ] = $entry;

$mode = lookalike_mode( 'adfs' );
// AD FS: the relying party's issuance transform rules decide everything, so the NameID
// is the email claim sent as Name ID (the documented "Transform an Incoming Claim" rule).
// Signing: AD FS's SamlResponseSignature setting; the default modeled here is the
// assertion-only signing common on relying parties imported from metadata. When the
// relying party holds an encryption certificate (ours, from SP metadata) AD FS encrypts
// the assertion, AES-128-CBC with the saml2 library's key transport.
$entry = lookalike_sp_base( 'adfs', LOOKALIKE_SPS['adfs'], 'assertion' ) + lookalike_nameid( LOOKALIKE_MAIL, LOOKALIKE_EMAIL );
$cert  = (string) getenv( 'LOOKALIKE_SP_ADFS_CERT' );
if ( 'no' !== ( $mode['encrypt'] ?? 'yes' ) && '' !== $cert ) {
	$entry['assertion.encryption'] = true;
	$entry['keys']                 = array(
		array(
			'type'            => 'X509Certificate',
			'X509Certificate' => $cert,
			'signing'         => false,
			'encryption'      => true,
		),
	);
}
$metadata[ 'http://localhost:' . LOOKALIKE_SPS['adfs'] . '/' ] = $entry;

// Google Workspace: the NameID is the primary email, format unspecified, no attribute
// statement unless the admin maps attributes; "Signed response" is unchecked by default,
// so only the assertion is signed (Google Workspace Admin Help, "Set up your own custom
// SAML application"); RSA-SHA256; no encryption.
$entry                       = lookalike_sp_base( 'google', LOOKALIKE_SPS['google'], 'assertion' ) + lookalike_nameid( 'primary_email', LOOKALIKE_UNSPEC );
$entry['simplesaml.attributes'] = false;
$metadata[ 'http://localhost:' . LOOKALIKE_SPS['google'] . '/' ] = $entry;

$mode = lookalike_mode( 'auth0' );
// Auth0: signatureAlgorithm rsa-sha1 and digestAlgorithm sha1 by default, signResponse
// false, so the assertion is signed (Auth0 docs, "Customize SAML Assertions"); NameID
// from the nameidentifier claim, format unspecified. The signature method is what the
// plugin refuses on; the digest method is whatever the SimpleSAMLphp release's SAML
// library uses with it, and the spec asserts the signature method only.
$entry                       = lookalike_sp_base( 'auth0', LOOKALIKE_SPS['auth0'], 'assertion' ) + lookalike_nameid( LOOKALIKE_NAMEID, LOOKALIKE_UNSPEC );
$entry['signature.algorithm'] = 'sha256' === ( $mode['algo'] ?? 'sha1' ) ? LOOKALIKE_RSA_256 : LOOKALIKE_RSA_SHA1;
$metadata[ 'http://localhost:' . LOOKALIKE_SPS['auth0'] . '/' ] = $entry;

// The spoof IdP: the multi-IdP instance (8107) is its relying party. Signs both the response and the
// assertion with its own key (so only the key can be what the site refuses), NameID from the email claim.
$entry = lookalike_sp_base( 'spoof', LOOKALIKE_SPS['spoof'], 'both' ) + lookalike_nameid( LOOKALIKE_MAIL, LOOKALIKE_EMAIL );
$metadata[ 'http://localhost:' . LOOKALIKE_SPS['spoof'] . '/' ] = $entry;
