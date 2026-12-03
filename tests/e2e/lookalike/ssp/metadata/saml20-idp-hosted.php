<?php
/**
 * The four hosted IdPs of the look-alike (PA-vip-sso-186), one per virtual host.
 * SimpleSAMLphp picks the IdP from the request's Host header (without the port), so
 * entra.localhost, adfs.localhost, google.localhost and auth0.localhost are four IdPs
 * with four entity IDs, four signing keys (generated at container start) and one user
 * list. Everything vendor-specific lives per service provider in saml20-sp-remote.php,
 * because that is where the vendor's configuration for a relying party lives too.
 */
require_once '/var/lookalike/lib/lookalike.php';

if ( ! defined( 'LOOKALIKE_IDPS' ) ) {
	return;
}

foreach ( LOOKALIKE_IDPS as $name => $idp ) {
	// The array key is the entity ID; `host` is what picks this IdP for a request.
	$metadata[ $idp['entity_id'] ] = array(
		'host'        => $idp['host'],
		'privatekey'  => $name . '.key',
		'certificate' => $name . '.crt',
		'auth'        => 'lookalike-users',
		// No attribute is limited or added behind the user record's back.
		'attributes.NameFormat' => 'urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified',
	);
}
