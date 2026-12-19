<?php
/**
 * The look-alike IdP's users: a static list, one password for all
 * (a test value, like the Keycloak realm export's). Attribute NAMES are exactly what
 * the vendor's IdP puts on the wire for the documented default configuration, so
 * nothing is renamed on the way out. Values are made up.
 *
 * Entra: Microsoft Learn, "Customize claims issued in the SAML token" lists the
 * default claims (name = UPN, givenname, surname, emailaddress, tenantid,
 * objectidentifier, displayname, identityprovider, authnmethodsreferences) and, for
 * group claims, the groups claim carrying object ID GUIDs; for a user in more than 150
 * groups it omits the groups claim and adds groups.link ("Configure group claims").
 * AD FS: claims exist only because the relying party's issuance transform rules send
 * them ("Create a Rule to Send LDAP Attributes as Claims" and "Create a Rule to
 * Transform an Incoming Claim"), so the list below is what the documented rules send.
 * Google: sends the primary email as the NameID and no attributes unless the admin maps
 * some. Auth0: default profile mappings (nameidentifier, emailaddress, name).
 */
$pw = 'lookalike-pass';

$tenant = '7c0b1a52-3d8e-4f6a-9b21-5e4d8c0a6f13';
$ms     = 'http://schemas.microsoft.com/identity/claims/';
$soap   = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/';
$groups = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups';

/** Entra's claims for a user. */
$entra = static function ( $login, $first, $last, $oid, array $group_ids ) use ( $ms, $soap, $groups, $tenant ) {
	$claims = array(
		$soap . 'name'                            => array( $login . '@example.test' ),
		$soap . 'emailaddress'                    => array( $login . '@example.test' ),
		$soap . 'givenname'                       => array( $first ),
		$soap . 'surname'                         => array( $last ),
		$ms . 'displayname'                       => array( $first . ' ' . $last ),
		$ms . 'objectidentifier'                  => array( $oid ),
		$ms . 'tenantid'                          => array( $tenant ),
		$ms . 'identityprovider'                  => array( 'https://sts.windows.net/' . $tenant . '/' ),
		'http://schemas.microsoft.com/claims/authnmethodsreferences' => array( 'http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password' ),
	);

	if ( $group_ids ) {
		$claims[ $groups ] = $group_ids;
	} else {
		// More than 150 groups: Entra drops the groups claim and sends a pointer to the
		// Graph lookup instead (value shape from the Microsoft Learn page above).
		$claims['http://schemas.microsoft.com/claims/groups.link'] = array( 'https://graph.windows.net/' . $tenant . '/users/' . $oid . '/getMemberObjects' );
	}

	return $claims;
};

$entra_editors = 'c4a8e1b0-2f3d-4a57-8d96-1b7c5e9a0d42';

/** AD FS's claims under the documented rules: email, given name, surname, role. */
$adfs = static function ( $login, $first, $last, $role ) use ( $soap ) {
	return array(
		$soap . 'emailaddress'                    => array( $login . '@example.test' ),
		$soap . 'givenname'                       => array( $first ),
		$soap . 'surname'                         => array( $last ),
		'http://schemas.microsoft.com/ws/2008/06/identity/claims/role' => array( $role ),
	);
};

$config = array(
	'lookalike-users' => array(
		'exampleauth:UserPass',

		// Entra-like.
		'entra-user:' . $pw     => $entra( 'entra-user', 'Enid', 'Tenant', 'a1e3c5d7-0b2f-4c68-9e1a-3d5f7b9c1e20', array( $entra_editors ) ),
		'entra-oid-user:' . $pw => $entra( 'entra-oid-user', 'Oren', 'Object', 'b2f4d6e8-1c3a-4d79-8f2b-4e6a8c0d2f31', array( $entra_editors ) ),
		'entra-overage:' . $pw  => $entra( 'entra-overage', 'Olive', 'Overage', 'c3a5e7f9-2d4b-4e8a-9a3c-5f7b9d1e3a42', array() ),
		'entra-slo-user:' . $pw => $entra( 'entra-slo-user', 'Sloane', 'Logout', 'd4b6f8a0-3e5c-4f9b-8b4d-6a8c0e2f4b53', array( $entra_editors ) ),

		// AD FS-like.
		'adfs-user:' . $pw      => $adfs( 'adfs-user', 'Adele', 'Federation', 'CMS-Editors' ),
		'adfs-slo-user:' . $pw  => $adfs( 'adfs-slo-user', 'Sasha', 'Logout', 'CMS-Editors' ),

		// Google-like: the NameID is the primary email, no attributes at all. The
		// record holds the email under a private key; the SP entry reads it for the
		// NameID and releases no attributes.
		'google-user:' . $pw    => array( 'primary_email' => array( 'google-user@example.test' ) ),

		// The spoof IdP's user: the address of an account that already exists on the multi-IdP
		// instance (multi-idp-wrong-issuer.spec.js), asserting an administrator group.
		'spoof-user:' . $pw     => array(
			$soap . 'emailaddress' => array( 'mi-victim@example.test' ),
			'groups'               => array( 'CMS-Admins' ),
		),

		// Auth0-like: default profile mappings.
		'auth0-user:' . $pw     => array(
			$soap . 'nameidentifier' => array( 'auth0|e2elookalike001' ),
			$soap . 'emailaddress'   => array( 'auth0-user@example.test' ),
			$soap . 'name'           => array( 'Auri Zero' ),
		),
	),
);
