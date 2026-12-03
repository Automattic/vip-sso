<?php
/**
 * Test stand-in for upstream's HumanMade\SimpleSaml\instance() factory: the
 * replay-protection filter reads the last processed assertion from it.
 */

namespace HumanMade\SimpleSaml;

function instance() {
	return $GLOBALS['__saml_instance'] ?? false;
}

/**
 * Upstream's get_attribute_map() (inc/namespace.php), same defaults and the
 * same filter (PA-vip-sso-182 reads the map the way a sign-in builds it).
 */
function get_attribute_map() {
	$map = [
		'user_login' => 'email',
		'user_email' => 'email',
		'first_name' => 'firstName',
		'last_name'  => 'lastName',
	];

	return apply_filters( 'wpsimplesaml_attribute_mapping', $map );
}
