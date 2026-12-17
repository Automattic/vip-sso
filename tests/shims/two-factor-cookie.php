<?php
/**
 * Test stand-in for setcookie() as src/two-factor.php calls it.
 *
 * Same idea as sign-in-binding-cookie.php: the plugin calls setcookie()
 * unqualified from WPVIP\SSO\TwoFactor, so PHP resolves this namespaced
 * function first. Records every cookie set, so a test can assert on the name,
 * value and attributes without sending headers from the CLI, and can make it
 * fail the way PHP does once headers were sent ($GLOBALS['__wp_setcookie_fails']).
 * Test-only, never shipped.
 */

namespace WPVIP\SSO\TwoFactor;

/**
 * Record a cookie instead of sending it.
 *
 * @param string $name    Cookie name.
 * @param string $value   Value.
 * @param array  $options Attributes, as PHP 7.3+'s setcookie() takes them.
 * @return bool
 */
function setcookie( $name, $value = '', $options = [] ) {
	if ( ! empty( $GLOBALS['__wp_setcookie_fails'] ) ) {
		return false;
	}

	$GLOBALS['__wp_cookies_set'][] = [ 'name' => $name, 'value' => $value, 'options' => $options ];

	return true;
}
