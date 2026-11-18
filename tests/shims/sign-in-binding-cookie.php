<?php
/**
 * Test stand-in for setcookie() as src/sign-in-binding.php calls it.
 *
 * The plugin calls setcookie() unqualified from WPVIP\SSO\Security, so PHP
 * resolves this namespaced function first and falls back to the global one
 * only when it does not exist (it always does in the unit suite). Records
 * every cookie the code sets, so tests can assert on the name, value and
 * attributes without sending headers from the CLI, or fails as PHP's does once
 * headers were sent ($GLOBALS['__wp_setcookie_fails']). Test-only, never shipped.
 */

namespace WPVIP\SSO\Security;

/**
 * Record a cookie instead of sending it.
 *
 * @param string $name    Cookie name.
 * @param string $value   Value.
 * @param array  $options Attributes, as PHP 7.3+'s setcookie() takes them.
 * @return bool
 */
function setcookie( $name, $value = '', $options = [] ) {
	// A test that sets __wp_setcookie_fails sees what PHP does once headers were sent: nothing set, false.
	if ( ! empty( $GLOBALS['__wp_setcookie_fails'] ) ) {
		return false;
	}

	$GLOBALS['__wp_cookies_set'][] = [ 'name' => $name, 'value' => $value, 'options' => $options ];
	return true;
}
