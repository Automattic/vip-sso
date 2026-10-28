<?php
/**
 * S5: how many of a run's replay claims still exist. Reads the assertion IDs
 * bin/run.sh extracted into /pools/replay-ids.txt and asks the plugin's own
 * store (Store\is_claimed(), src/store.php) whether each ID is still claimed in
 * the replay table. The claim is a row in the database, never cached, so the
 * answer does not depend on memcached; S5 keeps asking so a regression to a
 * cached store shows. Run in a fresh process, so it sees the database and not
 * a request's own memory.
 *
 *   bin/wp eval-file /seed/replay-survivors.php
 *
 * Prints "<claimed>/<total>". A claim that cannot be read (is_claimed() is
 * null) counts as gone.
 *
 * Test fixture only - never deployed. Acts only on the load stack
 * (VIP_SSO_LOAD, defined by stack/wp/wp-config.php).
 */
if ( ! defined( 'VIP_SSO_LOAD' ) || true !== VIP_SSO_LOAD ) {
	return;
}

if ( ! function_exists( 'WPVIP\SSO\Store\is_claimed' ) ) {
	fwrite( STDERR, "The replay store is not loaded: this harness needs a plugin with src/store.php.\n" );
	exit( 1 );
}

$ids   = array_filter( array_map( 'trim', file( '/pools/replay-ids.txt' ) ) );
$alive = 0;
foreach ( $ids as $id ) {
	if ( true === \WPVIP\SSO\Store\is_claimed( \WPVIP\SSO\Store\KIND_ASSERTION, $id ) ) {
		++$alive;
	}
}
echo $alive . '/' . count( $ids );
