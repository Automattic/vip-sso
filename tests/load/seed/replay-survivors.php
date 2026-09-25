<?php
/**
 * S5: how many of a run's replay-protection records still exist. Reads the
 * assertion IDs bin/run.sh extracted into /pools/replay-ids.txt and checks
 * the site transient Security\\is_replayed_assertion() writes for each
 * (vip_saml_seen_<md5(id)>). Run in a fresh process, so it sees the
 * persistent cache (or the options table), not a request's own memory.
 *
 *   bin/wp eval-file /seed/replay-survivors.php
 */
$ids   = array_filter( array_map( 'trim', file( '/pools/replay-ids.txt' ) ) );
$alive = 0;
foreach ( $ids as $id ) {
	if ( get_site_transient( 'vip_saml_seen_' . md5( $id ) ) ) {
		++$alive;
	}
}
echo $alive . '/' . count( $ids );
