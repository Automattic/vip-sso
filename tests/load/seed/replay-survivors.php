<?php
/**
 * S5: how many of a run's replay-protection records still exist. Reads the
 * assertion IDs bin/run.sh extracted into /pools/replay-ids.txt and checks
 * the record Security\\is_replayed_assertion() writes for each, in either
 * store: the original site transient (vip_saml_seen_<md5(id)>) or the
 * options-table claim row that replaced it (_transient_vip_sso_seen_<md5>,
 * fix/replay-store). Run in a fresh process, so it sees the persistent
 * cache or the database, not a request's own memory.
 *
 *   bin/wp eval-file /seed/replay-survivors.php
 *
 * Test fixture only - never deployed. Acts only on the load stack
 * (VIP_SSO_LOAD, defined by stack/wp/wp-config.php).
 */
if ( ! defined( 'VIP_SSO_LOAD' ) || true !== VIP_SSO_LOAD ) {
	return;
}

$ids   = array_filter( array_map( 'trim', file( '/pools/replay-ids.txt' ) ) );
$alive = 0;
foreach ( $ids as $id ) {
	$h = md5( $id );
	if ( get_site_transient( 'vip_saml_seen_' . $h ) || get_option( '_transient_vip_sso_seen_' . $h ) ) {
		++$alive;
	}
}
echo $alive . '/' . count( $ids );
