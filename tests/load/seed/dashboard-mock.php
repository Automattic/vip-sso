<?php
/**
 * Stand-in for the VIP Public API (GraphQL) for the VIP SSO load harness
 * (S6). Answers the two named queries src/dashboard.php sends:
 *
 *   VipSamlDashboardConfig  the organization's IdP (the harness test IdP)
 *   VipSamlDashboardRoles   LOAD_DASHBOARD_USERS members, paged by `first`
 *                           with an opaque cursor, like the real API
 *
 * Member n is user<n>@perf.test (the seeded users), org role admin for every
 * tenth member and member otherwise, plus one application role on app 77,
 * so the snapshot carries realistic per-user payload.
 *
 * Test fixture only - never deployed. It runs standalone (php -S, no
 * wp-config), so the load stack's compose file hands it VIP_SSO_LOAD=1 in
 * its container environment; without that it answers nothing.
 */

if ( '1' !== getenv( 'VIP_SSO_LOAD' ) ) {
	return;
}

const TOKEN  = 'load-dashboard-token';
const ORG_ID = 4242;
const APP_ID = 77;

function respond( $body ) {
	header( 'Content-Type: application/json' );
	echo json_encode( $body );
	exit;
}

$body      = json_decode( (string) file_get_contents( 'php://input' ), true );
$query     = (string) ( $body['query'] ?? '' );
$variables = (array) ( $body['variables'] ?? [] );

if ( ( getallheaders()['Authorization'] ?? '' ) !== 'Bearer ' . TOKEN ) {
	http_response_code( 401 );
	respond( [ 'errors' => [ [ 'message' => 'bad token' ] ] ] );
}

if ( (int) ( $variables['orgId'] ?? 0 ) !== ORG_ID ) {
	respond( [ 'data' => [ 'organization' => null ] ] );
}

if ( false !== strpos( $query, 'VipSamlDashboardConfig' ) ) {
	$cert = preg_replace( '/-----[^-]+-----|\s+/', '', (string) @file_get_contents( '/keys/idp.crt' ) );
	respond( [ 'data' => [ 'organization' => [
		'id'                => ORG_ID,
		'name'              => 'Load Org',
		'enforceSSOAccess'  => true,
		'identityProviders' => [ 'nodes' => [ [
			'id'                   => 11,
			'displayName'          => 'Perf IdP',
			'slug'                 => 'perf-idp',
			'provider'             => 'saml',
			'entryPoint'           => 'https://idp.perf.test/sso',
			'issuer'               => 'https://idp.perf.test/',
			'certificate'          => $cert,
			'secondaryCertificate' => null,
			'active'               => true,
		] ] ],
	] ] ] );
}

if ( false !== strpos( $query, 'VipSamlDashboardRoles' ) ) {
	$total = max( 0, (int) getenv( 'LOAD_DASHBOARD_USERS' ) );
	$first = max( 1, (int) ( $variables['first'] ?? 100 ) );
	$from  = (int) ( $variables['after'] ?? 0 );
	$to    = min( $total, $from + $first );
	$nodes = [];

	for ( $n = $from + 1; $n <= $to; $n++ ) {
		$nodes[] = [
			'emailAddress'      => "user{$n}@perf.test",
			'organizationRoles' => [ 'nodes' => [ [ 'roleId' => 0 === $n % 10 ? 'admin' : 'member' ] ] ],
			'applicationRoles'  => [ 'nodes' => [ [ 'appId' => APP_ID, 'roleId' => 'write' ] ] ],
		];
	}

	respond( [ 'data' => [ 'organization' => [ 'users' => [
		'total'      => $total,
		'nextCursor' => $to < $total ? (string) $to : null,
		'nodes'      => $nodes,
	] ] ] ] );
}

respond( [ 'errors' => [ [ 'message' => 'load mock: unknown operation' ] ] ] );
