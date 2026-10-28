<?php
/**
 * e2e stand-in for the VIP Public API (GraphQL), for src/dashboard.php.
 *
 * Runs under PHP's built-in server (`php -S`, see the dashboard-mock service
 * in docker-compose.yml). Answers the two named queries the module sends
 * with canned data whose IdP half is the live Keycloak realm (entity ID, SSO
 * URL and signing cert arrive as env vars from run.sh, since Keycloak
 * regenerates its keys on every import). Records every request it receives,
 * headers included, so specs can prove what was (and was not) sent.
 *
 * Control endpoints, for specs only:
 *   GET /__control/mode?set=ok|500|302|enforce  switch the /graphql behavior
 *   GET /__control/requests                     recorded requests, JSON
 *   GET /__control/reset                        clear the log, mode back to ok
 *
 * Test fixture only - never deployed. It records request headers (cookies
 * included) to disk, so it answers nothing unless VIP_SSO_E2E=1 is in its
 * process environment (the dashboard-mock service in docker-compose.yml sets
 * it), and a copy that reaches a web server on a real site stays inert
 * (PA-vip-sso-109, redteam PR-07).
 */

if ( '1' !== getenv( 'VIP_SSO_E2E' ) ) {
	exit;
}

const STATE_DIR = '/tmp/dashboard-mock';
const TOKEN     = 'e2e-dashboard-token';
const ORG_ID    = 4242;
const APP_ID    = 77;

if ( ! is_dir( STATE_DIR ) ) {
	mkdir( STATE_DIR, 0777, true );
}

$path = parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH );

function respond( $code, $body, array $headers = [] ) {
	http_response_code( $code );
	header( 'Content-Type: application/json' );
	foreach ( $headers as $name => $value ) {
		header( "$name: $value" );
	}
	echo is_string( $body ) ? $body : json_encode( $body );
	exit;
}

function mode() {
	$mode = @file_get_contents( STATE_DIR . '/mode' );
	return $mode ? trim( $mode ) : 'ok';
}

if ( 0 === strpos( $path, '/__control/' ) ) {
	switch ( $path ) {
		case '/__control/mode':
			file_put_contents( STATE_DIR . '/mode', (string) ( $_GET['set'] ?? 'ok' ) );
			respond( 200, [ 'mode' => mode() ] );
		case '/__control/requests':
			$lines = @file( STATE_DIR . '/requests.log', FILE_IGNORE_NEW_LINES ) ?: [];
			respond( 200, '[' . implode( ',', $lines ) . ']' );
		case '/__control/reset':
			@unlink( STATE_DIR . '/requests.log' );
			@unlink( STATE_DIR . '/mode' );
			respond( 200, [ 'reset' => true ] );
	}
	respond( 404, [ 'error' => 'unknown control endpoint' ] );
}

// Everything that is not a control call is recorded, whatever the path: a
// request arriving at the redirect target is exactly what a spec looks for.
$raw  = file_get_contents( 'php://input' );
$body = json_decode( $raw, true );
file_put_contents(
	STATE_DIR . '/requests.log',
	json_encode( [
		'method'    => $_SERVER['REQUEST_METHOD'],
		'path'      => $path,
		'headers'   => array_change_key_case( getallheaders(), CASE_LOWER ),
		'operation' => preg_match( '/^\s*query\s+(\w+)/', (string) ( $body['query'] ?? '' ), $m ) ? $m[1] : null,
		'variables' => $body['variables'] ?? null,
	] ) . "\n",
	FILE_APPEND
);

if ( '/graphql' !== $path ) {
	respond( 200, [ 'note' => 'not the API endpoint' ] );
}

$mode = mode();

if ( '500' === $mode ) {
	respond( 500, [ 'errors' => [ [ 'message' => 'e2e: simulated outage' ] ] ] );
}

if ( '302' === $mode ) {
	// Same host, different path: a client that follows this re-sends the
	// Authorization header here, and the request log would show it.
	respond( 302, '', [ 'Location' => 'http://dashboard-mock:8080/captured-redirect' ] );
}

if ( ( getallheaders()['Authorization'] ?? '' ) !== 'Bearer ' . TOKEN ) {
	respond( 401, [ 'errors' => [ [ 'message' => 'bad token' ] ] ] );
}

$query     = (string) ( $body['query'] ?? '' );
$variables = (array) ( $body['variables'] ?? [] );

if ( (int) ( $variables['orgId'] ?? 0 ) !== ORG_ID ) {
	respond( 200, [ 'data' => [ 'organization' => null ] ] );
}

if ( false !== strpos( $query, 'VipSamlDashboardConfig' ) ) {
	respond( 200, [ 'data' => [ 'organization' => [
		'id'                => ORG_ID,
		'name'              => 'e2e Org',
		'enforceSSOAccess'  => 'enforce' === $mode,
		'identityProviders' => [ 'nodes' => [
			[
				'id'                   => 11,
				'displayName'          => 'Keycloak e2e',
				'slug'                 => 'keycloak-e2e',
				'provider'             => 'saml',
				'entryPoint'           => getenv( 'MOCK_IDP_SSO_URL' ),
				'issuer'               => getenv( 'MOCK_IDP_ENTITY_ID' ),
				'certificate'          => getenv( 'MOCK_IDP_CERT' ),
				'secondaryCertificate' => null,
				'active'               => true,
			],
			// Inactive: must be ignored, or the org would read as ambiguous.
			[
				'id'                   => 12,
				'displayName'          => 'Retired IdP',
				'slug'                 => 'retired',
				'provider'             => 'saml',
				'entryPoint'           => 'https://retired.example.test/sso',
				'issuer'               => 'https://retired.example.test',
				'certificate'          => 'MIIBretired',
				'secondaryCertificate' => null,
				'active'               => false,
			],
		] ],
	] ] ] );
}

if ( false !== strpos( $query, 'VipSamlDashboardRoles' ) ) {
	$user = function ( $email, array $org_roles, array $app_roles = [] ) {
		return [
			'emailAddress'      => $email,
			'organizationRoles' => [ 'nodes' => array_map( function ( $r ) { return [ 'roleId' => $r ]; }, $org_roles ) ],
			'applicationRoles'  => [ 'nodes' => $app_roles ],
		];
	};

	// Two pages, so the cursor loop is exercised for real.
	if ( empty( $variables['after'] ) ) {
		respond( 200, [ 'data' => [ 'organization' => [ 'users' => [
			'total'      => 3,
			'nextCursor' => 'page-2',
			'nodes'      => [
				$user( 'dash-grouped-user@example.test', [ 'admin' ] ),
				$user( 'Dash-Member-User@Example.test', [ 'member' ] ), // case-folded by the module
			],
		] ] ] ] );
	}

	respond( 200, [ 'data' => [ 'organization' => [ 'users' => [
		'total'      => 3,
		'nextCursor' => null,
		'nodes'      => [
			// app:write on this site's app; app:admin on some other app,
			// which must grant nothing here.
			$user( 'dash-app-user@example.test', [ 'viewer' ], [
				[ 'appId' => APP_ID, 'roleId' => 'write' ],
				[ 'appId' => 99, 'roleId' => 'admin' ],
			] ),
		],
	] ] ] ] );
}

respond( 200, [ 'errors' => [ [ 'message' => 'e2e mock: unknown operation' ] ] ] );
