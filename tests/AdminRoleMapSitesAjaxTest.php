<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\ajax_role_map_sites;

/**
 * The Sites picker's ajax endpoint answers by throwing, the way a real one
 * ends the request: an answer carries the JSON payload and status, a failed
 * nonce is the -1 / 403 core sends.
 */
if ( ! class_exists( 'VipSsoAjaxAnswer' ) ) {
	class VipSsoAjaxAnswer extends \RuntimeException {
		/** @var bool */
		public $success = false;
		/** @var mixed */
		public $data = null;
	}
}

if ( ! function_exists( 'check_ajax_referer' ) ) {
	function check_ajax_referer( $action = -1, $query_arg = false, $stop = true ) {
		$GLOBALS['__ajax_nonce_actions'][] = $action;

		if ( empty( $GLOBALS['__ajax_nonce_ok'] ) ) {
			throw new VipSsoAjaxAnswer( 'bad nonce', 403 );
		}

		return 1;
	}
}

if ( ! function_exists( 'wp_send_json_success' ) ) {
	function wp_send_json_success( $data = null, $status_code = 200 ) {
		$answer          = new VipSsoAjaxAnswer( 'success', $status_code );
		$answer->success = true;
		$answer->data    = $data;
		throw $answer;
	}
}

if ( ! function_exists( 'wp_send_json_error' ) ) {
	function wp_send_json_error( $data = null, $status_code = 200 ) {
		$answer          = new VipSsoAjaxAnswer( 'error', $status_code );
		$answer->success = false;
		$answer->data    = $data;
		throw $answer;
	}
}

if ( ! function_exists( 'get_editable_roles' ) ) {
	function get_editable_roles() {
		return [ 'editor' => [ 'name' => 'Editor' ] ];
	}
}

if ( ! function_exists( 'sanitize_text_field' ) ) {
	function sanitize_text_field( $value ) {
		return trim( strip_tags( (string) $value ) );
	}
}

if ( ! function_exists( 'current_user_can' ) ) {
	function current_user_can( $cap ) {
		return in_array( $cap, $GLOBALS['__wp_user_caps'] ?? [], true );
	}
}

// get_site(): the same stand-in AdminRoleMapSitesTest defines (whichever file
// loads first wins, so the two must agree): live unless a test lists the
// network's sites in $GLOBALS['__wp_site_objects'] (id => object, or null).
if ( ! function_exists( 'get_site' ) ) {
	function get_site( $site_id = null ) {
		$site_id = (int) $site_id;

		if ( ! isset( $GLOBALS['__wp_site_objects'] ) ) {
			return (object) [ 'blog_id' => $site_id, 'domain' => 'site' . $site_id . '.example.test', 'path' => '/', 'network_id' => 1, 'deleted' => 0 ];
		}

		return $GLOBALS['__wp_site_objects'][ $site_id ] ?? null;
	}
}

require_once dirname( __DIR__ ) . '/src/admin.php';

/**
 * Verify 0.15.3 V-03 and V-05: the site search behind the Sites picker is a
 * privilege-adjacent endpoint (it shows a network admin the network), so its
 * nonce, capability and mode checks, the ID lookup and its bounds are pinned.
 * get_sites() is the shared stand-in: it returns the objects listed in
 * $GLOBALS['__wp_sites'] and records the arguments it was given.
 */
class AdminRoleMapSitesAjaxTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_options']          = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_is_multisite']     = true;
		$GLOBALS['__wp_user_caps']        = [ 'manage_network_options' ];
		$GLOBALS['__wp_get_sites_args']   = [];
		$GLOBALS['__ajax_nonce_ok']       = true;
		$GLOBALS['__ajax_nonce_actions']  = [];
		// What the address search finds. The shared stand-in lists the main
		// site when this is empty, as ints; one decoy keeps it objects.
		$GLOBALS['__wp_sites']            = [ $this->site( 50, 'decoy.example.test' ) ];
		$GLOBALS['__wp_site_objects']     = [
			1 => $this->site( 1, 'example.test' ),
			2 => $this->site( 2, 'two.example.test' ),
			7 => $this->site( 7, 'gone.example.test', 1, 1 ),
			9 => $this->site( 9, 'other-network.example.test', 2 ),
		];
		$_GET                             = [];

		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_user_caps']       = [];
		$GLOBALS['__wp_sites']           = [];
		$GLOBALS['__wp_get_sites_args']  = [];
		$GLOBALS['__ajax_nonce_ok']      = false;
		unset( $GLOBALS['__wp_site_objects'] );
		$_GET = [];
	}

	private function site( int $id, string $domain, int $network = 1, int $deleted = 0 ): object {
		return (object) [ 'blog_id' => $id, 'domain' => $domain, 'path' => '/', 'network_id' => $network, 'deleted' => $deleted ];
	}

	/** Run the endpoint; returns the answer it ended with. */
	private function call( string $term = '' ): VipSsoAjaxAnswer {
		$_GET = '' === $term ? [] : [ 'term' => $term ];

		try {
			ajax_role_map_sites();
		} catch ( VipSsoAjaxAnswer $answer ) {
			return $answer;
		}

		$this->fail( 'the endpoint ended without an answer' );
	}

	private function ids( VipSsoAjaxAnswer $answer ): array {
		return array_column( $answer->data['sites'], 'id' );
	}

	// --- who may ask ---------------------------------------------------------

	public function test_a_failed_nonce_stops_before_anything_is_read(): void {
		$GLOBALS['__ajax_nonce_ok'] = false;

		$answer = $this->call( 'two' );

		$this->assertSame( 403, $answer->getCode() );
		$this->assertFalse( $answer->success );
		$this->assertSame( [], $GLOBALS['__wp_get_sites_args'], 'no site was read' );
		$this->assertSame( [ 'vip_sso_role_map_sites' ], $GLOBALS['__ajax_nonce_actions'] );
	}

	public function test_a_user_without_manage_network_options_is_refused(): void {
		$GLOBALS['__wp_user_caps'] = [ 'manage_options', 'manage_sites' ];

		$answer = $this->call( 'two' );

		$this->assertSame( 403, $answer->getCode() );
		$this->assertFalse( $answer->success );
		$this->assertSame( [], $GLOBALS['__wp_get_sites_args'] );
	}

	public function test_it_is_refused_when_the_network_is_not_in_network_mode(): void {
		$GLOBALS['__wp_filters'] = [];

		$answer = $this->call( 'two' );

		$this->assertSame( 403, $answer->getCode() );
		$this->assertSame( [], $GLOBALS['__wp_get_sites_args'] );
	}

	public function test_it_is_refused_on_a_single_site(): void {
		$GLOBALS['__wp_is_multisite'] = false;

		$answer = $this->call( 'two' );

		$this->assertSame( 403, $answer->getCode() );
		$this->assertSame( [], $GLOBALS['__wp_get_sites_args'] );
	}

	// --- the address search --------------------------------------------------

	public function test_the_search_is_one_bounded_query_of_this_network_without_deleted_sites(): void {
		$GLOBALS['__wp_sites'] = [ $this->site( 2, 'two.example.test' ) ];

		$answer = $this->call( 'two' );

		$this->assertTrue( $answer->success );
		$this->assertSame( [ [ 'id' => 2, 'label' => 'two.example.test' ] ], $answer->data['sites'] );
		$this->assertFalse( $answer->data['more'] );

		$this->assertCount( 1, $GLOBALS['__wp_get_sites_args'] );
		$args = $GLOBALS['__wp_get_sites_args'][0];
		$this->assertSame( 1, $args['network_id'] );
		$this->assertSame( 0, $args['deleted'] );
		$this->assertSame( 21, $args['number'], 'one more than a page, to know there is more' );
		$this->assertSame( 'two', $args['search'] );
	}

	public function test_a_long_term_is_cut_to_100_characters(): void {
		$this->call( str_repeat( 'a', 300 ) );

		$this->assertSame( str_repeat( 'a', 100 ), $GLOBALS['__wp_get_sites_args'][0]['search'] );
	}

	public function test_no_term_searches_nothing_by_address(): void {
		$this->call();

		$this->assertArrayNotHasKey( 'search', $GLOBALS['__wp_get_sites_args'][0] );
	}

	// --- the ID lookup (V-03) ------------------------------------------------

	public function test_a_whole_number_that_is_a_site_id_finds_that_site(): void {
		// The address search finds nothing for "2": WP_Site_Query reads domain and path only.
		$answer = $this->call( '2' );

		$this->assertSame( [ 2, 50 ], $this->ids( $answer ) );
		$this->assertSame( 'two.example.test', $answer->data['sites'][0]['label'] );
	}

	public function test_the_id_match_is_listed_first_and_never_twice(): void {
		$GLOBALS['__wp_sites'] = [ $this->site( 1, 'one2.example.test' ), $this->site( 2, 'two.example.test' ) ];

		$answer = $this->call( '2' );

		$this->assertSame( [ 2, 1 ], $this->ids( $answer ) );
	}

	public function test_an_id_of_another_network_is_not_found(): void {
		$answer = $this->call( '9' );

		$this->assertSame( [ 50 ], $this->ids( $answer ), 'only the address search result' );
	}

	public function test_an_id_of_a_deleted_site_is_not_found(): void {
		$answer = $this->call( '7' );

		$this->assertSame( [ 50 ], $this->ids( $answer ), 'only the address search result' );
	}

	public function test_an_id_that_does_not_exist_is_not_found(): void {
		$answer = $this->call( '404' );

		$this->assertSame( [ 50 ], $this->ids( $answer ), 'only the address search result' );
	}

	public function test_only_a_plain_whole_number_is_an_id(): void {
		foreach ( [ '2.0', '02', '+2', '-2', '0', '2a' ] as $term ) {
			$answer = $this->call( $term );

			$this->assertNotContains( 2, $this->ids( $answer ), "term {$term}" );
		}
	}

	// --- the cap -------------------------------------------------------------

	public function test_a_page_is_at_most_20_sites_and_says_when_there_are_more(): void {
		$sites = [];
		for ( $id = 100; $id < 140; $id++ ) {
			$sites[] = $this->site( $id, "s{$id}.example.test" );
		}
		$GLOBALS['__wp_sites'] = $sites;

		$answer = $this->call( 'example' );

		$this->assertCount( 20, $answer->data['sites'] );
		$this->assertTrue( $answer->data['more'] );
	}

	public function test_the_id_match_does_not_lift_the_cap(): void {
		$sites = [];
		for ( $id = 100; $id < 140; $id++ ) {
			$sites[] = $this->site( $id, "s{$id}.example.test" );
		}
		$GLOBALS['__wp_sites'] = $sites;

		$answer = $this->call( '2' );

		$this->assertCount( 20, $answer->data['sites'] );
		$this->assertSame( 2, $answer->data['sites'][0]['id'] );
		$this->assertTrue( $answer->data['more'] );
	}

	public function test_exactly_20_sites_is_one_page_with_no_more(): void {
		$sites = [];
		for ( $id = 100; $id < 120; $id++ ) {
			$sites[] = $this->site( $id, "s{$id}.example.test" );
		}
		$GLOBALS['__wp_sites'] = $sites;

		$answer = $this->call( 'example' );

		$this->assertCount( 20, $answer->data['sites'] );
		$this->assertFalse( $answer->data['more'] );
	}
}
