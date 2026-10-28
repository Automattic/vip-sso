<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\run;
use function WPVIP\SSO\Users\map_roles;
use function WPVIP\SSO\Users\reapply_roles_on_login;
use function WPVIP\SSO\Users\role_map_value_kind;

/**
 * Sign-in and the preflight `role_map` check agree about every role map value
 * shape, on a single site and on a multisite (PA-vip-sso-118, verify 0.9.6 r1
 * V1-04). One provider drives both sides: a value the preflight calls
 * unrecognized changes no role at sign-in, and a value it accepts does.
 */
class RoleMapShapeAgreementTest extends TestCase {

	protected function setUp(): void {
		$this->reset();

		$GLOBALS['__wp_roles'] = [
			'administrator' => [ 'manage_options' => true, 'read' => true ],
			'editor'        => [ 'edit_posts' => true, 'read' => true ],
			'author'        => [ 'edit_posts' => true, 'read' => true ],
			'subscriber'    => [ 'read' => true ],
		];

		add_filter( 'wpsimplesaml_config', function () {
			return $GLOBALS['__upstream_config'] ?? [];
		}, 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
	}

	protected function tearDown(): void {
		$this->reset();
	}

	private function reset(): void {
		foreach ( [ 'VIP_SAML_ROLE_MAP', 'VIP_SAML_ROLE_ATTRIBUTE', 'VIP_SAML_DEFAULT_ROLE', 'VIP_SAML_KILL_SWITCH' ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		unset( $GLOBALS['wp_filter'] );
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_users']        = [];
		$GLOBALS['__wp_user_meta']    = [];
		$GLOBALS['__wp_super_admins'] = [];
		$GLOBALS['__wp_sites']        = [];
		$GLOBALS['__wp_blogs_of_user'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__upstream_config'] = [];
	}

	/**
	 * Every shape, as the JSON an operator writes, with whether it is
	 * recognized and the roles a single-site sign-in then sets.
	 *
	 * @return array<string,array{0:string,1:bool,2:string[]}>
	 */
	public static function shapes(): array {
		return [
			'role slug'                       => [ '"editor"', true, [ 'editor' ] ],
			'list'                            => [ '["editor"]', true, [ 'editor' ] ],
			'list of two'                     => [ '["editor","author"]', true, [ 'editor', 'author' ] ],
			'network list'                    => [ '{"network":["author"]}', true, [ 'author' ] ],
			'sites map'                       => [ '{"sites":{"2":["editor"]}}', true, [] ],
			'bare site-ID string (V1-04)'     => [ '{"2":"administrator"}', false, [] ],
			'bare site-ID list'               => [ '{"2":["editor"]}', false, [] ],
			'numeric key then word key'       => [ '{"1":"editor","foo":"administrator"}', false, [] ],
			'word key then numeric key'       => [ '{"foo":"administrator","1":"editor"}', false, [] ],
			'unknown object'                  => [ '{"foo":"editor"}', false, [] ],
			'empty list'                      => [ '[]', false, [] ],
		];
	}

	/** @return array<string,array{0:string}> */
	public static function unrecognized_shapes(): array {
		$out = [];

		foreach ( self::shapes() as $name => $case ) {
			if ( ! $case[1] ) {
				$out[ $name ] = [ $case[0] ];
			}
		}

		return $out;
	}

	private function single_site_roles( string $json ): array {
		putenv( 'VIP_SAML_ROLE_MAP={"G":' . $json . '}' );

		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

		reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => [ 'G' ] ], 'name-id' );

		return $user->roles_on( 1 );
	}

	private function role_map_check(): array {
		foreach ( run()['checks'] as $check ) {
			if ( 'role_map' === $check['id'] ) {
				return $check;
			}
		}

		$this->fail( 'no role_map check' );
	}

	/**
	 * @dataProvider shapes
	 */
	public function test_preflight_and_single_site_sign_in_agree( string $json, bool $recognized, array $roles ): void {
		$this->assertSame( $roles, $this->single_site_roles( $json ), 'roles set at sign-in' );

		$this->reset();
		putenv( 'VIP_SAML_ROLE_MAP={"G":' . $json . '}' );
		$warned = false !== strpos( $this->role_map_check()['message'], 'does not recognize' );

		$this->assertSame( ! $recognized, $warned, 'preflight warns exactly for the shapes sign-in ignores' );
	}

	/**
	 * @dataProvider shapes
	 */
	public function test_preflight_warns_the_same_on_a_multisite( string $json, bool $recognized ): void {
		$GLOBALS['__wp_is_multisite'] = true;
		putenv( 'VIP_SAML_ROLE_MAP={"G":' . $json . '}' );

		$warned = false !== strpos( $this->role_map_check()['message'], 'does not recognize' );

		$this->assertSame( ! $recognized, $warned );
	}

	/**
	 * map_roles() hands a lone unrecognized object back untouched (PA-vip-sso-092,
	 * 093), so its values are still in the return value. The contract is the
	 * outcome after the apply step: no role changes, on a multisite as well as a
	 * single site.
	 *
	 * @dataProvider unrecognized_shapes
	 */
	public function test_an_unrecognized_object_changes_no_role_on_a_multisite( string $json ): void {
		putenv( 'VIP_SAML_ROLE_MAP={"G":' . $json . '}' );

		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites']                      = [ 1, 2, 3 ];
		$GLOBALS['__wp_is_multisite']               = true;
		$GLOBALS['__wp_blogs_of_user'][5]           = [ 1 => true, 2 => true, 3 => true ];
		foreach ( [ 1, 2, 3 ] as $site_id ) {
			$user->for_site( $site_id );
			$user->add_role( 'editor' );
		}
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

		reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => [ 'G' ] ], 'name-id' );

		foreach ( [ 1, 2, 3 ] as $site_id ) {
			$this->assertSame( [ 'editor' ], $user->roles_on( $site_id ), "site {$site_id}" );
		}
	}

	public function test_the_numeric_object_beside_a_good_group_adds_nothing(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"Odd":{"1":"editor","foo":"administrator"},"Good":"author"}' );

		$this->assertSame( [ 'author' ], map_roles( 'subscriber', [ 'groups' => [ 'Odd', 'Good' ] ] ) );
		$this->assertSame( [ 'author' ], map_roles( 'subscriber', [ 'groups' => [ 'Good', 'Odd' ] ] ) );
	}

	public function test_a_list_with_gaps_after_filtering_still_applies_on_a_single_site(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', function () {
			return [ '', 'editor', 'editor' ];
		} );

		reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );

		$this->assertSame( [ 'editor' ], $user->roles_on( 1 ) );
	}

	public function test_the_recognizer_kinds(): void {
		$this->assertSame( 'flat', role_map_value_kind( 'editor' ) );
		$this->assertSame( 'flat', role_map_value_kind( [ 'editor' ] ) );
		$this->assertSame( 'empty', role_map_value_kind( [] ) );
		$this->assertSame( 'multisite', role_map_value_kind( [ 'network' => [ 'editor' ] ] ) );
		$this->assertSame( 'multisite', role_map_value_kind( [ 'sites' => [ 2 => [ 'editor' ] ] ] ) );
		$this->assertSame( 'unrecognized', role_map_value_kind( [ 2 => 'administrator' ] ) );
		$this->assertSame( 'unrecognized', role_map_value_kind( [ 1 => 'editor', 'foo' => 'administrator' ] ) );
		$this->assertSame( 'unrecognized', role_map_value_kind( [ 'foo' => 'editor' ] ) );
	}
}
