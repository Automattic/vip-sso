<?php
/**
 * Acceptance (PresAux QA): the read-only, capability-gated
 * `vip-sso/preflight` ability, the shared permission function, and the
 * REV-11 refactor of CLI::status() and Abilities\status() (output
 * byte-identical to 7e05ba2).
 *
 * Written from the ticket's Expected Output and Acceptance Criteria only,
 * not from the implementation. Core's Abilities API is not in the unit
 * shims, so registration is captured in a child process
 * (@runInSeparateProcess) that loads tests/Acceptance/pa011-shims.php; core
 * input validation, REST, and multisite are proven by the e2e spec
 * acceptance-pa-011-preflight-ability.spec.js.
 *
 * REV-11 golden: tests/Acceptance/fixtures/pa011-status-golden.json was
 * captured on release/0.5.0 at 7e05ba2 for five config shapes (valid,
 * WP_Error, empty, php-saml-invalid, kill switch). To recapture, on the base
 * commit only: PA011_WRITE_GOLDEN=1 vendor/bin/phpunit --filter rev11 tests/Acceptance/PA011PreflightAbilityTest.php
 * One deliberate change since: hides metadata_url while the
 * kill switch is on ('' in the ability, a note in the CLI row), so those two
 * kill_switch values were edited by hand; nothing else moved.
 * reworded the CLI note to say what the endpoint answers:
 * "(answers 503 while the kill switch is on)".
 *
 * Traceability: vault Projects/vip-sso/reports/qa-plan-followups.md.
 */

use PHPUnit\Framework\TestCase;

class PA011PreflightAbilityTest extends TestCase {

	private const GOLDEN = __DIR__ . '/fixtures/pa011-status-golden.json';

	// ------------------------------------------------------------------
	// Child-process setup
	// ------------------------------------------------------------------

	/** Load shims and the abilities module, register, and return the captured abilities. */
	private function boot( bool $network_mode = false ): array {
		error_reporting( error_reporting() & ~E_DEPRECATED ); // php-saml 3.x implicit nullables on PHP 8.4+, vendor never edited
		// The plugin's designed error_log() (for example invalid VIP_SAML_ROLE_MAP JSON) would
		// otherwise reach the separate-process child's stderr, which PHPUnit reads as an error.
		ini_set( 'error_log', '/dev/null' );
		require_once __DIR__ . '/pa011-shims.php';
		require_once dirname( __DIR__, 2 ) . '/src/abilities.php';

		$GLOBALS['__wp_filters'] = [];
		$this->clear_env();
		add_filter( 'wpsimplesaml_config', function () {
			return $GLOBALS['__upstream_config'] ?? [];
		}, 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );
		if ( $network_mode ) {
			$GLOBALS['__wp_is_multisite'] = true;
			add_filter( 'wpsimplesaml_network_activated', '__return_true', 10 );
		}
		$GLOBALS['__wp_environment_type'] = 'production';
		$GLOBALS['__wp_roles']            = [
			'administrator' => [ 'manage_options' => true, 'read' => true ],
			'editor'        => [ 'edit_posts' => true, 'read' => true ],
			'subscriber'    => [ 'read' => true ],
		];

		\WPVIP\SSO\Abilities\register_category();
		\WPVIP\SSO\Abilities\register();

		return $GLOBALS['__pa011_abilities'];
	}

	private function clear_env(): void {
		foreach ( array_merge( [ 'VIP_SAML_KILL_SWITCH' ], array_keys( \WPVIP\SSO\config_key_map() ) ) as $name ) {
			foreach ( [ $name, \WPVIP\SSO\env_var_name( $name ) ] as $var ) {
				putenv( $var );
				unset( $_ENV[ $var ] );
			}
		}
	}

	private function configure_idp_env(): void {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$csr  = openssl_csr_new( [ 'CN' => 'pa011' ], $pkey );
		$x509 = openssl_csr_sign( $csr, null, $pkey, 3650 );
		openssl_x509_export( $x509, $cert );
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_SLO_URL=https://idp.example.gov/slo' );
		putenv( 'VIP_SAML_IDP_CERT=' . implode( '', array_filter( explode( "\n", $cert ), fn( $l ) => false === strpos( $l, '-----' ) ) ) );
	}

	private function preflight_ability( array $abilities ): array {
		$this->assertArrayHasKey( 'vip-sso/preflight', $abilities, 'vip-sso/preflight is registered in register(), next to vip-sso/status' );
		return $abilities['vip-sso/preflight'];
	}

	private static function execute( array $ability, $input ) {
		return call_user_func( $ability['execute_callback'], $input );
	}

	/**
	 * Minimal JSON Schema check for the subset the ability schemas use, so a
	 * real report can be shown to validate against the declared output
	 * schema (core runs the full validator at execute time; e2e proves it).
	 */
	private function assertMatchesSchema( $value, array $schema, string $path = '$' ): void {
		if ( isset( $schema['type'] ) ) {
			$types = (array) $schema['type'];
			$ok    = false;
			foreach ( $types as $type ) {
				$ok = $ok || match ( $type ) {
					'object'  => is_array( $value ) && ( [] === $value || array_keys( $value ) !== range( 0, count( $value ) - 1 ) ),
					'array'   => is_array( $value ) && ( [] === $value || array_keys( $value ) === range( 0, count( $value ) - 1 ) ),
					'string'  => is_string( $value ),
					'integer' => is_int( $value ),
					'number'  => is_int( $value ) || is_float( $value ),
					'boolean' => is_bool( $value ),
					'null'    => null === $value,
					default   => false,
				};
			}
			$this->assertTrue( $ok, "{$path} is " . implode( '|', $types ) . ', got ' . get_debug_type( $value ) );
		}
		if ( isset( $schema['enum'] ) ) {
			$this->assertContains( $value, $schema['enum'], "{$path} in enum" );
		}
		if ( is_array( $value ) && isset( $schema['properties'] ) && is_array( $schema['properties'] ) ) {
			foreach ( $schema['properties'] as $key => $sub ) {
				if ( array_key_exists( $key, $value ) ) {
					$this->assertMatchesSchema( $value[ $key ], $sub, "{$path}.{$key}" );
				}
			}
		}
		if ( is_array( $value ) && isset( $schema['required'] ) ) {
			foreach ( $schema['required'] as $key ) {
				$this->assertArrayHasKey( $key, $value, "{$path}.{$key} required" );
			}
		}
		if ( is_array( $value ) && isset( $schema['items'] ) ) {
			foreach ( $value as $i => $item ) {
				$this->assertMatchesSchema( $item, $schema['items'], "{$path}[{$i}]" );
			}
		}
	}

	// ------------------------------------------------------------------
	// Expected Output 1: registration shape
	// ------------------------------------------------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo1_preflight_ability_is_registered_with_label_category_input_schema_and_annotations(): void {
		$a = $this->preflight_ability( $this->boot() );

		$this->assertSame( 'vip-sso', $a['category'] ?? null );
		$this->assertSame( 'SAML SSO preflight', $a['label'] ?? null );
		$this->assertArrayHasKey( 'vip-sso', $GLOBALS['__pa011_categories'], 'the vip-sso category is registered' );

		$input = $a['input_schema'] ?? [];
		$this->assertSame( 'object', $input['type'] ?? null );
		$props = (array) ( $input['properties'] ?? [] );
		$this->assertSame( [ 'expiry_warn_days' ], array_keys( $props ), 'one input only; run()\'s `now` is never exposed' );
		$this->assertSame( 'integer', $props['expiry_warn_days']['type'] ?? null );
		$this->assertSame( 0, $props['expiry_warn_days']['minimum'] ?? null );
		$this->assertSame( 3650, $props['expiry_warn_days']['maximum'] ?? null );
		$this->assertSame( 30, $props['expiry_warn_days']['default'] ?? null );
		$this->assertNotContains( 'expiry_warn_days', (array) ( $input['required'] ?? [] ), 'optional' );

		$meta = $a['meta'] ?? [];
		$this->assertTrue( $meta['show_in_rest'] ?? null, 'meta.show_in_rest' );
		$this->assertSame( true, $meta['annotations']['readonly'] ?? null );
		$this->assertSame( false, $meta['annotations']['destructive'] ?? null );
		$this->assertSame( true, $meta['annotations']['idempotent'] ?? null );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo1_status_ability_is_still_registered_unchanged_in_shape(): void {
		$abilities = $this->boot();

		$this->assertSame( [ 'vip-sso/status', 'vip-sso/preflight' ], array_values( array_intersect( [ 'vip-sso/status', 'vip-sso/preflight' ], array_keys( $abilities ) ) ) );
		$this->assertCount( 2, $abilities, 'exactly two abilities, no mutating one' );
		$status = $abilities['vip-sso/status'];
		$this->assertSame( 'SAML SSO status', $status['label'] );
		$this->assertSame( [ 'configured', 'valid', 'forced', 'kill_switch', 'idp_entity_id', 'sp_entity_id', 'acs_url', 'metadata_url', 'error', 'sp_key_source', 'sp_key_expires', 'identity_binding', 'require_2fa', 'two_factor_scope', 'two_factor_unenrolled', 'two_factor_available', 'idps', 'idps_rejected' ], array_keys( $status['output_schema']['properties'] ), 'vip-sso/status output schema: the 7e05ba2 keys plus sp_key_source, sp_key_expires, identity_binding, the four two-factor keys and the two identity provider keys' );
		$this->assertTrue( $status['meta']['show_in_rest'] );
	}

	// ------------------------------------------------------------------
	// AC2: output schema
	// ------------------------------------------------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_ac2_output_schema_declares_the_report_with_enums_from_check_ids(): void {
		$a      = $this->preflight_ability( $this->boot() );
		$schema = $a['output_schema'] ?? [];
		$p      = $schema['properties'] ?? [];

		$this->assertSame( 'object', $schema['type'] ?? null );
		$this->assertSame( 'string', $p['plugin_version']['type'] ?? null );
		$this->assertSame( 'string', $p['site']['type'] ?? null );
		$this->assertSame( 'boolean', $p['network_mode']['type'] ?? null );
		$this->assertSame( 'boolean', $p['ready']['type'] ?? null );
		$this->assertSame( 'object', $p['summary']['type'] ?? null );
		foreach ( [ 'pass', 'warn', 'fail', 'skip' ] as $k ) {
			$this->assertSame( 'integer', $p['summary']['properties'][ $k ]['type'] ?? null, "summary.{$k}" );
		}
		$this->assertSame( 'array', $p['checks']['type'] ?? null );
		$item = $p['checks']['items'] ?? [];
		$this->assertSame( 'object', $item['type'] ?? null );
		$this->assertSame( \WPVIP\SSO\Preflight\CHECK_IDS, array_values( $item['properties']['id']['enum'] ?? [] ), 'id enum is CHECK_IDS, in order' );
		$this->assertEqualsCanonicalizing( [ 'pass', 'warn', 'fail', 'skip' ], $item['properties']['status']['enum'] ?? [] );
		$this->assertSame( 'string', $item['properties']['message']['type'] ?? null );
		$this->assertSame( 'object', $item['properties']['detail']['type'] ?? null );
		$this->assertEmpty( $item['properties']['detail']['properties'] ?? [], 'detail has no fixed properties' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_ac2_a_healthy_and_a_kill_switch_report_validate_against_the_output_schema(): void {
		$a = $this->preflight_ability( $this->boot() );
		$this->configure_idp_env();

		$this->assertMatchesSchema( self::execute( $a, [] ), $a['output_schema'] );

		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		$killed = self::execute( $a, [] );
		$this->assertMatchesSchema( $killed, $a['output_schema'] );
		putenv( 'VIP_SAML_KILL_SWITCH' );

		// Expected Output 8: the kill-switch report, not an error.
		$this->assertIsArray( $killed );
		$this->assertFalse( $killed['ready'] );
		$this->assertSame( 'fail', $killed['checks'][0]['status'] );
		$this->assertSame( 'kill_switch', $killed['checks'][0]['id'] );
		foreach ( array_slice( $killed['checks'], 1 ) as $c ) {
			$this->assertSame( 'skip', $c['status'], $c['id'] );
		}
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_ac2_a_broken_site_report_validates_too(): void {
		$a = $this->preflight_ability( $this->boot() );
		putenv( 'VIP_SAML_SP_CERT=only-half' );
		putenv( 'VIP_SAML_ROLE_MAP={not json' );

		$this->assertMatchesSchema( self::execute( $a, [] ), $a['output_schema'] );
	}

	// ------------------------------------------------------------------
	// AC1 / Expected Output 2, 3: execute == run()
	// ------------------------------------------------------------------
	// Since 0.14.0 the ability's identity_binding reads the
	// census snapshot instead of counting: run() is compared with that source.

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo2_execute_with_empty_input_equals_run_with_the_default_30_days(): void {
		$a = $this->preflight_ability( $this->boot() );
		$this->configure_idp_env();

		$this->assertSame( \WPVIP\SSO\Preflight\run( [ 'expiry_warn_days' => 30, 'census' => 'snapshot' ] ), self::execute( $a, [] ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 *
	 * @dataProvider provide_expiry_values
	 */
	public function test_eo3_execute_passes_expiry_warn_days_through( int $days ): void {
		$a = $this->preflight_ability( $this->boot() );
		$this->configure_idp_env();

		$this->assertSame( \WPVIP\SSO\Preflight\run( [ 'expiry_warn_days' => $days, 'census' => 'snapshot' ] ), self::execute( $a, [ 'expiry_warn_days' => $days ] ) );
	}

	public static function provide_expiry_values(): array {
		return [
			'60'             => [ 60 ],
			'minimum 0'      => [ 0 ],
			'maximum 3650'   => [ 3650 ],
		];
	}

	/**
	 * A cert that expires in 45 days warns at 60 and passes at 30, so the
	 * value really reaches run().
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo3_expiry_warn_days_changes_the_result(): void {
		$a    = $this->preflight_ability( $this->boot() );
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'pa011-45d' ], $pkey ), null, $pkey, 45 );
		openssl_x509_export( $x509, $cert );
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_CERT=' . implode( '', array_filter( explode( "\n", $cert ), fn( $l ) => false === strpos( $l, '-----' ) ) ) );

		$cert_status = fn( $r ) => array_values( array_filter( $r['checks'], fn( $c ) => 'idp_certificate' === $c['id'] ) )[0]['status'];
		$this->assertSame( 'pass', $cert_status( self::execute( $a, [] ) ) );
		$this->assertSame( 'warn', $cert_status( self::execute( $a, [ 'expiry_warn_days' => 60 ] ) ) );
	}

	/**
	 * run()'s `now` must not be reachable through the ability, even if a
	 * caller slips it past the schema.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_ac1_now_cannot_be_injected_through_the_input(): void {
		$a = $this->preflight_ability( $this->boot() );
		$this->configure_idp_env();

		$far_future = time() + 20 * 365 * 86400; // every cert expired
		$this->assertSame(
			\WPVIP\SSO\Preflight\run( [ 'expiry_warn_days' => 30, 'census' => 'snapshot' ] ),
			self::execute( $a, [ 'expiry_warn_days' => 30, 'now' => $far_future ] ),
			'`now` is ignored'
		);
	}

	// ------------------------------------------------------------------
	// AC3 / Expected Output 5, 7: shared permission function
	// ------------------------------------------------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_ac3_both_abilities_use_one_named_permission_function(): void {
		$abilities = $this->boot();
		$status    = $abilities['vip-sso/status']['permission_callback'] ?? null;
		$preflight = $this->preflight_ability( $abilities )['permission_callback'] ?? null;

		$this->assertIsString( $status, 'a named function, not a closure' );
		$this->assertSame( $status, $preflight, 'the same function for both abilities' );
		$this->assertTrue( function_exists( $status ), "{$status}() exists" );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 *
	 * @dataProvider provide_permission_matrix
	 */
	public function test_eo5_eo7_permission_matrix_for_both_abilities( bool $network, array $caps, bool $allowed ): void {
		$abilities              = $this->boot( $network );
		$GLOBALS['__pa011_caps'] = $caps;

		foreach ( [ 'vip-sso/status', 'vip-sso/preflight' ] as $name ) {
			$this->assertArrayHasKey( $name, $abilities );
			$this->assertSame( $allowed, (bool) call_user_func( $abilities[ $name ]['permission_callback'] ), $name );
		}
	}

	public static function provide_permission_matrix(): array {
		return [
			'single site, anonymous'                       => [ false, [], false ],
			'single site, editor'                          => [ false, [ 'edit_posts', 'read' ], false ],
			'single site, administrator'                   => [ false, [ 'manage_options' ], true ],
			'network mode, subsite administrator only'     => [ true, [ 'manage_options' ], false ],
			'network mode, network administrator'          => [ true, [ 'manage_options', 'manage_network_options' ], true ],
			'network mode, network capability only'        => [ true, [ 'manage_network_options' ], true ],
		];
	}

	// ------------------------------------------------------------------
	// AC5 / Expected Output 9: REV-11, status output byte-identical
	// ------------------------------------------------------------------

	/** Config shapes for the REV-11 golden. */
	private function apply_fixture( string $fixture ): void {
		switch ( $fixture ) {
			case 'valid':
				$this->configure_idp_env();
				break;
			case 'wp_error':
				add_filter( 'wpsimplesaml_config', function () {
					return new WP_Error( 'invalid-idp-metadata', 'Invalid IdP XML metadata' );
				}, 100 );
				break;
			case 'empty':
				break;
			case 'php_saml_invalid':
				add_filter( 'wpsimplesaml_config', function () {
					return [
						'sp'  => [ 'entityId' => 'https://example.com/', 'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify/' ] ],
						'idp' => [ 'entityId' => 'https://idp.example.org/x', 'singleSignOnService' => [ 'url' => 'https://idp.example.org/sso' ] ],
					];
				}, 100 );
				break;
			case 'kill_switch':
				$this->configure_idp_env();
				putenv( 'VIP_SAML_KILL_SWITCH=true' );
				break;
		}
	}

	private function golden( string $key, $actual ): void {
		$golden = is_file( self::GOLDEN ) ? json_decode( (string) file_get_contents( self::GOLDEN ), true ) : [];

		if ( getenv( 'PA011_WRITE_GOLDEN' ) ) {
			$golden[ $key ] = $actual;
			ksort( $golden );
			file_put_contents( self::GOLDEN, json_encode( $golden, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n" );
			$this->markTestSkipped( "golden {$key} written" );
		}

		$this->assertArrayHasKey( $key, $golden, 'golden fixture present' );
		$this->assertSame( $golden[ $key ], json_decode( json_encode( $actual ), true ), "{$key}: identical to 7e05ba2" );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 *
	 * @dataProvider provide_fixtures
	 */
	public function test_rev11_abilities_status_output_is_unchanged( string $fixture ): void {
		$this->boot();
		$this->apply_fixture( $fixture );

		// Added the identity_binding key after this golden was
		// captured: hold every other key to the 7e05ba2 bytes, and assert the
		// new one on its own (tests/DiagnosticsAbilitiesTest.php covers it).
		$status = \WPVIP\SSO\Abilities\status();

		$this->assertArrayHasKey( 'identity_binding', $status, 'status reports identity_binding' );
		$this->assertSame( 'strict (default)', $status['identity_binding'] );
		unset( $status['identity_binding'] );

		// Added the managed SP key status (source and expiry,
		// never the key): no fixture sets a keypair or has made one yet.
		$this->assertSame( 'none', $status['sp_key_source'] );
		$this->assertSame( '', $status['sp_key_expires'] );
		unset( $status['sp_key_source'], $status['sp_key_expires'] );

		// Added the opt-in two-factor step's four read-only keys (0.17.0):
		// off by default. Assert the defaults, then hold the rest to the
		// 7e05ba2 bytes. tests/DiagnosticsAbilitiesTest.php covers them.
		$this->assertFalse( $status['require_2fa'] );
		$this->assertSame( 'all', $status['two_factor_scope'] );
		$this->assertSame( 'refuse', $status['two_factor_unenrolled'] );
		$this->assertIsBool( $status['two_factor_available'] );
		unset( $status['require_2fa'], $status['two_factor_scope'], $status['two_factor_unenrolled'], $status['two_factor_available'] );

		// Added the multi-IdP keys (0.18.0): the primary alone is listed and
		// no additional entry is rejected on any fixture. Hold the rest to the
		// 7e05ba2 bytes. tests/DiagnosticsAbilitiesTest.php covers them.
		$this->assertIsArray( $status['idps'] );
		$this->assertSame( 'primary', $status['idps'][0]['key'] );
		$this->assertCount( 1, $status['idps'] );
		$this->assertSame( 0, $status['idps_rejected'] );
		unset( $status['idps'], $status['idps_rejected'] );

		// Dropped the trailing slash from the ACS URL the env
		// builder advertises: assert the new form, then hold the rest to the
		// 7e05ba2 bytes with the form that commit printed in this one key.
		if ( 'valid' === $fixture ) {
			$this->assertSame( 'https://example.com/sso/verify', $status['acs_url'] );
			$status['acs_url'] = 'https://example.com/sso/verify/';
		}

		// Dropped the trailing slash from the metadata URL
		// the same way: assert the new form, put back the one 7e05ba2 printed.
		// The kill switch fixture prints no URL at all.
		if ( 'kill_switch' !== $fixture ) {
			$this->assertSame( 'https://example.com/sso/metadata', $status['metadata_url'] );
			$status['metadata_url'] = 'https://example.com/sso/metadata/';
		}

		$this->golden( "ability_status.{$fixture}", $status );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 *
	 * @dataProvider provide_fixtures
	 */
	public function test_rev11_cli_status_output_is_unchanged( string $fixture ): void {
		$this->boot();
		require_once dirname( __DIR__, 2 ) . '/src/class-cli.php';
		$this->apply_fixture( $fixture );

		( new \WPVIP\SSO\CLI() )->status();

		// Added the identity_binding row after this golden was
		// captured: hold every other row to the 7e05ba2 bytes, and assert the
		// new one on its own (tests/IdentityCliTest.php covers its modes).
		$output = $GLOBALS['__pa011_cli'];
		$seen   = false;

		foreach ( $output as $call => $entry ) {
			if ( 'format_items' !== $entry[0] ) {
				continue;
			}

			$at = array_search( 'identity_binding', array_column( $entry[2], 'key' ), true );

			if ( false !== $at ) {
				$seen = true;
				$this->assertSame( 'strict (default)', $entry[2][ $at ]['value'] );
				array_splice( $output[ $call ][2], $at, 1 );
			}
		}

		$this->assertTrue( $seen, 'status prints the identity_binding row' );

		// Added the sp_key_source row the same way; no fixture
		// sets a keypair or has made one yet.
		$sp_key = false;

		foreach ( $output as $call => $entry ) {
			if ( 'format_items' !== $entry[0] ) {
				continue;
			}

			$at = array_search( 'sp_key_source', array_column( $entry[2], 'key' ), true );

			if ( false !== $at ) {
				$sp_key = true;
				$this->assertSame( 'none', $entry[2][ $at ]['value'] );
				array_splice( $output[ $call ][2], $at, 1 );
			}
		}

		$this->assertTrue( $sp_key, 'status prints the sp_key_source row' );

		// 0.17.0 added the four two-factor rows (tests/TwoFactorOperatorSurfaceTest.php
		// covers their values). No fixture turns the requirement on. The
		// availability row follows whether the Two Factor stand-in class is loaded
		// yet (a single file run, a full run), so it is only checked for a value.
		foreach ( [
			'require_2fa'           => 'no',
			'two_factor_scope'      => 'all',
			'two_factor_unenrolled' => 'refuse',
			'two_factor_available'  => null,
		] as $key => $expected ) {
			$rows = false;

			foreach ( $output as $call => $entry ) {
				if ( 'format_items' !== $entry[0] ) {
					continue;
				}

				$at = array_search( $key, array_column( $entry[2], 'key' ), true );

				if ( false !== $at ) {
					$rows = true;
					null === $expected ? $this->assertContains( $entry[2][ $at ]['value'], [ 'yes', 'no' ], $key ) : $this->assertSame( $expected, $entry[2][ $at ]['value'], $key );
					array_splice( $output[ $call ][2], $at, 1 );
				}
			}

			$this->assertTrue( $rows, "status prints the {$key} row" );
		}

		// Dropped the trailing slash from the ACS URL the env
		// builder advertises: assert the new form in the acs_url row, then
		// hold the rest to the 7e05ba2 bytes with the form that commit printed.
		$canonical = false;

		foreach ( 'valid' === $fixture ? $output : [] as $call => $entry ) {
			if ( 'format_items' !== $entry[0] ) {
				continue;
			}

			$at = array_search( 'acs_url', array_column( $entry[2], 'key' ), true );

			if ( false !== $at ) {
				$canonical = true;
				$this->assertSame( 'https://example.com/sso/verify', $entry[2][ $at ]['value'] );
				$output[ $call ][2][ $at ]['value'] = 'https://example.com/sso/verify/';
			}
		}

		$this->assertSame( 'valid' === $fixture, $canonical, 'the env-built config prints the acs_url row' );

		// Dropped the trailing slash from the metadata_url
		// row the same way, in every fixture.
		$metadata = false;

		foreach ( $output as $call => $entry ) {
			if ( 'format_items' !== $entry[0] ) {
				continue;
			}

			$at = array_search( 'metadata_url', array_column( $entry[2], 'key' ), true );

			if ( false !== $at ) {
				$metadata = true;

				// The kill switch fixture prints a note, not a URL.
				if ( 'kill_switch' !== $fixture ) {
					$this->assertSame( 'https://example.com/sso/metadata', $entry[2][ $at ]['value'] );
					$output[ $call ][2][ $at ]['value'] = 'https://example.com/sso/metadata/';
				}
			}
		}

		$this->assertTrue( $metadata, 'status prints the metadata_url row' );

		$this->golden( "cli_status.{$fixture}", $output );
	}

	public static function provide_fixtures(): array {
		return [
			'valid'            => [ 'valid' ],
			'WP_Error config'  => [ 'wp_error' ],
			'empty config'     => [ 'empty' ],
			'php-saml invalid' => [ 'php_saml_invalid' ],
			'kill switch'      => [ 'kill_switch' ],
		];
	}

	/**
	 * AC5: the two status() functions build their config through
	 * Preflight\build_config(), and no copy of the "apply wpsimplesaml_config,
	 * unwrap WP_Error, construct Settings" block remains.
	 */
	public function test_rev11_status_functions_use_build_config_and_no_copy_remains(): void {
		foreach ( [ 'src/abilities.php', 'src/class-cli.php' ] as $file ) {
			$code = (string) file_get_contents( dirname( __DIR__, 2 ) . '/' . $file );
			$this->assertMatchesRegularExpression( '/\bbuild_config\s*\(/', $code, "{$file} calls Preflight\\build_config()" );
			$this->assertDoesNotMatchRegularExpression( '/new\s+\\\\?OneLogin\\\\Saml2\\\\Settings\s*\(/', $code, "{$file} no longer constructs php-saml Settings itself" );
			$this->assertDoesNotMatchRegularExpression( "/apply_filters\(\s*'wpsimplesaml_config'/", $code, "{$file} no longer applies wpsimplesaml_config itself" );
		}
	}

	// ------------------------------------------------------------------
	// AC4: static guard R15
	// ------------------------------------------------------------------

	private static function code_without_comments( string $file ): string {
		$code = '';
		foreach ( token_get_all( (string) file_get_contents( $file ) ) as $t ) {
			if ( is_array( $t ) && in_array( $t[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
				continue;
			}
			$code .= is_array( $t ) ? $t[1] : $t;
		}
		return $code;
	}

	public function test_ac4_exactly_two_read_only_abilities_in_source(): void {
		$code = self::code_without_comments( dirname( __DIR__, 2 ) . '/src/abilities.php' );

		$this->assertSame( 2, substr_count( $code, 'wp_register_ability(' ), 'exactly two wp_register_ability( calls' );
		preg_match_all( "/wp_register_ability\(\s*'([^']+)'/", $code, $m );
		$this->assertSame( [ 'vip-sso/status', 'vip-sso/preflight' ], $m[1] );
		$this->assertGreaterThanOrEqual( 2, substr_count( $code, "'show_in_rest'" ), 'both have show_in_rest' );

		preg_match_all( "/'label'\s*=>\s*__\(\s*'([^']+)'/", $code, $labels );
		foreach ( array_merge( $m[1], $labels[1] ) as $surface ) {
			foreach ( [ 'set', 'update', 'delete', 'enable', 'disable', 'force', 'create', 'write', 'sync', 'reset' ] as $verb ) {
				$this->assertDoesNotMatchRegularExpression( '/\b' . $verb . '/i', str_replace( 'vip-sso/', '', $surface ), "no mutating verb '{$verb}' in '{$surface}'" );
			}
		}
	}

	public function test_ac4_static_guards_r15_is_updated_not_deleted(): void {
		$test = (string) file_get_contents( dirname( __DIR__ ) . '/StaticGuardsTest.php' );

		$this->assertStringContainsString( 'vip-sso/preflight', $test, 'R15 names the second ability' );
		$this->assertStringContainsString( 'vip-sso/status', $test );
		$this->assertMatchesRegularExpression( '/assertSame\(\s*2\s*,\s*substr_count\(\s*\$code\s*,\s*\'wp_register_ability\(\'/', $test, 'R15 asserts exactly two registrations' );
		$this->assertDoesNotMatchRegularExpression( '/exactly one Abilities-API registration/', $test, 'docblock updated' );
	}

	// ------------------------------------------------------------------
	// AC7: docs
	// ------------------------------------------------------------------

	private static function doc( string $path ): string {
		$file = dirname( __DIR__, 2 ) . '/' . $path;
		return is_file( $file ) ? (string) file_get_contents( $file ) : '';
	}

	public function test_ac7_preflight_ability_guide_exists_with_the_required_sections(): void {
		$g = self::doc( 'docs/guides/preflight-ability.md' );

		$this->assertNotSame( '', $g, 'docs/guides/preflight-ability.md exists' );
		$this->assertStringContainsString( 'vip-sso/preflight', $g );
		$this->assertStringContainsString( 'manage_options', $g, 'prerequisites: site capability' );
		$this->assertStringContainsString( 'manage_network_options', $g, 'prerequisites: network capability' );
		$this->assertMatchesRegularExpression( '/read-only/i', $g, 'limitation: read-only' );
		$this->assertMatchesRegularExpression( '/application password/i', $g, 'limitation: application passwords off under forced SSO' );
		$this->assertStringContainsString( 'expiry_warn_days', $g, 'input documented' );
		$this->assertMatchesRegularExpression( '/\]\(wp-cli\.md#wp-vip-sso-preflight\)/', $g, 'output points at the wp-cli.md preflight JSON reference' );
		$this->assertMatchesRegularExpression( '/^\|.*\|$/m', $g, 'ability details table' );
	}

	public function test_ac7_guides_readme_design_and_changelog_name_the_new_ability(): void {
		$this->assertMatchesRegularExpression( '/\]\(preflight-ability\.md\)/', self::doc( 'docs/guides/README.md' ), 'guide list entry' );
		$this->assertMatchesRegularExpression( '/status abilities|vip-sso\/preflight|preflight ability/i', self::doc( 'docs/guides/README.md' ), 'Diagnostics row names both' );
		$design = self::doc( 'docs/DESIGN.md' );
		$this->assertStringContainsString( 'vip-sso/status', $design );
		$this->assertStringContainsString( 'vip-sso/preflight', $design, 'DESIGN.md names both read-only abilities' );
		$this->assertStringContainsString( 'vip-sso/preflight', self::doc( 'CHANGELOG.md' ), 'CHANGELOG Unreleased bullet' );
	}
}
