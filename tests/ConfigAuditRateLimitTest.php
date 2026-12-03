<?php
/**
 * Config audit lines that report a standing condition are written at most
 * once per hour per site (PA-vip-sso-158, verify 0.12.1 r1 V1-05).
 *
 * The config is built on every anonymous /sso/* request, so a line such as
 * `assertion_signing_disabled` was written at request rate (20 requests, 20
 * lines). The limit across requests is one object cache add with a one hour
 * TTL: no option or transient write. Without a persistent object cache the
 * add lasts for the request, and the line is once per request as before.
 *
 * A "request" here is one PHP process: the tests start the next one by
 * clearing the per-request memory ($GLOBALS['vip_sso_config_audit_logged']),
 * which a new process starts without. The shim object cache persists across
 * that, like memcached on VIP; emptying it stands for a site with no
 * persistent cache, or for the hour passing.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Config\finalize;
use function WPVIP\SSO\Config\log_once;
use function WPVIP\SSO\Config\observe_final;
use function WPVIP\SSO\Config\open_build;

class ConfigAuditRateLimitTest extends TestCase {

	private const ENV_KEYS = [
		'VIP_SAML_KILL_SWITCH',
		'VIP_SAML_FORCE',
		'VIP_SAML_IDP_ENTITY_ID',
		'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT',
		'VIP_SAML_IDP_METADATA_XML_PATH',
		'VIP_SAML_WANT_ASSERTIONS_SIGNED',
		'VIP_SAML_IDENTITY_BINDING',
	];

	private string $log   = '';
	private $previous_log = false;

	protected function setUp(): void {
		$this->log          = (string) tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$this->previous_log = ini_set( 'error_log', $this->log );

		$this->reset_state();
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );

		if ( $this->log && file_exists( $this->log ) ) {
			unlink( $this->log );
		}

		$this->reset_state();
	}

	private function reset_state(): void {
		foreach ( self::ENV_KEYS as $key ) {
			putenv( $key );
			unset( $_ENV[ $key ] );
		}

		$GLOBALS['__wp_options']                = [];
		$GLOBALS['__wp_site_options']           = [];
		$GLOBALS['__wp_is_multisite']           = false;
		$GLOBALS['__wp_current_blog']           = 1;
		$GLOBALS['__wp_filters']                = [];
		$GLOBALS['__vip_env']                   = [];
		$GLOBALS['__wp_object_cache']           = [];
		$GLOBALS['__wp_cache_adds']             = [];
		$GLOBALS['__wp_write_calls']            = [];
		$GLOBALS['vip_sso_config_audit_logged'] = [];

		unset( $GLOBALS['wp_query'] );
	}

	/** The next request: a new PHP process remembers nothing; the object cache does. */
	private function next_request(): void {
		$GLOBALS['vip_sso_config_audit_logged'] = [];
	}

	/** An hour later, or a site with no persistent object cache: the claim is gone. */
	private function forget_claims(): void {
		$GLOBALS['__wp_object_cache'] = [];
	}

	private function lines( string $event ): array {
		$lines = file( $this->log, FILE_IGNORE_NEW_LINES ) ?: [];

		return array_values( array_filter( $lines, fn( $l ) => false !== strpos( $l, '"event":"' . $event . '"' ) ) );
	}

	private function configure_idp_env(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );
	}

	// --- V1-05: assertion_signing_disabled -----------------------------------

	/**
	 * The downgrade the line reports (PA-vip-sso-177): the setting chose the
	 * strict `assertion` mode and a vip_simple_saml_settings filter leaves
	 * php-saml's wantAssertionsSigned off. The setting alone (`false`) is the
	 * covering default and writes nothing.
	 */
	private function downgrade_assertion_signing(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		add_filter(
			'vip_simple_saml_settings',
			static function ( $config ) {
				$config['security']['wantAssertionsSigned'] = false;
				return $config;
			}
		);
	}

	/**
	 * Verify's probe: twenty anonymous /sso/metadata requests on a site with
	 * VIP_SAML_WANT_ASSERTIONS_SIGNED off wrote twenty lines.
	 */
	public function test_twenty_requests_write_one_assertion_signing_disabled_line(): void {
		$this->configure_idp_env();
		$this->downgrade_assertion_signing();

		for ( $request = 0; $request < 20; $request++ ) {
			$this->next_request();
			finalize( [] );
		}

		$lines = $this->lines( 'assertion_signing_disabled' );

		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( 'vip-sso audit {"event":"assertion_signing_disabled","name":"vip_simple_saml_settings"}', $lines[0] );
	}

	/**
	 * The same, seen from a later request in its own process: another
	 * request on this site claimed the hour, so this one builds the config
	 * and writes nothing. (In one process the old per-request memory alone
	 * also gives one line, so this is the case that tells the two apart.)
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_request_inside_an_hour_another_request_claimed_writes_no_line(): void {
		$this->configure_idp_env();
		$this->downgrade_assertion_signing();

		// What the earlier request left in the persistent object cache.
		$this->assertFalse( \WPVIP\SSO\Security\audit_line_recently_written( 'config|1|assertion_signing_disabled|vip_simple_saml_settings' ) );

		$config = finalize( [] );

		$this->assertFalse( $config['security']['wantAssertionsSigned'], 'the downgrade still applies' );
		$this->assertSame( [], $this->lines( 'assertion_signing_disabled' ) );
	}

	/**
	 * The site with no IdP that V1-05 was found on: the SP-only metadata
	 * builder. It has no code-layer comparison to audit (it only serves
	 * metadata), so the line it can still write is the unrecognized value one,
	 * and that is limited the same way.
	 */
	public function test_the_sp_only_metadata_builder_is_limited_the_same_way(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=flase' );

		for ( $request = 0; $request < 5; $request++ ) {
			$this->next_request();
			\WPVIP\SSO\Config\sp_only_config();
		}

		$this->assertCount( 1, $this->lines( 'config_value_ignored' ) );
		$this->assertSame( [], $this->lines( 'assertion_signing_disabled' ) );
	}

	public function test_the_claim_is_one_object_cache_add_for_an_hour_and_no_database_write(): void {
		$this->configure_idp_env();
		$this->downgrade_assertion_signing();

		finalize( [] );

		$adds = array_values( array_filter( $GLOBALS['__wp_cache_adds'], fn( $add ) => 'vip_sso_audit_rate' === $add[1] ) );

		$this->assertCount( 1, $adds, 'one add for the one line' );
		$this->assertSame( HOUR_IN_SECONDS, $adds[0][3], 'kept for an hour' );
		$this->assertMatchesRegularExpression( '/\A[0-9a-f]{64}\z/', $adds[0][2], 'the key is a hash: no setting name or site in it' );

		// An anonymous request: nothing reaches the database.
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no option, transient or cron write' );
		$this->assertSame( [], $GLOBALS['__wp_options'] );
		$this->assertSame( [], $GLOBALS['__wp_site_options'] );
	}

	public function test_the_line_is_written_again_once_the_hour_has_passed(): void {
		$this->configure_idp_env();
		$this->downgrade_assertion_signing();

		finalize( [] );
		$this->next_request();
		finalize( [] );
		$this->assertCount( 1, $this->lines( 'assertion_signing_disabled' ), 'inside the hour' );

		$this->forget_claims();
		$this->next_request();
		finalize( [] );

		$this->assertCount( 2, $this->lines( 'assertion_signing_disabled' ), 'the condition still stands an hour later: say so again' );
	}

	/** No persistent object cache: the add never outlives the request, so the old rule holds. */
	public function test_without_a_persistent_object_cache_the_line_is_once_per_request_as_before(): void {
		$this->configure_idp_env();
		$this->downgrade_assertion_signing();

		for ( $request = 0; $request < 3; $request++ ) {
			$this->forget_claims();
			$this->next_request();
			finalize( [] );
			finalize( [] );
		}

		$this->assertCount( 3, $this->lines( 'assertion_signing_disabled' ), 'one per request, however many times the config is built' );
	}

	public function test_each_site_of_a_network_gets_its_own_line_and_its_own_hour(): void {
		$this->configure_idp_env();
		$this->downgrade_assertion_signing();
		$GLOBALS['__wp_is_multisite'] = true;

		foreach ( [ 1, 2, 1, 2, 3 ] as $site ) {
			$this->next_request();
			$GLOBALS['__wp_current_blog'] = $site;
			finalize( [] );
		}

		$lines = $this->lines( 'assertion_signing_disabled' );

		$this->assertCount( 3, $lines );
		$this->assertStringContainsString( '"site_id":1', $lines[0] );
		$this->assertStringContainsString( '"site_id":2', $lines[1] );
		$this->assertStringContainsString( '"site_id":3', $lines[2] );
	}

	// --- the sibling lines ---------------------------------------------------

	/**
	 * Every other line log_once() writes while the config is built or read
	 * on an anonymous request, by the event and name it is written under.
	 */
	public function sibling_lines(): array {
		return [
			'signing off in a wpsimplesaml_config filter'      => [ 'assertion_signing_disabled', 'wpsimplesaml_config' ],
			'signing off in vip_simple_saml_settings'          => [ 'assertion_signing_disabled', 'vip_simple_saml_settings' ],
			'signing off in a filter after finalize()'         => [ 'assertion_signing_disabled', 'wpsimplesaml_config_late' ],
			'strict mode off'                                  => [ 'strict_mode_disabled', 'vip_simple_saml_settings' ],
			'strict mode off, late'                            => [ 'strict_mode_disabled', 'wpsimplesaml_config_late' ],
			'config supplied after finalize()'                 => [ 'config_supplied_after_finalize', 'wpsimplesaml_config_late' ],
			'encryption requirement put back'                  => [ 'config_value_refused', 'wantAssertionsEncrypted' ],
			'message signing requirement put back'             => [ 'config_value_refused', 'wantMessagesSigned' ],
			'config source refused'                            => [ 'config_value_refused', 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ],
			'unrecognized signing value'                       => [ 'config_value_ignored', 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ],
			'unrecognized force value'                         => [ 'config_value_ignored', 'VIP_SAML_FORCE' ],
			'unrecognized identity binding value'              => [ 'config_value_ignored', 'VIP_SAML_IDENTITY_BINDING' ],
			'metadata path that is not a local file'           => [ 'config_value_ignored', 'VIP_SAML_IDP_METADATA_XML_PATH' ],
			'pasted metadata set aside for the IdP settings'   => [ 'config_value_ignored', 'sso_idp_metadata' ],
			'identity binding relaxed'                         => [ 'identity_binding_relaxed', 'first-login' ],
		];
	}

	/**
	 * @dataProvider sibling_lines
	 */
	public function test_a_sibling_line_is_written_once_across_requests( string $event, string $name ): void {
		for ( $request = 0; $request < 4; $request++ ) {
			$this->next_request();
			log_once( $event, $name );
			log_once( $event, $name );
		}

		$lines = $this->lines( $event );

		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( '"name":"' . $name . '"', $lines[0] );
	}

	public function test_two_settings_of_one_event_do_not_share_an_hour(): void {
		log_once( 'config_value_ignored', 'VIP_SAML_FORCE' );
		$this->next_request();
		log_once( 'config_value_ignored', 'VIP_SAML_IDENTITY_BINDING' );
		$this->next_request();
		log_once( 'config_value_ignored', 'VIP_SAML_FORCE' );

		$this->assertCount( 2, $this->lines( 'config_value_ignored' ) );
	}

	/** Through the real code path, not log_once() alone: an unrecognized VIP_SAML_FORCE on every request. */
	public function test_an_unrecognized_force_value_is_logged_once_across_requests(): void {
		putenv( 'VIP_SAML_FORCE=maybe' );

		for ( $request = 0; $request < 6; $request++ ) {
			$this->next_request();
			\WPVIP\SSO\Security\force_sso( false );
		}

		$this->assertCount( 1, $this->lines( 'config_value_ignored' ) );
	}

	/** Through the real code path: a filter after finalize() turns strict mode off on every build. */
	public function test_strict_mode_turned_off_late_is_logged_once_across_requests(): void {
		$this->configure_idp_env();

		for ( $request = 0; $request < 6; $request++ ) {
			$this->next_request();

			$config           = finalize( open_build( [] ) );
			$config['strict'] = false;

			observe_final( $config );
		}

		$lines = $this->lines( 'strict_mode_disabled' );

		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( '"name":"wpsimplesaml_config_late"', $lines[0] );
	}

	/**
	 * The one line of the kind that does not go through log_once(): site
	 * settings present while the network reads the network's (PA-101), on
	 * every anonymous /sso/* request to that site.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_ignored_site_settings_line_claims_its_hour(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 4;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$GLOBALS['__wp_options']['sso_idp_metadata'] = '<md:EntityDescriptor/>';
		$GLOBALS['wp_query']                         = (object) [ 'query_vars' => [ 'sso' => 'login' ] ];

		// audit_ignored_site_settings() keeps its per-request memory in a
		// static, so the first call in this process is the one request that
		// can be driven here; what it must leave behind is the hour's claim.
		\WPVIP\SSO\Config\audit_ignored_site_settings();

		$lines = $this->lines( 'sign_in_response_refused' );
		$adds  = array_values( array_filter( $GLOBALS['__wp_cache_adds'], fn( $add ) => 'vip_sso_audit_rate' === $add[1] ) );

		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( '"reason":"network_settings_empty_site_settings_present"', $lines[0] );
		$this->assertCount( 1, $adds, 'the line claims its hour' );
		$this->assertSame( 4, $adds[0][0], 'for this site' );
		$this->assertSame( HOUR_IN_SECONDS, $adds[0][3] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_ignored_site_settings_line_is_not_written_inside_a_claimed_hour(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 4;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$GLOBALS['__wp_options']['sso_idp_metadata'] = '<md:EntityDescriptor/>';
		$GLOBALS['wp_query']                         = (object) [ 'query_vars' => [ 'sso' => 'login' ] ];

		// An earlier request on this site wrote the line and claimed the hour.
		$this->assertFalse( \WPVIP\SSO\Security\audit_line_recently_written( 'ignored_site_settings|4' ) );

		\WPVIP\SSO\Config\audit_ignored_site_settings();

		$this->assertSame( [], $this->lines( 'sign_in_response_refused' ) );
	}

	// --- acts, not conditions -----------------------------------------------

	/**
	 * A refused settings save is an act by a signed-in administrator: each
	 * one keeps its line (src/upstream-settings.php passes $each_request).
	 */
	public function test_a_caller_that_reports_an_act_keeps_one_line_per_request(): void {
		for ( $request = 0; $request < 3; $request++ ) {
			$this->next_request();
			log_once( 'config_value_ignored', 'sso_enabled', [], true );
			log_once( 'config_value_ignored', 'sso_enabled', [], true );
		}

		$this->assertCount( 3, $this->lines( 'config_value_ignored' ) );
		$this->assertSame( [], $GLOBALS['__wp_cache_adds'], 'no claim is made for it' );
	}

	public function test_refused_settings_saves_are_the_callers_that_opt_out(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/upstream-settings.php' );

		$this->assertSame( 2, substr_count( $source, "Config\\log_once( 'config_value_ignored', \$option, array(), true );" ) );
		$this->assertSame( 2, substr_count( $source, 'Config\\log_once(' ), 'and there is no other caller in that file' );
	}

	// --- the helper ----------------------------------------------------------

	public function test_the_helper_claims_once_per_key_and_site(): void {
		$this->assertFalse( \WPVIP\SSO\Security\audit_line_recently_written( 'a' ), 'first: write the line' );
		$this->assertTrue( \WPVIP\SSO\Security\audit_line_recently_written( 'a' ), 'again: do not' );
		$this->assertFalse( \WPVIP\SSO\Security\audit_line_recently_written( 'b' ), 'another key is its own claim' );

		$GLOBALS['__wp_current_blog'] = 2;
		$this->assertFalse( \WPVIP\SSO\Security\audit_line_recently_written( 'a' ), 'another site is its own claim' );
	}
}
