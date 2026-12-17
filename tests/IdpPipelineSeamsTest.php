<?php
/**
 * The sign-in pipeline's per-IdP seams (plan 0.17.0 sections 3.3, 3.4, 3.6
 * and 10.1; PA-vip-sso-214): the env() and setting() answers while an
 * additional IdP is active, the XML path and last-XML seams, the per-IdP
 * memo keys, the record tag, the replay IDs, the session field and the
 * forced-session gate.
 *
 * Two IdPs are loaded: the primary (entity ID from the environment) and
 * `brand-b`.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Idps;

class IdpPipelineSeamsTest extends TestCase {

	private const PRIMARY_ID = 'https://primary.example.test/entity';

	protected function setUp(): void {
		Idps\reset_request_state();
		VIP_SSO_Test_Idps::reset_request();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::PRIMARY_ID );
		putenv( 'VIP_SAML_NAMEID_FORMAT=urn:primary:format' );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
	}

	protected function tearDown(): void {
		foreach ( array( 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_NAMEID_FORMAT', 'VIP_SAML_FORCE', 'VIP_SAML_KILL_SWITCH' ) as $name ) {
			putenv( $name );
		}
		unset( $GLOBALS['__wp_sessions'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['vip_sso_metadata_set_aside'], $GLOBALS['vip_sso_cookie_tokens'], $GLOBALS['__wp_filters']['wpsimplesaml_force'] );
	}

	private function b(): string {
		return VIP_SSO_Test_Idps::entity_id( 'brand-b' );
	}

	// ---- env() and setting() ----

	public function test_env_answers_a_scoped_name_from_the_entry_and_never_the_primarys_value(): void {
		$this->assertSame( 'urn:primary:format', \WPVIP\SSO\env( 'VIP_SAML_NAMEID_FORMAT' ), 'The primary answers for itself.' );

		Idps\with_idp(
			'brand-b',
			function () {
				$this->assertSame( $this->b(), \WPVIP\SSO\env( 'VIP_SAML_IDP_ENTITY_ID' ) );
				$this->assertSame( 'https://idp-brand-b.example.test/sso', \WPVIP\SSO\env( 'VIP_SAML_IDP_SSO_URL' ) );
				$this->assertSame( 'fallback', \WPVIP\SSO\env( 'VIP_SAML_NAMEID_FORMAT', 'fallback' ), 'Unset on the entry is the caller\'s fallback, not the primary\'s value.' );
				$this->assertNull( \WPVIP\SSO\env( 'VIP_SAML_SUBJECT_ATTRIBUTE' ) );
			}
		);
	}

	public function test_setting_answers_a_scoped_key_from_the_entry(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'role_attribute' => 'brand_groups' ) ) ) );
		Idps\reset_request_state();
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = array( 'role_attribute' => 'primary_groups' );

		$this->assertSame( 'primary_groups', \WPVIP\SSO\setting( 'role_attribute', '' ) );
		$this->assertSame( 'brand_groups', Idps\with_idp( 'brand-b', static fn() => \WPVIP\SSO\setting( 'role_attribute', '' ) ) );
		$this->assertSame( 'none', Idps\with_idp( 'brand-b', static fn() => \WPVIP\SSO\setting( 'attribute_map', 'none' ) ) );
	}

	public function test_env_source_names_the_idp_for_a_scoped_name_it_sets_and_nothing_for_one_it_leaves_unset(): void {
		$this->assertSame( 'idp:brand-b', Idps\with_idp( 'brand-b', static fn() => \WPVIP\SSO\env_source( 'VIP_SAML_IDP_ENTITY_ID' ) ) );
		$this->assertNull( Idps\with_idp( 'brand-b', static fn() => \WPVIP\SSO\env_source( 'VIP_SAML_NAMEID_FORMAT' ) ) );
	}

	public function test_the_config_source_filter_is_never_asked_for_the_idps_list(): void {
		$asked = array();
		add_filter(
			'vip_simple_saml_config_source',
			static function ( $value, $name = '' ) use ( &$asked ) {
				$asked[] = $name;
				return $value;
			},
			10,
			2
		);

		$this->assertNull( \WPVIP\SSO\config_source_value( 'VIP_SAML_IDPS' ) );
		$this->assertNotContains( 'VIP_SAML_IDPS', $asked );
		$this->assertStringContainsString( "'VIP_SAML_IDPS'", (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' ) );
	}

	// ---- XML seams and memo keys ----

	public function test_the_idp_scope_and_memo_site_follow_the_active_idp(): void {
		$this->assertSame( '', \WPVIP\SSO\Config\idp_scope() );
		$this->assertSame( 1, \WPVIP\SSO\Config\memo_site() );
		$this->assertNull( \WPVIP\SSO\Config\additional_idp() );

		Idps\with_idp(
			'brand-b',
			function () {
				$this->assertSame( 'brand-b', \WPVIP\SSO\Config\idp_scope() );
				$this->assertSame( '1:brand-b', \WPVIP\SSO\Config\memo_site() );
				$this->assertSame( 'brand-b', \WPVIP\SSO\Config\additional_idp()['key'] );
			}
		);
	}

	public function test_an_additional_idp_has_no_operator_xml_and_no_xml_path(): void {
		Idps\with_idp(
			'brand-b',
			function () {
				$this->assertSame( '', \WPVIP\SSO\Config\idp_metadata_xml_path( '/tmp/primary.xml' ) );
				$this->assertSame( '', \WPVIP\SSO\Config\operator_metadata_xml() );
			}
		);
	}

	public function test_an_additional_idps_xml_carries_its_own_entity_id_and_certificate(): void {
		$xml = Idps\with_idp( 'brand-b', static fn() => \WPVIP\SSO\Config\idp_metadata_xml( '' ) );

		$this->assertStringContainsString( $this->b(), $xml );
		$this->assertStringNotContainsString( self::PRIMARY_ID, $xml );
		$this->assertSame( $xml, Idps\with_idp( 'brand-b', static fn() => \WPVIP\SSO\Config\idp_metadata_xml_last( '' ) ) );
	}

	public function test_the_metadata_set_aside_memo_is_kept_per_idp(): void {
		\WPVIP\SSO\Config\record_metadata_set_aside( 'sso_idp_metadata' );

		$this->assertSame( array(), Idps\with_idp( 'brand-b', static fn() => \WPVIP\SSO\Config\metadata_set_aside() ), 'What the primary\'s build recorded is not brand-b\'s.' );
		$this->assertSame( array( 'sso_idp_metadata' ), \WPVIP\SSO\Config\metadata_set_aside() );
		\WPVIP\SSO\Config\metadata_set_aside( true );
	}

	// ---- the record tag ----

	public function test_the_record_tag_is_empty_for_the_primary_and_a_hash_prefix_for_an_additional_idp(): void {
		$this->assertSame( '', \WPVIP\SSO\Security\sign_in_record_idp_tag() );

		$tag = Idps\with_idp( 'brand-b', static fn() => \WPVIP\SSO\Security\sign_in_record_idp_tag() );

		$this->assertSame( substr( hash( 'sha256', $this->b() ), 0, 16 ), $tag );
		$this->assertMatchesRegularExpression( '/\A[a-f0-9]{16}\z/', $tag );
	}

	private function put_record( string $nonce, string $row ): void {
		$GLOBALS['__wp_option_rows'][1][ '_transient_' . \WPVIP\SSO\Security\SIGN_IN_REQUEST_PREFIX . hash( 'sha256', $nonce ) ] = array( 'value' => $row, 'autoload' => 'no' );
	}

	/** @dataProvider records */
	public function test_outstanding_sign_in_parses_the_row( string $row_tail, ?array $expected ): void {
		$nonce = str_repeat( 'a', 64 );
		$hash  = hash( 'sha256', '_req1' );
		$this->put_record( $nonce, ( time() + 300 ) . ':' . $hash . $row_tail );

		$live = \WPVIP\SSO\Security\outstanding_sign_in( $nonce );

		if ( null === $expected ) {
			$this->assertNull( $live );
			return;
		}

		$this->assertSame( $expected['idp'], $live['idp'] );
		$this->assertSame( $expected['sealed'], $live['sealed'] );
		$this->assertSame( $hash, $live['hash'] );
	}

	public static function records(): array {
		$tag = str_repeat( 'ab', 8 );

		return array(
			'untagged, unsealed' => array( '', array( 'idp' => '', 'sealed' => '' ) ),
			'tagged, unsealed'   => array( ':' . $tag, array( 'idp' => $tag, 'sealed' => '' ) ),
			'malformed tail'     => array( ':not-a-seal', null ),
			'tagged, malformed'  => array( ':' . $tag . ':not-a-seal', null ),
		);
	}

	// ---- replay IDs ----

	public function test_a_replay_id_is_the_primarys_raw_and_an_additional_idps_scoped(): void {
		$this->assertSame( '_id1', \WPVIP\SSO\Security\replay_scoped_id( '_id1' ) );
		$this->assertSame( $this->b() . "\n_id1", Idps\with_idp( 'brand-b', static fn() => \WPVIP\SSO\Security\replay_scoped_id( '_id1' ) ) );
	}

	// ---- the memoized document ----

	public function test_the_posted_document_is_parsed_once_and_unreadable_text_is_null(): void {
		$raw = VIP_SSO_Test_Idps::saml_response( array( $this->b() ) );

		$first = \WPVIP\SSO\Security\parsed_response( $raw );

		$this->assertInstanceOf( \DOMDocument::class, $first );
		$this->assertSame( $first, \WPVIP\SSO\Security\parsed_response( $raw ), 'The same text is the same document.' );
		$this->assertNull( \WPVIP\SSO\Security\parsed_response( '!!not base64 xml!!' ) );
		$this->assertNull( \WPVIP\SSO\Security\parsed_response( base64_encode( '<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>' ) ), 'A DOCTYPE is never parsed.' );
	}

	public function test_a_response_selects_through_the_shared_parse(): void {
		$raw = VIP_SSO_Test_Idps::saml_response( array( $this->b() ) );
		VIP_SSO_Test_Idps::request( 'verify', array(), $raw );

		$this->assertSame( 'brand-b', Idps\active()['key'] );
	}

	// ---- the session field ----

	private function session_of( int $user, string $token, array $data ): void {
		$GLOBALS['__wp_sessions'][ $user ][ $token ] = $data;
	}

	public function test_the_session_idp_reads_the_field_and_an_unmarked_session_is_empty(): void {
		$this->session_of( 7, 'tok-b', array( 'vip_saml' => true, 'vip_saml_idp' => 'brand-b' ) );
		$this->session_of( 7, 'tok-p', array( 'vip_saml' => true ) );

		$this->assertSame( 'brand-b', \WPVIP\SSO\Security\session_idp( 7, 'tok-b' ) );
		$this->assertSame( '', \WPVIP\SSO\Security\session_idp( 7, 'tok-p' ) );
		$this->assertSame( '', \WPVIP\SSO\Security\session_idp( 0, 'tok-b' ) );
	}

	public function test_a_forced_site_refuses_a_session_of_an_idp_no_longer_loaded(): void {
		add_filter( 'wpsimplesaml_force', '__return_true' );
		$this->session_of( 7, 'tok-gone', array( 'vip_saml_idp' => 'brand-gone' ) );
		$GLOBALS['vip_sso_cookie_tokens'][7] = array( 'tok-gone' => true );

		$this->assertTrue( \WPVIP\SSO\Security\should_refuse_session_of_unloaded_idp( 7 ) );
	}

	public function test_a_loaded_idp_primary_or_unforced_site_keeps_its_session(): void {
		$this->session_of( 7, 'tok-b', array( 'vip_saml_idp' => 'brand-b' ) );
		$this->session_of( 7, 'tok-p', array() );
		$this->session_of( 7, 'tok-gone', array( 'vip_saml_idp' => 'brand-gone' ) );

		add_filter( 'wpsimplesaml_force', '__return_true' );
		$GLOBALS['vip_sso_cookie_tokens'][7] = array( 'tok-b' => true, 'tok-p' => true );
		$this->assertFalse( \WPVIP\SSO\Security\should_refuse_session_of_unloaded_idp( 7 ), 'Loaded and unmarked sessions stay.' );

		$GLOBALS['__wp_filters']['wpsimplesaml_force'] = array();
		$GLOBALS['vip_sso_cookie_tokens'][7]           = array( 'tok-gone' => true );
		$this->assertFalse( \WPVIP\SSO\Security\should_refuse_session_of_unloaded_idp( 7 ), 'A site that does not force SSO keeps it.' );
	}

	/**
	 * PB-1: in wp-admin, translating the primary's default label resolves the
	 * current user, which runs the session check, which used to read the
	 * registry again from inside primary(): unbounded recursion and a 500 on
	 * every wp-admin request after an SSO sign-in. The `wpsimplesaml_log_in_text`
	 * filter runs at the same point as the translation, so a callback that runs
	 * the session check stands in for it.
	 */
	public function test_a_session_check_from_inside_the_primarys_label_lookup_does_not_recurse(): void {
		putenv( 'VIP_SAML_IDP_LABEL' );
		add_filter( 'wpsimplesaml_force', '__return_true' );
		$this->session_of( 7, 'tok-b', array( 'vip_saml_idp' => 'brand-b' ) );
		$this->session_of( 7, 'tok-gone', array( 'vip_saml_idp' => 'brand-gone' ) );

		$depth   = 0;
		$deepest = 0;
		$seen    = array();

		add_filter(
			'wpsimplesaml_log_in_text',
			function ( $text ) use ( &$depth, &$deepest, &$seen ) {
				++$depth;
				$deepest = max( $deepest, $depth );

				if ( $depth > 3 ) {
					$this->fail( 'The session check re-entered the primary lookup: unbounded recursion.' );
				}

				$GLOBALS['vip_sso_cookie_tokens'][7] = array( 'tok-b' => true );
				$seen['loaded']                      = \WPVIP\SSO\Security\should_refuse_session_of_unloaded_idp( 7 );
				$GLOBALS['vip_sso_cookie_tokens'][7] = array( 'tok-gone' => true );
				$seen['gone']                        = \WPVIP\SSO\Security\should_refuse_session_of_unloaded_idp( 7 );
				--$depth;

				return $text;
			}
		);

		$all = Idps\all();

		$this->assertSame( 1, $deepest, 'One level: the check ran inside the lookup and found the registry finished.' );
		$this->assertFalse( $seen['loaded'], 'A loaded additional IdP keeps its session even when checked from inside the lookup.' );
		$this->assertTrue( $seen['gone'], 'An IdP that is not loaded is still refused.' );
		$this->assertSame( array( 'primary', 'brand-b' ), array_keys( $all ) );
		$this->assertSame( 'SSO Login', $all['primary']['label'] );
	}

	public function test_the_registry_load_warms_the_primary_once_for_the_session_check(): void {
		add_filter( 'wpsimplesaml_force', '__return_true' );
		$this->session_of( 7, 'tok-b', array( 'vip_saml_idp' => 'brand-b' ) );
		$GLOBALS['vip_sso_cookie_tokens'][7] = array( 'tok-b' => true );
		putenv( 'VIP_SAML_IDP_LABEL' );
		$calls = 0;
		add_filter(
			'wpsimplesaml_log_in_text',
			static function ( $text ) use ( &$calls ) {
				++$calls;
				return $text;
			}
		);
		Idps\reset_request_state();

		$this->assertFalse( \WPVIP\SSO\Security\should_refuse_session_of_unloaded_idp( 7 ) );
		$this->assertSame( 1, $calls, 'Only the registry load warms the primary, once, before it builds the list.' );
	}

	public function test_the_attached_session_carries_the_idp_only_when_several_are_loaded(): void {
		$GLOBALS['vip_simple_saml_authenticating'] = true;
		$session = Idps\with_idp( 'brand-b', static fn() => \WPVIP\SSO\Security\attach_saml_session_flag( array() ) );
		$this->assertSame( 'brand-b', $session['vip_saml_idp'] ?? null );

		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();
		$this->assertArrayNotHasKey( 'vip_saml_idp', \WPVIP\SSO\Security\attach_saml_session_flag( array() ) );
		unset( $GLOBALS['vip_simple_saml_authenticating'] );
	}

	public function test_a_session_of_another_idp_logs_out_locally(): void {
		$this->assertNull( \WPVIP\SSO\Security\idp_logout_url( array( 'vip_saml_idp' => 'brand-b' ), 7 ) );
	}

	public function test_the_audit_line_names_the_idp_only_when_several_are_loaded(): void {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous = ini_set( 'error_log', $log );
		\WPVIP\SSO\Security\log_event( 'sign_in_response_refused', array( 'reason' => 'x' ) );
		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();
		\WPVIP\SSO\Security\log_event( 'sign_in_response_refused', array( 'reason' => 'y' ) );
		ini_set( 'error_log', (string) $previous );
		$text = (string) file_get_contents( $log );
		unlink( $log );

		$this->assertMatchesRegularExpression( '/"reason":"x".*"idp":"[^"]+"|"idp":"[^"]+".*"reason":"x"/', $text );
		preg_match_all( '/vip-sso audit (\{.*\})/', $text, $m );
		$this->assertArrayNotHasKey( 'idp', json_decode( $m[1][1], true ) );
	}

	/** The event audit_user_created() emits is `user_provisioned`; the list named `user_created`, which no line carries. */
	public function test_the_provisioning_line_names_the_idp_only_when_several_are_loaded(): void {
		$user        = new stdClass();
		$user->ID    = 12;
		$user->user_login = 'new.person';
		$log         = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous    = ini_set( 'error_log', $log );

		Idps\with_idp( 'brand-b', static fn() => \WPVIP\SSO\Security\audit_user_created( $user ) );
		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();
		\WPVIP\SSO\Security\audit_user_created( $user );

		ini_set( 'error_log', (string) $previous );
		$text = (string) file_get_contents( $log );
		unlink( $log );

		preg_match_all( '/vip-sso audit (\{.*\})/', $text, $m );
		$first  = json_decode( $m[1][0], true );
		$second = json_decode( $m[1][1], true );

		$this->assertSame( 'user_provisioned', $first['event'] );
		$this->assertSame( 'brand-b', $first['idp'] );
		$this->assertSame( 'user_provisioned', $second['event'] );
		$this->assertArrayNotHasKey( 'idp', $second, 'One IdP loaded: the line is what it always was.' );
		$this->assertContains( 'user_provisioned', \WPVIP\SSO\Security\IDP_AUDITED_EVENTS );
		$this->assertNotContains( 'user_created', \WPVIP\SSO\Security\IDP_AUDITED_EVENTS );
	}
}
