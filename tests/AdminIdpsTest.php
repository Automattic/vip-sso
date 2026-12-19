<?php
/**
 * The "SSO identity providers" admin page (src/admin-idps.php) and the trust
 * guard's cover of the list (src/idp-trust.php): PA-vip-sso-217, plan 0.17.0
 * section 10.1 "Admin".
 *
 * - Capability, then nonce, on both handlers; every refusal audited with names
 *   and a reason, never a value, and nothing stored.
 * - What is stored is exactly Idps\normalize()'s entry; the reasons shown are
 *   its reason strings. A private key is refused and never echoed or kept.
 * - Conflicts the loader would skip both entries for are refused at save.
 * - Per-site mode: a site administrator cannot change the list through
 *   update_option(), add_option() or the REST settings route (which saves
 *   through update_option()); a network administrator can.
 * - Labels and entity IDs are escaped; a list set in code renders read-only.
 *
 * Every test runs in its own process: the code-source case defines a constant
 * and WP_CLI, once defined elsewhere, would turn the guard off.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\AdminIdps;
use WPVIP\SSO\Idps;

class AdminIdpsTest extends TestCase {

	private const SITE_ADMIN = 7;
	private const NET_ADMIN  = 1;

	private string $log = '';

	protected function setUp(): void {
		// php-saml 3.x declares implicitly nullable parameters; PHP 8.4+ reports
		// E_DEPRECATED when the class first loads inside the child process, and
		// PHPUnit turns it into an exception. Vendor code is never edited.
		error_reporting( error_reporting() & ~E_DEPRECATED );

		foreach ( array(
			'current_user_can'    => static fn( $cap ) => in_array( $cap, $GLOBALS['__wp_user_caps'] ?? array(), true ),
			'add_settings_error'  => static function ( $setting, $code, $message, $type = 'error' ) {
				$GLOBALS['__settings_errors'][] = compact( 'setting', 'code', 'message', 'type' );
			},
			'esc_url_raw'         => static fn( $url ) => trim( (string) $url ),
			'esc_textarea'        => static fn( $text ) => htmlspecialchars( (string) $text, ENT_QUOTES ),
			'admin_url'           => static fn( $path = '' ) => 'https://example.test/wp-admin/' . $path,
			'network_admin_url'   => static fn( $path = '' ) => 'https://example.test/wp-admin/network/' . $path,
			'wp_verify_nonce'     => static fn( $nonce, $action ) => 'good-' . $action === $nonce,
			'wp_nonce_field'      => static function ( $action ) {
				echo '<input type="hidden" name="_wpnonce" value="good-' . htmlspecialchars( $action, ENT_QUOTES ) . '" />';
			},
			'submit_button'       => static function ( $text ) {
				echo '<p class="submit"><button type="submit" class="button button-primary">' . htmlspecialchars( $text, ENT_QUOTES ) . '</button></p>';
			},
			'checked'             => static function ( $checked, $current = true, $display = true ) {
				return (string) $checked === (string) $current ? " checked='checked'" : '';
			},
			'add_options_page'    => static function ( $title, $menu, $cap, $slug ) {
				$GLOBALS['__menu'][] = array( 'site', $cap, $slug );
			},
			'add_submenu_page'    => static function ( $parent, $title, $menu, $cap, $slug ) {
				$GLOBALS['__menu'][] = array( 'network', $cap, $slug );
			},
		) as $name => $body ) {
			if ( ! function_exists( $name ) ) {
				eval( 'function ' . $name . '( ...$args ) { return ( $GLOBALS["__test_fn"]["' . $name . '"] )( ...$args ); }' ); // phpcs:ignore Squiz.PHP.Eval.Discouraged -- test-only stand-ins for core functions the harness lacks.
			}

			$GLOBALS['__test_fn'][ $name ] = $body;
		}

		$GLOBALS['__menu']            = array();
		$GLOBALS['__settings_errors'] = array();
		$GLOBALS['__wp_filters']      = array();
		$GLOBALS['__wp_options']      = array();
		$GLOBALS['__wp_site_options'] = array();
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_site_transients'] = array();
		$GLOBALS['__wp_redirects']    = array();
		$_POST                        = array();

		$this->log = (string) tempnam( sys_get_temp_dir(), 'vip-sso-admin-idps' );
		ini_set( 'error_log', $this->log );

		require_once dirname( __DIR__ ) . '/src/idp-trust.php';
		require_once dirname( __DIR__ ) . '/src/admin-idps.php';

		\WPVIP\SSO\IdpTrust\bootstrap();
		AdminIdps\bootstrap();
		Idps\reset_request_state();
		$this->per_site_mode();
		$this->as_network_admin();
	}

	protected function tearDown(): void {
		if ( $this->log && file_exists( $this->log ) ) {
			unlink( $this->log );
		}

		$_POST = array();
		$_GET  = array();
	}

	// ---- helpers ----

	private function per_site_mode(): void {
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );
		add_filter( 'wpsimplesaml_network_activated', '__return_false', 10 );
	}

	private function network_mode(): void {
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );
		add_filter( 'wpsimplesaml_network_activated', '__return_true', 10 );
	}

	private function as_network_admin(): void {
		$GLOBALS['__wp_current_user_id'] = self::NET_ADMIN;
		$GLOBALS['__wp_user_caps']       = array( 'manage_options', 'manage_network_options' );
		$GLOBALS['__pa011_caps']         = $GLOBALS['__wp_user_caps'];
	}

	private function as_site_admin(): void {
		$GLOBALS['__wp_current_user_id'] = self::SITE_ADMIN;
		$GLOBALS['__wp_user_caps']       = array( 'manage_options' );
		$GLOBALS['__pa011_caps']         = $GLOBALS['__wp_user_caps'];
	}

	/** The form as a browser posts it for a new "brand-b" provider. */
	private function form( array $over = array() ): array {
		return array_merge(
			array(
				'vip_sso_idp_key'       => 'brand-b',
				'vip_sso_idp_label'     => 'Brand B staff',
				'vip_sso_idp_enabled'   => '1',
				'vip_sso_idp_entity_id' => VIP_SSO_Test_Idps::entity_id( 'brand-b' ),
				'vip_sso_idp_sso_url'   => 'https://idp-brand-b.example.test/sso',
				'vip_sso_idp_cert'      => VIP_SSO_Test_Idps::cert( 1 ),
				'vip_sso_idp_domains'   => 'brand-b.example.test',
			),
			$over
		);
	}

	/** Post to an admin-post handler; the outcome is the redirect URL, or 'die:<status>'. */
	private function post( string $handler, array $fields, ?string $nonce = 'default' ): string {
		$action = 'handle_save' === $handler ? 'vip_sso_idp_save' : 'vip_sso_idp_remove';
		$_POST  = $fields + ( null === $nonce ? array() : array( '_wpnonce' => 'default' === $nonce ? 'good-' . $action : $nonce ) );

		try {
			( 'WPVIP\\SSO\\AdminIdps\\' . $handler )();
		} catch ( RuntimeException $e ) {
			return 0 === strpos( $e->getMessage(), 'redirect:' ) ? substr( $e->getMessage(), 9 ) : 'die:' . $e->getCode();
		}

		return 'no-exit';
	}

	private function stored_keys(): array {
		Idps\reset_request_state();

		return array_column( Idps\stored(), 'key' );
	}

	private function seed( array $entries ): void {
		VIP_SSO_Test_Idps::store( $entries );
		Idps\reset_request_state();
	}

	/** @return array[] Audit lines. */
	private function audit(): array {
		$lines = array();

		foreach ( (array) file( $this->log, FILE_IGNORE_NEW_LINES ) as $line ) {
			if ( false !== ( $at = strpos( $line, 'vip-sso audit ' ) ) ) {
				$lines[] = json_decode( substr( $line, $at + 14 ), true );
			}
		}

		return $lines;
	}

	private function events( string $event ): array {
		return array_values( array_filter( $this->audit(), static fn( $line ) => $event === $line['event'] ) );
	}

	private function page(): string {
		ob_start();
		try {
			AdminIdps\render();
		} catch ( \Throwable $e ) {
			ob_end_clean();
			throw $e;
		}

		return (string) ob_get_clean();
	}

	// ---- wiring ----

	public function test_the_handlers_and_both_menus_are_hooked_and_the_cap_follows_the_install(): void {
		$this->assertNotEmpty( $GLOBALS['__wp_filters']['admin_post_vip_sso_idp_save'] );
		$this->assertNotEmpty( $GLOBALS['__wp_filters']['admin_post_vip_sso_idp_remove'] );
		$this->assertSame( 'manage_network_options', AdminIdps\required_cap(), 'A multisite: the trust guard\'s rule.' );

		$GLOBALS['__wp_is_multisite'] = false;
		$this->assertSame( 'manage_options', AdminIdps\required_cap() );
	}

	public function test_the_menu_item_is_the_sites_in_per_site_mode_and_the_networks_in_network_mode(): void {
		AdminIdps\register_menu();
		AdminIdps\register_network_menu();
		$this->assertSame( array( array( 'site', 'manage_network_options', 'vip-sso-idps' ) ), $GLOBALS['__menu'] );

		$GLOBALS['__menu'] = array();
		$this->network_mode();
		AdminIdps\register_menu();
		AdminIdps\register_network_menu();
		$this->assertSame( array( array( 'network', 'manage_network_options', 'vip-sso-idps' ) ), $GLOBALS['__menu'] );
	}

	// ---- capability and nonce ----

	public function test_a_site_administrator_cannot_save_in_a_multisite_and_nothing_is_stored(): void {
		$this->as_site_admin();

		$this->assertSame( 'die:403', $this->post( 'handle_save', $this->form() ) );
		$this->assertSame( array(), $this->stored_keys() );
		$this->assertSame( 'capability', $this->events( 'idp_list_change_refused' )[0]['reason'] );
		$this->assertSame( array(), $this->events( 'idp_list_changed' ) );
	}

	public function test_a_site_administrator_cannot_remove_either(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$this->as_site_admin();

		$this->assertSame( 'die:403', $this->post( 'handle_remove', array( 'vip_sso_idp_key' => 'brand-b' ) ) );
		$this->assertSame( array( 'brand-b' ), $this->stored_keys() );
	}

	public function test_a_single_site_administrator_may_save(): void {
		$GLOBALS['__wp_is_multisite'] = false;
		$this->as_site_admin();

		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $this->post( 'handle_save', $this->form() ) );
		$this->assertSame( array( 'brand-b' ), $this->stored_keys() );
	}

	/** @dataProvider bad_nonces */
	public function test_a_missing_or_wrong_nonce_is_refused_before_anything_is_read( ?string $nonce ): void {
		$this->assertSame( 'die:403', $this->post( 'handle_save', $this->form(), $nonce ) );
		$this->assertSame( array(), $this->stored_keys() );
		$this->assertSame( 'nonce', $this->events( 'idp_list_change_refused' )[0]['reason'] );
	}

	public static function bad_nonces(): array {
		return array(
			'no nonce'                 => array( null ),
			'a nonce for the other one' => array( 'good-vip_sso_idp_remove' ),
			'garbage'                  => array( 'x' ),
		);
	}

	public function test_the_remove_handler_checks_its_own_nonce(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		$this->assertSame( 'die:403', $this->post( 'handle_remove', array( 'vip_sso_idp_key' => 'brand-b' ), 'good-vip_sso_idp_save' ) );
		$this->assertSame( array( 'brand-b' ), $this->stored_keys() );
	}

	// ---- save ----

	public function test_a_save_stores_exactly_what_normalize_expects_and_audits_names_only(): void {
		$url = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_label' => 'Brand B staff', 'vip_sso_idp_domains' => 'Brand-B.example.test, b2.example.test' ) ) );

		$this->assertStringContainsString( 'page=vip-sso-idps', $url );
		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $url );

		$expected = Idps\normalize( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'label' => 'Brand B staff', 'email_domains' => array( 'brand-b.example.test', 'b2.example.test' ), 'enabled' => true ) ) );

		$this->assertSame( array( 'version' => 1, 'idps' => array( $expected ) ), $GLOBALS['__wp_options'][ Idps\OPTION ] );
		$this->assertSame( array( 'primary', 'brand-b' ), array_keys( Idps\all() ), 'It loads.' );

		$line = $this->events( 'idp_list_changed' )[0];
		$this->assertSame( array( 'add', 'brand-b', '', 1, self::NET_ADMIN ), array( $line['action'], $line['key'], $line['fields'], $line['count'], $line['user_id'] ) );
		$this->assertStringNotContainsString( 'example.test', (string) file_get_contents( $this->log ), 'No URL, entity ID or domain in any line.' );
	}

	public function test_the_list_is_stored_as_a_network_option_in_network_mode_and_never_autoloaded_otherwise(): void {
		$this->network_mode();
		$this->post( 'handle_save', $this->form() );

		$this->assertArrayHasKey( Idps\OPTION, $GLOBALS['__wp_site_options'] );
		$this->assertArrayNotHasKey( Idps\OPTION, $GLOBALS['__wp_options'] );

		$this->per_site_mode();
		$GLOBALS['__wp_site_options'] = array();
		Idps\reset_request_state();
		$this->post( 'handle_save', $this->form() );

		$this->assertFalse( $GLOBALS['__wp_option_autoload'][ Idps\OPTION ], 'Passed autoload false.' );
	}

	/** @dataProvider refused_forms */
	public function test_an_invalid_form_is_refused_with_normalizes_reason_and_stores_nothing( array $over, string $reason, string $field ): void {
		$url = $this->post( 'handle_save', $this->form( $over ) );

		$this->assertStringContainsString( 'vip_sso_idp_result=refused', $url );
		$this->assertStringContainsString( 'vip_sso_idp_reason=' . $reason, $url );
		$this->assertSame( array(), $this->stored_keys() );

		$line = $this->events( 'idp_list_change_refused' )[0];
		$this->assertSame( array( 'save', $reason, $field ), array( $line['action'], $line['reason'], $line['field'] ) );
		$this->assertNotSame( 'The change was not saved.', AdminIdps\reason_message( $reason ), 'Every reason has its own sentence.' );
	}

	public static function refused_forms(): array {
		return array(
			'key with a capital' => array( array( 'vip_sso_idp_key' => 'Brand-B' ), 'key', 'key' ),
			'the key primary'    => array( array( 'vip_sso_idp_key' => 'primary' ), 'key', 'key' ),
			'no label'           => array( array( 'vip_sso_idp_label' => '' ), 'label', 'label' ),
			'entity ID, space'   => array( array( 'vip_sso_idp_entity_id' => 'has space' ), 'entity_id', 'entity_id' ),
			'http sign-in URL'   => array( array( 'vip_sso_idp_sso_url' => 'http://idp.example.test/sso' ), 'sso_url', 'sso_url' ),
			'not a certificate'  => array( array( 'vip_sso_idp_cert' => 'not a certificate' ), 'certs', 'cert' ),
			'no domain'          => array( array( 'vip_sso_idp_domains' => '' ), 'domains', 'domains' ),
			'wildcard domain'    => array( array( 'vip_sso_idp_domains' => '*' ), 'domains', 'domains' ),
			'role map, not JSON' => array( array( 'vip_sso_idp_role_map' => '{nope' ), 'json', 'role_map' ),
			'role map, a string' => array( array( 'vip_sso_idp_role_map' => '"admin"' ), 'json', 'role_map' ),
		);
	}

	public function test_the_refused_audit_line_never_carries_a_submitted_value(): void {
		$this->post( 'handle_save', $this->form( array( 'vip_sso_idp_sso_url' => 'http://secret-host.example.test/sso', 'vip_sso_idp_label' => 'Visible Label' ) ) );

		$log = (string) file_get_contents( $this->log );
		$this->assertStringNotContainsString( 'secret-host', $log );
		$this->assertStringNotContainsString( 'Visible Label', $log );
	}

	public function test_a_refused_form_comes_back_filled_with_the_error_tied_to_its_field(): void {
		$this->post( 'handle_save', $this->form( array( 'vip_sso_idp_sso_url' => 'http://idp.example.test/sso', 'vip_sso_idp_label' => 'Typed label' ) ) );
		$_GET = array( 'vip_sso_idp_result' => 'refused', 'vip_sso_idp_reason' => 'sso_url' );

		$html = $this->page();

		$this->assertStringContainsString( 'value="Typed label"', $html );
		$this->assertStringContainsString( 'id="vip_sso_idp_sso_url-error"', $html );
		$this->assertMatchesRegularExpression( '/<input[^>]*id="vip_sso_idp_sso_url"[^>]*aria-invalid="true"[^>]*aria-describedby="[^"]*vip_sso_idp_sso_url-error/', $html );
		$this->assertStringContainsString( 'role="alert"', $html );
		$this->assertStringContainsString( AdminIdps\reason_message( 'sso_url' ), $html, 'The error is text, not color.' );
		$this->assertStringContainsString( '<a href="#vip_sso_idp_sso_url">', $html, 'The summary links to the field.' );

		$this->assertStringNotContainsString( 'Typed label', $this->page(), 'The kept values are shown once.' );
	}

	/** Red team 0.18.3 PR-183-03: the refused-form stash is a site transient, so it is bound to the site that refused it, as the flash is. */
	public function test_the_refused_form_stash_belongs_to_the_site_that_refused_it(): void {
		$this->post( 'handle_save', $this->form( array( 'vip_sso_idp_sso_url' => 'http://idp.example.test/sso', 'vip_sso_idp_label' => 'Typed label' ) ) );
		$_GET = array( 'vip_sso_idp_result' => 'refused' );

		$GLOBALS['__wp_current_blog'] = 3;
		$this->assertStringNotContainsString( 'Typed label', $this->page(), 'another site of the network gets no pre-filled form' );

		$GLOBALS['__wp_current_blog'] = 2;
		$this->assertStringContainsString( 'value="Typed label"', $this->page(), 'the site that refused it still has it' );
		$this->assertStringNotContainsString( 'Typed label', $this->page(), 'and only once' );
	}

	// ---- private keys ----

	/** @dataProvider key_fields */
	public function test_a_private_key_in_any_field_is_refused_never_echoed_stored_or_kept( string $field ): void {
		$key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7unit\n-----END PRIVATE KEY-----";
		$url = $this->post( 'handle_save', $this->form( array( $field => $key ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_reason=private_key', $url );
		$this->assertSame( array(), $this->stored_keys() );
		$this->assertSame( 'private_key', $this->events( 'idp_list_change_refused' )[0]['reason'] );

		$_GET = array( 'vip_sso_idp_result' => 'refused', 'vip_sso_idp_reason' => 'private_key' );
		$html = $this->page();

		foreach ( array( $html, (string) file_get_contents( $this->log ), (string) json_encode( $GLOBALS['__wp_site_transients'] ), (string) json_encode( $GLOBALS['__wp_options'] ) ) as $haystack ) {
			$this->assertStringNotContainsString( 'MIIEvQIBADANBgkq', $haystack );
			$this->assertStringNotContainsString( 'PRIVATE KEY-----', $haystack );
		}
	}

	public static function key_fields(): array {
		return array(
			'certificate'      => array( 'vip_sso_idp_cert' ),
			'next certificate' => array( 'vip_sso_idp_cert_new' ),
			'metadata'         => array( 'vip_sso_idp_metadata' ),
			'role map'         => array( 'vip_sso_idp_role_map' ),
		);
	}

	public function test_a_private_key_in_two_fields_is_blanked_in_both_before_anything_is_kept(): void {
		$key_a = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7firstkey\n-----END PRIVATE KEY-----";
		$key_b = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecondkeybody\n-----END RSA PRIVATE KEY-----";
		$url   = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_cert' => $key_a, 'vip_sso_idp_cert_new' => $key_b, 'vip_sso_idp_label' => 'Typed label' ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_reason=private_key', $url );
		$this->assertSame( array(), $this->stored_keys() );

		$kept = json_encode( $GLOBALS['__wp_site_transients'] );
		$this->assertStringContainsString( 'Typed label', (string) $kept, 'The rest of the form is still kept.' );

		$_GET = array( 'vip_sso_idp_result' => 'refused', 'vip_sso_idp_reason' => 'private_key' );
		$html = $this->page();

		foreach ( array( $html, (string) file_get_contents( $this->log ), (string) $kept, (string) json_encode( $GLOBALS['__wp_options'] ) ) as $haystack ) {
			$this->assertStringNotContainsString( 'firstkey', $haystack );
			$this->assertStringNotContainsString( 'secondkeybody', $haystack );
			$this->assertStringNotContainsString( 'PRIVATE KEY-----', $haystack );
		}
	}

	// ---- conflicts ----

	public function test_conflicts_the_loader_would_skip_both_entries_for_are_refused_and_the_list_is_untouched(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$before = $GLOBALS['__wp_options'][ Idps\OPTION ];

		$cases = array(
			'key_duplicate'       => $this->form(),
			'entity_id_duplicate' => $this->form( array( 'vip_sso_idp_key' => 'brand-c', 'vip_sso_idp_domains' => 'c.example.test' ) ),
			'domain_overlap'      => $this->form( array( 'vip_sso_idp_key' => 'brand-c', 'vip_sso_idp_entity_id' => 'https://idp-c.example.test/e', 'vip_sso_idp_domains' => 'c.example.test brand-b.example.test' ) ),
		);

		foreach ( $cases as $reason => $form ) {
			$this->assertStringContainsString( 'vip_sso_idp_reason=' . $reason, $this->post( 'handle_save', $form ), $reason );
		}

		$this->assertSame( $before, $GLOBALS['__wp_options'][ Idps\OPTION ] );
		Idps\reset_request_state();
		$this->assertSame( array( 'primary', 'brand-b' ), array_keys( Idps\all() ), 'brand-b still loads.' );
	}

	/** Review Q8: the save check sees a metadata-only primary's entity ID. */
	public function test_an_additional_idp_with_the_entity_id_of_a_metadata_only_primary_is_refused_at_save(): void {
		$entity                                      = 'https://meta-primary.example.test/entity';
		$GLOBALS['__wp_options']['sso_idp_metadata'] = '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="' . $entity . '"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>';
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		Idps\reset_request_state();

		$url = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_entity_id' => $entity ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_reason=entity_id_duplicate', $url );
		$this->assertSame( array(), $this->stored_keys() );
		$this->assertSame( 'entity_id_duplicate', $this->events( 'idp_list_change_refused' )[0]['reason'] );
	}

	public function test_a_disabled_entry_does_not_conflict_on_entity_id_or_domain(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		$url = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_key' => 'brand-c', 'vip_sso_idp_enabled' => '' ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $url );
		$this->assertSame( array( 'brand-b', 'brand-c' ), $this->stored_keys() );
	}

	public function test_the_ninth_additional_provider_is_accepted_and_the_tenth_refused(): void {
		$entries = array();

		for ( $i = 1; $i <= Idps\MAX_ADDITIONAL - 1; $i++ ) {
			$entries[] = VIP_SSO_Test_Idps::entry( sprintf( 'idp-%02d', $i ) );
		}

		$this->seed( $entries );

		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $this->post( 'handle_save', $this->form() ) );
		$this->assertCount( Idps\MAX_ADDITIONAL, $this->stored_keys() );

		$url = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_key' => 'brand-x', 'vip_sso_idp_entity_id' => 'https://x.example.test/e', 'vip_sso_idp_domains' => 'x.example.test' ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_reason=cap', $url );
		$this->assertCount( Idps\MAX_ADDITIONAL, $this->stored_keys() );
	}

	// ---- edit and remove ----

	public function test_an_edit_keeps_the_original_key_and_audits_the_names_of_the_fields_that_changed(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		$url = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_original' => 'brand-b', 'vip_sso_idp_key' => 'renamed', 'vip_sso_idp_label' => 'Renamed label', 'vip_sso_idp_entity_id' => VIP_SSO_Test_Idps::entity_id( 'brand-b' ), 'vip_sso_idp_domains' => 'brand-b.example.test' ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $url );
		$this->assertSame( array( 'brand-b' ), $this->stored_keys(), 'The key cannot change.' );
		$this->assertSame( 'Renamed label', Idps\stored()[0]['label'] );

		$line = $this->events( 'idp_list_changed' )[0];
		$this->assertSame( array( 'update', 'brand-b', 'label' ), array( $line['action'], $line['key'], $line['fields'] ) );
	}

	public function test_editing_a_provider_that_is_not_stored_is_refused(): void {
		$url = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_original' => 'brand-b' ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_reason=unknown', $url );
		$this->assertSame( array(), $this->stored_keys() );
	}

	public function test_a_remove_deletes_one_entry_and_audits_it(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b' ), VIP_SSO_Test_Idps::entry( 'brand-c' ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_result=removed', $this->post( 'handle_remove', array( 'vip_sso_idp_key' => 'brand-b' ) ) );
		$this->assertSame( array( 'brand-c' ), $this->stored_keys() );

		$line = $this->events( 'idp_list_changed' )[0];
		$this->assertSame( array( 'remove', 'brand-b', 1 ), array( $line['action'], $line['key'], $line['count'] ) );
	}

	public function test_removing_an_unknown_key_is_refused_and_audited_without_the_submitted_text(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_reason=unknown', $this->post( 'handle_remove', array( 'vip_sso_idp_key' => 'Not A Key!' ) ) );
		$this->assertSame( array( 'brand-b' ), $this->stored_keys() );

		$line = $this->events( 'idp_list_change_refused' )[0];
		$this->assertSame( array( 'remove', '', 'unknown' ), array( $line['action'], $line['key'], $line['reason'] ), 'A value that is not a key is not logged.' );
	}

	// ---- network mode ----

	public function test_offered_sites_are_whole_numbers_in_network_mode_and_ignored_otherwise(): void {
		$this->network_mode();

		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_sites' => '3, 5 3' ) ) ) );
		$this->assertSame( array( 3, 5 ), Idps\stored()[0]['sites'] );

		$this->assertStringContainsString( 'vip_sso_idp_reason=sites', $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_original' => 'brand-b', 'vip_sso_idp_sites' => '3, x7' ) ) ) );
		$this->assertStringContainsString( 'vip_sso_idp_reason=sites', $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_original' => 'brand-b', 'vip_sso_idp_sites' => '0' ) ) ) );

		$this->per_site_mode();
		$GLOBALS['__wp_site_options'] = array();
		$GLOBALS['__wp_options']      = array();
		Idps\reset_request_state();
		$this->post( 'handle_save', $this->form( array( 'vip_sso_idp_sites' => '3' ) ) );
		$this->assertSame( array(), Idps\stored()[0]['sites'] );
	}

	// ---- metadata ----

	private function metadata( string ...$ids ): string {
		$body     = preg_replace( '/-----(BEGIN|END) CERTIFICATE-----|\s+/', '', VIP_SSO_Test_Idps::cert( 2 ) );
		$entities = '';

		foreach ( $ids as $id ) {
			$entities .= '<md:EntityDescriptor entityID="' . $id . '"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>' . $body . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="' . $id . '/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>';
		}

		return '<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">' . $entities . '</md:EntitiesDescriptor>';
	}

	public function test_pasted_metadata_fills_only_the_empty_fields_and_is_never_stored(): void {
		$url = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_metadata' => $this->metadata( 'https://meta.example.test/idp' ), 'vip_sso_idp_entity_id' => '', 'vip_sso_idp_sso_url' => '', 'vip_sso_idp_cert' => '' ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $url );

		$entry = Idps\stored()[0];
		$this->assertSame( 'https://meta.example.test/idp', $entry['entity_id'] );
		$this->assertSame( 'https://meta.example.test/idp/sso', $entry['sso_url'] );
		$this->assertCount( 1, $entry['certs'] );
		$this->assertStringNotContainsString( 'EntityDescriptor', (string) json_encode( $GLOBALS['__wp_options'] ) );
	}

	public function test_typed_fields_win_over_the_metadata(): void {
		$this->post( 'handle_save', $this->form( array( 'vip_sso_idp_metadata' => $this->metadata( 'https://meta.example.test/idp' ) ) ) );

		$this->assertSame( VIP_SSO_Test_Idps::entity_id( 'brand-b' ), Idps\stored()[0]['entity_id'] );
	}

	public function test_an_aggregate_is_cut_to_the_entity_named_and_refused_when_none_is(): void {
		$aggregate = $this->metadata( 'https://one.example.test/idp', 'https://two.example.test/idp' );
		$blank     = array( 'vip_sso_idp_metadata' => $aggregate, 'vip_sso_idp_sso_url' => '', 'vip_sso_idp_cert' => '' );

		$this->assertStringContainsString( 'vip_sso_idp_reason=metadata', $this->post( 'handle_save', $this->form( $blank + array( 'vip_sso_idp_entity_id' => '' ) ) ) );
		$this->assertStringContainsString( 'vip_sso_idp_reason=metadata', $this->post( 'handle_save', $this->form( $blank + array( 'vip_sso_idp_entity_id' => 'https://other.example.test/idp' ) ) ) );
		$this->assertSame( array(), $this->stored_keys() );

		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $this->post( 'handle_save', $this->form( $blank + array( 'vip_sso_idp_entity_id' => 'https://two.example.test/idp' ) ) ) );

		$entry = Idps\stored()[0];
		$this->assertSame( array( 'https://two.example.test/idp', 'https://two.example.test/idp/sso' ), array( $entry['entity_id'], $entry['sso_url'] ) );
	}

	public function test_metadata_that_is_not_xml_or_not_an_identity_provider_is_refused_with_a_sentence(): void {
		foreach ( array( 'not xml at all', '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"/>', '<!DOCTYPE a [<!ENTITY b "c">]><a/>' ) as $paste ) {
			$this->assertStringContainsString( 'vip_sso_idp_reason=metadata', $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_metadata' => $paste ) ) ) );
		}

		$this->assertSame( array(), $this->stored_keys() );
		$_GET = array( 'vip_sso_idp_result' => 'refused', 'vip_sso_idp_reason' => 'metadata' );
		$this->assertStringContainsString( 'id="vip_sso_idp_metadata-error"', $this->page() );
	}

	// ---- rendering ----

	public function test_the_page_lists_the_primary_first_then_every_stored_entry_with_status_text(): void {
		$this->seed(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b' ),
				VIP_SSO_Test_Idps::entry( 'brand-c', array( 'enabled' => false ) ),
				VIP_SSO_Test_Idps::entry( 'brand-d' ),
				VIP_SSO_Test_Idps::entry( 'brand-e', array( 'entity_id' => VIP_SSO_Test_Idps::entity_id( 'brand-d' ) ) ),
			)
		);

		$html = $this->page();

		$this->assertLessThan( strpos( $html, 'brand-b' ), strpos( $html, '<code>primary</code>' ) );
		$this->assertStringContainsString( '>Primary<', $html );
		$this->assertStringContainsString( '>Active<', $html );
		$this->assertStringContainsString( '>Disabled<', $html );
		$this->assertStringContainsString( 'Not loaded: ' . AdminIdps\reason_message( 'entity_id_duplicate' ), $html );
		$this->assertMatchesRegularExpression( '/page=vip-sso-idps(&|&amp;|&#038;)edit=brand-b#vip-sso-idp-form/', $html );
		$this->assertMatchesRegularExpression( '/page=vip-sso-idps(&|&amp;|&#038;)remove=brand-b#vip-sso-idp-remove/', $html );
		$this->assertStringContainsString( '<caption class="screen-reader-text">', $html );
	}

	public function test_every_control_has_a_label_and_the_groups_are_fieldsets_with_legends(): void {
		$html = $this->page();

		preg_match_all( '/<(?:input|textarea)\b[^>]*\bid="(vip_sso_idp_[a-z_]+)"[^>]*>/', $html, $controls );

		$this->assertGreaterThan( 10, count( $controls[1] ) );

		foreach ( $controls[1] as $id ) {
			$this->assertStringContainsString( '<label for="' . $id . '">', $html, $id . ' is labelled' );
		}

		preg_match_all( '/aria-describedby="([^"]+)"/', $html, $described );

		foreach ( explode( ' ', implode( ' ', $described[1] ) ) as $id ) {
			$this->assertStringContainsString( 'id="' . $id . '"', $html, 'Described by ' . $id . ' exists' );
		}

		$this->assertSame( substr_count( $html, '<fieldset>' ), substr_count( $html, '<legend>' ) );
		$this->assertGreaterThanOrEqual( 4, substr_count( $html, '<fieldset>' ) );
		$this->assertStringContainsString( 'name="_wpnonce" value="good-vip_sso_idp_save"', $html );
		$this->assertStringContainsString( 'Add identity provider</button>', $html );
	}

	public function test_the_site_picker_field_appears_only_in_network_mode(): void {
		$this->assertStringNotContainsString( 'vip_sso_idp_sites', $this->page() );

		$this->network_mode();
		Idps\reset_request_state();
		$this->assertStringContainsString( 'id="vip_sso_idp_sites"', $this->page() );
	}

	public function test_the_remove_step_names_the_provider_and_has_confirm_and_cancel(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$_GET = array( 'remove' => 'brand-b' );

		$html = $this->page();

		$this->assertStringContainsString( 'Remove Brand BRAND-B?', $html );
		$this->assertStringContainsString( 'Confirm removal</button>', $html );
		$this->assertStringContainsString( 'value="good-vip_sso_idp_remove"', $html );
		$this->assertStringNotContainsString( 'Add an identity provider', $html );
	}

	/** PB-2: the browser must not block "paste metadata to fill the empty fields". */
	public function test_the_fields_pasted_metadata_fills_carry_no_required_attribute(): void {
		$html = $this->page();

		foreach ( array( 'vip_sso_idp_entity_id', 'vip_sso_idp_sso_url', 'vip_sso_idp_cert' ) as $id ) {
			preg_match( '/<(?:input|textarea)\b[^>]*\bid="' . $id . '"[^>]*>/', $html, $control );

			$this->assertNotEmpty( $control, $id );
			$this->assertDoesNotMatchRegularExpression( '/\srequired[\s>=]/', $control[0], $id . ' has no required attribute.' );
		}

		preg_match( '/<input[^>]*\bid="vip_sso_idp_key"[^>]*>/', $html, $key );
		$this->assertMatchesRegularExpression( '/\srequired[\s>=]/', $key[0], 'Fields the metadata cannot fill still carry it.' );
	}

	/** Review Q10: warn-only, plan D8. */
	public function test_saving_a_role_map_that_grants_superadmin_saves_it_and_shows_a_warning(): void {
		$url = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_role_map' => '{"staff":"editor","owners":["superadmin"]}' ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $url );
		$this->assertStringNotContainsString( 'vip_sso_idp_notice', $url, 'the address carries no warning' );
		$this->assertSame( array( 'brand-b' ), $this->stored_keys(), 'Warn-only: the entry is stored.' );

		$_GET = array( 'vip_sso_idp_result' => 'saved' );
		$html = $this->page();

		$this->assertStringContainsString( 'notice-warning', $html );
		$this->assertStringContainsString( 'grants Super Admin', $html );
		$this->assertStringNotContainsString( 'owners', $html, 'The notice names no submitted value.' );
		$this->assertStringNotContainsString( 'grants Super Admin', $this->page(), 'a reload shows it no more' );
	}

	/** PA-vip-sso-234. */
	public function test_the_superadmin_warning_never_shows_from_the_address_alone(): void {
		foreach ( array(
			array( 'vip_sso_idp_result' => 'saved', 'vip_sso_idp_notice' => 'superadmin' ),
			array( 'vip_sso_idp_result' => 'saved' ),
			array( 'vip_sso_idp_notice' => 'superadmin' ),
		) as $get ) {
			$_GET = $get;

			$this->assertStringNotContainsString( 'Super Admin', $this->page(), http_build_query( $get ) );
		}
	}

	public function test_the_superadmin_warning_belongs_to_the_administrator_and_the_site_that_saved(): void {
		$this->post( 'handle_save', $this->form( array( 'vip_sso_idp_role_map' => '{"owners":["superadmin"]}' ) ) );

		$_GET = array( 'vip_sso_idp_result' => 'saved' );

		$GLOBALS['__wp_current_blog'] = 3;
		$this->assertStringNotContainsString( 'grants Super Admin', $this->page(), 'another site of the network' );

		$GLOBALS['__wp_current_blog']    = 2;
		$GLOBALS['__wp_current_user_id'] = self::SITE_ADMIN;
		$this->assertStringNotContainsString( 'grants Super Admin', $this->page(), 'another administrator' );

		$GLOBALS['__wp_current_user_id'] = self::NET_ADMIN;
		$this->assertStringContainsString( 'grants Super Admin', $this->page(), 'the saver, on the site that saved, still has it' );
	}

	public function test_one_save_can_carry_both_warnings(): void {
		$this->post( 'handle_save', $this->form( array( 'vip_sso_idp_role_map' => '{"owners":"superadmin"}', 'vip_sso_idp_cert' => VIP_SSO_Test_Idps::cert_with_key( 'ec256' ) ) ) );

		$_GET = array( 'vip_sso_idp_result' => 'saved' );
		$html = $this->page();

		$this->assertStringContainsString( 'grants Super Admin', $html );
		$this->assertStringContainsString( 'ECDSA', $html );
	}

	public function test_a_role_map_without_superadmin_saves_with_no_warning(): void {
		foreach ( array( '', '{"staff":"editor"}', '{"superadmin":"editor"}' ) as $map ) {
			Idps\reset_request_state();
			$GLOBALS['__wp_options'] = array();
			$url                     = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_role_map' => $map ) ) );

			$this->assertStringContainsString( 'vip_sso_idp_result=saved', $url, $map );
			$this->assertStringNotContainsString( 'vip_sso_idp_notice', $url, 'A group named superadmin grants nothing: ' . $map );
		}

		$_GET = array( 'vip_sso_idp_result' => 'saved' );
		$this->assertStringNotContainsString( 'notice-warning', $this->page() );
	}

	/** PA-vip-sso-234: the result banners come from a flash a real save, remove or refusal kept, never the address alone. */
	public function test_the_result_banners_show_only_against_a_flash_a_real_action_kept(): void {
		foreach ( array(
			array( 'vip_sso_idp_result' => 'saved' ),
			array( 'vip_sso_idp_result' => 'removed' ),
			array( 'vip_sso_idp_result' => 'refused', 'vip_sso_idp_reason' => 'private_key' ),
		) as $get ) {
			$_GET = $get;
			$html = $this->page();

			$this->assertStringNotContainsString( 'Identity provider saved.', $html, http_build_query( $get ) );
			$this->assertStringNotContainsString( 'Identity provider removed.', $html, http_build_query( $get ) );
			$this->assertStringNotContainsString( 'notice-error', $html, http_build_query( $get ) );
		}

		$this->post( 'handle_save', $this->form() );
		$_GET = array( 'vip_sso_idp_result' => 'removed' );
		$this->assertStringNotContainsString( 'Identity provider removed.', $this->page(), 'a flash for another result is not shown' );

		$this->post( 'handle_remove', array( 'vip_sso_idp_key' => 'brand-b' ) );
		$_GET = array( 'vip_sso_idp_result' => 'removed' );
		$this->assertStringContainsString( 'Identity provider removed.', $this->page() );
		$this->assertStringNotContainsString( 'Identity provider removed.', $this->page(), 'a reload shows it no more' );

		$this->post( 'handle_save', $this->form( array( 'vip_sso_idp_entity_id' => '' ) ) );
		$_GET = array( 'vip_sso_idp_result' => 'refused' );
		$this->assertStringContainsString( 'notice-error', $this->page() );
	}

	public function test_the_superadmin_notice_shows_in_the_multisite_role_map_shape(): void {
		$this->assertTrue( AdminIdps\role_map_names_superadmin( '{"g":{"network":["superadmin"],"sites":{"2":["editor"]}}}' ) );
		$this->assertTrue( AdminIdps\role_map_names_superadmin( '{"g":" superadmin "}' ) );
		$this->assertFalse( AdminIdps\role_map_names_superadmin( '{"g":{"network":["editor"]}}' ) );
		$this->assertFalse( AdminIdps\role_map_names_superadmin( 'not json' ) );
	}

	public function test_labels_and_entity_ids_are_escaped_everywhere_they_are_printed(): void {
		$entity = 'https://idp.example.test/e?a="><script>alert(1)</script>';

		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'label' => 'Tom & "Jerry" \'B\'', 'entity_id' => $entity ) ) ) );

		foreach ( array( array(), array( 'edit' => 'brand-b' ), array( 'remove' => 'brand-b' ) ) as $get ) {
			$_GET = $get;
			$html = $this->page();

			$this->assertStringNotContainsString( '<script>alert(1)', $html );
			$this->assertStringNotContainsString( 'Tom & "Jerry"', $html );
			$this->assertStringContainsString( 'Tom &amp; &quot;Jerry&quot;', $html );
		}

		$_GET = array( 'edit' => 'brand-b' );
		$this->assertStringContainsString( 'value="https://idp.example.test/e?a=&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"', $this->page() );
	}

	public function test_the_result_notice_prints_fixed_sentences_never_the_query(): void {
		\set_site_transient( 'vip_sso_idp_warn_' . (int) get_current_user_id(), array( 'result' => 'refused', 'reason' => '<script>alert(1)</script>', 'warns' => array(), 'site' => (int) get_current_blog_id() ), 300 );
		$_GET = array( 'vip_sso_idp_result' => 'refused', 'vip_sso_idp_reason' => '<script>alert(1)</script>' );
		$html = $this->page();

		$this->assertStringNotContainsString( 'alert(1)', $html );
		$this->assertStringContainsString( 'The change was not saved.', $html );

		$this->post( 'handle_save', $this->form() );
		$_GET = array( 'vip_sso_idp_result' => 'saved' );
		$this->assertStringContainsString( 'Identity provider saved.', $this->page() );
	}

	public function test_the_page_refuses_a_user_without_the_capability(): void {
		$this->as_site_admin();

		$this->expectException( RuntimeException::class );
		$this->expectExceptionCode( 403 );
		$this->page();
	}

	// ---- a list set in code ----

	public function test_a_list_set_in_code_renders_read_only_and_both_handlers_refuse(): void {
		define( 'VIP_SAML_IDPS', json_encode( array( VIP_SSO_Test_Idps::entry( 'from-code', array( 'label' => 'From code' ) ) ) ) );
		Idps\reset_request_state();

		$html = $this->page();

		$this->assertStringContainsString( 'From code', $html );
		$this->assertStringContainsString( AdminIdps\reason_message( 'code_source' ), $html );
		$this->assertStringNotContainsString( '<form', $html );
		$this->assertDoesNotMatchRegularExpression( '/>(Edit|Remove)</', $html );

		$this->assertStringContainsString( 'vip_sso_idp_reason=code_source', $this->post( 'handle_save', $this->form() ) );
		$this->assertStringContainsString( 'vip_sso_idp_reason=code_source', $this->post( 'handle_remove', array( 'vip_sso_idp_key' => 'from-code' ) ) );
		$this->assertArrayNotHasKey( Idps\OPTION, $GLOBALS['__wp_options'] );
		$this->assertSame( array( 'code_source', 'code_source' ), array_column( $this->events( 'idp_list_change_refused' ), 'reason' ) );
	}

	// ---- the trust guard ----

	/** update_option(), in core's order of hooks (the REST settings route saves through it). */
	private function update_option_like( $value ): bool {
		$option = Idps\OPTION;
		$value  = apply_filters( "sanitize_option_{$option}", $value, $option, $value );
		$old    = get_option( $option );
		$value  = apply_filters( "pre_update_option_{$option}", $value, $old, $option );

		if ( $value === $old ) {
			return false;
		}

		$GLOBALS['__wp_options'][ $option ] = $value;

		return true;
	}

	private function list_value( string ...$keys ): array {
		return array(
			'version' => 1,
			'idps'    => array_map( static fn( $key ) => Idps\normalize( VIP_SSO_Test_Idps::entry( $key ) ), $keys ),
		);
	}

	public function test_a_site_administrator_cannot_add_a_provider_through_update_option_or_rest_in_per_site_mode(): void {
		$this->as_site_admin();

		$this->update_option_like( $this->list_value( 'brand-b' ) );

		$this->assertNotSame( $this->list_value( 'brand-b' ), $GLOBALS['__wp_options'][ Idps\OPTION ] ?? false );
		$this->assertSame( array(), $this->stored_keys() );

		$line = $this->events( 'idp_trust_change_refused' )[0];
		$this->assertSame( array( Idps\OPTION, Idps\OPTION, self::SITE_ADMIN ), array( $line['option'], $line['fields'], $line['user_id'] ) );
		$this->assertStringNotContainsString( 'example.test', (string) file_get_contents( $this->log ) );
		$this->assertSame( 'Only a network administrator can change the identity provider for this site.', $GLOBALS['__settings_errors'][0]['message'] );
	}

	public function test_a_site_administrator_cannot_change_or_empty_an_existing_list(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$stored = $GLOBALS['__wp_options'][ Idps\OPTION ];
		$this->as_site_admin();

		$this->update_option_like( $this->list_value( 'brand-b', 'brand-c' ) );
		$this->assertSame( $stored, $GLOBALS['__wp_options'][ Idps\OPTION ] );

		$this->update_option_like( array( 'version' => 1, 'idps' => array() ) );
		$this->assertSame( $stored, $GLOBALS['__wp_options'][ Idps\OPTION ] );

		$this->assertSame( 'idp_trust_change_refused', $this->audit()[0]['event'] );
	}

	public function test_a_first_save_by_a_site_administrator_through_add_option_stores_no_list(): void {
		$this->as_site_admin();

		$value = apply_filters( 'sanitize_option_' . Idps\OPTION, $this->list_value( 'brand-b' ), Idps\OPTION, $this->list_value( 'brand-b' ) );

		$this->assertSame( '', $value, 'add_option() would store an empty value, never the list.' );
	}

	public function test_a_resubmitted_or_omitted_list_is_kept_silently(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$this->as_site_admin();

		$this->update_option_like( $GLOBALS['__wp_options'][ Idps\OPTION ] );
		$this->update_option_like( null );

		$this->assertSame( array(), $this->audit() );
		$this->assertSame( array(), $GLOBALS['__settings_errors'] );
	}

	public function test_a_network_administrator_may_change_the_list_and_it_is_audited(): void {
		$this->update_option_like( $this->list_value( 'brand-b' ) );

		$this->assertSame( array( 'brand-b' ), $this->stored_keys() );
		$this->assertSame( Idps\OPTION, $this->events( 'idp_trust_changed' )[0]['option'] );
		$this->assertSame( array(), $this->events( 'idp_trust_change_refused' ) );
	}

	public function test_the_guard_is_off_on_a_single_site_and_in_network_mode(): void {
		$this->as_site_admin();
		$GLOBALS['__wp_is_multisite'] = false;

		$this->assertTrue( $this->update_option_like( $this->list_value( 'brand-b' ) ) );
		$this->assertSame( array(), $this->audit() );
	}

	public function test_the_upstream_trust_option_list_is_unchanged_and_the_guard_hooks_the_list_option(): void {
		$this->assertSame( array( 'sso_idp_metadata', 'sso_sp_base' ), \WPVIP\SSO\IdpTrust\trust_options() );
		$this->assertNotEmpty( $GLOBALS['__wp_filters'][ 'sanitize_option_' . Idps\OPTION ] );
		$this->assertNotEmpty( $GLOBALS['__wp_filters'][ 'pre_update_option_' . Idps\OPTION ] );
	}

	public function test_only_the_registry_names_the_option_and_this_file_goes_through_it(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/admin-idps.php' );

		$this->assertStringNotContainsString( 'vip_sso_idps', $source );
		$this->assertStringNotContainsString( 'get_option(', $source );
		$this->assertStringNotContainsString( 'get_site_option(', $source );
		$this->assertStringNotContainsString( 'new \\OneLogin\\Saml2\\Auth', $source );
	}

	// ---- certificates (PA-vip-sso-224) ----

	/** @dataProvider weak_keys */
	public function test_a_certificate_with_a_weak_key_is_refused_at_save_and_the_message_names_the_minimum( string $kind ): void {
		$url = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_cert' => VIP_SSO_Test_Idps::cert_with_key( $kind ) ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_reason=cert_key', $url );
		$this->assertSame( array(), $this->stored_keys() );
		$this->assertSame( 'cert', $this->events( 'idp_list_change_refused' )[0]['field'] );
		$this->assertStringContainsString( '2048', AdminIdps\reason_message( 'cert_key' ) );
		$this->assertStringContainsString( '256', AdminIdps\reason_message( 'cert_key' ) );
	}

	public static function weak_keys(): array {
		return array( 'RSA 1024' => array( 'rsa1024' ), 'EC P-224' => array( 'ec224' ), 'DSA' => array( 'dsa' ) );
	}

	/** @dataProvider strong_keys */
	public function test_a_certificate_with_an_rsa_2048_or_p256_key_is_saved( string $kind ): void {
		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_cert' => VIP_SSO_Test_Idps::cert_with_key( $kind ) ) ) ) );
		$this->assertSame( array( 'brand-b' ), $this->stored_keys() );
	}

	public function test_saving_an_elliptic_curve_certificate_saves_it_and_warns_once_that_sign_in_will_fail(): void {
		$url = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_cert' => VIP_SSO_Test_Idps::cert_with_key( 'ec256' ) ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $url );
		$this->assertStringNotContainsString( 'vip_sso_idp_warn', $url, 'the address carries no warning' );
		$this->assertSame( array( 'brand-b' ), $this->stored_keys(), 'Warn-only: the entry is stored.' );

		$_GET = array( 'vip_sso_idp_result' => 'saved' );
		$html = $this->page();

		$this->assertStringContainsString( 'notice-warning', $html );
		$this->assertStringContainsString( 'cannot verify ECDSA signatures, so every sign-in through this identity provider will fail', $html );
		$this->assertStringNotContainsString( 'cannot verify ECDSA', $this->page(), 'a reload shows it no more' );
	}

	public function test_the_elliptic_curve_warning_never_shows_from_the_address_alone(): void {
		foreach ( array(
			array( 'vip_sso_idp_result' => 'saved', 'vip_sso_idp_warn' => 'ec' ),
			array( 'vip_sso_idp_result' => 'saved' ),
			array( 'vip_sso_idp_warn' => 'ec' ),
		) as $get ) {
			$_GET = $get;

			$this->assertStringNotContainsString( 'ECDSA', $this->page(), http_build_query( $get ) );
		}
	}

	public function test_the_elliptic_curve_warning_belongs_to_the_administrator_and_the_site_that_saved(): void {
		$this->post( 'handle_save', $this->form( array( 'vip_sso_idp_cert' => VIP_SSO_Test_Idps::cert_with_key( 'ec256' ) ) ) );

		$_GET = array( 'vip_sso_idp_result' => 'saved' );

		$GLOBALS['__wp_current_blog'] = 3;
		$this->assertStringNotContainsString( 'ECDSA', $this->page(), 'another site of the network' );

		$GLOBALS['__wp_current_blog']    = 2;
		$GLOBALS['__wp_current_user_id'] = self::SITE_ADMIN;
		$this->assertStringNotContainsString( 'ECDSA', $this->page(), 'another administrator' );

		$GLOBALS['__wp_current_user_id'] = self::NET_ADMIN;
		$this->assertStringContainsString( 'ECDSA', $this->page(), 'the saver, on the site that saved, still has it' );
	}

	public function test_an_rsa_certificate_saves_with_no_elliptic_curve_warning(): void {
		$url = $this->post( 'handle_save', $this->form( array( 'vip_sso_idp_cert' => VIP_SSO_Test_Idps::cert_with_key( 'rsa2048' ) ) ) );

		$this->assertStringContainsString( 'vip_sso_idp_result=saved', $url );
		$this->assertStringNotContainsString( 'vip_sso_idp_warn', $url );

		$_GET = array( 'vip_sso_idp_result' => 'saved' );

		$this->assertStringNotContainsString( 'ECDSA', $this->page() );
	}

	public static function strong_keys(): array {
		return array( 'RSA 2048' => array( 'rsa2048' ), 'EC P-256' => array( 'ec256' ) );
	}

	public function test_the_page_shows_each_certificates_fingerprint_and_expiry_in_a_table_with_headers(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert( 1 ), VIP_SSO_Test_Idps::cert( 2 ) ) ) ) ) );
		$_GET = array();

		$html = $this->page();

		$this->assertStringContainsString( 'SHA-256 fingerprint', $html );
		$this->assertSame( 2, preg_match_all( '/<code>([0-9A-F]{2}:){31}[0-9A-F]{2}<\/code>/', $html ) );
		$this->assertMatchesRegularExpression( '/<th scope="col">Expires<\/th>/', $html );
		$this->assertStringNotContainsString( 'BEGIN CERTIFICATE', $html );
	}

	public function test_a_stored_entry_with_a_now_refused_key_is_named_on_the_page_with_the_reason(): void {
		$this->seed( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert_with_key( 'rsa1024' ) ) ) ) ) );
		$_GET = array();

		$html = $this->page();

		$this->assertStringContainsString( 'Identity provider brand-b was not loaded.', $html );
		$this->assertStringContainsString( AdminIdps\reason_message( 'cert_key' ), $html );
	}
}
