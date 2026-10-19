<?php
/**
 * A settings field the environment locks is never stored from a save
 * (PA-vip-sso-074, A1 review packet Q10).
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\is_field_locked;
use function WPVIP\SSO\Admin\sanitize_settings;

// Shares the function stubs AdminSanitizeTest declares; load order is free.
require_once __DIR__ . '/AdminSanitizeTest.php';

class AdminLockedFieldsSaveTest extends TestCase {

	/** field => [ env name, env value, stored value for the "was saved" case ] */
	public function locked_field_provider(): array {
		return [
			'role_attribute'    => [ 'role_attribute', 'VIP_SAML_ROLE_ATTRIBUTE', 'roles', 'idp-groups' ],
			'default_role'      => [ 'default_role', 'VIP_SAML_DEFAULT_ROLE', 'author', 'editor' ],
			'attr_email'        => [ 'attr_email', 'VIP_SAML_ATTRIBUTE_MAP', '{"email":"mail"}', 'old-mail' ],
			'attr_first_name'   => [ 'attr_first_name', 'VIP_SAML_ATTRIBUTE_MAP', '{"email":"mail"}', 'old-first' ],
			'attr_last_name'    => [ 'attr_last_name', 'VIP_SAML_ATTRIBUTE_MAP', '{"email":"mail"}', 'old-last' ],
			'hide_login_link'   => [ 'hide_login_link', 'VIP_SAML_HIDE_LOGIN_LINK', 'false', true ],
			'allow_vip_support' => [ 'allow_vip_support', 'VIP_SAML_ALLOW_VIP_SUPPORT', 'false', true ],
			'add_users_to_site' => [ 'add_users_to_site', 'VIP_SAML_ADD_USERS_TO_SITE', 'false', true ],
			'idp_slo_url'       => [ 'idp_slo_url', 'VIP_SAML_IDP_SLO_URL', 'https://idp.example.test/slo', 'https://old.example.test/slo' ],
		];
	}

	protected function tearDown(): void {
		foreach ( array_column( $this->locked_field_provider(), 2, 1 ) as $name => $unused ) {
			putenv( $name );
		}
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__settings_errors'] = [];
	}

	private function store( array $settings ): void {
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = $settings;
	}

	/** An admin save with the locked control disabled: the field is absent from the post. */
	private function save_without( string $field ): array {
		$posted = [
			'role_attribute'    => 'groups',
			'default_role'      => 'subscriber',
			'attr_email'        => 'email',
			'attr_first_name'   => 'given',
			'attr_last_name'    => 'family',
			'hide_login_link'   => '1',
			'allow_vip_support' => '1',
			'add_users_to_site' => '1',
			'idp_slo_url'       => 'https://posted.example.test/slo',
		];
		unset( $posted[ $field ] );

		return sanitize_settings( $posted );
	}

	/**
	 * @dataProvider locked_field_provider
	 */
	public function test_a_locked_field_that_was_never_saved_stays_unsaved( string $field, string $env, string $value ): void {
		putenv( "$env=$value" );
		$this->store( [] );

		$this->assertTrue( is_field_locked( $field ) );
		$this->assertArrayNotHasKey( $field, $this->save_without( $field ) );
	}

	/**
	 * @dataProvider locked_field_provider
	 */
	public function test_a_locked_field_keeps_its_stored_value( string $field, string $env, string $value, $stored ): void {
		putenv( "$env=$value" );
		$this->store( [ $field => $stored ] );

		$clean = $this->save_without( $field );

		$this->assertSame( $stored, $clean[ $field ] );
	}

	/**
	 * @dataProvider locked_field_provider
	 */
	public function test_a_posted_value_for_a_locked_field_is_not_honored( string $field, string $env, string $value, $stored ): void {
		putenv( "$env=$value" );
		$this->store( [ $field => $stored ] );

		$clean = sanitize_settings( [ $field => 'attacker-value' ] );

		$this->assertSame( $stored, $clean[ $field ] );
	}

	/**
	 * @dataProvider locked_field_provider
	 */
	public function test_removing_the_lock_leaves_the_earlier_value_or_the_default( string $field, string $env, string $value, $stored ): void {
		putenv( "$env=$value" );
		$this->store( [] );
		$first = $this->save_without( $field );
		$this->store( $first );
		putenv( $env );

		$this->assertFalse( is_field_locked( $field ) );
		// Never saved: reads fall back to the field's default, not a stored false.
		$this->assertSame( 'unset', \WPVIP\SSO\setting( $field, 'unset' ) );
	}

	public function test_other_fields_are_saved_as_before_while_one_is_locked(): void {
		putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=false' );
		$this->store( [] );

		$clean = $this->save_without( 'allow_vip_support' );

		$this->assertTrue( $clean['add_users_to_site'] );
		$this->assertTrue( $clean['hide_login_link'] );
		$this->assertSame( 'subscriber', $clean['default_role'] );
		$this->assertSame( 'https://posted.example.test/slo', $clean['idp_slo_url'] );
	}

	public function test_unlocked_checkboxes_still_store_false_when_unchecked(): void {
		$this->store( [] );

		$clean = sanitize_settings( [ 'role_attribute' => 'groups' ] );

		$this->assertFalse( $clean['allow_vip_support'] );
		$this->assertFalse( $clean['add_users_to_site'] );
		$this->assertFalse( $clean['hide_login_link'] );
		$this->assertSame( '', $clean['idp_slo_url'] );
	}

	public function test_no_field_is_locked_without_its_env(): void {
		foreach ( $this->locked_field_provider() as $case ) {
			$this->assertFalse( is_field_locked( $case[0] ) );
		}
		$this->assertFalse( is_field_locked( 'no_such_field' ) );
	}
}
