<?php
/**
 * PA-vip-sso-184, G5 (plan 0.15.0 sections 3.7 and 5): `wp vip-sso preflight`
 * names the class of the configured IdP and says what VIP SSO detects for it
 * and what the class still needs, as `detail.idp_profile` of the `config`
 * check. Hints only: status and message never change, nothing secret or
 * site-supplied is echoed beyond which source matched.
 *
 * Every test here fails on af8d148, where idp_profile_for() and
 * with_idp_profile() do not exist. Entity IDs and URLs are literals.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\idp_profile_for;
use function WPVIP\SSO\Preflight\with_idp_profile;

use const WPVIP\SSO\Preflight\IDP_PROFILES;

class IdpProfileTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__vip_env']    = [];
		$GLOBALS['__wp_filters'] = [];
		$GLOBALS['__wp_options'] = [];
		putenv( 'VIP_SAML_ALLOW_SHA1' );
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_ALLOW_SHA1' );
		$GLOBALS['__vip_env'] = [];
	}

	/** Entity ID, sign-in URL, expected profile id, expected source. */
	public static function recognized(): array {
		return [
			'Entra entity'              => [ 'https://sts.windows.net/11111111-2222-3333-4444-555555555555/', 'https://idp.example.org/sso', 'entra', 'entity_id' ],
			'Entra sign-in URL only'    => [ 'https://idp.example.org/meta', 'https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/saml2', 'entra', 'sso_url' ],
			'Entra US government'       => [ 'https://sts.windows.net/g/', 'https://login.microsoftonline.us/g/saml2', 'entra', 'entity_id' ],
			'Azure AD B2C'              => [ 'https://contoso.b2clogin.com/t/policy/', 'https://contoso.b2clogin.com/t/policy/samlp/sso/login', 'azure_b2c', 'entity_id' ],
			'Okta'                      => [ 'http://www.okta.com/exk1abc', 'https://dev-123456.okta.com/app/x/exk1abc/sso/saml', 'okta', 'entity_id' ],
			'Okta preview'              => [ 'http://www.okta.com/exk1', 'https://dev-1.oktapreview.com/app/x/sso/saml', 'okta', 'entity_id' ],
			'OneLogin'                  => [ 'https://app.onelogin.com/saml/metadata/abc', 'https://acme.onelogin.com/trust/saml2/http-post/sso/abc', 'onelogin', 'entity_id' ],
			'Auth0 urn entity'          => [ 'urn:acme.us.auth0.com', 'https://acme.us.auth0.com/samlp/abc', 'auth0', 'entity_id' ],
			'Google Workspace'          => [ 'https://accounts.google.com/o/saml2?idpid=C01abc', 'https://accounts.google.com/o/saml2/idp?idpid=C01abc', 'google', 'entity_id' ],
			'PingOne'                   => [ 'https://auth.pingone.com/abc', 'https://auth.pingone.com/abc/saml20/idp/sso', 'pingone', 'entity_id' ],
			'JumpCloud'                 => [ 'https://sso.jumpcloud.com/saml2/app', 'https://sso.jumpcloud.com/saml2/app', 'jumpcloud', 'entity_id' ],
			'Duo'                       => [ 'https://sso-abc.sso.duosecurity.com/saml2/sp/DI123/metadata', 'https://sso-abc.sso.duosecurity.com/saml2/sp/DI123/sso', 'duo', 'entity_id' ],
			'AD FS'                     => [ 'http://fs.corp.example/adfs/services/trust', 'https://fs.corp.example/adfs/ls/', 'adfs', 'entity_id' ],
			'AD FS, sign-in URL only'   => [ 'urn:custom', 'https://fs.corp.example/adfs/ls/', 'adfs', 'sso_url' ],
			'Keycloak'                  => [ 'https://kc.example.org/realms/corp', 'https://kc.example.org/realms/corp/protocol/saml', 'keycloak', 'entity_id' ],
			'Keycloak under /auth'      => [ 'https://kc.example.org/auth/realms/corp', 'https://kc.example.org/auth/realms/corp/protocol/saml', 'keycloak', 'entity_id' ],
			'Shibboleth'                => [ 'https://idp.univ.example.edu/idp/shibboleth', 'https://idp.univ.example.edu/idp/profile/SAML2/Redirect/SSO', 'shibboleth', 'entity_id' ],
			'Shibboleth, URL only'      => [ 'https://idp.univ.example.edu/custom-id', 'https://idp.univ.example.edu/idp/profile/SAML2/POST/SSO', 'shibboleth', 'sso_url' ],
			'mixed case host'           => [ 'https://STS.Windows.NET/g/', 'https://x.example/sso', 'entra', 'entity_id' ],
			'trailing dot host'         => [ 'https://sts.windows.net./g/', 'https://x.example/sso', 'entra', 'entity_id' ],
		];
	}

	/** @dataProvider recognized */
	public function test_each_class_is_recognized_from_the_entity_id_or_the_sign_in_url( string $entity, string $sso, string $id, string $source ): void {
		$this->assertSame( [ $id, $source ], idp_profile_for( $entity, $sso ) );
	}

	/** Look-alikes and unknown IdPs are generic: the host is compared whole or by dot boundary, never as a substring. */
	public static function not_recognized(): array {
		return [
			'suffix glued on'          => [ 'https://sts.windows.net.evil.example/g/', 'https://x.example/sso' ],
			'prefix glued on'          => [ 'https://notsts.windows.net/g/', 'https://x.example/sso' ],
			'vendor name in the path'  => [ 'https://idp.example.org/login.microsoftonline.com/', 'https://idp.example.org/okta.com/sso' ],
			'vendor name in the query' => [ 'https://idp.example.org/meta?h=sts.windows.net', 'https://idp.example.org/sso?okta.com' ],
			'okta without the dot'     => [ 'https://fakeokta.com/x', 'https://fakeokta.com/sso' ],
			'adfs inside a word'       => [ 'https://idp.example.org/notadfs/x', 'https://idp.example.org/sso' ],
			'shibboleth in the middle' => [ 'https://idp.example.org/x/idp/shibboleth', 'https://idp.example.org/sso' ],
			'unknown IdP'              => [ 'https://idp.example.org/metadata', 'https://idp.example.org/sso' ],
			'empty'                    => [ '', '' ],
			'not a string'             => [ [ 'https://sts.windows.net/g/' ], null ],
			'over long'                => [ 'https://sts.windows.net/' . str_repeat( 'a', 3000 ), '' ],
		];
	}

	/** @dataProvider not_recognized */
	public function test_look_alikes_and_unknown_idps_are_generic( $entity, $sso ): void {
		$this->assertSame( [ 'generic', '' ], idp_profile_for( $entity, $sso ) );
	}

	public function test_every_profile_is_complete_and_has_a_way_to_be_detected(): void {
		foreach ( IDP_PROFILES as $id => $profile ) {
			$this->assertNotSame( '', $profile['label'], $id );
			$this->assertContains( $profile['class'], [ 'A', 'B', 'C', 'D', 'E', 'F' ], $id );
			$this->assertNotEmpty( $profile['auto'], $id );
			$this->assertNotEmpty( $profile['needs'], $id );
			$this->assertNotEmpty( array_merge( $profile['hosts'] ?? [], $profile['paths'] ?? [], $profile['segments'] ?? [] ), "$id can be detected" );
		}
	}

	public function test_no_hint_text_has_an_em_dash_or_a_secret_shaped_value(): void {
		foreach ( IDP_PROFILES as $id => $profile ) {
			foreach ( array_merge( [ $profile['label'] ], $profile['auto'], $profile['needs'] ) as $text ) {
				$this->assertStringNotContainsString( "\u{2014}", $text, $id );
				$this->assertDoesNotMatchRegularExpression( '/-----BEGIN|password\s*[:=]/i', $text, $id );
			}
		}
	}

	// --- the detail ------------------------------------------------------------

	private function config( string $entity, string $sso, array $sp = [] ): array {
		return [
			'sp'  => $sp,
			'idp' => [ 'entityId' => $entity, 'singleSignOnService' => [ 'url' => $sso ] ],
		];
	}

	private function config_check(): array {
		return [ 'id' => 'config', 'status' => 'pass', 'message' => 'ok', 'detail' => [ 'idp_entity_id' => 'kept' ] ];
	}

	public function test_the_detail_names_the_class_what_is_detected_and_what_it_needs(): void {
		$result = with_idp_profile( $this->config_check(), $this->config( 'https://sts.windows.net/g/', 'https://login.microsoftonline.com/g/saml2' ) );

		$this->assertSame( 'pass', $result['status'], 'a hint never changes the status' );
		$this->assertSame( 'ok', $result['message'] );
		$this->assertSame( 'kept', $result['detail']['idp_entity_id'], 'existing detail is kept' );

		$profile = $result['detail']['idp_profile'];

		$this->assertSame( 'entra', $profile['idp'] );
		$this->assertSame( 'B', $profile['class'] );
		$this->assertSame( 'entity_id', $profile['matched_on'] );
		$this->assertNotEmpty( $profile['auto_detected'] );
		$this->assertStringContainsString( 'group_overage', implode( ' ', $profile['needs'] ) );
		$this->assertStringContainsString( 'app roles', implode( ' ', $profile['needs'] ) );
	}

	public function test_the_auth0_hint_names_the_sha1_opt_in_and_adfs_the_claim_rules(): void {
		$auth0 = with_idp_profile( $this->config_check(), $this->config( 'urn:acme.auth0.com', 'https://acme.auth0.com/samlp/x' ) )['detail']['idp_profile'];
		$adfs  = with_idp_profile( $this->config_check(), $this->config( 'http://fs.corp.example/adfs/services/trust', 'https://fs.corp.example/adfs/ls/' ) )['detail']['idp_profile'];

		$this->assertSame( 'E', $auth0['class'] );
		$this->assertStringContainsString( 'VIP_SAML_ALLOW_SHA1', implode( ' ', $auth0['needs'] ) );
		$this->assertStringContainsString( 'weak_algorithm', implode( ' ', $auth0['needs'] ) );
		$this->assertSame( 'D', $adfs['class'] );
		$this->assertStringContainsString( 'claim rules', implode( ' ', $adfs['needs'] ) );
	}

	public function test_an_unknown_idp_gets_the_generic_hint(): void {
		$profile = with_idp_profile( $this->config_check(), $this->config( 'https://idp.example.org/metadata', 'https://idp.example.org/sso' ) )['detail']['idp_profile'];

		$this->assertSame( 'generic', $profile['idp'] );
		$this->assertSame( '', $profile['class'] );
		$this->assertSame( '', $profile['matched_on'] );
		$this->assertNotEmpty( $profile['needs'] );
	}

	public function test_the_entity_id_and_urls_are_not_echoed_and_userinfo_never_reaches_the_detail(): void {
		$result = with_idp_profile( $this->config_check(), $this->config( 'https://user:hunter2@sts.windows.net/g/?token=abc', 'https://u:pw@login.microsoftonline.com/g/saml2?code=zzz' ) );

		$this->assertSame( 'entra', $result['detail']['idp_profile']['idp'], 'userinfo does not hide the host' );
		$this->assertStringNotContainsString( 'hunter2', json_encode( $result ) );
		$this->assertStringNotContainsString( 'token=abc', json_encode( $result ) );
		$this->assertStringNotContainsString( 'code=zzz', json_encode( $result ) );
		$this->assertStringNotContainsString( 'pw@', json_encode( $result ) );
	}

	public function test_entra_with_an_email_address_name_id_format_gets_a_note(): void {
		$email = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
		$unspec = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';

		$with    = with_idp_profile( $this->config_check(), $this->config( 'https://sts.windows.net/g/', 'https://x.example/sso', [ 'NameIDFormat' => $email ] ) )['detail']['idp_profile'];
		$without = with_idp_profile( $this->config_check(), $this->config( 'https://sts.windows.net/g/', 'https://x.example/sso', [ 'NameIDFormat' => $unspec ] ) )['detail']['idp_profile'];
		$other   = with_idp_profile( $this->config_check(), $this->config( 'https://idp.example.org/m', 'https://idp.example.org/sso', [ 'NameIDFormat' => $email ] ) )['detail']['idp_profile'];

		$this->assertStringContainsString( 'user principal name', implode( ' ', $with['notes'] ) );
		$this->assertSame( [], $without['notes'] );
		$this->assertSame( [], $other['notes'], 'the note is Entra only' );
	}

	public function test_an_auth0_site_with_the_sha1_opt_in_says_so(): void {
		$this->assertSame( [], with_idp_profile( $this->config_check(), $this->config( 'urn:a.auth0.com', 'https://a.auth0.com/s' ) )['detail']['idp_profile']['notes'] );

		putenv( 'VIP_SAML_ALLOW_SHA1=true' );

		$notes = with_idp_profile( $this->config_check(), $this->config( 'urn:a.auth0.com', 'https://a.auth0.com/s' ) )['detail']['idp_profile']['notes'];

		$this->assertStringContainsString( 'VIP_SAML_ALLOW_SHA1 is on', implode( ' ', $notes ) );
	}

	public function test_no_idp_in_the_config_leaves_the_check_untouched(): void {
		$check = $this->config_check();

		$this->assertSame( $check, with_idp_profile( $check, [] ) );
		$this->assertSame( $check, with_idp_profile( $check, [ 'idp' => 'not-an-array' ] ) );
	}

	public function test_a_check_with_no_detail_gets_one(): void {
		$result = with_idp_profile( [ 'id' => 'config', 'status' => 'pass', 'message' => 'ok' ], $this->config( 'https://sts.windows.net/g/', 'https://x.example/sso' ) );

		$this->assertArrayHasKey( 'idp_profile', $result['detail'] );
	}

	// --- wired into the report ------------------------------------------------------

	public function test_the_config_check_of_a_report_is_wrapped_by_the_profile(): void {
		// PreflightTest's run() paths execute the wrapper (a fault in it fails the check); this pins that it is there.
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/preflight.php' );

		$this->assertStringContainsString( 'with_idp_profile( with_attributes_matched( check_config( $built, $supplied ) ), $config )', $source );
	}
}
