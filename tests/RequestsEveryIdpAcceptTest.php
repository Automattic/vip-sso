<?php
/**
 * Requests every identity provider accepts (PA-vip-sso-181, plan 3.3, D-N1,
 * D2, D-R1).
 *
 * Three defaults change so a sign-in works with an identity provider's default
 * configuration, with no change on its side and no protection weakened:
 *
 * - NameIDPolicy asks for no particular Format (`unspecified`). An identity
 *   provider answers with its own default instead of refusing a Format it is
 *   not set up for (Shibboleth IdP refuses emailAddress when it has no such
 *   attribute definition). VIP_SAML_NAMEID_FORMAT stays the explicit override.
 * - The request names no authentication context (`none`). Entra answers
 *   AADSTS75011 when the context it authenticated with is not the one asked
 *   for. VIP_SAML_REQUESTED_AUTHN_CONTEXT turns `default` (php-saml's) or a
 *   list of class URIs back on; it is parsed strictly.
 * - `vip_sso_reuse_sign_in_start` defaults to false, so a second click makes a
 *   fresh request (the 0.13.0 behavior) every identity provider accepts.
 *
 * The reuse context and the signed-cookie token tag still carry the NameID
 * Format and the authentication context, so a changed setting never reuses
 * the request made for the old one. Real php-saml builds every request here.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Config\finalize;
use function WPVIP\SSO\Config\parse_requested_authn_context;
use function WPVIP\SSO\Config\requested_authn_context;
use function WPVIP\SSO\Config\sp_only_config;
use function WPVIP\SSO\Config\sp_only_metadata;
use function WPVIP\SSO\Security\reuses_sign_in_start;
use function WPVIP\SSO\Security\sign_in_context_tag;
use function WPVIP\SSO\Security\sign_in_reuse_context;

class RequestsEveryIdpAcceptTest extends TestCase {

	private const UNSPECIFIED = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';
	private const EMAIL       = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const PERSISTENT  = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
	private const PASSWORD_PT = 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport';
	private const X509_CLASS  = 'urn:oasis:names:tc:SAML:2.0:ac:classes:X509';
	private const MFA_CLASS   = 'http://schemas.microsoft.com/claims/multipleauthn';

	private const SETTINGS = [
		'VIP_SAML_NAMEID_FORMAT',
		'VIP_SAML_REQUESTED_AUTHN_CONTEXT',
		'VIP_SAML_IDP_ENTITY_ID',
		'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT',
		'VIP_SAML_SP_CERT',
		'VIP_SAML_SP_KEY',
	];

	private string $log_file = '';

	/** @var string|false */
	private $previous_log = false;

	protected function setUp(): void {
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-181' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
		ini_set( 'error_log', (string) $this->previous_log );

		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}
	}

	private function reset_state(): void {
		foreach ( self::SETTINGS as $name ) {
			foreach ( [ $name, (string) \WPVIP\SSO\env_var_name( $name ) ] as $var ) {
				putenv( $var );
				unset( $_ENV[ $var ] );
			}
		}

		$GLOBALS['__wp_options']                  = [];
		$GLOBALS['__wp_site_options']             = [];
		$GLOBALS['__wp_is_multisite']             = false;
		$GLOBALS['__wp_filters']                  = [];
		$GLOBALS['__vip_env']                     = [];
		$GLOBALS['__wp_object_cache']             = [];
		$GLOBALS['vip_sso_config_audit_logged']   = [];
	}

	/** A config as upstream's UI builder produces it: it always names emailAddress. */
	private function ui_config(): array {
		return [
			'sp'  => [
				'entityId'                 => 'https://example.com/',
				'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify' ],
				'NameIDFormat'             => self::EMAIL,
			],
			'idp' => [
				'entityId'            => 'https://ui-idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://ui-idp.example.org/sso' ],
				'x509cert'            => 'MIICuicert',
			],
		];
	}

	private function configure_idp_env(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );
	}

	/** The AuthnRequest php-saml builds from a finalized config. */
	private static function request_xml( array $config ): string {
		return ( new \OneLogin\Saml2\AuthnRequest( new \OneLogin\Saml2\Settings( $config ) ) )->getXML();
	}

	/** The classes a request's RequestedAuthnContext names, in order. */
	private static function request_classes( string $xml ): array {
		preg_match_all( '#<saml:AuthnContextClassRef>([^<]*)</saml:AuthnContextClassRef>#', $xml, $m );

		return $m[1];
	}

	/** The audit lines written so far, each as the JSON the line carries. */
	private function audit(): array {
		$lines = [];

		foreach ( file( $this->log_file, FILE_IGNORE_NEW_LINES ) ?: [] as $line ) {
			$at = strpos( $line, 'vip-sso audit ' );

			if ( false !== $at ) {
				$lines[] = substr( $line, $at + 14 );
			}
		}

		return $lines;
	}

	// --- D-N1: NameIDPolicy ---------------------------------------------------

	/** Red on af8d148: upstream's emailAddress went to the identity provider. */
	public function test_the_request_asks_for_no_particular_name_id_format_by_default(): void {
		$config = finalize( $this->ui_config() );
		$xml    = self::request_xml( $config );

		$this->assertSame( self::UNSPECIFIED, $config['sp']['NameIDFormat'] );
		$this->assertMatchesRegularExpression( '#<samlp:NameIDPolicy\s[^>]*Format="' . preg_quote( self::UNSPECIFIED, '#' ) . '"#', $xml );
		$this->assertStringNotContainsString( 'nameid-format:emailAddress', $xml );
	}

	/** Red on af8d148: the env builder named emailAddress too. */
	public function test_an_env_built_config_asks_for_no_particular_format_either(): void {
		$this->configure_idp_env();

		$config = finalize( [] );

		$this->assertSame( self::UNSPECIFIED, $config['sp']['NameIDFormat'] );
		$this->assertStringContainsString( 'Format="' . self::UNSPECIFIED . '"', self::request_xml( $config ) );
	}

	/** Red on af8d148: the SP metadata said emailAddress. */
	public function test_sp_metadata_with_no_identity_provider_advertises_unspecified(): void {
		$config = sp_only_config();
		$xml    = sp_only_metadata();

		$this->assertSame( self::UNSPECIFIED, $config['sp']['NameIDFormat'] );
		$this->assertIsString( $xml );
		$this->assertStringContainsString( '<md:NameIDFormat>' . self::UNSPECIFIED . '</md:NameIDFormat>', $xml );
		$this->assertStringNotContainsString( 'nameid-format:emailAddress', $xml );
	}

	/** The override stays: the setting names the Format, in every source, including emailAddress itself. */
	public function test_vip_saml_nameid_format_stays_the_explicit_override(): void {
		foreach ( [ self::PERSISTENT, self::EMAIL ] as $format ) {
			putenv( 'VIP_SAML_NAMEID_FORMAT=' . $format );

			$config = finalize( $this->ui_config() );

			$this->assertSame( $format, $config['sp']['NameIDFormat'], 'the VIP_SAML_ environment variable' );
			$this->assertStringContainsString( 'Format="' . $format . '"', self::request_xml( $config ) );

			putenv( 'VIP_SAML_NAMEID_FORMAT' );
		}

		$GLOBALS['__vip_env']['WPVIP_SSO_NAMEID_FORMAT'] = self::PERSISTENT;
		$this->assertSame( self::PERSISTENT, finalize( $this->ui_config() )['sp']['NameIDFormat'], 'the WPVIP_SSO_ Dashboard variable' );

		$GLOBALS['__vip_env'] = [];
		add_filter(
			'vip_simple_saml_config_source',
			static fn( $value, $name ) => 'VIP_SAML_NAMEID_FORMAT' === $name ? self::PERSISTENT : $value,
			10,
			2
		);
		$this->assertSame( self::PERSISTENT, finalize( $this->ui_config() )['sp']['NameIDFormat'], 'a config source' );
	}

	/** A Format another filter chose between upstream's builder and this one is not replaced. */
	public function test_a_format_chosen_by_an_earlier_filter_stays(): void {
		$ui                       = $this->ui_config();
		$ui['sp']['NameIDFormat'] = self::PERSISTENT;

		$this->assertSame( self::PERSISTENT, finalize( $ui )['sp']['NameIDFormat'] );
	}

	// --- D2: the requested authentication context -----------------------------

	/** Red on af8d148: php-saml's default asked for PasswordProtectedTransport, which Entra refuses with AADSTS75011 for MFA. */
	public function test_the_request_names_no_authentication_context_by_default(): void {
		$config = finalize( $this->ui_config() );
		$xml    = self::request_xml( $config );

		$this->assertFalse( $config['security']['requestedAuthnContext'] );
		$this->assertStringNotContainsString( 'RequestedAuthnContext', $xml );
		$this->assertStringNotContainsString( 'AuthnContextClassRef', $xml );
	}

	public function test_an_env_built_config_names_no_authentication_context_either(): void {
		$this->configure_idp_env();

		$config = finalize( [] );

		$this->assertFalse( $config['security']['requestedAuthnContext'] );
		$this->assertStringNotContainsString( 'RequestedAuthnContext', self::request_xml( $config ) );
	}

	public static function accepted_authn_contexts(): array {
		return [
			'none'                         => [ 'none', false, [] ],
			'none, any case and spaces'    => [ '  NoNe ', false, [] ],
			'default'                      => [ 'default', true, [ self::PASSWORD_PT ] ],
			'default, any case and spaces' => [ ' Default', true, [ self::PASSWORD_PT ] ],
			'one class'                    => [ self::X509_CLASS, [ self::X509_CLASS ], [ self::X509_CLASS ] ],
			'two classes, in order'        => [ self::MFA_CLASS . ',' . self::X509_CLASS, [ self::MFA_CLASS, self::X509_CLASS ], [ self::MFA_CLASS, self::X509_CLASS ] ],
			'spaces around entries'        => [ ' ' . self::X509_CLASS . ' , ' . self::MFA_CLASS . ' ', [ self::X509_CLASS, self::MFA_CLASS ], [ self::X509_CLASS, self::MFA_CLASS ] ],
			'a repeated class once'        => [ self::X509_CLASS . ',' . self::X509_CLASS, [ self::X509_CLASS ], [ self::X509_CLASS ] ],
		];
	}

	/**
	 * @dataProvider accepted_authn_contexts
	 */
	public function test_requested_authn_context_is_read_as_documented( string $raw, $expected, array $classes ): void {
		$this->assertSame( $expected, parse_requested_authn_context( $raw ) );

		putenv( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT=' . $raw );

		$config = finalize( $this->ui_config() );
		$xml    = self::request_xml( $config );

		$this->assertSame( $expected, $config['security']['requestedAuthnContext'] );
		$this->assertSame( $classes, self::request_classes( $xml ) );
		$this->assertSame( [] !== $classes, false !== strpos( $xml, 'RequestedAuthnContext' ) );
		$this->assertSame( [], $this->audit(), 'a recognized value writes no audit line' );
	}

	/** A list from VIP_SSO_CONFIG may be a JSON array of strings. */
	public function test_a_list_of_strings_is_read_like_the_comma_list(): void {
		$this->assertSame( [ self::MFA_CLASS, self::X509_CLASS ], parse_requested_authn_context( [ self::MFA_CLASS, ' ' . self::X509_CLASS ] ) );
		$this->assertNull( parse_requested_authn_context( [ self::MFA_CLASS, 7 ] ), 'a non-string entry' );
		$this->assertNull( parse_requested_authn_context( [] ), 'an empty list' );
		$this->assertNull( parse_requested_authn_context( [ 'none', self::X509_CLASS ] ), 'a keyword inside a list' );
	}

	public static function refused_authn_contexts(): array {
		return [
			'a typo'                      => [ 'defualt' ],
			'a boolean spelling'          => [ 'false' ],
			'a number'                    => [ '0' ],
			'a keyword with a class'      => [ 'none,' . self::X509_CLASS ],
			'default with a class'        => [ 'default,' . self::X509_CLASS ],
			'an empty entry'              => [ self::X509_CLASS . ',,' . self::MFA_CLASS ],
			'a trailing comma'            => [ self::X509_CLASS . ',' ],
			'not a URI'                   => [ 'PasswordProtectedTransport' ],
			'a white space inside'        => [ 'urn:oasis:names x509' ],
			'an angle bracket'            => [ 'urn:x:<injected>' ],
			'markup closing the element'  => [ 'urn:x</saml:AuthnContextClassRef><evil/>' ],
			'an ampersand'                => [ 'urn:x:a&b' ],
			'a double quote'              => [ 'urn:x:a"b' ],
			'a single quote'              => [ "urn:x:a'b" ],
			'a control character'         => [ "urn:x:a\x07b" ],
			'a new line'                  => [ "urn:x:a\nurn:x:b" ],
			'a scheme and nothing else'   => [ 'urn:' ],
			'a class over 1,024 bytes'    => [ 'urn:x:' . str_repeat( 'a', 1100 ) ],
			'more than sixteen classes'   => [ implode( ',', array_map( static fn( $i ) => 'urn:x:c' . $i, range( 1, 17 ) ) ) ],
		];
	}

	/**
	 * Strict: one bad entry makes the whole value unrecognized, nothing is partly applied, and the request names no
	 * context (the default), never the entries that were fine.
	 *
	 * @dataProvider refused_authn_contexts
	 */
	public function test_an_unrecognized_value_is_ignored_whole( string $raw ): void {
		$this->assertNull( parse_requested_authn_context( $raw ) );

		putenv( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT=' . $raw );

		$config = finalize( $this->ui_config() );

		$this->assertFalse( $config['security']['requestedAuthnContext'] );
		$this->assertStringNotContainsString( 'RequestedAuthnContext', self::request_xml( $config ) );
	}

	/**
	 * One config_value_ignored line per request, the setting's name and never its value. log_once() keeps its
	 * once-per-request state in a global and the hourly limit in the object cache, so each value starts clean.
	 */
	public function test_an_ignored_value_writes_one_audit_line_with_the_name_only(): void {
		foreach ( [ 'defualt', 'urn:x:a&b', 'none,' . self::X509_CLASS ] as $raw ) {
			$GLOBALS['vip_sso_config_audit_logged'] = [];
			$GLOBALS['__wp_object_cache']           = [];
			file_put_contents( $this->log_file, '' );
			putenv( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT=' . $raw );

			requested_authn_context();
			requested_authn_context();

			$this->assertSame( [ '{"event":"config_value_ignored","name":"VIP_SAML_REQUESTED_AUTHN_CONTEXT"}' ], $this->audit(), 'one line, the name only' );
			$this->assertStringNotContainsString( $raw, (string) file_get_contents( $this->log_file ), 'never the value' );
		}
	}

	/** An empty value is "not set": none, and no audit line (env() reads it the way it reads every setting). */
	public function test_an_empty_value_is_not_set(): void {
		putenv( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT=' );

		$this->assertFalse( requested_authn_context() );
		$this->assertSame( [], $this->audit() );
	}

	/** Every source supplies it, in env()'s order: Dashboard variable, then the plain environment variable, then a config source. */
	public function test_the_setting_follows_the_existing_source_precedence(): void {
		add_filter(
			'vip_simple_saml_config_source',
			static fn( $value, $name ) => 'VIP_SAML_REQUESTED_AUTHN_CONTEXT' === $name ? self::MFA_CLASS : $value,
			10,
			2
		);
		$this->assertSame( [ self::MFA_CLASS ], requested_authn_context(), 'a config source, nothing else set' );

		putenv( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT=default' );
		$this->assertTrue( requested_authn_context(), 'the environment variable beats a config source' );

		$GLOBALS['__vip_env']['WPVIP_SSO_REQUESTED_AUTHN_CONTEXT'] = self::X509_CLASS;
		$this->assertSame( [ self::X509_CLASS ], requested_authn_context(), 'the WPVIP_SSO_ Dashboard variable beats the environment variable' );
	}

	/**
	 * VIP_SSO_CONFIG beats the constant, which beats the variables. A constant and a config array are defined for
	 * the process, so this runs alone.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_vip_sso_config_and_the_constant_win_over_the_variables(): void {
		putenv( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT=default' );
		define( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT', self::X509_CLASS );

		$this->assertSame( [ self::X509_CLASS ], requested_authn_context(), 'the constant beats the environment' );

		define( 'VIP_SSO_CONFIG', [ 'requested_authn_context' => [ self::MFA_CLASS, self::X509_CLASS ] ] );

		$this->assertSame( [ self::MFA_CLASS, self::X509_CLASS ], requested_authn_context(), 'VIP_SSO_CONFIG beats the constant' );
		$this->assertSame( 'requested_authn_context', \WPVIP\SSO\config_key_map()['VIP_SAML_REQUESTED_AUTHN_CONTEXT'] ?? null );
	}

	/** It asks the identity provider for less, so it is no downgrade: the one-way source rules do not list it. */
	public function test_it_is_not_a_one_way_security_setting(): void {
		$this->assertNotContains( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT', \WPVIP\SSO\ONE_WAY_SOURCE_SETTINGS );
		$this->assertNotContains( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT', \WPVIP\SSO\BOOLEAN_SETTINGS );
	}

	/** A site's own filter still has the last word, as with every php-saml security key. */
	public function test_the_settings_filter_can_still_set_the_context(): void {
		add_filter(
			'vip_simple_saml_settings',
			static function ( $config ) {
				$config['security']['requestedAuthnContext'] = [ self::X509_CLASS ];
				return $config;
			}
		);

		$this->assertSame( [ self::X509_CLASS ], self::request_classes( self::request_xml( finalize( $this->ui_config() ) ) ) );
	}

	// --- the reuse context and the signed-cookie tag --------------------------

	private static function context_for( array $config ): string {
		return sign_in_reuse_context( new \OneLogin\Saml2\Auth( $config ) );
	}

	/**
	 * A changed NameID Format or authentication context never reuses the request made for the old one: both are in
	 * the context, so both are in the tag a browser's record (and a signed cookie, 0.14.0) carries.
	 */
	public function test_the_reuse_context_and_the_cookie_tag_carry_the_format_and_the_authn_context(): void {
		$default = self::context_for( finalize( $this->ui_config() ) );

		$this->assertStringContainsString( "\nnameid " . self::UNSPECIFIED . "\n", $default );
		$this->assertStringContainsString( "\nauthn exact none", $default );

		$seen = [ 'default' => $default ];

		foreach ( [
			'format override'    => [ 'VIP_SAML_NAMEID_FORMAT', self::PERSISTENT ],
			'authn default'      => [ 'VIP_SAML_REQUESTED_AUTHN_CONTEXT', 'default' ],
			'authn one class'    => [ 'VIP_SAML_REQUESTED_AUTHN_CONTEXT', self::X509_CLASS ],
			'authn other class'  => [ 'VIP_SAML_REQUESTED_AUTHN_CONTEXT', self::MFA_CLASS ],
			'authn two classes'  => [ 'VIP_SAML_REQUESTED_AUTHN_CONTEXT', self::MFA_CLASS . ',' . self::X509_CLASS ],
		] as $label => [ $name, $value ] ) {
			putenv( $name . '=' . $value );
			$seen[ $label ] = self::context_for( finalize( $this->ui_config() ) );
			putenv( $name );
		}

		$this->assertCount( count( $seen ), array_unique( $seen ), 'every changed setting changes the context' );
		$this->assertStringContainsString( "\nnameid " . self::PERSISTENT . "\n", $seen['format override'] );
		$this->assertStringContainsString( "\nauthn exact default", $seen['authn default'] );
		$this->assertStringContainsString( self::X509_CLASS, $seen['authn one class'] );

		$nonce = str_repeat( 'ab', 32 );
		$tags  = array_map( static fn( $context ) => bin2hex( sign_in_context_tag( $nonce, $context ) ), $seen );

		$this->assertCount( count( $tags ), array_unique( $tags ), 'and so the tag: an old request or cookie never matches the new settings' );
	}

	// --- D-R1: the reuse default ----------------------------------------------

	/** Red on af8d148: the default was true. */
	public function test_a_second_start_is_a_fresh_request_by_default_for_every_identity_provider(): void {
		$this->assertFalse( reuses_sign_in_start() );

		$this->configure_idp_env();
		finalize( [] );
		$this->assertFalse( reuses_sign_in_start(), 'the default does not depend on the identity provider' );

		add_filter( 'vip_sso_reuse_sign_in_start', '__return_true' );
		$this->assertTrue( reuses_sign_in_start(), 'an operator can opt in' );

		$GLOBALS['__wp_filters'] = [];
		add_filter( 'vip_sso_reuse_sign_in_start', '__return_false' );
		$this->assertFalse( reuses_sign_in_start() );
	}

	/** The source says so where an operator reads it: the filter's default is false. */
	public function test_the_filter_is_documented_with_a_false_default(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/sign-in-binding.php' );

		$this->assertStringContainsString( "apply_filters( 'vip_sso_reuse_sign_in_start', false )", $source );
		$this->assertStringNotContainsString( "apply_filters( 'vip_sso_reuse_sign_in_start', true )", $source );
	}
}
