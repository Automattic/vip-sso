<?php
/**
 * One canonical ACS URL, `<site>/sso/verify` with no trailing slash, from
 * both config builders, and a Recipient check that accepts that URL with or
 * without one trailing slash and nothing else (PA-vip-sso-152).
 *
 * The matrix is config source (UI-built, env-built) x Recipient (no slash,
 * one slash). The Recipient is judged by assertion_binding_findings()
 * against the ACS URL of the config finalize() returns, which is the URL
 * require_assertion_binding() reads from the php-saml instance.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Config\finalize;
use function WPVIP\SSO\Security\assertion_binding_findings;

class AcsUrlCanonicalTest extends TestCase {

	private const SITE      = 'https://example.com';
	private const CANONICAL = 'https://example.com/sso/verify';
	private const NS        = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';

	private const ENV_KEYS = [
		'VIP_SAML_KILL_SWITCH',
		'VIP_SAML_IDP_ENTITY_ID',
		'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT',
		'VIP_SAML_SP_ENTITY_ID',
	];

	private string $log_file = '';
	private $previous_log    = false;

	protected function setUp(): void {
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
		$this->reset_state();
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );

		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}

		$this->reset_state();
	}

	private function reset_state(): void {
		foreach ( self::ENV_KEYS as $key ) {
			putenv( $key );
			unset( $_ENV[ $key ] );
		}

		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__vip_env']         = [];
	}

	/** The config upstream's admin get_config() builds: SSO Base URL, slashed, plus sso/verify. */
	private static function ui_built(): array {
		return finalize( [
			'sp'  => [
				'entityId'                 => self::SITE . '/',
				'assertionConsumerService' => [ 'url' => self::SITE . '/sso/verify' ],
				'singleLogoutService'      => [ 'url' => self::SITE . '/sso/sls' ],
			],
			'idp' => [
				'entityId'            => 'https://ui-idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://ui-idp.example.org/sso' ],
				'x509cert'            => 'MIICuicert',
			],
		] );
	}

	/** The config finalize() builds from the environment alone (build_from_env()). */
	private static function env_built(): array {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );

		return finalize( [] );
	}

	private static function response( string $audience, string $recipient ): string {
		return '<samlp:Response ' . self::NS . ' ID="_r1" Version="2.0">'
			. '<saml:Assertion ID="_a1" Version="2.0">'
			. '<saml:Subject><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
			. '<saml:SubjectConfirmationData Recipient="' . htmlspecialchars( $recipient, ENT_QUOTES | ENT_XML1 ) . '"/>'
			. '</saml:SubjectConfirmation></saml:Subject>'
			. '<saml:Conditions><saml:AudienceRestriction><saml:Audience>' . $audience . '</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
			. '</saml:Assertion></samlp:Response>';
	}

	/** Findings for a Recipient under a built config, as require_assertion_binding() reads it. */
	private static function findings( array $config, string $recipient ): array {
		return assertion_binding_findings(
			self::response( (string) $config['sp']['entityId'], $recipient ),
			(string) $config['sp']['entityId'],
			(string) $config['sp']['assertionConsumerService']['url']
		);
	}

	public function config_sources(): array {
		return [
			'UI-built'  => [ 'ui_built' ],
			'env-built' => [ 'env_built' ],
		];
	}

	/** @dataProvider config_sources */
	public function test_both_builders_advertise_the_acs_url_without_a_trailing_slash( string $source ): void {
		$config = self::$source();

		$this->assertSame( self::CANONICAL, $config['sp']['assertionConsumerService']['url'] );
	}

	public function matrix(): array {
		return [
			'UI-built, Recipient without the slash'  => [ 'ui_built', self::CANONICAL ],
			'UI-built, Recipient with the slash'     => [ 'ui_built', self::CANONICAL . '/' ],
			'env-built, Recipient without the slash' => [ 'env_built', self::CANONICAL ],
			'env-built, Recipient with the slash'    => [ 'env_built', self::CANONICAL . '/' ],
		];
	}

	/** @dataProvider matrix */
	public function test_the_acs_url_is_accepted_with_or_without_one_trailing_slash( string $source, string $recipient ): void {
		$this->assertSame( [], self::findings( self::$source(), $recipient ) );
	}

	public function other_recipients(): array {
		$cases = [];

		foreach ( [ 'ui_built', 'env_built' ] as $source ) {
			foreach ( [
				'two slashes'           => self::CANONICAL . '//',
				'three slashes'         => self::CANONICAL . '///',
				'slash then text'       => self::CANONICAL . '/extra',
				'slash then query'      => self::CANONICAL . '/?next=elsewhere',
				'query string'          => self::CANONICAL . '?next=elsewhere',
				'bare query mark'       => self::CANONICAL . '?',
				'fragment'              => self::CANONICAL . '#x',
				'text appended'         => self::CANONICAL . 'x',
				'prefix'                => 'https://other.test/?r=' . self::CANONICAL,
				'shorter path'          => self::SITE . '/sso',
				'shorter path, slashed' => self::SITE . '/sso/',
				'another endpoint'      => self::SITE . '/sso/sls',
				'another host'          => 'https://other.example.com/sso/verify',
				'another scheme'        => 'http://example.com/sso/verify',
				'host case'             => 'https://EXAMPLE.com/sso/verify',
				'path case'             => self::SITE . '/sso/Verify',
				'explicit port'         => 'https://example.com:443/sso/verify',
				'encoded slash'         => self::CANONICAL . '%2F',
				'backslash'             => self::CANONICAL . '\\',
				'leading space'         => ' ' . self::CANONICAL,
				'trailing space'        => self::CANONICAL . ' ',
				'slash then space'      => self::CANONICAL . '/ ',
				'dot segment'           => self::SITE . '/sso/./verify',
				'only a slash'          => '/',
			] as $label => $recipient ) {
				$cases[ $source . ': ' . $label ] = [ $source, $recipient ];
			}
		}

		return $cases;
	}

	/** @dataProvider other_recipients */
	public function test_any_other_recipient_is_refused( string $source, string $recipient ): void {
		$this->assertSame( [ 'recipient_mismatch' ], self::findings( self::$source(), $recipient ) );
	}

	/**
	 * A config that still carries the slashed form (a `vip_simple_saml_settings`
	 * filter, say) accepts the same two URLs and nothing longer: the pair is
	 * the URL without its one trailing slash, and that URL plus one slash.
	 */
	public function test_a_slashed_config_accepts_the_same_two_urls_and_nothing_else(): void {
		$sp     = self::SITE . '/';
		$accept = static fn( string $recipient ): array => assertion_binding_findings( self::response( $sp, $recipient ), $sp, self::CANONICAL . '/' );

		$this->assertSame( [], $accept( self::CANONICAL ), 'without the slash' );
		$this->assertSame( [], $accept( self::CANONICAL . '/' ), 'with the slash' );

		foreach ( [ self::CANONICAL . '//', self::CANONICAL . '/x', self::SITE . '/sso/verif', self::SITE . '/sso', self::CANONICAL . '/?' ] as $recipient ) {
			$this->assertSame( [ 'recipient_mismatch' ], $accept( $recipient ), $recipient );
		}
	}

	/** Only one slash is ever set aside: a config ending in two is not read as the bare URL. */
	public function test_a_config_ending_in_two_slashes_does_not_accept_the_bare_url(): void {
		$sp     = self::SITE . '/';
		$accept = static fn( string $recipient ): array => assertion_binding_findings( self::response( $sp, $recipient ), $sp, self::CANONICAL . '//' );

		$this->assertSame( [], $accept( self::CANONICAL . '//' ), 'the configured URL itself' );
		$this->assertSame( [], $accept( self::CANONICAL . '/' ), 'the configured URL less its one slash' );
		$this->assertSame( [ 'recipient_mismatch' ], $accept( self::CANONICAL ) );
		$this->assertSame( [ 'recipient_mismatch' ], $accept( self::CANONICAL . '///' ) );
	}

	/** An empty ACS URL (a broken config) matches no real Recipient. */
	public function test_an_empty_acs_url_accepts_no_recipient_url(): void {
		$sp = self::SITE . '/';

		foreach ( [ self::CANONICAL, self::CANONICAL . '/', self::SITE, self::SITE . '/', '/' ] as $recipient ) {
			$this->assertSame( [ 'recipient_mismatch' ], assertion_binding_findings( self::response( $sp, $recipient ), $sp, '' ), $recipient );
		}
	}
}
