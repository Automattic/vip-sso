<?php
/**
 * The SP URLs the plugin prints (PA-vip-sso-158).
 *
 * - The settings screen's "Give these to your identity provider
 *   administrator" block printed home_url() of the current site. With a
 *   custom SSO Base URL, and on a subsite of a network in network mode
 *   (where the main site is the SP), that is not what the config and the SP
 *   metadata advertise. It now prints from the SSO Base URL.
 * - The SP metadata URL has one printed form everywhere, `/sso/metadata`
 *   with no trailing slash: settings screen, status (ability and CLI) and
 *   preflight. The route keeps answering both.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Config\sp_endpoint_url;
use function WPVIP\SSO\Config\sp_only_config;

// Shims (add_settings_error capture etc.) live in AdminSanitizeTest.php,
// which PHPUnit loads first; repeated here so this file also runs alone.
if ( ! function_exists( 'add_settings_error' ) ) {
	function add_settings_error( $setting, $code, $message, $type = 'error' ) {
		$GLOBALS['__settings_errors'][] = compact( 'setting', 'code', 'message', 'type' );
	}
}

if ( ! function_exists( 'is_network_admin' ) ) {
	function is_network_admin() {
		return ! empty( $GLOBALS['__wp_is_network_admin'] );
	}
}

require_once dirname( __DIR__ ) . '/src/admin.php';

class SpUrlsPrintedTest extends TestCase {

	protected function setUp(): void {
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
	}

	private function reset_state(): void {
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__vip_env']         = [];

		unset( $GLOBALS['__wp_home_url'] );
	}

	/** The two URLs the settings screen prints, in order: SP metadata, ACS URL. */
	private static function printed(): array {
		ob_start();
		\WPVIP\SSO\Admin\field_env_status();
		$html = (string) ob_get_clean();

		preg_match( '#Give these to your identity provider administrator:.*#s', $html, $block );
		preg_match_all( '#<code>([^<]*)</code>#', $block[0] ?? '', $codes );

		return $codes[1];
	}

	// --- settings screen ------------------------------------------------------

	public function test_the_default_prints_this_sites_urls(): void {
		$this->assertSame( [ 'https://example.com/sso/metadata', 'https://example.com/sso/verify' ], self::printed() );
	}

	public function test_a_custom_sso_base_url_is_what_the_settings_screen_prints(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = 'https://sso.customer.example/';

		$this->assertSame(
			[ 'https://sso.customer.example/sso/metadata', 'https://sso.customer.example/sso/verify' ],
			self::printed()
		);
	}

	public function test_a_custom_sso_base_url_without_a_trailing_slash_prints_the_same_form(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = 'https://sso.customer.example/wp';

		$this->assertSame(
			[ 'https://sso.customer.example/wp/sso/metadata', 'https://sso.customer.example/wp/sso/verify' ],
			self::printed()
		);
	}

	/** Network mode, on a subsite: the main site is the SP for the whole network. */
	public function test_a_network_subsite_prints_the_main_sites_urls(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 5;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		$this->assertSame(
			[ 'https://main.example.com/sso/metadata', 'https://main.example.com/sso/verify' ],
			self::printed(),
			'not https://sub.example.com: the IdP only knows the main site'
		);
	}

	public function test_a_network_wide_custom_sso_base_url_wins_on_a_subsite(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 5;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$GLOBALS['__wp_site_options']['sso_sp_base'] = 'https://login.example.org/';

		$this->assertSame(
			[ 'https://login.example.org/sso/metadata', 'https://login.example.org/sso/verify' ],
			self::printed()
		);
	}

	/** Per-site mode on a multisite: each site is its own SP. */
	public function test_a_per_site_subsite_prints_its_own_urls(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 5;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';

		$this->assertSame( [ 'https://sub.example.com/sso/metadata', 'https://sub.example.com/sso/verify' ], self::printed() );
	}

	/** A stored blank base reads as the default (PA-vip-sso-081), here too. */
	public function test_a_blank_stored_base_prints_the_default(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = '  ';

		$this->assertSame( [ 'https://example.com/sso/metadata', 'https://example.com/sso/verify' ], self::printed() );
	}

	/**
	 * The same source as the config: the ACS URL printed is the one the SP
	 * metadata advertises, string for string.
	 *
	 * @testWith [""]
	 *           ["https://sso.customer.example/"]
	 *           ["https://sso.customer.example/wp"]
	 */
	public function test_the_printed_acs_url_is_the_one_the_sp_metadata_advertises( string $base ): void {
		if ( '' !== $base ) {
			$GLOBALS['__wp_options']['sso_sp_base'] = $base;
		}

		$config = sp_only_config();

		$this->assertSame( $config['sp']['assertionConsumerService']['url'], self::printed()[1] );
		$this->assertSame( $config['sp']['assertionConsumerService']['url'], sp_endpoint_url( 'verify' ) );
		$this->assertSame( $config['sp']['singleLogoutService']['url'], sp_endpoint_url( 'sls' ) );
	}

	public function test_what_is_printed_is_escaped(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = 'https://sso.customer.example/"><script>';

		foreach ( self::printed() as $url ) {
			$this->assertStringNotContainsString( '<', $url );
			$this->assertStringNotContainsString( '"', $url );
		}
	}

	// --- one printed form of the metadata URL ---------------------------------

	public function test_no_source_line_prints_the_metadata_url_with_a_trailing_slash(): void {
		$root = dirname( __DIR__ );

		foreach ( glob( $root . '/src/*.php' ) as $file ) {
			foreach ( file( $file ) as $number => $line ) {
				$code = trim( $line );

				// Prose (docblocks, comments) may name the path either way.
				if ( '' === $code || '*' === $code[0] || 0 === strpos( $code, '//' ) || 0 === strpos( $code, '/*' ) ) {
					continue;
				}

				$this->assertDoesNotMatchRegularExpression( '#sso/metadata/[\'"]#', $code, basename( $file ) . ':' . ( $number + 1 ) );
			}
		}
	}

	public function test_status_and_preflight_build_the_metadata_url_without_a_trailing_slash(): void {
		$root = dirname( __DIR__ );

		// Both status surfaces print Abilities\metadata_url(), which builds from
		// the SSO Base URL like the settings screen (0.12.1 fix batch 2 reconcile).
		$this->assertStringContainsString( "\$kill ? '' : metadata_url()", (string) file_get_contents( $root . '/src/abilities.php' ), 'the status ability' );
		$this->assertStringContainsString( "\$kill ? '(answers 503 while the kill switch is on)' : Abilities\\metadata_url()", (string) file_get_contents( $root . '/src/class-cli.php' ), 'wp vip-sso status' );
		$this->assertStringNotContainsString( "home_url( '/sso/metadata", (string) file_get_contents( $root . '/src/abilities.php' ) . file_get_contents( $root . '/src/class-cli.php' ), 'not this site\'s home URL' );
		$this->assertSame( 'https://example.com/sso/metadata', \WPVIP\SSO\Abilities\metadata_url() );
		// Any alignment: PA-vip-sso-181 added longer keys to the same array.
		$this->assertMatchesRegularExpression( "/'metadata_url'\\s+=> \\\$base \\. 'sso\\/metadata',/", (string) file_get_contents( $root . '/src/preflight.php' ), 'preflight sp_endpoints' );
	}

	/** Printing one form does not narrow the route: the handler reads the first path segment. */
	public function test_the_route_still_answers_both_forms(): void {
		$GLOBALS['__saml_instance'] = false;

		foreach ( [ 'metadata', 'metadata/' ] as $sso ) {
			$response = \WPVIP\SSO\Config\sp_metadata_response( (object) [ 'query_vars' => [ 'sso' => $sso ] ] );

			$this->assertIsString( $response, "sso={$sso}" );
			$this->assertStringContainsString( 'EntityDescriptor', $response );
		}
	}
}
