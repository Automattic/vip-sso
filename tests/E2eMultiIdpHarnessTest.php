<?php
/**
 * PA-vip-sso-219 (0.18.0): static guards on the multi-IdP e2e harness. The 0.15.0 lesson: a fixture
 * the stack cannot take (a 445-character Keycloak description) kills the whole suite at run time, so the
 * cheap limits are checked here, without Docker. Reads files only; nothing is started.
 *
 * Covers the new instance (wordpress-multiidp, port 8107) and the lists run.sh keeps of every instance,
 * the flag files the instance honors and the specs make, the look-alike "spoof" IdP, the Shibboleth
 * IdP's second service provider, and the values the specs store as additional IdPs (the registry's own
 * limits: key pattern, label length, entry cap).
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Idps;

class E2eMultiIdpHarnessTest extends TestCase {

	private function read( string $relative ): string {
		return (string) file_get_contents( dirname( __DIR__ ) . '/' . $relative );
	}

	/** @return string[] The multi-idp spec files' paths (relative to the repo root). */
	private function specs(): array {
		return array_map( static fn( $f ) => 'tests/e2e/specs/' . basename( $f ), glob( dirname( __DIR__ ) . '/tests/e2e/specs/multi-idp*.js' ) ?: array() );
	}

	public function test_the_spec_files_are_found(): void {
		$names = array_map( 'basename', $this->specs() );

		foreach ( array( 'multi-idp.js', 'multi-idp-sign-in.spec.js', 'multi-idp-takeover.spec.js', 'multi-idp-wrong-issuer.spec.js', 'multi-idp-network.spec.js', 'multi-idp-shibboleth.spec.js', 'multi-idp-admin.spec.js' ) as $expected ) {
			$this->assertContains( $expected, $names );
		}
	}

	public function test_port_8107_is_published_once_and_by_the_multi_idp_instance(): void {
		$compose = $this->read( 'tests/e2e/docker-compose.yml' );

		$this->assertSame( 1, substr_count( $compose, '"8107:80"' ), 'one service publishes 8107' );
		$this->assertMatchesRegularExpression( '/wordpress-multiidp:.*?"8107:80"/s', $compose );
		$this->assertSame( 2, substr_count( $compose, 'wordpress_data_multiidp:/var/www/html' ), 'web and cli share one volume' );
		$this->assertMatchesRegularExpression( '/^  wordpress_data_multiidp:$/m', $compose, 'the volume is declared' );
		$this->assertStringContainsString( 'WORDPRESS_CONFIG_EXTRA_MULTIIDP', $compose );
	}

	public function test_no_other_published_port_is_repeated(): void {
		preg_match_all( '/^\s*- "(\d+):\d+"\s*$/m', $this->read( 'tests/e2e/docker-compose.yml' ), $m );

		$this->assertSame( array(), array_keys( array_filter( array_count_values( $m[1] ), static fn( $n ) => $n > 1 ) ), 'a host port published twice' );
	}

	public function test_run_sh_starts_installs_and_checks_the_instance_everywhere_it_lists_instances(): void {
		$run = $this->read( 'tests/e2e/run.sh' );

		$this->assertStringContainsString( 'multiidp-instance.sh', $run, 'sourced' );
		$this->assertMatchesRegularExpression( '/docker compose up -d wordpress [^\n]*wordpress-multiidp/', $run, 'web container started' );
		$this->assertMatchesRegularExpression( '/docker compose up -d cli [^\n]*cli-multiidp/', $run, 'cli container started' );
		$this->assertStringContainsString( '"cli-multiidp 8107"', $run, 'WordPress installed and the plugin activated' );
		$this->assertMatchesRegularExpression( '/"cli-auth0" "cli-multiidp"/', $run, 'avatars off (no gravatar host)' );
		$this->assertMatchesRegularExpression( '/for port in [^\n]*\b8107\b/', $run, 'SP metadata verified' );
		$this->assertTrue( is_executable( dirname( __DIR__ ) . '/tests/e2e/multiidp-instance.sh' ) || is_file( dirname( __DIR__ ) . '/tests/e2e/multiidp-instance.sh' ) );
	}

	public function test_the_instance_honors_exactly_the_flag_files_the_specs_make(): void {
		$instance = $this->read( 'tests/e2e/multiidp-instance.sh' );

		preg_match_all( "/wp-content\\/(e2e-multiidp-[a-z.]+)'/", $instance, $honored );
		$this->assertEqualsCanonicalizing( array( 'e2e-multiidp-idps.json', 'e2e-multiidp-force' ), array_unique( $honored[1] ) );

		$made = array();

		foreach ( $this->specs() as $spec ) {
			preg_match_all( "/(?:setFlag|removeFlag)\\( '(e2e-multiidp-[a-z.]+)'/", $this->read( $spec ), $m );
			$made = array_merge( $made, $m[1] );
		}

		$honored[1] = array_values( array_unique( $honored[1] ) );
		$this->assertEqualsCanonicalizing( $honored[1], array_values( array_intersect( array_unique( $made ), $honored[1] ) ), 'every flag the instance honors is used' );
		$this->assertSame( array(), array_values( array_diff( array_unique( $made ), $honored[1] ) ), 'no spec makes a flag the instance ignores' );
		$this->assertSame( 1, substr_count( $instance, "define( 'VIP_SAML_IDPS'" ), 'the code source is defined once' );
		$this->assertMatchesRegularExpression( "/file_exists\\( '[^']*e2e-multiidp-idps\\.json' \\) \\) \\{\\s*define\\( 'VIP_SAML_IDPS'/", $instance, 'and only behind its flag file' );
	}

	public function test_the_spoof_idp_claims_realm_a_and_has_its_own_key_and_this_instance_as_relying_party(): void {
		$lib = $this->read( 'tests/e2e/lookalike/lib/lookalike.php' );

		$this->assertMatchesRegularExpression( "/'spoof'\\s*=> array\\(\\s*'host'\\s*=> 'spoof\\.localhost',\\s*'entity_id' => 'http:\\/\\/localhost:8091\\/realms\\/vip-e2e'/", $lib, 'the spoof claims realm A\'s entity ID' );
		$this->assertMatchesRegularExpression( "/'spoof'\\s*=> 8107/", $lib, 'its relying party is 8107' );
		$this->assertMatchesRegularExpression( '/for idp in [^;]*\bspoof\b/', $this->read( 'tests/e2e/lookalike/entrypoint.sh' ), 'a key is generated for it at start' );
		$this->assertStringContainsString( "LOOKALIKE_SPS['spoof']", $this->read( 'tests/e2e/lookalike/ssp/metadata/saml20-sp-remote.php' ) );
		$this->assertStringContainsString( "'spoof-user:'", $this->read( 'tests/e2e/lookalike/ssp/config/authsources.php' ) );

		$wrong_issuer = $this->read( 'tests/e2e/specs/multi-idp-wrong-issuer.spec.js' );
		$this->assertStringContainsString( 'mi-victim@', $wrong_issuer );
		$this->assertStringContainsString( "'mi-victim@example.test'", $this->read( 'tests/e2e/lookalike/ssp/config/authsources.php' ), 'the spoof user asserts the address the spec\'s victim has' );
	}

	public function test_the_shibboleth_idp_carries_the_instance_as_a_second_service_provider(): void {
		$this->assertStringContainsString( 'sp-metadata-multiidp.xml', $this->read( 'tests/e2e/shibboleth/Dockerfile' ) );
		$this->assertStringContainsString( 'sp-metadata-multiidp.xml', $this->read( 'tests/e2e/shibboleth/metadata-providers.xml' ) );
		$this->assertStringContainsString( 'sp-metadata-multiidp.xml', $this->read( 'tests/e2e/shibboleth-instance.sh' ) );
		$this->assertSame( 2, substr_count( $this->read( 'tests/e2e/shibboleth/metadata-providers.xml' ), '<MetadataProvider id=' ) - 1, 'the chain holds two file providers' );

		$doc = new DOMDocument();
		$this->assertTrue( $doc->load( dirname( __DIR__ ) . '/tests/e2e/shibboleth/metadata-providers.xml' ), 'metadata-providers.xml is well-formed' );
	}

	/** Every key and label a spec stores as an additional IdP fits the registry's own limits. */
	public function test_the_entries_the_specs_store_fit_the_registry_limits(): void {
		$keys = array();

		foreach ( $this->specs() as $spec ) {
			$source = $this->read( $spec );

			preg_match_all( "/\\bkey: '([^']*)'/", $source, $k );
			preg_match_all( "/\\blabel: '([^']*)'/", $source, $l );

			foreach ( $k[1] as $key ) {
				$this->assertSame( 1, preg_match( Idps\KEY_PATTERN, $key ), "{$spec}: key '{$key}' fails the registry's key pattern" );
				$this->assertNotSame( Idps\PRIMARY, $key );
				$keys[ $key ] = true;
			}

			foreach ( $l[1] as $label ) {
				$this->assertLessThanOrEqual( Idps\MAX_LABEL, mb_strlen( $label ), "{$spec}: label '{$label}' is over the chooser's cap" );
				$this->assertNotSame( '', $label );
			}
		}

		$this->assertLessThanOrEqual( Idps\MAX_ADDITIONAL + 3, count( $keys ), 'no spec stores more than the cap at once (distinct keys across specs stay small)' );
	}

	/** WordPress user_login is 60 characters and the specs use the address as the login. */
	public function test_the_addresses_the_specs_use_fit_a_wordpress_login(): void {
		$domains = array( 'A_DOMAIN' => 'example.test', 'B_DOMAIN' => 'brandb.test', 'SCOPE' => 'e2e.example.test' );
		$checked = 0;

		foreach ( $this->specs() as $spec ) {
			$source = $this->read( $spec );

			preg_match_all( '/`([a-z0-9.-]+)@\$\{ ([A-Z_]+) \}`/', $source, $templated, PREG_SET_ORDER );
			preg_match_all( "/'([a-z0-9.-]+@[a-z0-9.-]+)'/", $source, $plain );

			$addresses = $plain[1];

			foreach ( $templated as $m ) {
				$addresses[] = $m[1] . '@' . ( $domains[ $m[2] ] ?? 'example.test' );
			}

			foreach ( $addresses as $address ) {
				++$checked;
				$this->assertLessThanOrEqual( 60, strlen( $address ), "{$spec}: {$address} is over user_login's 60" );
			}
		}

		$this->assertGreaterThan( 5, $checked, 'the addresses were found' );
	}

	public function test_no_spec_names_an_outside_host(): void {
		foreach ( $this->specs() as $spec ) {
			$source = $this->read( $spec );

			$this->assertSame( 0, preg_match( '#https?://(?!localhost|[a-z0-9-]+\.localhost|[a-z0-9-]+\.example\.test|[a-z0-9.-]*\.test)[a-z0-9.-]+\.[a-z]{2,}#i', $source ), "{$spec} names an outside host" );
		}
	}
}
