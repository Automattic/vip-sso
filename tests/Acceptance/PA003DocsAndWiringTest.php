<?php
/**
 * PA-vip-sso-003 acceptance: command wiring and docs (AC1, AC2 loading,
 * AC8 runbook, AC9 wp-cli.md and the guides index, AC10 publishable docs).
 *
 * Text checks pin the facts and the order the ticket requires, not the
 * prose. Written by PresAux QA from the ticket's Acceptance Criteria.
 */

use PHPUnit\Framework\TestCase;

// Shares PA003PreflightTest::IDS; load it so this file also runs on its own.
require_once __DIR__ . '/PA003PreflightTest.php';

class PA003DocsAndWiringTest extends TestCase {

	private static function file( string $path ): string {
		$file = dirname( __DIR__, 2 ) . '/' . $path;
		self::assertFileExists( $file );
		return (string) file_get_contents( $file );
	}

	/** The `## heading` section of a Markdown doc that matches $pattern, up to the next `## `. */
	private static function section( string $markdown, string $pattern ): string {
		if ( ! preg_match( '/^##[^#\n]*' . $pattern . '[^\n]*\n(.*?)(?=^## |\z)/msi', $markdown, $m ) ) {
			self::fail( "no ## section matching $pattern" );
		}
		return $m[0];
	}

	// ---- AC1: the subcommand exists with a WP-CLI docblock ----------------

	public function test_ac1_preflight_is_a_subcommand_with_options_and_examples(): void {
		$cli = self::file( 'src/class-cli.php' );

		$this->assertMatchesRegularExpression( '/@subcommand\s+preflight\b/', $cli );
		preg_match( '/\/\*\*((?:(?!\*\/).)*?)@subcommand\s+preflight/s', $cli, $m );
		$doc = $m[1] ?? '';
		$this->assertStringContainsString( '[--format=<', $doc, 'documents --format' );
		$this->assertStringContainsString( '[--expiry-warn-days=<', $doc, 'documents --expiry-warn-days' );
		$this->assertMatchesRegularExpression( '/##\s*OPTIONS/', $doc );
		$this->assertMatchesRegularExpression( '/##\s*EXAMPLES[\s\S]*wp vip-sso preflight/', $doc );
		$this->assertMatchesRegularExpression( '/default:\s*table/i', $doc, 'default format table' );
		$this->assertMatchesRegularExpression( '/default:\s*30/i', $doc, 'default warn window 30' );
	}

	public function test_ac2_check_logic_is_wp_cli_free_and_loaded_by_both_paths(): void {
		$src = self::file( 'src/preflight.php' );

		$this->assertDoesNotMatchRegularExpression( '/\bWP_CLI\b/', $src, 'run() must not depend on WP-CLI' );
		$this->assertMatchesRegularExpression( '/namespace\s+WPVIP\\\\SSO\\\\Preflight\s*;/', $src );
		$this->assertMatchesRegularExpression( '/function\s+run\s*\(\s*array\s+\$args/', $src );

		$composer = json_decode( self::file( 'composer.json' ), true );
		$this->assertContains( 'src/preflight.php', $composer['autoload']['files'] ?? [], 'unit tests load src/ through composer autoload.files' );
		$this->assertStringContainsString( "src/preflight.php", self::file( 'vip-sso.php' ), 'the plugin loads src/ through require_once in vip-sso.php' );
	}

	public function test_ac2_cli_only_formats_and_sets_the_exit_code(): void {
		$cli = self::file( 'src/class-cli.php' );
		// Reconciled at verify r1: the docblock may carry @param lines after @subcommand.
		preg_match( '/@subcommand\s+preflight\b[^\/]*?\*\/\s*public function [a-z_]+\s*\([^)]*\)\s*\{(.*?)\n\t\}/s', $cli, $m );
		$body = $m[1] ?? '';

		$this->assertNotSame( '', $body, 'preflight method body found' );
		$this->assertMatchesRegularExpression( '/Preflight\\\\run\s*\(/', $body, 'calls the WP-CLI-free function' );
		$this->assertStringNotContainsString( 'openssl_', $body, 'no check logic in the CLI' );
		$this->assertStringNotContainsString( "apply_filters( 'wpsimplesaml_config'", $body, 'no config resolution in the CLI' );
		$this->assertMatchesRegularExpression( '/Invalid format/', $body . $cli );
	}

	// ---- AC8: the rollout runbook ------------------------------------------

	public function test_ac8_roll_out_runbook_covers_every_step_in_order(): void {
		$doc = self::file( 'docs/guides/roll-out.md' );

		$steps = [
			'prerequisites'            => '/prerequisite/i',
			'who does what: IdP admin' => '/identity provider (administrator|admin)/i',
			'install links install.md' => '/\]\(install\.md\)/',
			'non-production first'     => '/non-production/i',
			'Dashboard env vars'       => '/WPVIP_SSO_[A-Z_]+/',
			'metadata exchange'        => '/metadata/i',
			'preflight'                => '/wp vip-sso preflight/',
			// Reconciled at verify r1: match the test-plan section heading, not the
			// first prose mention ("adds a test plan" in the intro, cutover recap).
			'test plan'                => '/^#+[^\n]*(test plan|test sign-in)/mi',
			'non-admin test account'   => '/non-?admin|non-administrator/i',
			'single logout'            => '/single logout|sign out/i',
			'kill-switch drill'        => '/kill switch/i',
			'force SSO'                => '/forc(e|ed|ing) SSO/i',
			'production cutover'       => '/cutover/i',
			'rollback'                 => '/roll ?back/i',
			'other SAML plugins'       => '/humanmade\/wp-simple-saml/',
		];

		$pos = 0;
		foreach ( $steps as $what => $re ) {
			$this->assertSame( 1, preg_match( $re, $doc, $m, PREG_OFFSET_CAPTURE, $pos ), "runbook step missing or out of order: $what" );
			$pos = $m[0][1];
		}
	}

	public function test_ac8_kill_switch_drill_comes_before_forcing_sso(): void {
		$doc   = self::file( 'docs/guides/roll-out.md' );
		$drill = preg_match( '/drill/i', $doc, $d, PREG_OFFSET_CAPTURE ) ? $d[0][1] : -1;
		$force = preg_match( '/^#+[^\n]*forc/mi', $doc, $f, PREG_OFFSET_CAPTURE ) ? $f[0][1] : -1;

		$this->assertGreaterThan( -1, $drill, 'a kill-switch drill is described' );
		$this->assertGreaterThan( -1, $force, 'a heading for turning on forced SSO' );
		$this->assertLessThan( $force, $drill );
	}

	public function test_ac8_rollback_is_kill_switch_then_deactivate(): void {
		$rollback = self::section( self::file( 'docs/guides/roll-out.md' ), 'roll ?back' );

		$kill       = stripos( $rollback, 'kill switch' );
		$deactivate = stripos( $rollback, 'deactivate' );
		$this->assertNotFalse( $kill );
		$this->assertNotFalse( $deactivate );
		$this->assertLessThan( $deactivate, $kill, 'kill switch first, then deactivate' );
	}

	public function test_ac8_migration_says_deactivate_wp_simple_saml_first_because_it_is_bundled(): void {
		$doc = self::file( 'docs/guides/roll-out.md' );

		// Reconciled at verify r1: "remove it in the same change" is the accurate
		// form of "deactivate it first" (both copies declare HumanMade\SimpleSaml
		// functions, so loading both fatals; a client-mu-plugins loader cannot be
		// deactivated). Either verb satisfies AC8; the sequencing is still required.
		$this->assertMatchesRegularExpression( '/humanmade\/wp-simple-saml[\s\S]{0,600}(deactivate|remove)|(deactivate|remove)[\s\S]{0,600}humanmade\/wp-simple-saml/i', $doc );
		$this->assertMatchesRegularExpression( '/(same (change|deployment)|first|before)/i', self::section( $doc, '(another|other) SAML plugin' ), 'says when to take it out' );
		$this->assertMatchesRegularExpression( '/bundle/i', $doc );
	}

	public function test_ac8_runbook_explains_how_to_read_each_check(): void {
		$doc = self::file( 'docs/guides/roll-out.md' ) . self::file( 'docs/guides/wp-cli.md' );

		foreach ( PA003PreflightTest::IDS as $id ) {
			$this->assertStringContainsString( '`' . $id . '`', $doc, "how to read $id" );
		}
	}

	// ---- AC9: wp-cli.md and the guides index ---------------------------------

	public function test_ac9_wp_cli_md_documents_preflight_like_status(): void {
		$section = self::section( self::file( 'docs/guides/wp-cli.md' ), 'wp vip-sso preflight' );

		$this->assertMatchesRegularExpression( '/###\s*Usage/', $section );
		$this->assertMatchesRegularExpression( '/###\s*(Options|Examples)/', $section );
		$this->assertStringContainsString( '--format', $section );
		$this->assertStringContainsString( '--expiry-warn-days', $section );
		foreach ( PA003PreflightTest::IDS as $id ) {
			$this->assertStringContainsString( $id, $section, "check id $id documented" );
		}
		// Reconciled at verify r1: an "Exit status" table documents the codes as
		// rows, so match the code within the exit-status section, not one line.
		$this->assertMatchesRegularExpression( '/exit[\s\S]{0,200}`?\b0\b`?[^\n]*(no check failed|warnings)/i', $section, 'exit code 0' );
		$this->assertMatchesRegularExpression( '/exit[\s\S]{0,300}`?\b1\b`?[^\n]*fail/i', $section, 'exit code 1' );
		$this->assertMatchesRegularExpression( '/```(json)?\s*\{[\s\S]*"ready"[\s\S]*"checks"[\s\S]*```/', $section, 'example JSON' );
	}

	public function test_ac9_wp_cli_md_intro_counts_the_subcommands_correctly(): void {
		// Screening r1: the intro still says "two subcommands" (there are three
		// on main, four with preflight). The AC asks for preflight "in the same
		// format as status"; an intro that miscounts is a docs defect.
		$intro = strstr( self::file( 'docs/guides/wp-cli.md' ), '## ', true );

		$this->assertStringContainsString( 'preflight', $intro );
		$this->assertDoesNotMatchRegularExpression( '/\btwo subcommands\b/i', $intro );
	}

	public function test_ac9_guides_index_links_roll_out_first_for_administrators(): void {
		$section = self::section( self::file( 'docs/guides/README.md' ), 'Guides for administrators' );

		preg_match( '/^\s*[-*]\s*\[[^\]]+\]\(([^)]+)\)/m', $section, $m );
		$this->assertSame( 'roll-out.md', $m[1] ?? null, 'first administrator guide is roll-out.md' );
	}

	// ---- AC10: nothing internal in publishable docs -----------------------------

	public function test_ac10_no_customer_names_ticket_ids_or_internal_urls_in_docs_guides(): void {
		$patterns = [
			'internal ticket id' => '/\b(VIPFDE|VIPACCT|VIPPLAT|PA-vip-sso)-\d+\b/',
			'customer name'      => '/\b(Nubank|RBC|DaVita|CZI|Capgemini)\b/i',
			'internal URL'       => '/https?:\/\/[^\s)]*(a8c\.com|automattic\.com|\.wordpress\.com\/|linear\.app|slack\.com|github\.a8c)/i',
			'internal handle'    => '/\ba8csecops\b|\bp2\b|(?<![(\w])#vip-[a-z-]+/i', // a Slack channel, not a Markdown anchor
		];

		foreach ( glob( dirname( __DIR__, 2 ) . '/docs/guides/*.md' ) as $file ) {
			$text = (string) file_get_contents( $file );
			foreach ( $patterns as $what => $re ) {
				$this->assertDoesNotMatchRegularExpression( $re, $text, basename( $file ) . " contains an $what" );
			}
		}
	}

	public function test_style_no_em_dashes_in_new_or_touched_guides(): void {
		foreach ( [ 'docs/guides/roll-out.md', 'docs/guides/wp-cli.md', 'docs/guides/README.md' ] as $path ) {
			$this->assertStringNotContainsString( "\u{2014}", self::file( $path ), "$path contains an em dash" );
		}
	}
}
