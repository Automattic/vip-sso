<?php
/**
 * The customer name guard in tests/shims/docs-denylist.php must catch the
 * ways a name slips past a plain word match: a plural or possessive, a
 * digit or an underscore after it, a hyphen or Markdown emphasis inside it,
 * and an invisible character inside it. It must still leave a longer word
 * that merely contains a name alone.
 *
 * The guard holds only hashes of the real names, so these tests run it
 * against a hash set built here from made-up names, and check the shipped
 * set separately. Staff names use the same mechanism: the shipped default
 * checks the customer and the staff hash sets together.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/shims/docs-denylist.php';

class DocsDenylistTest extends TestCase {

	/** Made-up names: mixed case, all caps, and short, like the real ones. */
	private const NAMES = [ 'Acme', 'Globex', 'INITECH', 'XYZ' ];

	/** @return string[] A synthetic hash set, built from self::NAMES the way the shipped one is. */
	private static function hashes(): array {
		return array_map( static fn ( $n ) => hash( 'sha256', strtolower( $n ) ), self::NAMES );
	}

	/** Whether the guard, given the synthetic hash set, finds a name in $text. */
	private static function names_a_customer( string $text ): bool {
		return null !== vip_sso_docs_has_customer_name( $text, self::hashes() );
	}

	/** @return string[] */
	private static function names(): array {
		return self::NAMES;
	}

	/** $name with $glue between its first half and its second half. */
	private static function split( string $name, string $glue ): string {
		$half = intdiv( strlen( $name ), 2 );
		return substr( $name, 0, $half ) . $glue . substr( $name, $half );
	}

	/** @return array<string, callable(string): string> */
	public static function caught_variants(): array {
		return [
			'bare'                   => static fn ( $n ) => $n,
			'lower case'             => static fn ( $n ) => strtolower( $n ),
			'in a sentence'          => static fn ( $n ) => "Built for $n last year.",
			'plural'                 => static fn ( $n ) => $n . 's',
			'possessive'             => static fn ( $n ) => $n . "'s",
			'typographic possessive' => static fn ( $n ) => $n . "\u{2019}s",
			'plural possessive'      => static fn ( $n ) => $n . "s'",
			'digit suffix'           => static fn ( $n ) => $n . '2',
			'underscore suffix'      => static fn ( $n ) => $n . '_team',
			'underscore prefix'      => static fn ( $n ) => 'team_' . $n,
			'hyphen prefix'          => static fn ( $n ) => 'pre-' . $n,
			'whole word in bold'     => static fn ( $n ) => '**' . $n . '**',
			'hyphen inside'          => static fn ( $n ) => self::split( $n, '-' ),
			'Unicode hyphen inside'  => static fn ( $n ) => self::split( $n, "\u{2010}" ),
			'bold inside'            => static fn ( $n ) => self::split( $n, '**' ) . '**',
			'italic inside'          => static fn ( $n ) => self::split( $n, '_' ) . '_',
			'zero-width space'       => static fn ( $n ) => self::split( $n, "\u{200B}" ),
			'zero-width joiner'      => static fn ( $n ) => self::split( $n, "\u{200D}" ),
			'word joiner'            => static fn ( $n ) => self::split( $n, "\u{2060}" ),
			'soft hyphen'            => static fn ( $n ) => self::split( $n, "\u{00AD}" ),
			'byte order mark'        => static fn ( $n ) => self::split( $n, "\u{FEFF}" ),
			'plural and split'       => static fn ( $n ) => self::split( $n, '-' ) . 's',
		];
	}

	public function test_every_variant_of_every_name_is_caught(): void {
		$missed = [];

		foreach ( self::names() as $index => $name ) {
			foreach ( self::caught_variants() as $label => $variant ) {
				if ( ! self::names_a_customer( $variant( $name ) ) ) {
					$missed[] = "name #$index, $label";
				}
			}
		}

		$this->assertSame( [], $missed, "Customer name variants the denylist misses:\n  " . implode( "\n  ", $missed ) );
	}

	public function test_a_longer_word_that_contains_a_name_is_not_caught(): void {
		$caught = [];

		foreach ( self::names() as $index => $name ) {
			$words = [
				'letter before'         => 'x' . $name,
				'letters after'         => $name . 'ed',
				'plural, then a letter' => $name . 'sx',
			];
			foreach ( $words as $label => $word ) {
				if ( self::names_a_customer( $word ) ) {
					$caught[] = "name #$index, $label";
				}
			}
		}

		$this->assertSame( [], $caught, "Words the denylist wrongly treats as a customer name:\n  " . implode( "\n  ", $caught ) );
	}

	public function test_invalid_utf8_is_still_scanned(): void {
		$name = self::names()[0];

		$this->assertTrue( self::names_a_customer( "\xC3\x28 $name" ), 'a line with invalid UTF-8 hides a name' );
	}

	public function test_the_match_is_the_word_as_written(): void {
		$this->assertSame( 'Acmes', vip_sso_docs_has_customer_name( 'Two Acmes here.', self::hashes() ) );
		$this->assertNull( vip_sso_docs_has_customer_name( 'Nothing to see.', self::hashes() ) );
	}

	public function test_the_shipped_staff_set_is_hashes_apart_from_the_customer_set_and_both_are_scanned(): void {
		$staff    = vip_sso_docs_staff_name_hashes();
		$customer = vip_sso_docs_customer_name_hashes();

		$this->assertNotSame( [], $staff, 'the seeded staff name (CVE playbook, c28c6ee)' );
		$this->assertCount( count( $staff ), array_unique( $staff ) );
		foreach ( $staff as $hash ) {
			$this->assertMatchesRegularExpression( '/^[0-9a-f]{64}$/', $hash );
		}
		$this->assertSame( [], array_intersect( $staff, $customer ), 'a name is in one list' );
		$this->assertSame( array_merge( $customer, $staff ), vip_sso_docs_denied_name_hashes() );
	}

	public function test_a_staff_name_hash_is_found_by_the_same_matcher(): void {
		// A made-up name stands in; the shipped staff name is hash-only.
		$staff = [ hash( 'sha256', 'initech' ) ];

		$this->assertSame( 'Initechs', vip_sso_docs_has_customer_name( 'Two Initechs here.', $staff ) );
		$this->assertNull( vip_sso_docs_has_customer_name( 'Nothing to see.', $staff ) );
	}

	public function test_the_shipped_hash_set_has_five_names_and_none_is_made_up(): void {
		$shipped = vip_sso_docs_customer_name_hashes();

		$this->assertCount( 5, $shipped );
		$this->assertCount( 5, array_unique( $shipped ) );
		foreach ( $shipped as $hash ) {
			$this->assertMatchesRegularExpression( '/^[0-9a-f]{64}$/', $hash );
		}
		foreach ( self::NAMES as $name ) {
			$this->assertNull( vip_sso_docs_has_customer_name( $name ), "$name is in the shipped hash set" );
		}
	}
}
