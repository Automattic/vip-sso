<?php
/**
 * The customer name guard in tests/shims/docs-denylist.php must catch the
 * ways a name slips past a plain word-boundary match: a plural or
 * possessive, a digit or an underscore after it, a hyphen or Markdown
 * emphasis inside it, and an invisible character inside it. It must still
 * leave a longer word that merely contains a name alone.
 *
 * The names are read from the pattern itself, so this file names no
 * customer.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/shims/docs-denylist.php';

class DocsDenylistTest extends TestCase {

	/** Whether the customer name pattern matches any form of $text. */
	private static function names_a_customer( string $text ): bool {
		$pattern = vip_sso_docs_denylist()['customer name'];

		foreach ( vip_sso_docs_name_forms( $text ) as $form ) {
			if ( preg_match( $pattern, $form ) ) {
				return true;
			}
		}
		return false;
	}

	/** The alternation in the customer name pattern, one entry per name. */
	private static function names(): array {
		$found = preg_match( '/\(([^()]*\|[^()]*)\)/', vip_sso_docs_denylist()['customer name'], $m );
		self::assertSame( 1, $found, 'the customer name pattern has no (a|b|...) group of names' );

		$names = explode( '|', $m[1] );
		self::assertGreaterThan( 1, count( $names ) );
		return $names;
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
}
