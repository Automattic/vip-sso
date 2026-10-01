<?php
/**
 * What must never appear in documentation, as keyed regular expressions.
 * Shared by PA003DocsAndWiringTest (all four patterns, over the publishable
 * guides in docs/guides/) and DocsDriftTest (the customer name pattern only,
 * over every text file git tracks except this one), so the names live in
 * one place.
 *
 * The customer name pattern is bounded by letters, not by \b, so a plural,
 * a possessive, a digit, or an underscore next to a name does not hide it
 * (`Acmes`, `Acme2`, `Acme_team`). Run it over every form that
 * vip_sso_docs_name_forms() returns, so a name split by a hyphen, Markdown
 * emphasis, or an invisible character is found too.
 *
 * Not a test class: tests load it with require_once.
 */

if ( ! function_exists( 'vip_sso_docs_denylist' ) ) {
	/**
	 * @return array<string, string> What the pattern finds => PCRE pattern.
	 */
	function vip_sso_docs_denylist(): array {
		return [
			'internal ticket id' => '/\b(VIPFDE|VIPACCT|VIPPLAT|PA-vip-sso)-\d+\b/',
			'customer name'      => '/(?<![A-Za-z])(Nubank|RBC|DaVita|CZI|Capgemini)(?:\'?s)?(?![A-Za-z])/i',
			'internal URL'       => '/https?:\/\/[^\s)]*(a8c\.com|automattic\.com|\.wordpress\.com\/|linear\.app|slack\.com|github\.a8c)/i',
			'internal handle'    => '/\ba8csecops\b|\bp2\b|(?<![(\w])#vip-[a-z-]+/i', // a Slack channel, not a Markdown anchor
		];
	}
}

if ( ! function_exists( 'vip_sso_docs_name_forms' ) ) {
	/**
	 * The forms of a text to run the customer name pattern over: the text
	 * without invisible characters (zero-width space, joiners, word joiner,
	 * byte order mark, soft hyphen), and that text with in-word joiners
	 * removed as well (`*` and `_` for Markdown emphasis, ASCII and Unicode
	 * hyphens), so `Cap-gemini` and `Cap**gemini**` read as the name.
	 *
	 * Both forms are needed: removing `_` joins `Acme_team` into one word
	 * that the letter-bounded pattern no longer matches, and the first form
	 * still has the `_`.
	 *
	 * @return string[]
	 */
	function vip_sso_docs_name_forms( string $text ): array {
		// Invalid UTF-8 makes a /u replace return null; fall back to the bytes as they are.
		$visible = preg_replace( '/[\x{200B}-\x{200D}\x{2060}\x{FEFF}\x{00AD}]/u', '', $text ) ?? $text;
		$joined  = preg_replace( '/[*_\-\x{2010}\x{2011}]/u', '', $visible ) ?? $visible;

		return array_values( array_unique( [ $visible, $joined ] ) );
	}
}
