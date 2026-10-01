<?php
/**
 * What must never appear in documentation, as keyed regular expressions.
 * Shared by PA003DocsAndWiringTest (all four patterns, over the publishable
 * guides in docs/guides/) and DocsDriftTest (the customer name pattern only,
 * over every repo doc), so the names live in one place.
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
			'customer name'      => '/\b(Nubank|RBC|DaVita|CZI|Capgemini)\b/i',
			'internal URL'       => '/https?:\/\/[^\s)]*(a8c\.com|automattic\.com|\.wordpress\.com\/|linear\.app|slack\.com|github\.a8c)/i',
			'internal handle'    => '/\ba8csecops\b|\bp2\b|(?<![(\w])#vip-[a-z-]+/i', // a Slack channel, not a Markdown anchor
		];
	}
}
