<?php
/**
 * What must never appear in documentation. Shared by PA003DocsAndWiringTest
 * (everything here, over the publishable guides in docs/guides/) and
 * DocsDriftTest (the customer name guard only, over every text file git
 * tracks), so the rules live in one place.
 *
 * Ticket ids, internal URLs, and internal handles are regular expressions.
 * Customer names are not written out anywhere in the tree: the guard holds
 * only the SHA-256 of each name in lower case, and checks every word of a
 * text against that set (see vip_sso_docs_has_customer_name()).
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
			'internal URL'       => '/https?:\/\/[^\s)]*(a8c\.com|automattic\.com|\.wordpress\.com\/|linear\.app|slack\.com|github\.a8c)/i',
			'internal handle'    => '/\ba8c\w*secops\b|\bp2\b|(?<![(\w])#vip-[a-z-]+/i', // a Slack channel, not a Markdown anchor
		];
	}
}

if ( ! function_exists( 'vip_sso_docs_customer_name_hashes' ) ) {
	/**
	 * The customer names the docs must not mention, as the hex SHA-256 of
	 * each name in lower case. To add one: `printf '%s' acme | shasum -a 256`.
	 *
	 * @return string[]
	 */
	function vip_sso_docs_customer_name_hashes(): array {
		return [
			'44c2fc7b06e5b214c7e9febbf3c0a2487b83a8ed062c3a8df7f7617748a399db',
			'9c758eed312875396a9ad8c729431a648ae0cffa46746aa11422401992d88a00',
			'4c8f530d2b6c431708bcb2bda649beaef1672b46647440030acb4f726d00c7d2',
			'72bf17db647a435628f1f0f26337667cf039ab0bc80b2a598b740811d152f32e',
			'f55a85b2f2eb0790b99de47ae3e845fb3132aa8a892354ef4acb332a9473eeb9',
		];
	}
}

if ( ! function_exists( 'vip_sso_docs_staff_name_hashes' ) ) {
	/**
	 * The Automattic staff names the docs must not mention, as the hex
	 * SHA-256 of each name in lower case, matched the same way as the
	 * customer names. Seeded only with a name git history shows was
	 * deliberately removed from the docs: a first name, taken out of the CVE
	 * playbook by c28c6ee. FOR CHRIS: add any other staff name here (a first
	 * name alone is enough when it is not also a common word):
	 * `printf '%s' name | shasum -a 256`.
	 *
	 * @return string[]
	 */
	function vip_sso_docs_staff_name_hashes(): array {
		return [
			'0d2c690e7dd5f94780383e9dfa1f4def044319104ad16ab15e45eeb2a8dfc81b',
		];
	}
}

if ( ! function_exists( 'vip_sso_docs_denied_name_hashes' ) ) {
	/**
	 * Every name the docs must not mention: customers and staff.
	 *
	 * @return string[]
	 */
	function vip_sso_docs_denied_name_hashes(): array {
		return array_merge( vip_sso_docs_customer_name_hashes(), vip_sso_docs_staff_name_hashes() );
	}
}

if ( ! function_exists( 'vip_sso_docs_has_customer_name' ) ) {
	/**
	 * The first word of $text that is a customer name, or null.
	 *
	 * A word is a run of ASCII letters, so a digit, an underscore, an
	 * apostrophe, or any other character ends it (`Acme2`, `Acme_team`,
	 * `Acme's`). A word matches when it, or it without one trailing `s`
	 * (a plural, `Acmes`), hashes to a name in $hashes. A longer word that
	 * merely contains a name (`xAcme`, `Acmeed`) does not match. Every form
	 * from vip_sso_docs_name_forms() is checked, so a name split by a
	 * hyphen, Markdown emphasis, or an invisible character is found too.
	 *
	 * @param string        $text   Text to check; invalid UTF-8 is scanned as bytes.
	 * @param string[]|null $hashes Hex SHA-256 of lower-case names; null for the shipped customer and staff sets.
	 * @return string|null The matching word as written in the form, or null.
	 */
	function vip_sso_docs_has_customer_name( string $text, ?array $hashes = null ): ?string {
		$wanted = array_fill_keys( $hashes ?? vip_sso_docs_denied_name_hashes(), true );
		$seen   = [];

		foreach ( vip_sso_docs_name_forms( $text ) as $form ) {
			preg_match_all( '/[A-Za-z]+/', $form, $words );

			foreach ( $words[0] as $word ) {
				$lower = strtolower( $word );
				if ( isset( $seen[ $lower ] ) ) {
					continue;
				}
				$seen[ $lower ] = true;

				$candidates = [ $lower ];
				if ( strlen( $lower ) > 1 && 's' === substr( $lower, -1 ) ) {
					$candidates[] = substr( $lower, 0, -1 );
				}
				foreach ( $candidates as $candidate ) {
					if ( isset( $wanted[ hash( 'sha256', $candidate ) ] ) ) {
						return $word;
					}
				}
			}
		}

		return null;
	}
}

if ( ! function_exists( 'vip_sso_docs_name_forms' ) ) {
	/**
	 * The forms of a text to check for customer names: the text without
	 * invisible characters (zero-width space, joiners, word joiner, byte
	 * order mark, soft hyphen), and that text with in-word joiners removed
	 * as well (`*` and `_` for Markdown emphasis, ASCII and Unicode
	 * hyphens), so `Ac-me` and `Ac**me**` read as one word.
	 *
	 * Both forms are needed: removing `_` joins `Acme_team` into one longer
	 * word that no longer matches, and the first form still has the `_`.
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
