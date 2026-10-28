<?php
/**
 * E2E check-id contract.
 *
 * Several e2e specs keep their own copy of the preflight check ids, so they
 * can assert the report's shape without importing PHP. A new check in
 * src/preflight.php would leave those copies stale and the specs red only
 * once the e2e suite runs. This script reads the list the plugin registers
 * (the CHECK_IDS constant in src/preflight.php, never a copy of it here) and
 * compares it, in order, with every check-id array literal found in
 * tests/e2e/specs/*.spec.js. A copy is any bracketed list of quoted strings
 * that contains the first id, 'kill_switch'.
 *
 * It is run by bin/check-upstream-contract.php (composer contract).
 *
 * Run: php bin/check-e2e-check-ids.php [project-root]
 *
 * Exit: 0 all copies match; 1 a copy differs (the spec and the diff are
 * named); 2 the source list or the specs could not be read.
 */

$root = rtrim( $argv[1] ?? dirname( __DIR__ ), '/' );

$preflight = $root . '/src/preflight.php';
$source    = is_file( $preflight ) ? (string) file_get_contents( $preflight ) : '';

// The list is written array( ... ) in the source (PHPCS's WordPress style); [ ... ] is read too.
if ( ! preg_match( '/\bconst\s+CHECK_IDS\s*=\s*(?:\[|array\()(.*?)(?:\]|\))\s*;/s', $source, $block ) ) {
	fwrite( STDERR, "Could not find the CHECK_IDS constant in {$preflight}.\n" );
	exit( 2 );
}

/**
 * Quoted strings of an array literal body, in order.
 *
 * @param string $body Text between the brackets.
 * @return string[]
 */
$quoted = static function ( $body ) {
	preg_match_all( '/\'([^\'\\\\]*)\'|"([^"\\\\]*)"/', $body, $m, PREG_SET_ORDER );

	return array_map( static fn( $x ) => '' !== ( $x[1] ?? '' ) ? $x[1] : ( $x[2] ?? '' ), $m );
};

$expected = $quoted( $block[1] );

if ( ! $expected ) {
	fwrite( STDERR, "CHECK_IDS in {$preflight} lists no ids.\n" );
	exit( 2 );
}

$specs = glob( $root . '/tests/e2e/specs/*.spec.js' ) ?: [];
sort( $specs );

$found    = 0;
$problems = [];

foreach ( $specs as $spec ) {
	$js = (string) file_get_contents( $spec );

	// Every flat array literal that holds only quoted strings and starts a
	// check-id list. Anchored on the first id so unrelated arrays are ignored.
	preg_match_all( '/\[\s*((?:\'[^\']*\'|"[^"]*")(?:\s*,\s*(?:\'[^\']*\'|"[^"]*"))*\s*,?\s*)\]/', $js, $lists );

	foreach ( $lists[1] as $body ) {
		$ids = $quoted( $body );

		if ( ! in_array( $expected[0], $ids, true ) ) {
			continue;
		}

		++$found;

		if ( $ids === $expected ) {
			continue;
		}

		$missing = array_values( array_diff( $expected, $ids ) );
		$extra   = array_values( array_diff( $ids, $expected ) );
		$detail  = [];

		if ( $missing ) {
			$detail[] = 'missing from the spec: ' . implode( ', ', $missing );
		}

		if ( $extra ) {
			$detail[] = 'not registered by src/preflight.php: ' . implode( ', ', $extra );
		}

		if ( ! $missing && ! $extra ) {
			$detail[] = 'same ids in a different order';
		}

		$problems[] = 'tests/e2e/specs/' . basename( $spec ) . ' - ' . implode( '; ', $detail );
	}
}

if ( ! $found ) {
	fwrite( STDERR, "No check-id list found in tests/e2e/specs/*.spec.js, so none could be compared with src/preflight.php.\n" );
	exit( 2 );
}

if ( $problems ) {
	fwrite( STDERR, "E2E check ids differ from src/preflight.php CHECK_IDS:\n  - " . implode( "\n  - ", $problems ) . "\n" );
	fwrite( STDERR, "Update the spec's copy to match CHECK_IDS (same ids, same order).\n" );
	exit( 1 );
}

echo 'E2E check ids OK (' . $found . ' spec copies match the ' . count( $expected ) . " ids in src/preflight.php).\n";
exit( 0 );
