<?php
/**
 * Upstream drift check.
 *
 * Fails (exit 1) when a dependency bump worth making has become possible:
 *
 *   1. The newest stable onelogin/php-saml in a line we would actually use
 *      allows robrichards/xmlseclibs ^4, which fixes by default the 3.1
 *      transform and RSA-1.5 classes src/security.php works around. Two
 *      lines are probed, each pinned to one exact version:
 *        L: what Composer picks for humanmade/wp-simple-saml's own php-saml
 *           constraint (from composer.lock). Drift here is "reachable".
 *        N: the newest stable php-saml overall. Drift here only (not in L)
 *           is "not reachable" without a humanmade change.
 *      Never probe a php-saml range: Composer would fall back to an older
 *      release whose constraint happens to be open (3.8.1, 4.3.1) and
 *      report a downgrade as drift.
 *   2. humanmade/wp-simple-saml has a release tag newer than the locked one.
 *
 * Drift recorded in .github/upstream-drift.json is "acknowledged" and no
 * longer fails the run, so each upstream event alerts once.
 *
 * Exit codes: 0 no unacknowledged drift, 1 unacknowledged drift, 2 the check
 * itself could not run. Writes a Markdown table to stdout and, when set, to
 * $GITHUB_STEP_SUMMARY.
 *
 * Probes run in a throwaway Composer project under $RUNNER_TEMP (or the
 * system temp dir), never against this repo's composer.json or lock.
 *
 * Run: php bin/check-upstream-drift.php (or composer drift)
 *
 * The functions are pure (no I/O) except run_command() and run(), so
 * tests/UpstreamDriftTest.php can require this file and feed fixtures.
 */

namespace VipSso\UpstreamDrift;

const PHP_SAML       = 'onelogin/php-saml';
const XMLSECLIBS     = 'robrichards/xmlseclibs';
const WP_SIMPLE_SAML = 'humanmade/wp-simple-saml';
const TAGS_REMOTE    = 'https://github.com/humanmade/wp-simple-saml.git';
const ACK_FILE       = '.github/upstream-drift.json';
// Matches the repo's config.platform.php, so probes do not depend on the
// PHP version of whatever machine runs them.
const PROBE_PLATFORM_PHP = '8.2.24';

const ROW_PHP_SAML = 'xmlseclibs ^4 via php-saml';
const ROW_TAGS     = 'wp-simple-saml tags';

const EXIT_OK    = 0;
const EXIT_DRIFT = 1;
const EXIT_ERROR = 2;

/** A condition that stops a check from producing an answer (exit 2). */
class CheckError extends \RuntimeException {}

/**
 * Strips one leading "v" and pads to three numeric parts, so that
 * version_compare() orders v0.6, 0.6 and 0.6.0 correctly (it otherwise
 * treats "v0.6" as older than "0.5.5", and "0.6.0" as newer than "0.6").
 * Strings that are not plain numeric versions are returned stripped only.
 */
function normalize_version( string $version ): string {
	$version = trim( $version );
	if ( 1 === preg_match( '/^v(?=\d)/', $version ) ) {
		$version = substr( $version, 1 );
	}
	if ( 1 !== preg_match( '/^\d+(\.\d+){0,2}$/', $version ) ) {
		return $version;
	}
	$parts = explode( '.', $version );
	while ( count( $parts ) < 3 ) {
		$parts[] = '0';
	}
	return implode( '.', $parts );
}

/** An exact stable X.Y.Z (optionally v-prefixed): no -beta, -RC, .x-dev, dev-. */
function is_exact_release( string $version ): bool {
	return 1 === preg_match( '/^v?\d+\.\d+\.\d+$/', $version );
}

/**
 * Newest stable release in a `composer show -a --format=json` versions
 * list, with any leading "v" stripped. Null when there is none.
 */
function pick_newest_stable( array $versions ): ?string {
	$newest = null;
	foreach ( $versions as $version ) {
		if ( ! is_string( $version ) || ! is_exact_release( $version ) ) {
			continue;
		}
		$version = normalize_version( $version );
		if ( null === $newest || version_compare( $version, $newest, '>' ) ) {
			$newest = $version;
		}
	}
	return $newest;
}

/** Parses `composer show -a <pkg> --format=json` output into its versions list. */
function parse_show_versions( string $json ): array {
	$data = json_decode( $json, true );
	if ( ! is_array( $data ) || ! isset( $data['versions'] ) || ! is_array( $data['versions'] ) ) {
		throw new CheckError( 'composer show -a ' . PHP_SAML . ' returned unexpected output' );
	}
	return $data['versions'];
}

/**
 * The version Composer reported locking for $package in a dry-run
 * ("  - Locking onelogin/php-saml (3.8.2)"), v stripped. Null if absent.
 */
function parse_locked_version( string $output, string $package ): ?string {
	$pattern = '/^\s*- Locking ' . preg_quote( $package, '/' ) . ' \(([^)\s]+)\)\s*$/m';
	if ( 1 !== preg_match( $pattern, $output, $m ) ) {
		return null;
	}
	return normalize_version( $m[1] );
}

/** Common Composer argv: no plugins or scripts, isolated working dir. */
function composer_base( string $workdir ): array {
	return [ 'composer', '--no-plugins', '--no-scripts', '--no-interaction', '--working-dir=' . $workdir ];
}

function build_show_command( string $workdir ): array {
	return array_merge( composer_base( $workdir ), [ 'show', '-a', PHP_SAML, '--format=json' ] );
}

/** Resolves humanmade's php-saml constraint to one version (probe L's version). */
function build_resolve_command( string $constraint, string $workdir ): array {
	if ( 1 !== preg_match( '/^[0-9A-Za-z.^~*<>=|,@ -]+$/', $constraint ) ) {
		throw new \InvalidArgumentException( 'unexpected characters in php-saml constraint' );
	}
	return array_merge(
		composer_base( $workdir ),
		[ 'require', PHP_SAML . ':' . $constraint, '--dry-run', '--no-audit' ]
	);
}

/**
 * The xmlseclibs ^4 probe. php-saml is always one exact version: a range
 * would let Composer pick an older, accidentally permissive release.
 */
function build_probe_command( string $php_saml_version, string $workdir ): array {
	if ( ! is_exact_release( $php_saml_version ) ) {
		throw new \InvalidArgumentException( 'probe needs an exact php-saml version, got: ' . $php_saml_version );
	}
	return array_merge(
		composer_base( $workdir ),
		[
			'require',
			PHP_SAML . ':' . normalize_version( $php_saml_version ),
			XMLSECLIBS . ':^4',
			'--dry-run',
			'--no-audit',
		]
	);
}

/**
 * The message from a Composer exception block ("In X.php line N:" followed
 * by the padded message lines), collapsed to one line.
 */
function composer_error_reason( string $output ): string {
	$lines = preg_split( '/\R/', $output );
	$start = null;
	foreach ( $lines as $i => $line ) {
		if ( 1 === preg_match( '/^\s*In \S+ line \d+:\s*$/', $line ) ) {
			$start = $i + 1;
			break;
		}
	}
	$message = [];
	if ( null !== $start ) {
		for ( $i = $start, $n = count( $lines ); $i < $n; $i++ ) {
			$text = trim( $lines[ $i ] );
			if ( '' === $text ) {
				if ( $message ) {
					break;
				}
				continue;
			}
			$message[] = $text;
		}
	}
	if ( ! $message ) {
		foreach ( array_reverse( $lines ) as $line ) {
			if ( '' !== trim( $line ) ) {
				$message[] = trim( $line );
				break;
			}
		}
	}
	return $message ? implode( ' ', $message ) : 'no error message';
}

/**
 * Classifies one probe. Composer exits 0 when the pair resolves and 2 when
 * the resolver says no; only a "requires robrichards/xmlseclibs" line from
 * this php-saml version makes an exit 2 "blocked". Anything else (missing
 * version, PHP too new for the pinned platform, transport failure) is a
 * failed check, never "blocked", or a broken probe would look like no drift.
 *
 * @return array{status: string, constraint?: string, message?: string}
 *         status allowed|blocked|failed; constraint for blocked; message for failed.
 */
function classify_probe( string $version, int $exit, string $output ): array {
	$version = normalize_version( $version );
	if ( 0 === $exit ) {
		return [ 'status' => 'allowed' ];
	}
	$prefix = 'probe for ' . PHP_SAML . ' ' . $version . ' failed: ';
	if ( 100 === $exit ) {
		return [
			'status'  => 'failed',
			'message' => 'could not reach repo.packagist.org: ' . composer_error_reason( $output ),
		];
	}
	if ( 2 !== $exit ) {
		return [ 'status' => 'failed', 'message' => $prefix . 'composer exit ' . $exit ];
	}
	$own = preg_quote( PHP_SAML, '/' ) . ' v?' . preg_quote( $version, '/' );
	// The constraint runs to Composer's " -> found ..." (it can contain
	// spaces, as in ">=3.1 <4.0").
	if ( 1 === preg_match( '/' . $own . ' requires ' . preg_quote( XMLSECLIBS, '/' ) . ' (.+?)(?: -> |\s*$)/m', $output, $m ) ) {
		return [ 'status' => 'blocked', 'constraint' => trim( $m[1] ) ];
	}
	$message = $prefix . 'unexpected resolver output';
	if ( 1 === preg_match( '/^\s*-\s*(\S+ \S+ requires php .*)$/m', $output, $m ) ) {
		$message .= ': "' . trim( $m[1] ) . '"';
	}
	return [ 'status' => 'failed', 'message' => $message ];
}

/** Tag names from `git ls-remote --tags --refs` output. */
function parse_ls_remote( string $output ): array {
	preg_match_all( '#^[0-9a-f]{40,64}\trefs/tags/(\S+)$#m', $output, $m );
	return $m[1];
}

/** Release tags only: X.Y or X.Y.Z, optional leading v. Drops -no-vendor, -beta1, -rc1. */
function release_tags( array $tags ): array {
	return array_values(
		array_filter(
			$tags,
			static fn( $tag ) => is_string( $tag ) && 1 === preg_match( '/^v?\d+\.\d+(\.\d+)?$/', $tag )
		)
	);
}

/** Newest release tag as written upstream (compared normalized). Null if none. */
function newest_tag( array $tags ): ?string {
	$newest = null;
	foreach ( release_tags( $tags ) as $tag ) {
		if ( null === $newest ) {
			$newest = $tag;
			continue;
		}
		$cmp = version_compare( normalize_version( $tag ), normalize_version( $newest ) );
		// Equal after normalizing (0.6 and 0.6.0): prefer the longer spelling.
		if ( $cmp > 0 || ( 0 === $cmp && strlen( $tag ) > strlen( $newest ) ) ) {
			$newest = $tag;
		}
	}
	return $newest;
}

/**
 * humanmade's locked version and its php-saml constraint from composer.lock.
 *
 * @return array{locked: string, constraint: string}
 */
function parse_lock( string $json ): array {
	$lock = json_decode( $json, true );
	if ( ! is_array( $lock ) ) {
		throw new CheckError( 'composer.lock is not valid JSON' );
	}
	$missing = 'composer.lock does not pin ' . WP_SIMPLE_SAML . "'s " . PHP_SAML . ' constraint';
	foreach ( ( is_array( $lock['packages'] ?? null ) ? $lock['packages'] : [] ) as $package ) {
		if ( ! is_array( $package ) || WP_SIMPLE_SAML !== ( $package['name'] ?? null ) ) {
			continue;
		}
		$constraint = $package['require'][ PHP_SAML ] ?? null;
		$version    = $package['version'] ?? null;
		if ( ! is_string( $constraint ) || '' === trim( $constraint ) || ! is_string( $version ) || '' === $version ) {
			throw new CheckError( $missing );
		}
		return [ 'locked' => $version, 'constraint' => trim( $constraint ) ];
	}
	throw new CheckError( $missing );
}

/**
 * The acknowledgement file. Null (file missing) means nothing acknowledged.
 * Its values are data only: they are compared, never passed to a command.
 *
 * @return array{php_saml: string[], wp_simple_saml: ?string}
 */
function parse_ack( ?string $json ): array {
	$ack = [ 'php_saml' => [], 'wp_simple_saml' => null ];
	if ( null === $json ) {
		return $ack;
	}
	$data = json_decode( $json );
	if ( JSON_ERROR_NONE !== json_last_error() ) {
		throw new CheckError( ACK_FILE . ' is not valid JSON' );
	}
	if ( ! $data instanceof \stdClass ) {
		throw new CheckError( ACK_FILE . ': top level has the wrong type' );
	}
	if ( property_exists( $data, 'php_saml_ack' ) ) {
		$list = $data->php_saml_ack;
		if ( ! is_array( $list ) || ! array_is_list( $list ) || array_filter( $list, static fn( $v ) => ! is_string( $v ) ) ) {
			throw new CheckError( ACK_FILE . ': php_saml_ack has the wrong type' );
		}
		$ack['php_saml'] = array_values( array_map( __NAMESPACE__ . '\\normalize_version', $list ) );
	}
	if ( property_exists( $data, 'wp_simple_saml_ack' ) ) {
		if ( ! is_string( $data->wp_simple_saml_ack ) ) {
			throw new CheckError( ACK_FILE . ': wp_simple_saml_ack has the wrong type' );
		}
		$ack['wp_simple_saml'] = normalize_version( $data->wp_simple_saml_ack );
	}
	return $ack;
}

/**
 * Decides the php-saml check from the two probe versions and their raw
 * probe results.
 *
 * @param string $l_version  Probe L version (humanmade line).
 * @param string $n_version  Probe N version (newest overall).
 * @param array  $probes     version => [exit code, combined output]. One
 *                           entry when L and N are the same version.
 * @param string[] $acks     Normalized acknowledged php-saml versions.
 * @param array  $lock       parse_lock() result.
 * @return array{rows: array, warnings: string[], errors: string[]}
 */
function evaluate_php_saml( string $l_version, string $n_version, array $probes, array $acks, array $lock ): array {
	$l_version = normalize_version( $l_version );
	$n_version = normalize_version( $n_version );
	$under     = 'under ' . WP_SIMPLE_SAML . ' ' . $lock['locked'] . ' (' . PHP_SAML . ' ' . $lock['constraint'] . ')';

	$lines = [ $l_version => 'humanmade line' ];
	if ( $n_version === $l_version ) {
		$lines[ $l_version ] = 'humanmade line and newest';
	} else {
		$lines[ $n_version ] = 'newest';
	}

	$results = [];
	foreach ( $lines as $version => $label ) {
		$probe = $probes[ $version ] ?? null;
		if ( ! is_array( $probe ) || ! array_key_exists( 0, $probe ) || ! array_key_exists( 1, $probe ) ) {
			$results[ $version ] = [ 'status' => 'failed', 'message' => 'probe for ' . PHP_SAML . ' ' . $version . ' did not run' ];
			continue;
		}
		$results[ $version ] = classify_probe( (string) $version, (int) $probe[0], (string) $probe[1] );
	}

	$out = [ 'rows' => [], 'warnings' => [], 'errors' => [] ];

	$all_blocked = ! array_filter( $results, static fn( $r ) => 'blocked' !== $r['status'] );
	if ( $all_blocked ) {
		$constraints = array_unique( array_column( $results, 'constraint' ) );
		$names       = [];
		foreach ( $lines as $version => $label ) {
			$names[] = $version . ' (' . $label . ')';
		}
		if ( 1 === count( $constraints ) ) {
			$verb   = count( $names ) > 1 ? 'require' : 'requires';
			$detail = 'blocked: php-saml ' . implode( ' and ', $names ) . ' ' . $verb . ' ' . XMLSECLIBS . ' ' . reset( $constraints );
		} else {
			$parts = [];
			foreach ( $lines as $version => $label ) {
				$parts[] = 'php-saml ' . $version . ' (' . $label . ') requires ' . XMLSECLIBS . ' ' . $results[ $version ]['constraint'];
			}
			$detail = 'blocked: ' . implode( '; ', $parts );
		}
		$out['rows'][] = [ ROW_PHP_SAML, 'no drift', $detail ];
		return $out;
	}

	$l_status = $results[ $l_version ]['status'];
	foreach ( $lines as $version => $label ) {
		$result = $results[ $version ];
		$check  = ROW_PHP_SAML . ' ' . $version . ' (' . $label . ')';
		if ( 'failed' === $result['status'] ) {
			$out['errors'][] = $result['message'];
			$out['rows'][]   = [ $check, 'error', $result['message'] ];
			continue;
		}
		if ( 'blocked' === $result['status'] ) {
			$out['rows'][] = [ $check, 'no drift', 'blocked: requires ' . XMLSECLIBS . ' ' . $result['constraint'] ];
			continue;
		}
		if ( $version === $l_version ) {
			$reach = 'reachable ' . $under;
		} elseif ( 'failed' === $l_status ) {
			$reach = 'reachability ' . $under . ' unknown (the humanmade-line probe failed)';
		} else {
			// Not the version humanmade's constraint resolves to, so using it
			// needs a humanmade change, whatever probe L said.
			$reach = 'not reachable ' . $under;
		}
		$message = PHP_SAML . ' ' . $version . ' allows ' . XMLSECLIBS . ' ^4; ' . $reach;
		if ( in_array( $version, $acks, true ) ) {
			$out['rows'][] = [ $check, 'acknowledged', $message ];
		} else {
			$out['warnings'][] = $message;
			$out['rows'][]     = [ $check, 'drift', $message ];
		}
	}
	return $out;
}

/**
 * Decides the wp-simple-saml tag check. The acknowledgement covers that tag
 * and anything not newer.
 *
 * @return array{rows: array, warnings: string[], errors: string[]}
 */
function evaluate_tags( array $tags, string $locked, ?string $ack ): array {
	$out    = [ 'rows' => [], 'warnings' => [], 'errors' => [] ];
	$newest = newest_tag( $tags );
	if ( null === $newest ) {
		$message         = 'no release tags found on ' . TAGS_REMOTE;
		$out['errors'][] = $message;
		$out['rows'][]   = [ ROW_TAGS, 'error', $message ];
		return $out;
	}
	$detail = 'latest ' . $newest . ', locked ' . $locked;
	$latest = normalize_version( $newest );
	if ( version_compare( $latest, normalize_version( $locked ), '<=' ) ) {
		$out['rows'][] = [ ROW_TAGS, 'no drift', $detail ];
		return $out;
	}
	if ( null !== $ack ) {
		$detail .= ', acknowledged ' . $ack;
		if ( version_compare( $latest, normalize_version( $ack ), '<=' ) ) {
			$out['rows'][] = [ ROW_TAGS, 'acknowledged', $detail ];
			return $out;
		}
	}
	$out['warnings'][] = WP_SIMPLE_SAML . ' ' . $newest . ' is newer than the locked ' . $locked;
	$out['rows'][]     = [ ROW_TAGS, 'drift', $detail ];
	return $out;
}

/** An error result for a check that could not run at all. */
function error_result( string $row, string $message ): array {
	return [ 'rows' => [ [ $row, 'error', $message ] ], 'warnings' => [], 'errors' => [ $message ] ];
}

/**
 * GitHub workflow command, with the data escaped so upstream text cannot
 * end the annotation early or start a new command on another line.
 */
function annotation( string $level, string $message ): string {
	$data = str_replace( [ '%', "\r", "\n" ], [ '%25', '%0D', '%0A' ], $message );
	return '::' . $level . ' title=Upstream drift::' . $data;
}

/** Markdown table of all rows; cells kept to one line with pipes escaped. */
function render_table( array $rows ): string {
	$cell = static fn( string $s ): string => str_replace( '|', '\\|', preg_replace( '/\s+/', ' ', trim( $s ) ) );
	$out  = "| Check | Status | Detail |\n|---|---|---|\n";
	foreach ( $rows as $row ) {
		$out .= '| ' . implode( ' | ', array_map( $cell, $row ) ) . " |\n";
	}
	return $out;
}

/**
 * Combines check results into the exit code and the text to print.
 * Exit 2 wins over 1: a check that could not run is the louder problem,
 * and any drift found alongside it is still annotated.
 *
 * @return array{exit: int, stdout: string, summary: string}
 */
function finish( array $results ): array {
	$rows     = [];
	$warnings = [];
	$errors   = [];
	foreach ( $results as $result ) {
		$rows     = array_merge( $rows, $result['rows'] );
		$warnings = array_merge( $warnings, $result['warnings'] );
		$errors   = array_merge( $errors, $result['errors'] );
	}
	$exit = $errors ? EXIT_ERROR : ( $warnings ? EXIT_DRIFT : EXIT_OK );

	$table   = render_table( $rows );
	$summary = "## Upstream drift\n\n" . $table;
	$lines   = [];
	foreach ( $errors as $message ) {
		$lines[]  = annotation( 'error', $message );
		$summary .= "\n" . annotation( 'error', $message );
	}
	foreach ( $warnings as $message ) {
		$lines[]  = annotation( 'warning', $message );
		$summary .= "\n" . annotation( 'warning', $message );
	}
	if ( $warnings ) {
		$summary .= "\n\nIf this is expected, record the decision in `" . ACK_FILE . "` (see docs/CVE-RESPONSE-PLAYBOOK.md, \"Upstream drift\").\n";
	}
	$stdout = $table . ( $lines ? "\n" . implode( "\n", $lines ) . "\n" : '' );
	return [ 'exit' => $exit, 'stdout' => $stdout, 'summary' => $summary ];
}

/**
 * Runs a command without a shell (argv array), so no value reaches a shell
 * parser. COMPOSER is unset so an inherited COMPOSER=path/to/composer.json
 * cannot point the probe back at this repo.
 *
 * @return array{0: int, 1: string, 2: string} exit code, stdout, stderr.
 */
function run_command( array $argv, string $cwd, array $extra_env = [] ): array {
	$env = getenv();
	unset( $env['COMPOSER'] );
	$env = array_merge( $env, [ 'COLUMNS' => '1000', 'GIT_TERMINAL_PROMPT' => '0' ], $extra_env );

	$process = proc_open( $argv, [ 1 => [ 'pipe', 'w' ], 2 => [ 'pipe', 'w' ] ], $pipes, $cwd, $env );
	if ( ! is_resource( $process ) ) {
		return [ 127, '', 'could not start ' . $argv[0] ];
	}
	// Drain both pipes without deadlocking on a full buffer.
	stream_set_blocking( $pipes[1], false );
	stream_set_blocking( $pipes[2], false );
	$stdout = '';
	$stderr = '';
	while ( ! feof( $pipes[1] ) || ! feof( $pipes[2] ) ) {
		$read   = array_filter( [ $pipes[1], $pipes[2] ], static fn( $p ) => ! feof( $p ) );
		$write  = null;
		$except = null;
		if ( false === stream_select( $read, $write, $except, 5 ) ) {
			break;
		}
		foreach ( $read as $pipe ) {
			$chunk = (string) fread( $pipe, 65536 );
			if ( $pipe === $pipes[1] ) {
				$stdout .= $chunk;
			} else {
				$stderr .= $chunk;
			}
		}
	}
	fclose( $pipes[1] );
	fclose( $pipes[2] );
	return [ proc_close( $process ), $stdout, $stderr ];
}

/** Probe project under $RUNNER_TEMP or the system temp dir. */
function make_probe_project(): string {
	$base = getenv( 'RUNNER_TEMP' ) ?: sys_get_temp_dir();
	$dir  = rtrim( $base, '/' ) . '/vip-sso-drift-' . bin2hex( random_bytes( 6 ) );
	if ( ! mkdir( $dir, 0700 ) ) {
		throw new CheckError( 'could not create probe project in ' . $base );
	}
	$manifest = json_encode( [ 'config' => [ 'platform' => [ 'php' => PROBE_PLATFORM_PHP ] ] ] );
	file_put_contents( $dir . '/composer.json', $manifest );
	return $dir;
}

function remove_probe_project( string $dir ): void {
	if ( '' === $dir || ! is_dir( $dir ) || ! str_contains( basename( $dir ), 'vip-sso-drift-' ) ) {
		return;
	}
	$items = new \RecursiveIteratorIterator(
		new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS ),
		\RecursiveIteratorIterator::CHILD_FIRST
	);
	foreach ( $items as $item ) {
		$item->isDir() && ! $item->isLink() ? rmdir( $item->getPathname() ) : unlink( $item->getPathname() );
	}
	rmdir( $dir );
}

/** Gathers php-saml facts over the network and evaluates them. */
function check_php_saml( string $workdir, array $lock, array $ack ): array {
	try {
		[ $exit, $stdout, $stderr ] = run_command( build_show_command( $workdir ), $workdir );
		if ( 100 === $exit ) {
			throw new CheckError( 'could not reach repo.packagist.org: ' . composer_error_reason( $stderr ) );
		}
		if ( 0 !== $exit ) {
			throw new CheckError( 'composer show -a ' . PHP_SAML . ' failed: composer exit ' . $exit );
		}
		$n_version = pick_newest_stable( parse_show_versions( $stdout ) );
		if ( null === $n_version ) {
			throw new CheckError( 'no stable ' . PHP_SAML . ' release found on repo.packagist.org' );
		}

		[ $exit, $stdout, $stderr ] = run_command( build_resolve_command( $lock['constraint'], $workdir ), $workdir );
		if ( 100 === $exit ) {
			throw new CheckError( 'could not reach repo.packagist.org: ' . composer_error_reason( $stderr ) );
		}
		$l_version = 0 === $exit ? parse_locked_version( $stdout . "\n" . $stderr, PHP_SAML ) : null;
		if ( null === $l_version || ! is_exact_release( $l_version ) ) {
			throw new CheckError( 'could not resolve ' . PHP_SAML . ' ' . $lock['constraint'] . ' to one release: composer exit ' . $exit );
		}

		$probes = [];
		foreach ( array_unique( [ $l_version, $n_version ] ) as $version ) {
			[ $exit, $stdout, $stderr ] = run_command( build_probe_command( $version, $workdir ), $workdir );
			$probes[ $version ]          = [ $exit, $stdout . "\n" . $stderr ];
		}
		return evaluate_php_saml( $l_version, $n_version, $probes, $ack['php_saml'], $lock );
	} catch ( CheckError $e ) {
		return error_result( ROW_PHP_SAML, $e->getMessage() );
	}
}

/** Gathers humanmade tags over the network and evaluates them. */
function check_tags( string $workdir, array $lock, array $ack ): array {
	[ $exit, $stdout, $stderr ] = run_command( [ 'git', 'ls-remote', '--tags', '--refs', TAGS_REMOTE ], $workdir );
	if ( 0 !== $exit ) {
		$reason = trim( (string) strtok( trim( $stderr ), "\n" ) );
		return error_result(
			ROW_TAGS,
			'could not reach github.com/humanmade/wp-simple-saml: git ls-remote exit ' . $exit . ( '' !== $reason ? ': ' . $reason : '' )
		);
	}
	return evaluate_tags( parse_ls_remote( $stdout ), $lock['locked'], $ack['wp_simple_saml'] );
}

/** CLI entry point. Returns the exit code. */
function run( string $root ): int {
	$workdir = '';
	try {
		$lock_json = @file_get_contents( $root . '/composer.lock' );
		if ( false === $lock_json ) {
			throw new CheckError( 'could not read composer.lock' );
		}
		$lock     = parse_lock( $lock_json );
		$ack_path = $root . '/' . ACK_FILE;
		$ack_json = is_file( $ack_path ) ? @file_get_contents( $ack_path ) : null;
		if ( false === $ack_json ) {
			throw new CheckError( 'could not read ' . ACK_FILE );
		}
		$ack     = parse_ack( $ack_json );
		$workdir = make_probe_project();
		$results = [ check_php_saml( $workdir, $lock, $ack ), check_tags( $workdir, $lock, $ack ) ];
	} catch ( CheckError $e ) {
		$results = [
			error_result( ROW_PHP_SAML, $e->getMessage() ),
			[ 'rows' => [ [ ROW_TAGS, 'error', 'not run' ] ], 'warnings' => [], 'errors' => [] ],
		];
	} finally {
		remove_probe_project( $workdir );
	}

	$done = finish( $results );
	fwrite( STDOUT, $done['stdout'] );
	$summary_file = getenv( 'GITHUB_STEP_SUMMARY' );
	if ( is_string( $summary_file ) && '' !== $summary_file ) {
		file_put_contents( $summary_file, $done['summary'] . "\n", FILE_APPEND );
	}
	return $done['exit'];
}

if ( 'cli' === PHP_SAPI && isset( $_SERVER['argv'][0] ) && realpath( $_SERVER['argv'][0] ) === __FILE__ ) {
	exit( run( dirname( __DIR__ ) ) );
}
