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
 *        N: the newest stable php-saml installable on this repo's PHP
 *           floor (config.platform.php). Drift here only (not in L) is
 *           "not reachable" without a humanmade change. A newer release
 *           that needs a higher PHP is reported as its own warning
 *           (acknowledgeable), never as a failed check, so a PHP-floor bump
 *           upstream neither reddens every run nor stops N from moving.
 *      Never probe a php-saml range: Composer would fall back to an older
 *      release whose constraint happens to be open (3.8.1, 4.3.1) and
 *      report a downgrade as drift.
 *   2. humanmade/wp-simple-saml has a release tag newer than the locked one.
 *
 * Drift recorded in .github/upstream-drift.json is "acknowledged" and no
 * longer fails the run, so each upstream event alerts once.
 *
 * Exit codes: 0 no unacknowledged drift, 1 unacknowledged drift, 2 the check
 * itself could not run. With $GITHUB_STEP_SUMMARY set (Actions), the table
 * goes only to the job summary and stdout carries a fixed status line plus
 * escaped ::warning/::error commands, so no upstream text reaches the
 * runner's command parser unescaped. Without it (local runs), the table is
 * printed to stdout with workflow-command sequences neutralized.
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

const ROW_PHP_SAML     = 'xmlseclibs ^4 via php-saml';
const ROW_PHP_PLATFORM = 'php-saml above our PHP floor';
const ROW_TAGS         = 'wp-simple-saml tags';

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

/**
 * The repo's config.platform.php from composer.json. Probes run with this
 * pinned so results do not depend on the PHP of whatever machine runs them.
 */
function parse_platform_php( string $json ): string {
	$data = json_decode( $json, true );
	if ( ! is_array( $data ) ) {
		throw new CheckError( 'composer.json is not valid JSON' );
	}
	$php = $data['config']['platform']['php'] ?? null;
	if ( ! is_string( $php ) || 1 !== preg_match( '/^\d+\.\d+(\.\d+)?$/', $php ) ) {
		throw new CheckError( 'composer.json has no usable config.platform.php' );
	}
	return $php;
}

/**
 * The php requirement of one release from `composer show -a <pkg> <version>
 * --format=json`. Null when the release states none.
 */
function parse_show_requires_php( string $json ): ?string {
	$data = json_decode( $json, true );
	if ( ! is_array( $data ) || ! isset( $data['versions'] ) ) {
		throw new CheckError( 'composer show -a ' . PHP_SAML . ' <version> returned unexpected output' );
	}
	$php = $data['requires']['php'] ?? null;
	return is_string( $php ) && '' !== trim( $php ) ? trim( $php ) : null;
}

/** Common Composer argv: no plugins or scripts, isolated working dir. */
function composer_base( string $workdir ): array {
	return [ 'composer', '--no-plugins', '--no-scripts', '--no-interaction', '--working-dir=' . $workdir ];
}

function build_show_command( string $workdir ): array {
	return array_merge( composer_base( $workdir ), [ 'show', '-a', PHP_SAML, '--format=json' ] );
}

/** Details (including the php requirement) of one exact php-saml release. */
function build_show_version_command( string $version, string $workdir ): array {
	if ( ! is_exact_release( $version ) ) {
		throw new \InvalidArgumentException( 'show needs an exact php-saml version, got: ' . $version );
	}
	return array_merge( composer_base( $workdir ), [ 'show', '-a', PHP_SAML, normalize_version( $version ), '--format=json' ] );
}

/**
 * Resolves a php-saml constraint to the one version Composer would lock under
 * the pinned platform: humanmade's constraint gives probe L's version, "*"
 * gives probe N's (the newest release installable on our PHP floor).
 */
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
 * @return array{php_saml: string[], php_saml_platform: string[], wp_simple_saml: ?string}
 */
function parse_ack( ?string $json ): array {
	$ack = [ 'php_saml' => [], 'php_saml_platform' => [], 'wp_simple_saml' => null ];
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
	// A typo (php_saml_acks) would otherwise acknowledge nothing, silently.
	$known = [ 'php_saml_ack', 'php_saml_platform_ack', 'wp_simple_saml_ack' ];
	foreach ( array_keys( get_object_vars( $data ) ) as $key ) {
		if ( ! in_array( (string) $key, $known, true ) ) {
			throw new CheckError( ACK_FILE . ': unknown key ' . neutralize_commands( (string) $key ) . ' (expected ' . implode( ', ', $known ) . ')' );
		}
	}
	foreach ( [ 'php_saml_ack' => 'php_saml', 'php_saml_platform_ack' => 'php_saml_platform' ] as $key => $field ) {
		if ( ! property_exists( $data, $key ) ) {
			continue;
		}
		$list = $data->$key;
		if ( ! is_array( $list ) || ! array_is_list( $list ) || array_filter( $list, static fn( $v ) => ! is_string( $v ) ) ) {
			throw new CheckError( ACK_FILE . ': ' . $key . ' has the wrong type' );
		}
		$ack[ $field ] = array_values( array_map( __NAMESPACE__ . '\\normalize_version', $list ) );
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
 * @param string $n_version  Probe N version (newest installable on our PHP floor).
 * @param array  $probes     version => [exit code, combined output]. One
 *                           entry when L and N are the same version.
 * @param string[] $acks     Normalized acknowledged php-saml versions.
 * @param array  $lock       parse_lock() result.
 * @param string $n_label    Row label for N: "newest", or "newest on PHP x"
 *                           when a newer release needs a higher PHP.
 * @return array{rows: array, warnings: string[], errors: string[]}
 */
function evaluate_php_saml( string $l_version, string $n_version, array $probes, array $acks, array $lock, string $n_label = 'newest' ): array {
	$l_version = normalize_version( $l_version );
	$n_version = normalize_version( $n_version );
	$under     = 'under ' . WP_SIMPLE_SAML . ' ' . $lock['locked'] . ' (' . PHP_SAML . ' ' . $lock['constraint'] . ')';

	$lines = [ $l_version => 'humanmade line' ];
	if ( $n_version === $l_version ) {
		$lines[ $l_version ] = 'humanmade line and ' . $n_label;
	} else {
		$lines[ $n_version ] = $n_label;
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
 * Reports a php-saml release newer than the newest one installable on our
 * PHP floor. It cannot be probed for xmlseclibs ^4 until the floor rises, so
 * it is a warning the maintainer acknowledges once (php_saml_platform_ack),
 * not a failed check. No row at all when nothing newer exists. The message
 * names the PHP requirement as the cause only when Composer's own semver
 * proves the floor falls outside it; otherwise it asserts no cause.
 *
 * @param string  $newest       Newest stable php-saml overall.
 * @param string  $installable  Newest installable on $platform_php (probe N).
 * @param ?string $requires_php The newer release's php requirement, if stated.
 * @param string[] $acks        Normalized php_saml_platform_ack versions.
 * @return array{rows: array, warnings: string[], errors: string[]}
 */
function evaluate_platform( string $newest, string $installable, ?string $requires_php, string $platform_php, array $acks ): array {
	$out         = [ 'rows' => [], 'warnings' => [], 'errors' => [] ];
	$newest      = normalize_version( $newest );
	$installable = normalize_version( $installable );
	if ( version_compare( $newest, $installable, '<=' ) ) {
		return $out;
	}
	$excluded = php_floor_excluded( $requires_php, $platform_php );
	if ( true === $excluded ) {
		$why = 'requires PHP ' . $requires_php . ', above our PHP floor ' . $platform_php;
	} elseif ( false === $excluded ) {
		$why = 'is not installable on our PHP floor ' . $platform_php . ' (its PHP requirement ' . $requires_php . ' is met, so check its other requirements)';
	} elseif ( null !== $requires_php ) {
		$why = 'is not installable on our PHP floor ' . $platform_php . ' (it states PHP ' . $requires_php . '; check its requirements)';
	} else {
		$why = 'is not installable on our PHP floor ' . $platform_php . ' (it states no PHP requirement, so check its other requirements)';
	}
	$message = 'newer ' . PHP_SAML . ' ' . $newest . ' ' . $why . '; probed ' . $installable . ', the newest installable, instead';
	if ( in_array( $newest, $acks, true ) ) {
		$out['rows'][] = [ ROW_PHP_PLATFORM, 'acknowledged', $message ];
	} else {
		$out['warnings'][] = $message;
		$out['rows'][]     = [ ROW_PHP_PLATFORM, 'warn', $message ];
	}
	return $out;
}

/**
 * Whether $platform_php falls outside a release's php constraint, judged by
 * Composer's own semver matching (composer/semver). True: the floor is
 * excluded, so the PHP requirement blocks the release. False: the floor
 * satisfies it, so something else does. Null: no constraint, no semver
 * library, or a constraint it cannot parse; callers then assert no cause.
 */
function php_floor_excluded( ?string $constraint, string $platform_php ): ?bool {
	if ( null === $constraint || ! load_composer_semver() ) {
		return null;
	}
	try {
		return ! \Composer\Semver\Semver::satisfies( $platform_php, $constraint );
	} catch ( \Throwable $e ) {
		return null;
	}
}

/**
 * Makes Composer\Semver available without loading this repo's autoloader
 * (which would pull in the plugin's WordPress files). Sources, in order:
 * already loaded (PHPUnit), this repo's vendor/ (require-dev, local runs),
 * then the Composer phar on PATH, the same binary the probes run (CI, where
 * the workflow does no composer install).
 */
function load_composer_semver(): bool {
	static $loaded = null;
	if ( null !== $loaded ) {
		return $loaded;
	}
	if ( class_exists( \Composer\Semver\Semver::class, false ) ) {
		return $loaded = true;
	}
	$src = dirname( __DIR__ ) . '/vendor/composer/semver/src';
	if ( ! is_file( $src . '/Semver.php' ) ) {
		$src = composer_phar_semver_dir();
	}
	if ( null === $src ) {
		return $loaded = false;
	}
	spl_autoload_register(
		static function ( string $class ) use ( $src ): void {
			$prefix = 'Composer\\Semver\\';
			if ( str_starts_with( $class, $prefix ) ) {
				$file = $src . '/' . str_replace( '\\', '/', substr( $class, strlen( $prefix ) ) ) . '.php';
				if ( is_file( $file ) ) {
					require $file;
				}
			}
		}
	);
	return $loaded = class_exists( \Composer\Semver\Semver::class );
}

/** composer/semver inside the Composer phar found on PATH, or null. */
function composer_phar_semver_dir(): ?string {
	foreach ( explode( PATH_SEPARATOR, (string) getenv( 'PATH' ) ) as $dir ) {
		$bin = realpath( rtrim( $dir, '/' ) . '/composer' );
		if ( false === $bin || ! is_file( $bin ) ) {
			continue;
		}
		try {
			\Phar::loadPhar( $bin );
		} catch ( \Throwable $e ) {
			return null;
		}
		$src = 'phar://composer.phar/vendor/composer/semver/src';
		return is_file( $src . '/Semver.php' ) ? $src : null;
	}
	return null;
}

/** Concatenates check results (rows, warnings, errors) in order. */
function merge_results( array ...$results ): array {
	$out = [ 'rows' => [], 'warnings' => [], 'errors' => [] ];
	foreach ( $results as $result ) {
		foreach ( $out as $key => $list ) {
			$out[ $key ] = array_merge( $list, $result[ $key ] );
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
 * Breaks the two GitHub Actions workflow-command prefixes inside untrusted
 * text: "::" (v2 commands) and "##[" (the legacy v1 syntax, which the runner
 * matches anywhere in a line, e.g. ##[add-mask] or ##[stop-commands]).
 */
function neutralize_commands( string $text ): string {
	return (string) preg_replace( [ '/:(?=:)/', '/#(?=#\[)/' ], [ ': ', '# ' ], $text );
}

/**
 * GitHub workflow command, with the data escaped so upstream text cannot
 * end the annotation early, start a new command on another line, or carry
 * a legacy ##[ command.
 */
function annotation( string $level, string $message ): string {
	$data = str_replace( [ '%', "\r", "\n" ], [ '%25', '%0D', '%0A' ], neutralize_commands( $message ) );
	return '::' . $level . ' title=Upstream drift::' . $data;
}

/**
 * One table cell: one line, no workflow-command sequences, no cell breaks.
 * In Markdown, also no autolinks: GFM links bare scheme://, www., and email text.
 */
function table_cell( string $text, bool $markdown ): string {
	$text = neutralize_commands( (string) preg_replace( '/\s+/', ' ', trim( $text ) ) );
	if ( ! $markdown ) {
		return str_replace( '|', '\\|', $text );
	}
	// The job summary is rendered Markdown: entities keep a pipe from
	// splitting the cell and stop upstream text forming links, images,
	// code spans, or HTML.
	$cell = strtr(
		htmlspecialchars( $text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' ),
		[ '|' => '&#124;', '[' => '&#91;', ']' => '&#93;', '`' => '&#96;', '\\' => '&#92;' ]
	);
	// The GFM autolink extension still links bare scheme:// and www. text.
	// Encoding only the ":" of scheme:// and the "." after a standalone www
	// renders the same visible text with no link; every other ":" and "."
	// (versions, IPs, hosts) stays byte-identical.
	$cell = (string) preg_replace( '~([a-z][a-z0-9+.-]*):(?=//)~i', '$1&#58;', $cell );
	$cell = (string) preg_replace( '~(?<![a-z0-9.-])(www)\.~i', '$1&#46;', $cell );
	// GFM email autolinks (bare, mailto:, xmpp:) all need a literal "@";
	// the entity renders the same character with no link.
	return str_replace( '@', '&#64;', $cell );
}

/**
 * Table of all rows. $markdown escapes cells for the rendered job summary;
 * otherwise cells are plain text for a terminal.
 */
function render_table( array $rows, bool $markdown = false ): string {
	$cell = static fn( string $s ): string => table_cell( $s, $markdown );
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
 * @param bool $has_summary True when $GITHUB_STEP_SUMMARY is set: the table
 *                          then goes only to the summary, and stdout holds a
 *                          fixed status line and escaped annotations.
 * @return array{exit: int, stdout: string, summary: string}
 */
function finish( array $results, bool $has_summary = false ): array {
	$rows     = [];
	$warnings = [];
	$errors   = [];
	foreach ( $results as $result ) {
		$rows     = array_merge( $rows, $result['rows'] );
		$warnings = array_merge( $warnings, $result['warnings'] );
		$errors   = array_merge( $errors, $result['errors'] );
	}
	$exit = $errors ? EXIT_ERROR : ( $warnings ? EXIT_DRIFT : EXIT_OK );

	$lines = [];
	foreach ( $errors as $message ) {
		$lines[] = annotation( 'error', $message );
	}
	foreach ( $warnings as $message ) {
		$lines[] = annotation( 'warning', $message );
	}

	$summary = "## Upstream drift\n\n" . render_table( $rows, true );
	if ( $lines ) {
		// Every line starts with "::", so none can close the fence.
		$summary .= "\n```text\n" . implode( "\n", $lines ) . "\n```\n";
	}
	if ( $warnings ) {
		$summary .= "\nIf this is expected, record the decision in `" . ACK_FILE . "` (see docs/CVE-RESPONSE-PLAYBOOK.md, \"Upstream drift\").\n";
	}

	$status = [
		EXIT_OK    => 'Upstream drift: no unacknowledged drift.',
		EXIT_DRIFT => 'Upstream drift: unacknowledged drift found; see the warnings.',
		EXIT_ERROR => 'Upstream drift: the check could not run; see the errors.',
	];
	$head   = $has_summary ? $status[ $exit ] . " Details are in the job summary.\n" : render_table( $rows );
	$stdout = $head . ( $lines ? "\n" . implode( "\n", $lines ) . "\n" : '' );
	return [ 'exit' => $exit, 'stdout' => $stdout, 'summary' => $summary ];
}

/**
 * COMPOSER_* variables a probe may inherit. None of them changes which
 * repositories or metadata Composer reads, how it resolves, or which TLS
 * roots it trusts; everything else in the COMPOSER_* namespace is dropped
 * (COMPOSER, COMPOSER_HOME, COMPOSER_AUTH, COMPOSER_IGNORE_PLATFORM_REQS,
 * COMPOSER_PREFER_LOWEST, COMPOSER_CACHE_DIR, COMPOSER_DISABLE_NETWORK,
 * COMPOSER_CAFILE, ...). An inherited cache plus a disabled network would
 * let stale or edited metadata answer the probe.
 */
const COMPOSER_ENV_ALLOW = [
	'COMPOSER_ALLOW_SUPERUSER',
	'COMPOSER_IPRESOLVE',
	'COMPOSER_MAX_PARALLEL_HTTP',
	'COMPOSER_PROCESS_TIMEOUT',
];

/** Environment for any child process: wide columns, no git credential prompt. */
function base_env( array $inherited ): array {
	return array_merge( $inherited, [ 'COLUMNS' => '1000', 'GIT_TERMINAL_PROMPT' => '0' ] );
}

/**
 * Environment for Composer calls. Only Packagist and the probe manifest may
 * feed the resolver: COMPOSER_HOME is a fresh dir inside the probe project
 * (no global config.json repositories or auth.json), COMPOSER_CACHE_DIR is a
 * fresh dir inside that (on macOS and XDG systems Composer's default cache
 * is outside COMPOSER_HOME), and every COMPOSER_* variable not in
 * COMPOSER_ENV_ALLOW is removed, including COMPOSER, which could otherwise
 * point the probe back at this repo's composer.json.
 */
function composer_env( array $inherited, string $workdir ): array {
	foreach ( array_keys( $inherited ) as $name ) {
		if ( str_starts_with( (string) $name, 'COMPOSER' ) && ! in_array( $name, COMPOSER_ENV_ALLOW, true ) ) {
			unset( $inherited[ $name ] );
		}
	}
	return array_merge(
		base_env( $inherited ),
		[
			'COMPOSER_HOME'      => composer_home( $workdir ),
			'COMPOSER_CACHE_DIR' => composer_home( $workdir ) . '/cache',
		]
	);
}

function composer_home( string $workdir ): string {
	return $workdir . '/.composer-home';
}

/**
 * Environment for the git ls-remote call. Only the constant TAGS_REMOTE may
 * answer: every inherited GIT_* variable is removed (GIT_CONFIG_COUNT/KEY/
 * VALUE, GIT_DIR, GIT_SSH_COMMAND, ...), system and global config are not
 * read (so no url.<x>.insteadOf rewrite), repository discovery stops at the
 * probe project, and neither git nor ssh may prompt.
 */
function git_env( array $inherited, string $workdir ): array {
	foreach ( array_keys( $inherited ) as $name ) {
		if ( str_starts_with( (string) $name, 'GIT_' ) ) {
			unset( $inherited[ $name ] );
		}
	}
	return array_merge(
		base_env( $inherited ),
		[
			'GIT_CONFIG_NOSYSTEM'     => '1',
			'GIT_CONFIG_GLOBAL'       => '/dev/null',
			'GIT_CEILING_DIRECTORIES' => dirname( $workdir ),
			'GIT_TERMINAL_PROMPT'     => '0',
			'GIT_SSH_COMMAND'         => 'ssh -o BatchMode=yes',
		]
	);
}

/**
 * Runs a command without a shell (argv array), so no value reaches a shell
 * parser, with exactly the environment given (see composer_env()).
 *
 * @return array{0: int, 1: string, 2: string} exit code, stdout, stderr.
 */
function run_command( array $argv, string $cwd, array $env ): array {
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
function make_probe_project( string $platform_php ): string {
	$base = getenv( 'RUNNER_TEMP' ) ?: sys_get_temp_dir();
	$dir  = rtrim( $base, '/' ) . '/vip-sso-drift-' . bin2hex( random_bytes( 6 ) );
	if ( ! mkdir( $dir, 0700 ) || ! mkdir( composer_home( $dir ), 0700 ) ) {
		throw new CheckError( 'could not create probe project in ' . $base );
	}
	$manifest = json_encode( [ 'config' => [ 'platform' => [ 'php' => $platform_php ] ] ] );
	if ( false === file_put_contents( $dir . '/composer.json', $manifest ) ) {
		remove_probe_project( $dir );
		throw new CheckError( 'could not write the probe project manifest in ' . $base );
	}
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

/**
 * Gathers php-saml facts over the network and evaluates them.
 *
 * @param callable|null $run       Runs one command: ( argv, cwd, env ) =>
 *                                 [ exit, stdout, stderr ]. Defaults to
 *                                 run_command(); tests pass canned results.
 * @param array|null    $inherited Environment to start from; getenv() if null.
 */
function check_php_saml( string $workdir, array $lock, array $ack, string $platform_php, ?callable $run = null, ?array $inherited = null ): array {
	$env = composer_env( $inherited ?? getenv(), $workdir );
	$cmd = $run ?? __NAMESPACE__ . '\\run_command';
	$run = static fn( array $argv, string $cwd ): array => $cmd( $argv, $cwd, $env );
	try {
		[ $exit, $stdout, $stderr ] = $run( build_show_command( $workdir ), $workdir );
		if ( 100 === $exit ) {
			throw new CheckError( 'could not reach repo.packagist.org: ' . composer_error_reason( $stderr ) );
		}
		if ( 0 !== $exit ) {
			throw new CheckError( 'composer show -a ' . PHP_SAML . ' failed: composer exit ' . $exit );
		}
		$newest = pick_newest_stable( parse_show_versions( $stdout ) );
		if ( null === $newest ) {
			throw new CheckError( 'no stable ' . PHP_SAML . ' release found on repo.packagist.org' );
		}

		$l_version = resolve_one( $run, $lock['constraint'], $workdir );
		// "*" under the pinned platform: the newest release our PHP floor can
		// install. Not the show -a newest, which ignores config.platform.
		$n_version = resolve_one( $run, '*', $workdir );

		$platform = [ 'rows' => [], 'warnings' => [], 'errors' => [] ];
		$n_label  = 'newest';
		if ( version_compare( $newest, $n_version, '>' ) ) {
			[ $exit, $stdout, $stderr ] = $run( build_show_version_command( $newest, $workdir ), $workdir );
			if ( 100 === $exit ) {
				throw new CheckError( 'could not reach repo.packagist.org: ' . composer_error_reason( $stderr ) );
			}
			if ( 0 !== $exit ) {
				throw new CheckError( 'composer show -a ' . PHP_SAML . ' ' . $newest . ' failed: composer exit ' . $exit );
			}
			$platform = evaluate_platform( $newest, $n_version, parse_show_requires_php( $stdout ), $platform_php, $ack['php_saml_platform'] );
			$n_label  = 'newest on PHP ' . $platform_php;
		}

		$probes = [];
		foreach ( array_unique( [ $l_version, $n_version ] ) as $version ) {
			[ $exit, $stdout, $stderr ] = $run( build_probe_command( $version, $workdir ), $workdir );
			$probes[ $version ]          = [ $exit, $stdout . "\n" . $stderr ];
		}
		return merge_results( evaluate_php_saml( $l_version, $n_version, $probes, $ack['php_saml'], $lock, $n_label ), $platform );
	} catch ( CheckError | \InvalidArgumentException $e ) {
		// The build_*_command() guards throw InvalidArgumentException on input
		// that fails their filters (an odd lock constraint): exit 2, not a fatal.
		return error_result( ROW_PHP_SAML, $e->getMessage() );
	}
}

/** The one php-saml version Composer locks for $constraint, or a CheckError. */
function resolve_one( callable $run, string $constraint, string $workdir ): string {
	[ $exit, $stdout, $stderr ] = $run( build_resolve_command( $constraint, $workdir ), $workdir );
	if ( 100 === $exit ) {
		throw new CheckError( 'could not reach repo.packagist.org: ' . composer_error_reason( $stderr ) );
	}
	$version = 0 === $exit ? parse_locked_version( $stdout . "\n" . $stderr, PHP_SAML ) : null;
	if ( null === $version || ! is_exact_release( $version ) ) {
		throw new CheckError( 'could not resolve ' . PHP_SAML . ' ' . $constraint . ' to one release: composer exit ' . $exit );
	}
	return $version;
}

/** Gathers humanmade tags over the network and evaluates them. $run and $inherited as in check_php_saml(). */
function check_tags( string $workdir, array $lock, array $ack, ?callable $run = null, ?array $inherited = null ): array {
	$run                        = $run ?? __NAMESPACE__ . '\\run_command';
	[ $exit, $stdout, $stderr ] = $run( [ 'git', 'ls-remote', '--tags', '--refs', TAGS_REMOTE ], $workdir, git_env( $inherited ?? getenv(), $workdir ) );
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
		$ack           = parse_ack( $ack_json );
		$manifest_json = @file_get_contents( $root . '/composer.json' );
		if ( false === $manifest_json ) {
			throw new CheckError( 'could not read composer.json' );
		}
		$platform_php = parse_platform_php( $manifest_json );
		$workdir      = make_probe_project( $platform_php );
		$results      = [ check_php_saml( $workdir, $lock, $ack, $platform_php ), check_tags( $workdir, $lock, $ack ) ];
	} catch ( CheckError | \InvalidArgumentException $e ) {
		$results = [
			error_result( ROW_PHP_SAML, $e->getMessage() ),
			[ 'rows' => [ [ ROW_TAGS, 'error', 'not run' ] ], 'warnings' => [], 'errors' => [] ],
		];
	} finally {
		remove_probe_project( $workdir );
	}

	$summary_file = getenv( 'GITHUB_STEP_SUMMARY' );
	$has_summary  = is_string( $summary_file ) && '' !== $summary_file;
	$done         = finish( $results, $has_summary );
	fwrite( STDOUT, $done['stdout'] );
	if ( $has_summary ) {
		file_put_contents( $summary_file, $done['summary'] . "\n", FILE_APPEND );
	}
	return $done['exit'];
}

if ( 'cli' === PHP_SAPI && isset( $_SERVER['argv'][0] ) && realpath( $_SERVER['argv'][0] ) === __FILE__ ) {
	exit( run( dirname( __DIR__ ) ) );
}
