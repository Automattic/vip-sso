#!/usr/bin/env php
<?php
/**
 * PA-vip-sso-001 acceptance stub for `composer`.
 *
 * Replays the resolver behavior recorded in the ticket ("Resolver evidence",
 * Composer 2.10.2, 2026-10-01) from a fixture scenario instead of contacting
 * Packagist. Every invocation is appended to a JSON-lines log so tests can
 * assert what the drift checker asked Composer to do.
 *
 * Scenario keys (JSON file named by PA001_STUB_SCENARIO):
 *   versions        list of version strings `show -a` returns, newest first
 *   show            {exit, stderr} override for `show`
 *   resolve_to      version a range-only `require onelogin/php-saml:<c>` locks
 *                   (probe L: humanmade's constraint from composer.lock)
 *   resolve         {exit, stdout, stderr} override for that resolve call
 *   resolve_n_to    version `require onelogin/php-saml:*` locks under the
 *                   pinned platform (probe N, newest installable on our PHP
 *                   floor). Default: newest stable in `versions` (by
 *                   version_compare, v stripped) that is not in `above_floor`.
 *   resolve_n       {exit, stdout, stderr} override for the `*` resolve call
 *   above_floor     releases that need a PHP above the pinned 8.2.24, so the
 *                   `*` resolve skips them
 *   requires_php    {version: constraint} that `show -a onelogin/php-saml
 *                   <version> --format=json` reports under requires.php
 *   allowed         versions whose exact probe with xmlseclibs ^4 succeeds
 *   probe_override  {version: {exit, stdout, stderr}} per exact probe
 */

$scenario = json_decode( (string) file_get_contents( (string) getenv( 'PA001_STUB_SCENARIO' ) ), true );
$log      = (string) getenv( 'PA001_STUB_LOG' );
$args     = array_slice( $argv, 1 );

// Working directory: --working-dir / -d wins over cwd.
$workdir    = getcwd();
$positional = [];
$skip_next  = false;
foreach ( $args as $i => $a ) {
	if ( $skip_next ) {
		$skip_next = false;
		continue;
	}
	if ( preg_match( '/^(?:--working-dir|-d)=(.+)$/', $a, $m ) ) {
		$workdir = $m[1];
		continue;
	}
	if ( ( '--working-dir' === $a || '-d' === $a ) && isset( $args[ $i + 1 ] ) ) {
		$workdir   = $args[ $i + 1 ];
		$skip_next = true;
		continue;
	}
	if ( '' !== $a && '-' === $a[0] ) {
		continue;
	}
	$positional[] = $a;
}
$composer_json = is_file( $workdir . '/composer.json' ) ? file_get_contents( $workdir . '/composer.json' ) : null;

file_put_contents(
	$log,
	json_encode(
		[
			'tool'          => 'composer',
			'argv'          => $args,
			'cwd'           => getcwd(),
			'workdir'       => $workdir,
			'composer_json' => $composer_json,
			// Every COMPOSER* variable the child inherited, so tests can check
			// the probe environment is isolated (SEC-2).
			'composer_env'  => array_filter(
				getenv(),
				static fn( $k ) => 0 === strpos( (string) $k, 'COMPOSER' ),
				ARRAY_FILTER_USE_KEY
			),
		]
	) . "\n",
	FILE_APPEND
);

$out = static function ( string $stdout, string $stderr, int $code ) {
	fwrite( STDOUT, $stdout );
	fwrite( STDERR, $stderr );
	exit( $code );
};

if ( in_array( '--version', $args, true ) || in_array( '-V', $args, true ) ) {
	$out( "Composer version 2.10.2 2026-09-01 12:00:00\n", '', 0 );
}

$command = $positional[0] ?? '';

if ( 'show' === $command ) {
	$show = $scenario['show'] ?? [ 'exit' => 0 ];
	if ( 0 !== (int) $show['exit'] ) {
		$out( '', $show['stderr'] ?? "\n  [Composer\\Downloader\\TransportException]\n  curl error 6 while downloading https://repo.packagist.org/p2/onelogin/php-saml.json: Could not resolve host: repo.packagist.org\n\n", (int) $show['exit'] );
	}
	if ( isset( $show['stdout'] ) ) {
		$out( (string) $show['stdout'], '', 0 );
	}
	$pkg      = $positional[1] ?? '';
	if ( isset( $positional[2] ) ) {
		// Details of one exact release (Composer's `show -a <pkg> <version>`).
		$one      = ltrim( (string) $positional[2], 'v' );
		$requires = [ 'robrichards/xmlseclibs' => '^3.1.5' ];
		if ( isset( $scenario['requires_php'][ $one ] ) ) {
			$requires = [ 'php' => (string) $scenario['requires_php'][ $one ] ] + $requires;
		}
		$out(
			json_encode(
				[
					'name'     => $pkg,
					'versions' => [ $positional[2] ],
					'requires' => $requires,
				],
				JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
			) . "\n",
			'',
			0
		);
	}
	$versions = 'onelogin/php-saml' === $pkg ? ( $scenario['versions'] ?? [] ) : [];
	$out(
		json_encode(
			[
				'name'        => $pkg,
				'description' => 'PHP SAML Toolkit',
				'versions'    => $versions,
			],
			JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
		) . "\n",
		'',
		0
	);
}

if ( 'require' !== $command ) {
	$out( '', "pa001 composer stub: unexpected command: " . implode( ' ', $args ) . "\n", 1 );
}

// Parse requirements: "pkg:ver", "pkg=ver", or "pkg" "ver".
$reqs  = [];
$items = array_slice( $positional, 1 );
for ( $i = 0; $i < count( $items ); $i++ ) {
	$item = $items[ $i ];
	if ( preg_match( '#^([a-z0-9_.-]+/[a-z0-9_.-]+)[:=](.+)$#i', $item, $m ) ) {
		$reqs[ strtolower( $m[1] ) ] = $m[2];
	} elseif ( preg_match( '#^[a-z0-9_.-]+/[a-z0-9_.-]+$#i', $item ) ) {
		$next = $items[ $i + 1 ] ?? null;
		if ( null !== $next && false === strpos( $next, '/' ) ) {
			$reqs[ strtolower( $item ) ] = $next;
			$i++;
		} else {
			$reqs[ strtolower( $item ) ] = '*';
		}
	}
}

$saml     = $reqs['onelogin/php-saml'] ?? null;
$xml      = $reqs['robrichards/xmlseclibs'] ?? null;
$preamble = "Loading composer repositories with package information\nUpdating dependencies\n";

if ( null === $saml ) {
	$out( '', "pa001 composer stub: require without onelogin/php-saml\n", 1 );
}

$locking = static function ( string $saml_version, string $xml_version ) use ( $preamble ): string {
	return $preamble
		. "Lock file operations: 2 installs, 0 updates, 0 removals\n"
		. "  - Locking onelogin/php-saml ({$saml_version})\n"
		. "  - Locking robrichards/xmlseclibs ({$xml_version})\n"
		. "Installing dependencies from lock file (including require-dev)\n"
		. "Package operations: 2 installs, 0 updates, 0 removals\n";
};

if ( null === $xml && '*' === $saml ) {
	// Probe N version resolve: newest php-saml installable on the pinned platform.
	if ( isset( $scenario['resolve_n'] ) ) {
		$r = $scenario['resolve_n'];
		$out( $r['stdout'] ?? '', $r['stderr'] ?? '', (int) $r['exit'] );
	}
	$to = $scenario['resolve_n_to'] ?? null;
	if ( null === $to ) {
		$skip = array_map( static fn( $v ) => ltrim( (string) $v, 'v' ), $scenario['above_floor'] ?? [] );
		foreach ( $scenario['versions'] ?? [] as $v ) {
			$v = (string) $v;
			if ( ! preg_match( '/^v?\d+\.\d+\.\d+$/', $v ) || in_array( ltrim( $v, 'v' ), $skip, true ) ) {
				continue;
			}
			if ( null === $to || version_compare( ltrim( $v, 'v' ), ltrim( $to, 'v' ), '>' ) ) {
				$to = $v;
			}
		}
	}
	$out( "./composer.json has been updated\nRunning composer update onelogin/php-saml\n", $locking( (string) $to, '3.1.5' ), 0 );
}

if ( null === $xml ) {
	// Probe L version resolve: range-only require of php-saml.
	if ( isset( $scenario['resolve'] ) ) {
		$r = $scenario['resolve'];
		$out( $r['stdout'] ?? '', $r['stderr'] ?? '', (int) $r['exit'] );
	}
	$out( "./composer.json has been updated\nRunning composer update onelogin/php-saml\n", $locking( (string) $scenario['resolve_to'], '3.1.5' ), 0 );
}

$is_exact = (bool) preg_match( '/^v?\d+\.\d+\.\d+$/', $saml );
if ( ! $is_exact ) {
	// The range trap from the ticket: Composer falls back to an older
	// permissive release (3.8.1) and the require "succeeds".
	$out( '', $locking( '3.8.1', '4.0.0' ), 0 );
}

$norm      = ltrim( $saml, 'v' );
$normalize = static function ( array $list ): array {
	return array_map( static fn( $v ) => ltrim( (string) $v, 'v' ), $list );
};

if ( isset( $scenario['probe_override'][ $norm ] ) ) {
	$p = $scenario['probe_override'][ $norm ];
	$out( $p['stdout'] ?? '', $p['stderr'] ?? '', (int) $p['exit'] );
}

if ( in_array( $norm, $normalize( $scenario['allowed'] ?? [] ), true ) ) {
	$out( '', $locking( $saml, '4.0.0' ), 0 );
}

if ( in_array( $norm, $normalize( $scenario['versions'] ?? [] ), true ) ) {
	$out(
		'',
		$preamble
		. "Your requirements could not be resolved to an installable set of packages.\n\n"
		. "  Problem 1\n"
		. "    - Root composer.json requires onelogin/php-saml {$saml} -> satisfiable by onelogin/php-saml[{$saml}].\n"
		. "    - onelogin/php-saml {$saml} requires robrichards/xmlseclibs ^3.1.5 -> found robrichards/xmlseclibs[3.1.5] but it conflicts with your root composer.json require (^4).\n\n",
		2
	);
}

$out(
	'',
	$preamble
	. "Your requirements could not be resolved to an installable set of packages.\n\n"
	. "  Problem 1\n"
	. "    - Root composer.json requires onelogin/php-saml {$saml}, it could not be found in any version, there may be a typo in the package name.\n\n",
	2
);
