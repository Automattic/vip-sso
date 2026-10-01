#!/usr/bin/env php
<?php
/**
 * PA-vip-sso-001 acceptance stub for `git`.
 *
 * Answers `git ls-remote --tags --refs <url>` from the fixture scenario's
 * `tags` list (or fails like an unreachable GitHub when `git.exit` is set).
 * Any other git call is unexpected for the drift checker and fails loudly.
 */

$scenario = json_decode( (string) file_get_contents( (string) getenv( 'PA001_STUB_SCENARIO' ) ), true );
$args     = array_slice( $argv, 1 );

file_put_contents(
	(string) getenv( 'PA001_STUB_LOG' ),
	json_encode(
		[
			'tool' => 'git',
			'argv' => $args,
			'cwd'  => getcwd(),
		]
	) . "\n",
	FILE_APPEND
);

if ( ! in_array( 'ls-remote', $args, true ) ) {
	fwrite( STDERR, 'pa001 git stub: unexpected git call: ' . implode( ' ', $args ) . "\n" );
	exit( 1 );
}

$git = $scenario['git'] ?? [ 'exit' => 0 ];
if ( 0 !== (int) $git['exit'] ) {
	fwrite( STDERR, $git['stderr'] ?? "fatal: unable to access 'https://github.com/humanmade/wp-simple-saml.git/': Could not resolve host: github.com\n" );
	exit( (int) $git['exit'] );
}

foreach ( $scenario['tags'] ?? [] as $tag ) {
	fwrite( STDOUT, sha1( (string) $tag ) . "\trefs/tags/{$tag}\n" );
}
exit( 0 );
