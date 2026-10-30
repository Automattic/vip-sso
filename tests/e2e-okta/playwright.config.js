// @ts-check
// Opt-in Okta suite (PA-vip-sso-141). @playwright/test is resolved from
// tests/e2e/node_modules so the suite adds no dependency of its own.
const path = require( 'path' );
const { defineConfig } = require( require.resolve( '@playwright/test', { paths: [ path.join( __dirname, '..', 'e2e', 'node_modules' ) ] } ) );

module.exports = defineConfig( {
	testDir: './specs',
	outputDir: './test-results',
	fullyParallel: false,
	retries: 0,
	workers: 1,
	timeout: 120000,
	expect: { timeout: 15000 },
	// No html reporter: step titles of a fill carry the value. The list
	// reporter prints test titles and assertion messages only.
	reporter: [ [ 'list' ] ],
	use: {
		baseURL: 'http://localhost:8190',
		// The Okta sign-in fills a real password. Trace, video and screenshots
		// would record it, so they stay off for the whole suite.
		trace: 'off',
		video: 'off',
		screenshot: 'off',
	},
} );
