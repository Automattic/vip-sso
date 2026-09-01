// @ts-check
const { defineConfig } = require( '@playwright/test' );

module.exports = defineConfig( {
	testDir: './specs',
	fullyParallel: false,
	retries: 0,
	workers: 1,
	reporter: [ [ 'list' ], [ 'html', { open: 'never', outputFolder: 'playwright-report' } ] ],
	use: {
		baseURL: 'http://localhost:8090',
		trace: 'retain-on-failure',
	},
} );
