// @ts-check
// The one place the suite resolves Playwright: the copy tests/e2e installs.
const path = require( 'path' );

module.exports = require( require.resolve( '@playwright/test', { paths: [ path.join( __dirname, '..', '..', 'e2e', 'node_modules' ) ] } ) );
