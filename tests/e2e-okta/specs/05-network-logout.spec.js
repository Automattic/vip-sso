// @ts-check
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { deleteWpUser } = require( '../lib/stack' );
const { loginViaOkta, startSignIn, completeAtOkta } = require( '../lib/okta-login' );
const { logoutRoundTrip, expectSessionGone, expectOktaFormAgain } = require( '../lib/logout' );

const MAIN = 'http://localhost:8194';
const SUB = 'http://sub.localhost:8194';
const CLI = 'cli-network';

const loaded = loadState();
const S = loaded.state;
const why = skipReason( loaded, { apps: [ 'network' ], users: [ 'editor' ] } ) || ( S && S.apps.network.sloUrl ? '' : 'Okta SLO is not configured for the network app (no sloUrl in the state file; run okta.mjs setup with .state/sp.crt present, or refresh)' );

/**
 * Network multisite (8194), one Okta app `network`. The main site is the only
 * SP, so the LogoutResponse always goes to the main-site /sso/sls, also when
 * the sign-out starts on sub.localhost. Modeled on logout.spec.js in tests/e2e.
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Okta: network multisite logout', () => {
	test.skip( Boolean( why ), why );

	test( 'SP-initiated logout from the main site completes: LogoutResponse POSTed to /sso/sls, home, sessions gone, Okta form again', async ( { page } ) => {
		deleteWpUser( CLI, S.users.editor.login, true );
		await loginViaOkta( page, MAIN, S.users.editor );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

		await logoutRoundTrip( page, { site: MAIN, slsOrigin: MAIN, sloUrl: S.apps.network.sloUrl, home: MAIN } );
		await expectSessionGone( page, MAIN );
		await expectOktaFormAgain( page, MAIN );
	} );

	test( 'SP-initiated logout from sub.localhost:8194 is answered at the main-site /sso/sls and ends the session', async ( { page } ) => {
		await page.context().clearCookies();
		await startSignIn( page, SUB );
		await completeAtOkta( page, S.users.editor );
		await page.waitForURL( /sub\.localhost:8194\/wp-admin\//, { timeout: 40000 } );
		await expect( page.locator( '#wpadminbar' ), 'signed in on the subsite' ).toBeVisible();

		// The LogoutResponse comes back to the main site (the network's only SP), which sends the browser home.
		await logoutRoundTrip( page, { site: SUB, slsOrigin: MAIN, sloUrl: S.apps.network.sloUrl, home: MAIN } );
		await expectSessionGone( page, SUB );
		await expectSessionGone( page, MAIN );
		await expectOktaFormAgain( page, SUB );
	} );
} );
