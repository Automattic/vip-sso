// @ts-check
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { deleteWpUser, auditEvents, eventsSince } = require( '../lib/stack' );
const { signInToAcs } = require( '../lib/okta-login' );
const { logoutRoundTrip, expectSessionGone, expectOktaFormAgain, clearOktaCookies } = require( '../lib/logout' );
const { SITE_A, SITE_B, CLI, WEB, configurePersite, resetPersite } = require( '../lib/persite' );

const loaded = loadState();
const S = loaded.state;
const why = skipReason( loaded, { apps: [ 'site-a', 'site-b' ], users: [ 'editor', 'admin' ] } )
	|| ( S.apps[ 'site-a' ].sloUrl && S.apps[ 'site-b' ].sloUrl ? '' : 'Okta SLO is not configured for site-a and site-b (no sloUrl in the state file; run okta.mjs setup with .state/sp.crt present, or refresh)' );

/**
 * Per-site multisite (8200). Each site logs out against its own Okta app
 * (site A: app site-a, site B: app site-b). Users are assigned to both apps;
 * editor signs in on site A, admin on site B.
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Okta: per-site multisite logout', () => {
	test.skip( Boolean( why ), why );

	test.beforeAll( () => {
		configurePersite( S );
		deleteWpUser( CLI, S.users.editor.login, true );
		deleteWpUser( CLI, S.users.admin.login, true );
	} );

	test.afterAll( () => {
		deleteWpUser( CLI, S.users.editor.login, true );
		deleteWpUser( CLI, S.users.admin.login, true );
		resetPersite();
	} );

	test( 'logout on site A completes against the site-a app', async ( { page } ) => {
		await signInToAcs( page, SITE_A, S.users.editor );
		await page.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
		await logoutRoundTrip( page, { site: SITE_A, slsOrigin: SITE_A, sloUrl: S.apps[ 'site-a' ].sloUrl, home: SITE_A } );
		await expectSessionGone( page, SITE_A );
		await expectOktaFormAgain( page, SITE_A );
	} );

	test( 'logout on site B completes against the site-b app', async ( { page } ) => {
		await signInToAcs( page, SITE_B, S.users.admin );
		await page.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
		await logoutRoundTrip( page, { site: SITE_B, slsOrigin: SITE_B, sloUrl: S.apps[ 'site-b' ].sloUrl, home: SITE_B } );
		await expectSessionGone( page, SITE_B );
		await expectOktaFormAgain( page, SITE_B );
	} );

	// One browser holds both host-only WordPress sessions (localhost and
	// sub.localhost): editor on site A, admin on site B. The Okta session is
	// swapped between the two sign-ins, so each site really gets its own user.
	test( 'a logout on site A does not end the session on site B held by a different user', async ( { page } ) => {
		const context = page.context();
		await signInToAcs( page, SITE_A, S.users.editor );
		await page.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
		await clearOktaCookies( context );
		await signInToAcs( page, SITE_B, S.users.admin );
		await page.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
		const hosts = ( await context.cookies() ).filter( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ).map( ( c ) => c.domain ).sort();
		expect( hosts, 'two host-only sessions in one browser' ).toEqual( [ 'localhost', 'sub.localhost' ] );

		await page.goto( `${ SITE_A }/wp-admin/` );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

		// Okta may answer a LogoutRequest for the editor while the live Okta
		// session is the admin's, so the round trip is not required to finish at
		// the home page. Record where the browser ended instead.
		const before = auditEvents( WEB ).length;
		const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
		expect( href, 'the admin bar has a Log Out link' ).toContain( 'action=logout' );
		await page.goto( /** @type {string} */ ( href ) ).catch( () => null );
		await page.waitForTimeout( 8000 ); // let the redirect chain settle
		const end = new URL( page.url() );
		const visible = ( await page.locator( 'body' ).innerText().catch( () => '' ) ).replace( /\s+/g, ' ' ).trim().slice( 0, 300 );
		test.info().annotations.push( { type: 'logout-ended-at', description: `${ end.host }${ end.pathname }` } );
		test.info().annotations.push( { type: 'logout-visible-text', description: visible || '(none)' } );
		const events = await eventsSince( WEB, before );
		test.info().annotations.push( { type: 'logout-audit', description: events.map( ( e ) => [ e.event, e.reason, e.error ].filter( Boolean ).join( ':' ) ).join( ' ' ) || '(no audit lines)' } );
		if ( end.origin === SITE_A && end.pathname.includes( '/sso/sls' ) ) {
			test.info().annotations.push( { type: 'finding', description: 'the plugin ended on /sso/sls instead of the home page; see logout-audit' } );
		}

		// What the plugin controls: site A's session is gone, site B's is not.
		const cookies = ( await context.cookies() ).filter( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ).map( ( c ) => c.domain );
		expect( cookies, 'the site A cookie is gone' ).not.toContain( 'localhost' );
		await expectSessionGone( page, SITE_A );
		await page.goto( `${ SITE_B }/wp-admin/` );
		await expect( page, 'site B still has its session' ).toHaveURL( /\/wp-admin\// );
		await expect( page.locator( '#wpadminbar' ), 'and it is still signed in' ).toBeVisible();
	} );
} );
