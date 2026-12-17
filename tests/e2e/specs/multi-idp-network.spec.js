// @ts-check
const { test, expect } = require( '@playwright/test' );
const { wp } = require( './helpers' );
const {
	REALM_B, ENTITY_B, B_DOMAIN, IDP_META, NAMES, HAS,
	ensureClient, removeClient, createKcUser, removeKcUser, entryB, setIdps, clearIdps,
	userId, userMeta, removeWpUser, eventsDuring, offeredKeys,
} = require( './multi-idp' );

/**
 * 0.18.0 (plan 3.4 and 10.2; PA-vip-sso-219): network mode. `wordpress-multisite` (8094, the subdomain
 * network, network mode) trusts realm vip-e2e (A) as its primary, network-wide, by constants. Realm
 * vip-e2e-b (B) is stored as the network option and offered on the subsite (sub.localhost:8094) only.
 *
 *  - the subsite's login form lists both IdPs; the main site's shows today's single button and a start
 *    with no key goes straight to A, because B is not offered there;
 *  - naming B on the main site is refused `idp_not_offered`;
 *  - a sign-in through B started on the subsite is answered at the main site's ACS (the only one the
 *    network has), forwarded to the subsite and consumed there: the account exists, is a member of
 *    the subsite, and is bound to B.
 *
 * Everything is removed afterwards, including the network option (8094 belongs to other specs).
 */

const NET = 'http://localhost:8094';
const SUB = 'http://sub.localhost:8094';
const CLI = 'cli-multisite';
const WEB = 'wordpress-multisite';
const B_USER = 'mi-net-b';
const B_EMAIL = `mi-net-b@${ B_DOMAIN }`;

test.describe.configure( { mode: 'serial' } );
test.skip( ! HAS.registry || ! HAS.pipeline || ! HAS.chooser, 'the registry (PA-213), pipeline (PA-214) or chooser (PA-216) is not in src/ yet' );

test.describe( 'Multi-IdP: network mode, B offered on one subsite', () => {
	let subId = 0;

	test.beforeAll( async ( { request } ) => {
		await ensureClient( request, REALM_B, NET );
		await createKcUser( request, REALM_B, B_USER, B_EMAIL );
		removeWpUser( B_EMAIL, CLI );
		const sites = JSON.parse( wp( CLI, 'site list --fields=blog_id,domain --format=json' ).trim().split( '\n' ).pop() );
		const sub = sites.find( ( s ) => String( s.domain ).startsWith( 'sub.localhost' ) );
		expect( sub, 'the e2e subsite exists' ).toBeTruthy();
		subId = Number( sub.blog_id );
		setIdps( [ await entryB( request, { sites: [ subId ] } ) ], { service: CLI, network: true } );
	} );

	test.afterAll( async ( { request } ) => {
		clearIdps( { service: CLI, network: true } );
		removeWpUser( B_EMAIL, CLI );
		await removeKcUser( request, REALM_B, B_USER );
		await removeClient( request, REALM_B, NET );
	} );

	test( 'the subsite offers both IdPs', async ( { page } ) => {
		await page.goto( `${ SUB }/wp-login.php` );
		expect( await offeredKeys( page ) ).toEqual( [ 'primary', 'brand-b' ] );
		await expect( page.locator( '#login-via-sso-brand-b' ) ).toHaveText( 'Sign in with Brand B staff' );
	} );

	test( 'the main site offers only the primary: today\'s button, and an unnamed start goes straight to A', async ( { page } ) => {
		await page.goto( `${ NET }/wp-login.php` );
		expect( await offeredKeys( page ) ).toEqual( [] );
		await expect( page.locator( '#login-via-sso' ) ).toHaveCount( 1 );

		await page.goto( `${ NET }/sso/login/` );
		await page.waitForURL( /localhost:8091\/realms\/vip-e2e\//, { timeout: 15000 } );
	} );

	test( 'naming B on the main site is refused idp_not_offered', async ( { request } ) => {
		test.skip( ! HAS.pipeline, 'the pipeline (PA-214) is not in src/ yet' );
		let status = 0;
		const events = await eventsDuring( async () => {
			status = ( await request.get( `${ NET }/sso/login/?vip_sso_idp=brand-b`, { maxRedirects: 0 } ) ).status();
		}, WEB );

		expect( status ).toBe( 400 );
		const refused = events.filter( ( e ) => NAMES.startRefused === e.event );
		expect( refused.length ).toBeGreaterThanOrEqual( 1 );
		expect( refused[ 0 ].reason ).toBe( NAMES.idpNotOffered );
	} );

	test( 'a sign-in through B started on the subsite is forwarded by the main site and consumed on the subsite', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			const events = await eventsDuring( async () => {
				await page.goto( `${ SUB }/wp-login.php` );
				const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ NET }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 40000 } );
				await page.locator( '#login-via-sso-brand-b' ).click();
				await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
				if ( await page.locator( '#username' ).count() ) {
					await page.locator( '#username' ).fill( B_USER );
					await page.locator( '#password' ).fill( 'editor-pass' );
					await page.locator( '#kc-login' ).click();
				}
				expect( ( await acs ).status(), 'the main site accepts and forwards' ).toBeLessThan( 400 );
				await page.waitForURL( /sub\.localhost:8094\/wp-admin\//, { timeout: 20000 } );
			}, WEB );

			const id = userId( B_EMAIL, CLI );
			expect( id, 'the account exists' ).toBeGreaterThan( 0 );
			expect( userMeta( id, IDP_META, CLI ), 'bound through B' ).toBe( ENTITY_B );
			expect( wp( CLI, `user list --blog_id=${ subId } --field=user_email` ), 'a member of the subsite' ).toContain( B_EMAIL );
			expect( events.filter( ( e ) => 'login' === e.event && 'brand-b' === e.idp ).length, 'a login line names brand-b' ).toBeGreaterThanOrEqual( 1 );
		} finally {
			await ctx.close();
		}
	} );
} );
