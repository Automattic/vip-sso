// @ts-check
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { wp, lastLine, eventsSince, auditEvents, deleteWpUser } = require( '../lib/stack' );
const { signInToAcs, hasSession, expectRefusedAt } = require( '../lib/okta-login' );
const { SITE_A, SITE_B, SITE_B_FLAG, CLI, WEB, idpOf, setSite, configurePersite, resetPersite } = require( '../lib/persite' );

const loaded = loadState();
const S = loaded.state;
const why = skipReason( loaded, { apps: [ 'site-a', 'site-b' ], users: [ 'editor', 'admin' ] } );

const IDENTITY_UNIFORM = 'This sign-in could not be matched to an account.';
const RESPONSE_UNIFORM = 'The sign-in response could not be accepted.';
const IDP_META = '_vip_saml_name_id_idp';

/**
 * Per-site multisite (8200, VIP_SAML_NETWORK_MODE=false). Site A trusts the
 * Okta app `site-a`, site B the app `site-b`: different issuer, SSO URL and
 * certificate. Modeled on cross-idp-refusal in tests/e2e, with two Okta apps
 * in place of two Keycloak realms. Every test user is assigned to both apps,
 * so the same email is asserted by both identity providers.
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Okta: per-site multisite', () => {
	test.skip( Boolean( why ), why );

	/** @type {import('@playwright/test').BrowserContext} */
	let ctxA;
	/** @type {import('@playwright/test').Page} */
	let pageA;
	let idEditor = 0;

	test.beforeAll( async ( { browser } ) => {
		configurePersite( S );
		deleteWpUser( CLI, S.users.editor.login, true );
		deleteWpUser( CLI, S.users.admin.login, true );
		ctxA = await browser.newContext();
		pageA = await ctxA.newPage();
	} );

	test.afterAll( async () => {
		if ( ctxA ) {
			await ctxA.close();
		}
		deleteWpUser( CLI, S.users.editor.login, true );
		deleteWpUser( CLI, S.users.admin.login, true );
		resetPersite();
	} );

	test( 'site A signs in its own user: the account is bound to the site-a app issuer', async () => {
		const response = await signInToAcs( pageA, SITE_A, S.users.editor );
		expect( response.status(), 'site A accepts its Okta user' ).toBeLessThan( 400 );
		await pageA.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
		await expect( pageA.locator( '#wpadminbar' ) ).toBeVisible();

		idEditor = Number( lastLine( wp( CLI, `user get ${ S.users.editor.login } --field=ID` ) ) );
		expect( idEditor, 'the account exists' ).toBeGreaterThan( 0 );
		expect( lastLine( wp( CLI, `user meta get ${ idEditor } ${ IDP_META }` ) ), 'bound to the site-a issuer' ).toBe( S.apps[ 'site-a' ].issuer );
	} );

	test( 'site B signs in its own user: the account is bound to the site-b app issuer', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			const response = await signInToAcs( page, SITE_B, S.users.admin );
			expect( response.status(), 'site B accepts its Okta user' ).toBeLessThan( 400 );
			await page.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

			const id = Number( lastLine( wp( CLI, `user get ${ S.users.admin.login } --field=ID` ) ) );
			expect( lastLine( wp( CLI, `user meta get ${ id } ${ IDP_META }` ) ), 'bound to the site-b issuer' ).toBe( S.apps[ 'site-b' ].issuer );
			expect( lastLine( wp( CLI, `${ SITE_B_FLAG } user get ${ id } --field=roles` ) ), 'the admins group maps to administrator on site B' ).toBe( 'administrator' );
		} finally {
			await ctx.close();
		}
	} );

	test( 'a user bound through site A is refused on site B with identity_refused / mismatch idp', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			const before = auditEvents( WEB ).length;
			const response = await signInToAcs( page, SITE_B, S.users.editor );
			await expectRefusedAt( page, response, IDENTITY_UNIFORM );

			const events = await eventsSince( WEB, before );
			const refused = events.filter( ( e ) => 'identity_refused' === e.event );
			expect( refused.length, 'exactly one identity_refused line' ).toBe( 1 );
			expect( refused[ 0 ].reason ).toBe( 'identity_mismatch' );
			expect( refused[ 0 ].mismatch ).toBe( 'idp' );
			expect( refused[ 0 ].user_id ).toBe( idEditor );
			expect( JSON.stringify( events ).includes( S.users.editor.login ), 'no audit line carries the address' ).toBe( false );

			expect( lastLine( wp( CLI, `user meta get ${ idEditor } ${ IDP_META }` ) ), 'the binding still records site A' ).toBe( S.apps[ 'site-a' ].issuer );
			await pageA.goto( `${ SITE_A }/wp-admin/` );
			await expect( pageA.locator( '#wpadminbar' ), 'the site-A browser is still signed in' ).toBeVisible();
		} finally {
			await ctx.close();
		}
	} );

	// The review's point 3: an app's issuer and certificate are its own. Site
	// B is given site A's issuer and certificate (its SSO URL stays site-b's,
	// so Okta really answers site B); the site-b response then fails the
	// issuer or signature check, with the uniform message.
	test( 'site B configured with site A\'s issuer and certificate fails the signature or issuer check', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			setSite( SITE_B_FLAG, idpOf( S.apps[ 'site-b' ], { issuer: S.apps[ 'site-a' ].issuer, certs: [ S.apps[ 'site-a' ].cert || S.apps[ 'site-a' ].certs[ 0 ] ] } ) );
			const page = await ctx.newPage();
			const before = auditEvents( WEB ).length;
			const response = await signInToAcs( page, SITE_B, S.users.admin );
			await expectRefusedAt( page, response, RESPONSE_UNIFORM );

			const events = await eventsSince( WEB, before );
			const refused = events.filter( ( e ) => 'sign_in_response_refused' === e.event ).map( ( e ) => `${ e.reason }:${ e.error }` );
			test.info().annotations.push( { type: 'refusal', description: refused.join( ' ' ) } );
			expect( refused.join( ' ' ), 'refused for the signature or the issuer' ).toMatch( /upstream_refusal:\w*(signature|issuer)/ );
			expect( await hasSession( ctx ) ).toBe( false );
		} finally {
			setSite( SITE_B_FLAG, idpOf( S.apps[ 'site-b' ] ) );
			await ctx.close();
		}
	} );
} );
