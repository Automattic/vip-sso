// @ts-check
const { test, expect } = require( '@playwright/test' );
const AxeBuilder = require( '@axe-core/playwright' ).default;
const { loginLocally } = require( './helpers' );
const {
	BASE, REALM_A, REALM_B, ENTITY_B, B_DOMAIN, IDP_META, HAS,
	ensureClient, removeClient, createKcUser, removeKcUser, descriptorOf, clearIdps,
	userId, userMeta, removeWpUser, eventsDuring, startUrl, signIn, offeredKeys,
} = require( './multi-idp' );

/**
 * 0.18.0 (plan 10.2 "customer-style pass" and the axe line; PA-vip-sso-219): add an IdP the way a
 * customer does, through the screen, by pasting realm B's live descriptor, then sign in through it. Also
 * axe WCAG 2.2 AA on the chooser and on the admin page (a separate spec from accessibility.spec.js so the
 * two files do not collide; the same tags and the same exclusions).
 *
 * The screen is PA-vip-sso-217's (f39de65): /wp-admin/options-general.php?page=vip-sso-idps, form fields
 * #vip_sso_idp_<name>, buttons "Add identity provider" and "Confirm removal", row links "Edit" and "Remove",
 * result in the query (vip_sso_idp_result=saved|removed|refused; the notice itself is a one-use flash). The spec skips until
 * src/admin-idps.php exists.
 */

const PAGE = `${ BASE }/wp-admin/options-general.php?page=vip-sso-idps`;

const TAGS = [ 'wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa' ];
// The same documented false positives as accessibility.spec.js: core's admin bar and Query Monitor are excluded by selector.
// The VIP debug badge (a[title="Click to disable Debug Mode"]) has no class or tag of its own to exclude, so its nodes are
// filtered by their HTML, as two-factor-accessibility.spec.js does (verify 0.18.0 r2 R2-03).
const EXCLUDE = [ '#wp-admin-bar-query-monitor', '#wp-admin-bar-root-default' ];

async function expectNoViolations( page, label ) {
	let builder = new AxeBuilder( { page } ).withTags( TAGS );
	for ( const selector of EXCLUDE ) {
		builder = builder.exclude( selector );
	}
	const results = await builder.analyze();
	const violations = results.violations
		.map( ( v ) => ( { id: v.id, nodes: v.nodes.filter( ( n ) => ! n.html.includes( 'a8c-debug' ) ).map( ( n ) => n.target.join( ' ' ) ) } ) )
		.filter( ( v ) => v.nodes.length > 0 );
	expect( violations, `${ label }: axe WCAG 2.2 AA violations` ).toEqual( [] );
}

const B_USER = 'mi-adm-b';
const B_EMAIL = `mi-adm-b@${ B_DOMAIN }`;

test.describe.configure( { mode: 'serial' } );
test.skip( ! HAS.admin, 'the admin page (PA-217) is not in src/ yet' );

test.describe( 'Multi-IdP: the admin screen, customer style', () => {
	test.beforeAll( async ( { request } ) => {
		clearIdps();
		await ensureClient( request, REALM_A, BASE );
		await ensureClient( request, REALM_B, BASE );
		await createKcUser( request, REALM_B, B_USER, B_EMAIL );
		removeWpUser( B_EMAIL );
	} );

	test.afterAll( async ( { request } ) => {
		clearIdps();
		removeWpUser( B_EMAIL );
		await removeKcUser( request, REALM_B, B_USER );
		await removeClient( request, REALM_A, BASE );
		await removeClient( request, REALM_B, BASE );
	} );

	test( 'a site administrator adds realm B by pasting its descriptor, and the list shows it', async ( { page, request } ) => {
		await loginLocally( page, BASE );
		await page.goto( PAGE );
		await expect( page.getByRole( 'heading', { name: 'Add an identity provider' } ) ).toBeVisible();
		await expectNoViolations( page, 'admin page, empty list' );

		await page.locator( '#vip_sso_idp_label' ).fill( 'Brand B staff' );
		await page.locator( '#vip_sso_idp_key' ).fill( 'brand-b' );
		await page.locator( '#vip_sso_idp_metadata' ).fill( await descriptorOf( request, REALM_B ) );
		await page.locator( '#vip_sso_idp_domains' ).fill( B_DOMAIN );
		const events = await eventsDuring( async () => {
			await page.getByRole( 'button', { name: 'Add identity provider' } ).click();
			await page.waitForURL( /vip_sso_idp_result=saved/, { timeout: 15000 } );
		} );

		const row = page.getByRole( 'table', { name: 'Trusted identity providers' } ).getByRole( 'row', { name: /brand-b/ } );
		await expect( row, 'the list shows the new entry' ).toBeVisible();
		await expect( row ).toContainText( ENTITY_B );
		await expect( row ).toContainText( B_DOMAIN );
		await expectNoViolations( page, 'admin page, one IdP' );

		const changed = events.filter( ( e ) => 'idp_list_changed' === e.event );
		expect( changed.length, 'one idp_list_changed line' ).toBeGreaterThanOrEqual( 1 );
		expect( changed[ 0 ].action ).toBe( 'add' );
		expect( changed[ 0 ].key ).toBe( 'brand-b' );
		expect( JSON.stringify( events ), 'no line carries the pasted certificate' ).not.toContain( 'BEGIN CERTIFICATE' );
	} );

	test( 'adding the same key again is refused at save, with a refusal line and the list unchanged', async ( { page, request } ) => {
		await loginLocally( page, BASE );
		await page.goto( PAGE );
		await page.locator( '#vip_sso_idp_label' ).fill( 'Brand B again' );
		await page.locator( '#vip_sso_idp_key' ).fill( 'brand-b' );
		await page.locator( '#vip_sso_idp_metadata' ).fill( await descriptorOf( request, REALM_B ) );
		await page.locator( '#vip_sso_idp_domains' ).fill( 'other.test' );
		const events = await eventsDuring( async () => {
			await page.getByRole( 'button', { name: 'Add identity provider' } ).click();
			await page.waitForURL( /vip_sso_idp_result=refused/, { timeout: 15000 } );
		} );

		const refused = events.filter( ( e ) => 'idp_list_change_refused' === e.event );
		expect( refused.length ).toBeGreaterThanOrEqual( 1 );
		// A refused add is logged as the form action, `save` (docs/guides/audit-log.md: `save` or `remove`).
		expect( refused[ 0 ].action ).toBe( 'save' );
		expect( refused[ 0 ].key ).toBe( 'brand-b' );
		await expect( page.getByRole( 'table', { name: 'Trusted identity providers' } ).getByRole( 'row', { name: /Brand B again/ } ) ).toHaveCount( 0 );
	} );

	test( 'the login form now offers both IdPs (axe on the chooser) and a sign-in through B works', async ( { browser } ) => {
		test.skip( ! HAS.chooser, 'the chooser (PA-216) is not in src/ yet' );
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			await page.goto( `${ BASE }/sso/login/` );
			await expect( page ).toHaveURL( /action=vip-sso-choose/ );
			expect( await offeredKeys( page ) ).toEqual( [ 'primary', 'brand-b' ] );
			await expectNoViolations( page, 'chooser' );

			await signIn( page, startUrl( 'brand-b' ), B_USER );
			expect( userMeta( userId( B_EMAIL ), IDP_META ) ).toBe( ENTITY_B );
		} finally {
			await ctx.close();
		}
	} );

	test( 'removing the entry asks for a confirmation step, then the chooser is gone', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( PAGE );
		await page.getByRole( 'row', { name: /brand-b/ } ).getByRole( 'link', { name: 'Remove' } ).click();
		await expect( page.getByRole( 'heading', { name: 'Remove Brand B staff?' } ) ).toBeVisible();
		await expectNoViolations( page, 'admin page, remove confirmation' );

		const events = await eventsDuring( async () => {
			await page.getByRole( 'button', { name: 'Confirm removal' } ).click();
			await page.waitForURL( /vip_sso_idp_result=removed/, { timeout: 15000 } );
		} );
		await expect( page.getByRole( 'row', { name: /brand-b/ } ) ).toHaveCount( 0 );
		const changed = events.filter( ( e ) => 'idp_list_changed' === e.event );
		expect( changed[ 0 ] && changed[ 0 ].action ).toBe( 'remove' );

		await page.goto( `${ BASE }/wp-login.php` );
		expect( await offeredKeys( page ) ).toEqual( [] );
	} );
} );
