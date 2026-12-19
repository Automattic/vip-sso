// @ts-check
const { test, expect } = require( '@playwright/test' );
const AxeBuilder = require( '@axe-core/playwright' ).default;
const { loginLocally, wp } = require( './helpers' );
const {
	setSettings,
	clearTwoFactorSettings,
	resetUser,
	seedTotp,
	signInToChallenge,
	provisionUser,
} = require( './two-factor' );

/**
 * 0.17.0, plan 11 spec 16: WCAG 2.2 AA (axe, tags wcag2a to wcag22aa) for the screens this
 * release adds, on the default instance (8090) and the network settings (8094): the settings
 * field (unchecked and checked, with its two radio groups), the challenge page, and the
 * refusal page an unenrolled user gets. The user-edit row and the setup page are in
 * two-factor-unenrolled.spec.js, where the setup pass exists.
 *
 * What axe may ignore is only markup this plugin does not render (the admin bar, Query
 * Monitor, the VIP "A8C Debug" badge), as accessibility.spec.js does. The challenge page
 * carries Two Factor's own provider markup inside our form; a violation there is still
 * reported, because the page is ours.
 */
const BASE = 'http://localhost:8090';
const CLI = 'cli';
const TAGS = [ 'wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa' ];

async function expectClean( page, label ) {
	const results = await new AxeBuilder( { page } )
		.withTags( TAGS )
		.exclude( '#wp-admin-bar-query-monitor' )
		.exclude( '#wp-admin-bar-root-default' )
		.analyze();
	const ours = results.violations
		.map( ( v ) => ( { id: v.id, nodes: v.nodes.filter( ( n ) => ! n.html.includes( 'a8c-debug' ) ).map( ( n ) => n.target.join( ' ' ) ) } ) )
		.filter( ( v ) => v.nodes.length );
	expect( ours, `${ label }: axe WCAG 2.2 AA violations` ).toEqual( [] );
}

test.describe.configure( { mode: 'serial' } );

/** @type {{ enrolled: number, bare: number }} */
const ids = { enrolled: 0, bare: 0 };

function reset() {
	try { clearTwoFactorSettings( CLI ); } catch ( e ) { /* best effort */ }
	try { wp( CLI, 'option delete e2e_2fa_enforce' ); } catch ( e ) { /* absent */ }
	for ( const id of Object.values( ids ) ) {
		if ( id ) {
			resetUser( CLI, id );
		}
	}
}

test.beforeAll( async ( { browser, request } ) => {
	reset();
	ids.enrolled = await provisionUser( browser, request, { base: BASE, cli: CLI, username: 'admin-sso-user', groups: [ 'CMS-Admins' ] } );
	ids.bare = await provisionUser( browser, request, { base: BASE, cli: CLI, username: 'telemetry-user', groups: [ 'CMS-Editors' ] } );
} );

test.afterAll( () => {
	reset();
} );

test( 'the settings field, off and on, on the single-site and network screens', async ( { page } ) => {
	await loginLocally( page, BASE );
	for ( const on of [ false, true ] ) {
		setSettings( CLI, { require_2fa: on ? true : null, two_factor_scope: on ? 'admins' : null, two_factor_unenrolled: on ? 'enroll' : null } );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		await expect( page.locator( '#vip-sso-require-2fa' ) ).toBeVisible();
		await expect( page.locator( '#vip-sso-require-2fa' ), 'a checkbox with a visible label' ).toHaveAccessibleName( /Require WordPress two-factor authentication after SSO sign-in/ );
		await expect( page.getByRole( 'radio', { name: 'Everyone who signs in with SSO' } ) ).toBeVisible();
		await expect( page.getByRole( 'radio', { name: /Refuse sign-in until an administrator allows setup/ } ) ).toBeVisible();
		await expectClean( page, `Settings > General, two-factor field ${ on ? 'on' : 'off' }` );
	}

	// Leave nothing behind: the loop's last pass set scope `admins` and mode `enroll`, which would
	// turn the next test's refusal into a normal sign-in for the unenrolled editor.
	setSettings( CLI, { require_2fa: null, two_factor_scope: null, two_factor_unenrolled: null } );

	const network = await page.context().newPage();
	await loginLocally( network, 'http://localhost:8094' );
	await network.goto( 'http://localhost:8094/wp-admin/network/settings.php' );
	await expect( network.locator( '#vip-sso-require-2fa' ) ).toBeVisible();
	await expectClean( network, 'Network Admin > Settings, two-factor field' );
} );

test( 'the challenge page, and the refusal page for a user with no factor', async ( { page, browser } ) => {
	setSettings( CLI, { require_2fa: true, two_factor_scope: null, two_factor_unenrolled: null } );
	seedTotp( CLI, ids.enrolled );

	await signInToChallenge( page, BASE, 'admin-sso-user' );
	await expect( page.getByLabel( 'Authentication Code:' ) ).toBeVisible();
	await expectClean( page, 'the challenge page' );

	// A user with no factor and no pass: the ACS refusal page (403).
	const context = await browser.newContext();
	try {
		const refused = await context.newPage();
		await refused.goto( `${ BASE }/wp-login.php` );
		await refused.locator( '#login-via-sso' ).click();
		await refused.waitForURL( /localhost:8091/, { timeout: 15000 } );
		const verify = refused.waitForResponse( ( r ) => r.url().includes( '/sso/verify' ) && 'POST' === r.request().method(), { timeout: 20000 } );
		await refused.locator( '#username' ).fill( 'telemetry-user' );
		await refused.locator( '#password' ).fill( 'editor-pass' );
		await refused.locator( '#kc-login' ).click();
		expect( ( await verify ).status() ).toBe( 403 );
		await expect( refused.getByText( 'this sign-in could not be completed' ) ).toBeVisible();
		await expectClean( refused, 'the refusal page' );
	} finally {
		await context.close();
	}
} );
