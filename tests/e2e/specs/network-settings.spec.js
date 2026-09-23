// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginLocally, wp, wpResult } = require( './helpers' );

const BASE = 'http://localhost:8094';
const CLI = 'cli-multisite';
const OPTION_NAME = 'vip_simple_saml_settings';
const SCREEN = `${ BASE }/wp-admin/network/settings.php`;

/**
 * Network Admin -> Settings on the multisite instance (network mode). Core
 * does not run register_setting() sanitizers on this screen; the plugin's
 * own update_wpmu_options handler (Admin\save_network_settings(), behind
 * core's `siteoptions` nonce) is the only thing that saves the VIP SSO
 * fields here. settings-ui.spec.js covers the single-site Settings API path;
 * this is the other one.
 */
test.describe( 'VIP SSO settings on Network Admin -> Settings', () => {
	let original = null;

	test.beforeAll( () => {
		const result = wpResult( CLI, `site option get ${ OPTION_NAME } --format=json` );
		original = result.code === 0 ? result.out.trim().split( '\n' ).pop() : null;
	} );

	test.afterAll( () => {
		// Belt and braces behind the in-test UI revert: put the network option
		// back exactly as this spec found it.
		if ( original ) {
			wp( CLI, `site option update ${ OPTION_NAME } '${ original }' --format=json` );
		} else {
			try { wp( CLI, `site option delete ${ OPTION_NAME }` ); } catch ( e ) { /* already absent */ }
		}
	} );

	test( 'fields save through the siteoptions path, persist as a network option, and revert', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( SCREEN );

		await expect( page.getByRole( 'heading', { name: 'VIP SSO' } ) ).toBeVisible();
		// Env-locked here too (VIP_SAML_ROLE_MAP is set on this instance),
		// row controls included.
		await expect( page.locator( '#vip-sso-role-map input' ).first() ).toBeDisabled();
		await expect( page.locator( '#vip-sso-role-map .vip-sso-remove-row' ).first() ).toBeDisabled();
		await expect( page.locator( '#vip-sso-add-row' ) ).toBeDisabled();
		// Same section order as single site: VIP SSO renders above upstream's
		// SSO Configuration, and the description says so.
		const vipBox = await page.getByRole( 'heading', { name: 'VIP SSO', exact: true } ).boundingBox();
		const upstreamBox = await page.getByRole( 'heading', { name: 'SSO Configuration', exact: true } ).boundingBox();
		expect( vipBox.y ).toBeLessThan( upstreamBox.y );
		await expect( page.getByText( 'User provisioning and role mapping for SAML SSO.' ) ).toContainText( 'SSO Configuration section below' );
		// The multisite-only field renders on a network.
		await expect( page.locator( `input[name="${ OPTION_NAME }[add_users_to_site]"]` ) ).toBeVisible();

		await page.locator( `input[name="${ OPTION_NAME }[attr_first_name]"]` ).fill( 'givenName' );
		await page.locator( `input[name="${ OPTION_NAME }[attr_last_name]"]` ).fill( 'sn' );
		await page.locator( `select[name="${ OPTION_NAME }[default_role]"]` ).selectOption( 'author' );
		await page.locator( `input[name="${ OPTION_NAME }[add_users_to_site]"]` ).uncheck();

		await page.locator( '#submit' ).click();
		await page.waitForURL( /network\/settings\.php\?updated=true/ );

		await page.goto( SCREEN );
		await expect( page.locator( `input[name="${ OPTION_NAME }[attr_first_name]"]` ) ).toHaveValue( 'givenName' );
		await expect( page.locator( `input[name="${ OPTION_NAME }[attr_last_name]"]` ) ).toHaveValue( 'sn' );
		await expect( page.locator( `select[name="${ OPTION_NAME }[default_role]"]` ) ).toHaveValue( 'author' );
		await expect( page.locator( `input[name="${ OPTION_NAME }[add_users_to_site]"]` ) ).not.toBeChecked();

		// Stored network-wide (sanitized), not as the main site's option.
		const saved = JSON.parse( wp( CLI, `site option get ${ OPTION_NAME } --format=json` ).trim().split( '\n' ).pop() );
		expect( saved ).toMatchObject( { attr_first_name: 'givenName', attr_last_name: 'sn', default_role: 'author', add_users_to_site: false } );
		expect( wpResult( CLI, `option get ${ OPTION_NAME }` ).code, 'nothing written to the main site option' ).not.toBe( 0 );

		// Revert through the same screen.
		await page.locator( `input[name="${ OPTION_NAME }[attr_first_name]"]` ).fill( '' );
		await page.locator( `input[name="${ OPTION_NAME }[attr_last_name]"]` ).fill( '' );
		await page.locator( `select[name="${ OPTION_NAME }[default_role]"]` ).selectOption( '' );
		await page.locator( `input[name="${ OPTION_NAME }[add_users_to_site]"]` ).check();
		await page.locator( '#submit' ).click();
		await page.waitForURL( /network\/settings\.php\?updated=true/ );

		const reverted = JSON.parse( wp( CLI, `site option get ${ OPTION_NAME } --format=json` ).trim().split( '\n' ).pop() );
		expect( reverted ).toMatchObject( { attr_first_name: '', attr_last_name: '', default_role: '', add_users_to_site: true } );
	} );

	test( 'a POST without the siteoptions nonce saves nothing', async ( { page } ) => {
		await loginLocally( page, BASE );
		const before = wpResult( CLI, `site option get ${ OPTION_NAME } --format=json` ).out;

		// The screen posts to itself; core's check_admin_referer( 'siteoptions' )
		// there is the gate save_network_settings() relies on.
		const response = await page.request.post( SCREEN, {
			form: { [ `${ OPTION_NAME }[default_role]` ]: 'administrator' },
			maxRedirects: 0,
		} );
		expect( response.status(), 'refused by the nonce check' ).toBeGreaterThanOrEqual( 400 );
		expect( wpResult( CLI, `site option get ${ OPTION_NAME } --format=json` ).out ).toBe( before );
	} );
} );
