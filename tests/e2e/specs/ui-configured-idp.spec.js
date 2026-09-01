// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, loginViaKeycloak, loginLocally, resetUiConfiguredInstance } = require( './helpers' );

const BASE = 'http://localhost:8095';

/**
 * The instance with NO VIP_SAML_* constants at all: the IdP is configured
 * the way a non-config-as-code customer would do it, by pasting metadata
 * XML into upstream's settings screen. Every other spec uses env config,
 * which is also where this session's Admin\get_config() bug lived - so the
 * paste-box path was untested territory until this file.
 */
test.describe( 'UI-configured IdP (no env config)', () => {
	test( 'unconfigured, the SP metadata endpoint has nothing to serve', async ( { request } ) => {
		resetUiConfiguredInstance(); // idempotent against a stack a prior run configured
		const response = await request.get( `${ BASE }/sso/metadata/` );
		expect( response.ok(), 'no config: cannot build SP metadata yet' ).toBe( false );
	} );

	test( 'pasting IdP metadata and enabling the login link makes SSO work end to end', async ( { page, request } ) => {
		const descriptor = await ( await request.get( `${ KC }/realms/vip-e2e/protocol/saml/descriptor` ) ).text();
		expect( descriptor ).toContain( 'EntityDescriptor' );

		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		await page.locator( '#sso_idp_metadata' ).fill( descriptor );
		await page.locator( '#sso_enabled' ).selectOption( 'link' );
		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );

		// Upstream's own validation row should now report a parseable config.
		await expect( page.getByText( 'SSO Config validation' ) ).toBeVisible();

		const metadata = await request.get( `${ BASE }/sso/metadata/` );
		expect( metadata.ok(), 'SP metadata now builds from the pasted IdP config' ).toBe( true );
		expect( await metadata.text() ).toContain( 'EntityDescriptor' );

		await page.context().clearCookies();
		await loginViaKeycloak( page, BASE, 'editor-user' );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
		// No role map configured on this instance: default role, no Posts menu.
		await expect( page.locator( '#adminmenu' ) ).not.toContainText( 'Posts' );
	} );
} );
