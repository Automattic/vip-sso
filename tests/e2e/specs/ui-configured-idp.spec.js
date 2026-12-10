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
	// PA-vip-sso-152: the IdP administrator imports the SP metadata first, so
	// it is served before any IdP metadata is saved (src/sp-metadata.php).
	test( 'unconfigured, the SP metadata endpoint serves the SP half and nothing else answers', async ( { page, request } ) => {
		resetUiConfiguredInstance(); // idempotent against a stack a prior run configured

		for ( const path of [ '/sso/metadata/', '/sso/metadata' ] ) {
			const response = await request.get( `${ BASE }${ path }` );
			expect( response.status(), `${ path }: served with no IdP configured` ).toBe( 200 );
			expect( response.headers()[ 'content-type' ] ).toContain( 'text/xml' );
			expect( response.headers()[ 'cache-control' ] || '', 'never page-cached' ).toContain( 'no-cache' );

			const xml = await response.text();
			expect( xml ).toMatch( /<md:EntityDescriptor\b[^>]*\bentityID="http:\/\/localhost:8095\/"/ );
			expect( xml, 'the ACS URL has no trailing slash' ).toMatch( /<md:AssertionConsumerService\b[^>]*\bLocation="http:\/\/localhost:8095\/sso\/verify"/ );
			expect( xml ).toMatch( /<md:SingleLogoutService\b[^>]*\bLocation="http:\/\/localhost:8095\/sso\/sls"/ );
			expect( xml, 'the covering signature mode is the default (PA-vip-sso-177)' ).toMatch( /<md:SPSSODescriptor\b[^>]*\bWantAssertionsSigned="false"/ );
			expect( xml, 'no IdP data' ).not.toContain( 'IDPSSODescriptor' );
			// PA-vip-sso-180: with no operator keypair the managed encryption certificate is published, for encryption only.
			expect( xml, 'the managed encryption key is published' ).toMatch( /<md:KeyDescriptor\b[^>]*use="encryption"/ );
			// PA-vip-sso-191: no operator keypair, so the separate managed signing key is published for signing only.
			expect( ( xml.match( /<md:KeyDescriptor\b[^>]*use="signing"/g ) || [] ).length, 'the managed signing key is published for signing' ).toBe( 1 );
			expect( xml, 'requests are signed' ).toMatch( /<md:SPSSODescriptor\b[^>]*\bAuthnRequestsSigned="true"/ );
		}

		// Sign-in still has nothing to work with: the not-configured answer (400 since PA-vip-sso-198).
		const login = await request.get( `${ BASE }/sso/login/`, { maxRedirects: 0 } );
		expect( login.ok(), '/sso/login without an IdP' ).toBe( false );
		expect( login.status() ).toBe( 400 );
		expect( await login.text() ).toContain( 'Single sign-on is not configured.' );

		const verify = await request.post( `${ BASE }/sso/verify`, { form: { SAMLResponse: 'eA==' }, maxRedirects: 0 } );
		expect( verify.ok(), '/sso/verify without an IdP' ).toBe( false );
		expect( verify.status() ).toBe( 400 );
		expect( await verify.text() ).toContain( 'Single sign-on is not configured.' );

		// The settings screen hands the IdP administrator the same ACS URL.
		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		await expect( page.locator( 'code', { hasText: /^http:\/\/localhost:8095\/sso\/verify$/ } ) ).toBeVisible();
		await page.context().clearCookies();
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
		const configured = await metadata.text();
		expect( configured ).toContain( 'EntityDescriptor' );
		// PA-vip-sso-152: the same entity ID and ACS URL the SP-only document gave the IdP.
		expect( configured ).toMatch( /<md:EntityDescriptor\b[^>]*\bentityID="http:\/\/localhost:8095\/"/ );
		expect( configured ).toMatch( /<md:AssertionConsumerService\b[^>]*\bLocation="http:\/\/localhost:8095\/sso\/verify"/ );

		await page.context().clearCookies();
		await loginViaKeycloak( page, BASE, 'editor-user' );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
		// No role map configured on this instance: default role, no Posts menu.
		await expect( page.locator( '#adminmenu' ) ).not.toContainText( 'Posts' );
	} );
} );
