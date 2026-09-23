// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginLocally, wp } = require( './helpers' );

const BASE = 'http://localhost:8097';
const CLI = 'cli-dashboard';

/**
 * The Role mapping help text follows role management. On the Dashboard
 * instance VIP_SAML_MANAGE_ROLES is a real environment variable, so the
 * env-override fixture (fixtures/client-mu-env-override.php) can turn role
 * management off for a request without a restart. With it off, no mapping
 * row is applied at sign-in (src/users.php manage_roles()), and the help
 * text must not claim otherwise.
 */
test.describe( 'Role mapping help text', () => {
	test.afterEach( () => {
		try { wp( CLI, 'option delete e2e_env_overrides' ); } catch ( e ) { /* already absent */ }
	} );

	test( 'says roles apply on every SSO sign-in while role management is on', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );

		const field = page.locator( 'tr', { has: page.locator( '#vip-sso-role-map' ) } );
		await expect( field ).toContainText( 'every SSO sign-in' );
		await expect( field ).not.toContainText( 'first login' );
	} );

	test( 'says mappings are not applied when VIP_SAML_MANAGE_ROLES turns role management off', async ( { page } ) => {
		wp( CLI, `option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_MANAGE_ROLES: 'false' } ) }' --format=json` );

		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );

		const field = page.locator( 'tr', { has: page.locator( '#vip-sso-role-map' ) } );
		await expect( field ).toContainText( 'VIP_SAML_MANAGE_ROLES' );
		await expect( field ).toContainText( 'not applied' );
		await expect( field ).not.toContainText( 'every SSO sign-in' );
	} );
} );
