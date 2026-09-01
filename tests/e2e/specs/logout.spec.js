// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak } = require( './helpers' );

const BASE = 'http://localhost:8090';

test( 'logout ends the WordPress session and lands on the home page, not the IdP', async ( { page } ) => {
	await loginViaKeycloak( page, BASE, 'editor-user' );

	// Upstream's go_home() on wp_logout: redirect home so the forced/optional
	// login flow is not immediately re-triggered. Use the real nonce'd link.
	const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
	expect( href ).toContain( 'action=logout' );
	await page.goto( href );

	await expect( page ).toHaveURL( new RegExp( `^${ BASE }/?$` ) );
	await expect( page ).not.toHaveURL( /localhost:8091/ );

	// The WP session is really gone: wp-admin bounces to the login screen
	// instead of rendering the dashboard.
	await page.goto( `${ BASE }/wp-admin/` );
	await expect( page ).toHaveURL( /wp-login\.php/ );
} );
