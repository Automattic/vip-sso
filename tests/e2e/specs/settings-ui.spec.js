// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginLocally } = require( './helpers' );

const BASE = 'http://localhost:8090';
const OPTION_NAME = 'vip_simple_saml_settings';

/**
 * The point-and-click settings screen (src/admin.php), driven for real:
 * real form, real Settings API save, real option persistence, reload to
 * confirm. admin.php is excluded from unit coverage; this is its coverage.
 */
test.describe( 'VIP SSO settings screen', () => {
	test.beforeEach( async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
	} );

	test( 'renders the VIP SSO section with both locked and editable fields', async ( { page } ) => {
		await expect( page.getByRole( 'heading', { name: 'VIP SSO' } ) ).toBeVisible();

		// role_map is locked (VIP_SAML_ROLE_MAP is set via env on this
		// instance): inputs disabled, the note names the actual constant, and
		// upstream's "add mapping" button is not rendered at all.
		const roleMapTable = page.locator( '#vip-sso-role-map' );
		await expect( roleMapTable ).toBeVisible();
		await expect( roleMapTable.locator( 'input, select' ).first() ).toBeDisabled();
		await expect( page.locator( `text=Locked: managed by environment variable` ).first() ).toBeVisible();
		await expect( page.locator( 'code', { hasText: 'VIP_SAML_ROLE_MAP' } ).first() ).toBeVisible();
		await expect( page.locator( '#vip-sso-add-row' ) ).toHaveCount( 0 );

		// role_attribute has no env var set: editable. Locking is per-field.
		await expect( page.locator( `input[name="${ OPTION_NAME }[role_attribute]"]` ) ).toBeEnabled();

		await expect( page.getByText( 'These values are managed in code' ) ).toBeVisible();
	} );

	test( 'editable fields actually save and persist across a reload', async ( { page } ) => {
		await expect( page.locator( `input[name="${ OPTION_NAME }[attr_email]"]` ) ).toBeEnabled();
		await page.locator( `input[name="${ OPTION_NAME }[attr_email]"]` ).fill( 'mail' );
		await page.locator( `select[name="${ OPTION_NAME }[default_role]"]` ).selectOption( 'subscriber' );
		await page.locator( `input[name="${ OPTION_NAME }[hide_login_link]"]` ).check();

		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );
		await expect( page.locator( '.notice-success, #setting-error-settings_updated' ).first() ).toBeVisible();

		// Fresh reload: the value round-tripped through sanitize_settings() and get_option().
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		await expect( page.locator( `input[name="${ OPTION_NAME }[attr_email]"]` ) ).toHaveValue( 'mail' );
		await expect( page.locator( `select[name="${ OPTION_NAME }[default_role]"]` ) ).toHaveValue( 'subscriber' );
		await expect( page.locator( `input[name="${ OPTION_NAME }[hide_login_link]"]` ) ).toBeChecked();
	} );

	test( 'the SSO login link on wp-login.php respects the saved hide_login_link setting', async ( { page } ) => {
		await page.goto( `${ BASE }/wp-login.php` );
		await expect( page.locator( '#login-via-sso' ) ).toHaveCount( 0 );

		// Revert everything the previous test saved, so later specs see the
		// link again and unmapped users on this instance keep the site's own
		// default role rather than one this spec picked.
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		await page.locator( `input[name="${ OPTION_NAME }[hide_login_link]"]` ).uncheck();
		await page.locator( `input[name="${ OPTION_NAME }[attr_email]"]` ).fill( '' );
		await page.locator( `select[name="${ OPTION_NAME }[default_role]"]` ).selectOption( '' );
		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );

		await page.goto( `${ BASE }/wp-login.php` );
		await expect( page.locator( '#login-via-sso' ) ).toBeVisible();

		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		await expect( page.locator( `input[name="${ OPTION_NAME }[attr_email]"]` ) ).toHaveValue( '' );
		await expect( page.locator( `select[name="${ OPTION_NAME }[default_role]"]` ) ).toHaveValue( '' );
	} );
} );
