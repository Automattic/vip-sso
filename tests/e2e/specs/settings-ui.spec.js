// @ts-check
const { test, expect } = require( '@playwright/test' );

const OPTION_NAME = 'vip_simple_saml_settings';

/**
 * The actual point-and-click settings screen (src/admin.php), driven for
 * real - not env-var config, not a unit test calling sanitize_settings()
 * with a fabricated $_POST array. Real form, real WordPress Settings API
 * save (nonce, options.php), real option persistence, real page reload to
 * confirm it stuck.
 *
 * tests/bootstrap.php explicitly excludes admin.php from unit coverage
 * ("exercised in the dev-env / e2e phase") and the login-flow e2e suite
 * (sso-login.spec.js) never visits this screen either - it configures
 * everything through env vars. This file is what actually closes that gap.
 */
test.describe( 'VIP SSO settings screen', () => {
	test.beforeEach( async ( { page } ) => {
		await page.goto( '/wp-login.php' );
		await page.locator( '#user_login' ).fill( 'admin' );
		await page.locator( '#user_pass' ).fill( 'admin' );
		await page.locator( '#wp-submit' ).click();
		await page.waitForURL( /\/wp-admin\// );
		await page.goto( '/wp-admin/options-general.php' );
	} );

	test( 'renders the VIP SSO section with both locked and editable fields', async ( { page } ) => {
		await expect( page.getByRole( 'heading', { name: 'VIP SSO' } ) ).toBeVisible();

		// role_map is locked: VIP_SAML_ROLE_MAP is set via env in this stack
		// (tests/e2e/run.sh). Its inputs must render disabled, and the
		// "managed by environment" note must name the actual constant - not
		// just render some lock indicator.
		const roleMapTable = page.locator( '#vip-sso-role-map' );
		await expect( roleMapTable ).toBeVisible();
		await expect( roleMapTable.locator( 'input, select' ).first() ).toBeDisabled();
		await expect( page.locator( `text=Locked: managed by environment variable` ).first() ).toBeVisible();
		await expect( page.locator( 'code', { hasText: 'VIP_SAML_ROLE_MAP' } ).first() ).toBeVisible();

		// The "add mapping" button is upstream's UI for editing role_map;
		// when locked it must not render at all (field_role_map() returns
		// before printing it), not just render disabled - there is nothing
		// legitimate to click.
		await expect( page.locator( '#vip-sso-add-row' ) ).toHaveCount( 0 );

		// role_attribute has no matching env var set in this stack, so it
		// must be genuinely editable - confirming the lock logic is
		// per-field, not "if anything is env-configured, lock everything."
		const roleAttributeInput = page.locator( `input[name="${ OPTION_NAME }[role_attribute]"]` );
		await expect( roleAttributeInput ).toBeEnabled();

		// Environment overrides row: must list the locked constant, and
		// must NOT claim things are unlocked that aren't.
		await expect( page.getByText( 'These values are managed in code' ) ).toBeVisible();
	} );

	test( 'editable fields actually save and persist across a reload', async ( { page } ) => {
		const emailAttrInput = page.locator( `input[name="${ OPTION_NAME }[attr_email]"]` );
		const defaultRoleSelect = page.locator( `select[name="${ OPTION_NAME }[default_role]"]` );
		const hideLoginLinkCheckbox = page.locator( `input[name="${ OPTION_NAME }[hide_login_link]"]` );

		await expect( emailAttrInput ).toBeEnabled();
		await emailAttrInput.fill( 'mail' );
		await defaultRoleSelect.selectOption( 'subscriber' );
		await hideLoginLinkCheckbox.check();

		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );
		await expect( page.locator( '.notice-success, #setting-error-settings_updated' ).first() ).toBeVisible();

		// Reload fresh (not just trusting the post-save page state) - this
		// is the actual proof the value round-tripped through
		// sanitize_settings() and get_option(), not just survived in the
		// browser's form state.
		await page.goto( '/wp-admin/options-general.php' );

		await expect( page.locator( `input[name="${ OPTION_NAME }[attr_email]"]` ) ).toHaveValue( 'mail' );
		await expect( page.locator( `select[name="${ OPTION_NAME }[default_role]"]` ) ).toHaveValue( 'subscriber' );
		await expect( page.locator( `input[name="${ OPTION_NAME }[hide_login_link]"]` ) ).toBeChecked();
	} );

	test( 'the SSO login link on wp-login.php respects the saved hide_login_link setting', async ( { page } ) => {
		// Proves the setting saved in the previous test actually changes
		// plugin behavior, not just that a database row changed - the
		// point of testing the UI is confirming what it controls actually
		// gets controlled.
		await page.goto( '/wp-login.php' );
		await expect( page.locator( '#login-via-sso' ) ).toHaveCount( 0 );

		// Revert, so this file leaves the stack in the state other spec
		// files (sso-login.spec.js) expect if run afterward in the same
		// container lifetime.
		await page.goto( '/wp-admin/options-general.php' );
		await page.locator( `input[name="${ OPTION_NAME }[hide_login_link]"]` ).uncheck();
		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );

		await page.goto( '/wp-login.php' );
		await expect( page.locator( '#login-via-sso' ) ).toBeVisible();
	} );
} );
