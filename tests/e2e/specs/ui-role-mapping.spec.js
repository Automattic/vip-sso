// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, loginLocally, setUserGroups, wp, configureUiInstance } = require( './helpers' );

const BASE = 'http://localhost:8095';
const CLI = 'cli-uiconfig';
const OPTION_NAME = 'vip_simple_saml_settings';

/**
 * The role-mapping table and the default role, configured the way a
 * customer without config-as-code does it: through the screen, on the
 * instance with no VIP_SAML_* constants (so nothing is locked). The table's
 * "Add mapping" / "Remove" rows are client-side script; the save goes
 * through sanitize_settings()' row-pair conversion; then real Keycloak
 * logins prove the saved map is the one role mapping uses.
 */
test.describe( 'Role mapping and default role via the settings screen', () => {
	test.beforeAll( async ( { request } ) => {
		await configureUiInstance( request );
		try { wp( CLI, `option delete ${ OPTION_NAME }` ); } catch ( e ) { /* never saved */ }
	} );

	test.afterAll( () => {
		// Leave 8095 as ui-configured-idp.spec.js expects it: no role map.
		try { wp( CLI, `option delete ${ OPTION_NAME }` ); } catch ( e ) { /* already absent */ }
	} );

	test( 'rows added and removed in the table save as the role map, with the default role', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );

		const table = page.locator( '#vip-sso-role-map' );
		const groups = table.locator( `input[name="${ OPTION_NAME }[role_map_groups][]"]` );
		const roles = table.locator( `select[name="${ OPTION_NAME }[role_map_roles][]"]` );

		// Unlocked, starting from the single blank row, row controls live.
		await expect( groups ).toHaveCount( 1 );
		await expect( groups.first() ).toBeEnabled();
		await expect( table.locator( '.vip-sso-remove-row' ).first() ).toBeEnabled();
		await expect( page.locator( '#vip-sso-add-row' ) ).toBeEnabled();

		// Roles are re-applied on every SSO sign-in (src/users.php), which is
		// what the help text has to say; "first login" was wrong.
		const help = page.getByText( 'Users whose IdP groups match a row' );
		await expect( help ).toContainText( 'every SSO sign-in' );
		await expect( help ).not.toContainText( 'first login' );

		// The blank row starts with no role, not Administrator (the first
		// assignable role)...
		await expect( roles.nth( 0 ) ).toHaveValue( '' );

		await groups.nth( 0 ).fill( 'CMS-Reviewers' );
		await roles.nth( 0 ).selectOption( 'author' );

		await page.locator( '#vip-sso-add-row' ).click();
		await expect( groups ).toHaveCount( 2 );
		// ...and so does every row Add mapping creates.
		await expect( groups.nth( 1 ), 'a cloned row starts blank' ).toHaveValue( '' );
		await expect( roles.nth( 1 ), 'a cloned row starts with no role' ).toHaveValue( '' );
		await expect( roles.nth( 1 ).locator( 'option:checked' ) ).toHaveText( 'Select a role' );
		await groups.nth( 1 ).fill( 'CMS-Doomed' );
		await roles.nth( 1 ).selectOption( 'administrator' );

		await page.locator( '#vip-sso-add-row' ).click();
		await groups.nth( 2 ).fill( 'CMS-Editors' );
		await roles.nth( 2 ).selectOption( 'editor' );

		// Remove the middle row before saving: it must not reach the option.
		await table.locator( 'tbody tr' ).nth( 1 ).locator( '.vip-sso-remove-row' ).click();
		await expect( groups ).toHaveCount( 2 );

		await page.locator( `select[name="${ OPTION_NAME }[default_role]"]` ).selectOption( 'contributor' );

		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );
		await expect( page.locator( '.notice-success, #setting-error-settings_updated' ).first() ).toBeVisible();

		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		// The two saved rows, plus the spare blank row that is always there.
		await expect( groups ).toHaveCount( 3 );
		await expect( groups.nth( 0 ) ).toHaveValue( 'CMS-Reviewers' );
		await expect( roles.nth( 0 ) ).toHaveValue( 'author' );
		await expect( groups.nth( 1 ) ).toHaveValue( 'CMS-Editors' );
		await expect( roles.nth( 1 ) ).toHaveValue( 'editor' );
		await expect( groups.nth( 2 ) ).toHaveValue( '' );
		await expect( roles.nth( 2 ) ).toHaveValue( '' );
		await expect( page.locator( `select[name="${ OPTION_NAME }[default_role]"]` ) ).toHaveValue( 'contributor' );

		const saved = JSON.parse( wp( CLI, `option get ${ OPTION_NAME } --format=json` ).trim().split( '\n' ).pop() );
		expect( saved.role_map ).toEqual( { 'CMS-Reviewers': 'author', 'CMS-Editors': 'editor' } );
		expect( saved.default_role ).toBe( 'contributor' );
	} );

	test( 'a group saved without a role is not mapped, and the save says so', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		const table = page.locator( '#vip-sso-role-map' );
		const groups = table.locator( `input[name="${ OPTION_NAME }[role_map_groups][]"]` );

		// Fill only the group of the spare row, leave "Select a role".
		await groups.last().fill( 'CMS-Forgot-Role' );
		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );

		const error = page.locator( '.notice-error', { hasText: 'CMS-Forgot-Role' } );
		await expect( error ).toBeVisible();
		await expect( error ).toContainText( 'no WordPress role was selected' );
		await expect( page.locator( '#setting-error-settings_updated' ), 'no bare "Settings saved."' ).toHaveCount( 0 );

		const saved = JSON.parse( wp( CLI, `option get ${ OPTION_NAME } --format=json` ).trim().split( '\n' ).pop() );
		expect( saved.role_map ).toEqual( { 'CMS-Reviewers': 'author', 'CMS-Editors': 'editor' } );
	} );

	test( 'without JavaScript a mapping can be added through the spare row and removed by clearing it', async ( { browser } ) => {
		const ctx = await browser.newContext( { javaScriptEnabled: false } );
		const page = await ctx.newPage();
		try {
			await loginLocally( page, BASE );
			await page.goto( `${ BASE }/wp-admin/options-general.php` );
			const table = page.locator( '#vip-sso-role-map' );
			const groups = table.locator( `input[name="${ OPTION_NAME }[role_map_groups][]"]` );
			const roles = table.locator( `select[name="${ OPTION_NAME }[role_map_roles][]"]` );

			// Script-only controls stay out of the way; the no-script help shows.
			await expect( page.locator( '#vip-sso-add-row' ) ).toBeHidden();
			await expect( table.locator( '.vip-sso-remove-row' ).first() ).toBeHidden();
			await expect( page.getByText( 'To add a mapping, fill in the blank row and save' ) ).toBeVisible();

			await expect( groups ).toHaveCount( 3 );
			await groups.nth( 2 ).fill( 'CMS-NoJS' );
			await roles.nth( 2 ).selectOption( 'subscriber' );
			await page.locator( '#submit' ).click();
			await page.waitForURL( /options-general\.php/ );

			// Saved, and a fresh spare row is there for the next one.
			await expect( groups ).toHaveCount( 4 );
			await expect( groups.nth( 2 ) ).toHaveValue( 'CMS-NoJS' );
			await expect( groups.nth( 3 ) ).toHaveValue( '' );

			// Remove it again the no-script way.
			await groups.nth( 2 ).fill( '' );
			await page.locator( '#submit' ).click();
			await page.waitForURL( /options-general\.php/ );
			await expect( groups ).toHaveCount( 3 );
		} finally {
			await ctx.close();
		}

		const saved = JSON.parse( wp( CLI, `option get ${ OPTION_NAME } --format=json` ).trim().split( '\n' ).pop() );
		expect( saved.role_map ).toEqual( { 'CMS-Reviewers': 'author', 'CMS-Editors': 'editor' } );
	} );

	test( 'a real login in a mapped group gets the mapped role', async ( { page, request } ) => {
		await setUserGroups( request, 'ui-mapped-user', [ 'CMS-Reviewers' ] );
		try { wp( CLI, 'user delete ui-mapped-user@example.test --yes' ); } catch ( e ) { /* first run */ }

		await loginViaKeycloak( page, BASE, 'ui-mapped-user' );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
		expect( wp( CLI, 'user get ui-mapped-user@example.test --field=roles' ).trim() ).toBe( 'author' );
	} );

	test( 'a real login matching no row gets the default role from the screen', async ( { page, request } ) => {
		await setUserGroups( request, 'ui-unmapped-user', [] );
		try { wp( CLI, 'user delete ui-unmapped-user@example.test --yes' ); } catch ( e ) { /* first run */ }

		await loginViaKeycloak( page, BASE, 'ui-unmapped-user' );
		expect( wp( CLI, 'user get ui-unmapped-user@example.test --field=roles' ).trim() ).toBe( 'contributor' );
	} );
} );
