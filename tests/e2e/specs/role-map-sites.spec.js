// @ts-check
const { test, expect } = require( '@playwright/test' );
const AxeBuilder = require( '@axe-core/playwright' ).default;
const { loginLocally, loginViaKeycloak, setUserGroups, wp, wpResult, sh, auditEvents } = require( './helpers' );

const BASE = 'http://localhost:8094';
const SUB = 'http://sub.localhost:8094';
const CLI = 'cli-multisite';
const UNLOCK_FLAG = '/var/www/html/wp-content/e2e-role-map-unlocked';
const OPTION_NAME = 'vip_simple_saml_settings';
const SCREEN = `${ BASE }/wp-admin/network/settings.php`;
const USER = 'editor-user';
const USER_EMAIL = 'editor-user@example.test';
const TAGS = [ 'wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa' ];

/**
 * PA-vip-sso-203: a role mapping row limited to chosen sites, from the
 * Network Settings table, on the multisite instance (8094, network mode).
 *
 * The instance defines VIP_SAML_ROLE_MAP as a constant, which locks the
 * table. The constant comes from the instance's WORDPRESS_CONFIG_EXTRA
 * (run.sh), not from a line in wp-config.php, so nothing in the file can be
 * edited to remove it. run.sh defines it only while the flag file
 * /var/www/html/wp-content/e2e-role-map-unlocked is absent: the spec
 * creates that file (as root, on the shared volume) for the tests that save
 * through the table, and afterAll deletes it, so the constant is back for
 * every later request and spec. The stored network option and the test user
 * are restored in afterAll too, each step on its own so one failure skips
 * none of the others. The spec runs serially; nothing else may use 8094
 * meanwhile.
 *
 * Proves: the Sites picker searches and adds a site by keyboard-reachable
 * controls; Save stores {"sites":{"<id>":["editor"]}}; a real Keycloak
 * sign-in (editor-user, group CMS-Editors) gets Editor on the chosen site
 * and not on the main site; crafted site IDs (unknown, non-numeric) are
 * refused with the stored row untouched; the control passes axe (WCAG 2.2
 * AA) at 320px; a locked table shows the scope read-only.
 */
test.describe.serial( 'Role mapping row scoped to sites (PA-vip-sso-203)', () => {
	let originalOption = null;
	let subId = 0;

	const storedMap = () => {
		const out = wp( CLI, `site option get ${ OPTION_NAME } --format=json` ).trim().split( '\n' ).pop();
		return JSON.parse( out ).role_map;
	};

	test.beforeAll( () => {
		const sites = JSON.parse( wp( CLI, 'site list --fields=blog_id,domain --format=json' ).trim().split( '\n' ).pop() );
		const sub = sites.find( ( s ) => String( s.domain ).startsWith( 'sub.localhost' ) );
		expect( sub, 'run.sh creates sub.localhost:8094' ).toBeTruthy();
		subId = Number( sub.blog_id );

		// A flag left by an aborted earlier run would lock nothing: start locked.
		sh( CLI, `rm -f ${ UNLOCK_FLAG }` );
		const result = wpResult( CLI, `site option get ${ OPTION_NAME } --format=json` );
		originalOption = result.code === 0 ? result.out.trim().split( '\n' ).pop() : null;
	} );

	test.afterAll( () => {
		// Every step runs, whatever the one before did.
		const steps = [
			() => sh( CLI, `rm -f ${ UNLOCK_FLAG }` ),
			() => {
				if ( originalOption ) {
					wp( CLI, `site option update ${ OPTION_NAME } '${ originalOption }' --format=json` );
				} else {
					try { wp( CLI, `site option delete ${ OPTION_NAME }` ); } catch ( e ) { /* never saved */ }
				}
			},
			() => { try { wp( CLI, `user delete ${ USER_EMAIL } --network --yes` ); } catch ( e ) { /* not present */ } },
		];
		const failures = [];
		for ( const step of steps ) {
			try { step(); } catch ( e ) { failures.push( String( e.message || e ) ); }
		}
		if ( failures.length ) {
			throw new Error( `role-map-sites cleanup failed: ${ failures.join( ' | ' ) }` );
		}
	} );

	test( 'locked by the constant: the scope shows read-only', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( SCREEN );

		const table = page.locator( '#vip-sso-role-map' );
		await expect( table.getByRole( 'columnheader', { name: 'Sites' } ) ).toBeVisible();
		await expect( table.locator( '.vip-sso-role-map-sites' ), 'no editable Sites control while locked' ).toHaveCount( 0 );
		// CMS-Editors is a plain role in the constant: every site.
		await expect( table.getByText( 'All sites' ).first() ).toBeVisible();
		// The network row is code-managed JSON, with "Set in code" in Sites.
		await expect( table.getByText( 'Set in code' ) ).toBeVisible();
	} );

	test( 'a row limited to a site is saved through the picker, and the sign-in follows it', async ( { page, request } ) => {
		sh( CLI, `touch ${ UNLOCK_FLAG }` );
		try { wp( CLI, `site option delete ${ OPTION_NAME }` ); } catch ( e ) { /* never saved */ }

		await loginLocally( page, BASE );
		await page.goto( SCREEN );

		const table = page.locator( '#vip-sso-role-map' );
		await expect( table.getByRole( 'columnheader', { name: 'Sites' } ) ).toBeVisible();
		await expect( page.locator( '#vip-sso-add-row' ) ).toBeEnabled();

		const row = table.locator( 'tbody tr' ).first();
		await row.locator( `input[name="${ OPTION_NAME }[role_map_groups][]"]` ).fill( 'CMS-Editors' );
		await row.locator( `select[name="${ OPTION_NAME }[role_map_roles][]"]` ).selectOption( 'editor' );

		// The picker: a named group, a search box, a status line. Nothing
		// lists the network up front.
		const picker = row.getByRole( 'group', { name: /Sites, row 1/ } );
		await expect( picker ).toBeVisible();
		await expect( picker.getByText( 'All sites', { exact: true } ) ).toBeVisible();
		await expect( row.locator( '.vip-sso-sites-results li' ) ).toHaveCount( 0 );

		const search = picker.getByLabel( 'Search sites to add' );
		await search.fill( 'sub.localhost' );
		const add = picker.locator( '.vip-sso-sites-add' ).first();
		await expect( add ).toBeVisible();
		await expect( picker.getByRole( 'status' ) ).toContainText( 'found' );
		await add.focus();
		await page.keyboard.press( 'Enter' );
		await expect( picker.getByText( /Only these sites \(1\)/ ) ).toBeVisible();
		await expect( picker.getByRole( 'button', { name: /^Remove .*sub\.localhost/ } ) ).toBeVisible();
		await expect( search, 'focus returns to the search box after adding' ).toBeFocused();

		// Enter in the search box searches; it does not submit the form.
		await search.press( 'Enter' );
		await expect( page ).toHaveURL( SCREEN );

		await page.locator( '#submit' ).click();
		await page.waitForURL( /network\/settings\.php\?updated=true/ );

		expect( storedMap() ).toEqual( { 'CMS-Editors': { sites: { [ subId ]: [ 'editor' ] } } } );

		// Load, render: the saved scope comes back on the screen.
		await page.goto( SCREEN );
		await expect( page.locator( '#vip-sso-role-map' ).getByText( /Only these sites \(1\)/ ) ).toBeVisible();
		await expect( page.locator( '#vip-sso-role-map-sites-1' ) ).toHaveValue( String( subId ) );

		// Sign-in: Editor on the chosen site, not on the main site.
		await setUserGroups( request, USER, [ 'CMS-Editors' ] );
		try { wp( CLI, `user delete ${ USER_EMAIL } --network --yes` ); } catch ( e ) { /* not present */ }
		const userPage = await page.context().browser().newPage();
		try {
			await loginViaKeycloak( userPage, BASE, USER );
		} finally {
			await userPage.close();
		}
		const roleOn = ( url ) => wpResult( CLI, `user get ${ USER_EMAIL } --url=${ url } --field=roles` ).out.trim();
		expect( roleOn( SUB ), 'Editor on the chosen site' ).toBe( 'editor' );
		expect( roleOn( BASE ), 'no Editor on the main site' ).not.toBe( 'editor' );
	} );

	test( 'crafted site IDs are refused and the stored row stays', async ( { page } ) => {
		await loginLocally( page, BASE );

		for ( const bad of [ '999999', 'abc', '1; DROP TABLE x', `${ subId },999999` ] ) {
			await page.goto( SCREEN );
			// The control is a hidden input under script; set it as a forged POST would.
			await page.evaluate( ( value ) => {
				const input = document.querySelector( '.vip-sso-role-map-sites' );
				input.value = value;
			}, bad );
			await page.locator( '#submit' ).click();
			await page.waitForURL( /network\/settings\.php\?updated=true/ );

			await expect( page.locator( '.notice-error, .error' ).filter( { hasText: 'was not saved' } ).first(), `refused: ${ bad }` ).toBeVisible();
			expect( storedMap(), `stored row unchanged after ${ bad }` ).toEqual( { 'CMS-Editors': { sites: { [ subId ]: [ 'editor' ] } } } );
		}

		expect( auditEvents( 'wordpress-multisite' ).some( ( e ) => 'role_map_sites_refused' === e.event ) ).toBe( true );
	} );

	test( 'a row can go back to All sites', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( SCREEN );

		const row = page.locator( '#vip-sso-role-map tbody tr' ).first();
		await row.getByRole( 'button', { name: /^Remove .*sub\.localhost/ } ).click();
		await expect( row.getByText( 'All sites', { exact: true } ) ).toBeVisible();
		await page.locator( '#submit' ).click();
		await page.waitForURL( /network\/settings\.php\?updated=true/ );

		expect( storedMap() ).toEqual( { 'CMS-Editors': 'editor' } );
	} );

	test( 'WCAG 2.2 AA: the Sites control has names, works by keyboard, and fits 320px', async ( { page } ) => {
		await page.setViewportSize( { width: 320, height: 800 } );
		await loginLocally( page, BASE );
		await page.goto( SCREEN );

		const table = page.locator( '#vip-sso-role-map' );
		const box = await table.boundingBox();
		expect( box.x + box.width, 'the table fits a 320px viewport' ).toBeLessThanOrEqual( 321 );

		// Every control in the row has an accessible name that says which row it is.
		const row = table.locator( 'tbody tr' ).first();
		await expect( row.getByRole( 'textbox', { name: 'IdP group, row 1' } ) ).toBeVisible();
		await expect( row.getByRole( 'combobox', { name: 'WordPress role, row 1' } ) ).toBeVisible();
		await expect( row.getByRole( 'searchbox', { name: 'Search sites to add' } ) ).toBeVisible();

		// Keyboard only: tab from the role select to the search box, search, add, remove.
		await row.getByRole( 'combobox', { name: 'WordPress role, row 1' } ).focus();
		await page.keyboard.press( 'Tab' );
		await expect( row.getByRole( 'searchbox', { name: 'Search sites to add' } ) ).toBeFocused();
		await page.keyboard.type( 'sub.localhost' );
		await expect( row.locator( '.vip-sso-sites-add' ).first() ).toBeVisible();
		await page.keyboard.press( 'Tab' );
		await page.keyboard.press( 'Enter' );
		await expect( row.getByText( /Only these sites \(1\)/ ) ).toBeVisible();

		const results = await new AxeBuilder( { page } ).withTags( TAGS ).include( '#vip-sso-role-map' ).analyze();
		expect( results.violations.map( ( v ) => `${ v.id }: ${ v.nodes.map( ( n ) => n.target.join( ' ' ) ).join( ', ' ) }` ) ).toEqual( [] );
	} );
} );
