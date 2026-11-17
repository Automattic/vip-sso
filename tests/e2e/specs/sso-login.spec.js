// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, setUserGroups, wp } = require( './helpers' );

const BASE = 'http://localhost:8090';

/**
 * Real SP-initiated SAML round trip: WordPress (this plugin) as the SP, a
 * live Keycloak realm as the IdP. The vendored php-saml verifies a real
 * signed assertion.
 */
test( 'SP-initiated SSO login provisions the user with the mapped role', async ( { page, request } ) => {
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );

	await page.goto( `${ BASE }/wp-login.php` );
	await expect( page.locator( '#login-via-sso' ), 'SSO Login link renders on wp-login.php' ).toBeVisible();

	await loginViaKeycloak( page, BASE, 'editor-user' );

	await expect( page.locator( '#wpadminbar' ), 'lands authenticated in wp-admin' ).toBeVisible();
	// Role mapping applied: an editor sees Posts but not the admin-only Plugins menu.
	await expect( page.locator( '#adminmenu' ) ).not.toContainText( 'Plugins' );
	await expect( page.locator( '#adminmenu' ) ).toContainText( 'Posts' );
} );

/**
 * Role re-sync (Users\reapply_roles_on_login): moving the same user to a
 * differently-mapped IdP group changes the WP role on the next login, on
 * the same account. Group state is pinned first so the test is idempotent
 * against a --keep stack.
 */
test( 'Role re-sync: changing the IdP group changes WP role on the NEXT login, not a new account', async ( { page, request } ) => {
	await setUserGroups( request, 'reviewer-flow-user', [ 'CMS-Editors' ] );
	await loginViaKeycloak( page, BASE, 'reviewer-flow-user' );
	await expect( page.locator( '#adminmenu' ), 'First login: editor sees Posts' ).toContainText( 'Posts' );

	await setUserGroups( request, 'reviewer-flow-user', [ 'CMS-Reviewers' ] );
	await page.context().clearCookies();
	await loginViaKeycloak( page, BASE, 'reviewer-flow-user' );

	await expect( page.locator( '#adminmenu' ), 'Second login: subscriber sees no Posts menu' ).not.toContainText( 'Posts' );
} );

/**
 * No outbound requests from the stack (rules of engagement; verify 0.12.1 r2
 * V2-06). WordPress prints avatars from secure.gravatar.com in the admin bar
 * and on user screens unless `show_avatars` is off; run.sh turns it off on
 * every site of every instance. Checked two ways: the option on each site,
 * and a signed-in wp-admin page that neither names nor requests the host.
 */
test( 'wp-admin references no avatar host: show_avatars is off on every site of every instance', async ( { page, request } ) => {
	const SERVICES = [ 'cli', 'cli-forced', 'cli-killswitch', 'cli-multisite', 'cli-uiconfig', 'cli-signed', 'cli-dashboard', 'cli-config', 'cli-persite', 'cli-sharedcookie', 'cli-store' ];
	const NETWORKS = {
		'cli-multisite': [ 'http://localhost:8094/', 'http://sub.localhost:8094/' ],
		'cli-persite': [ 'http://localhost:8100/', 'http://sub.localhost:8100/' ],
		'cli-sharedcookie': [ 'http://localhost:8101/', 'http://localhost:8101/forced/' ],
	};
	// Prints 1 when avatars are on; an option stored as 0 or '' prints 0.
	const shown = ( service, flag ) => wp( service, `${ flag } eval "echo (int) (bool) get_option( 'show_avatars' );"` ).trim().split( '\n' ).pop().trim();

	for ( const service of SERVICES ) {
		for ( const url of NETWORKS[ service ] || [ '' ] ) {
			expect( shown( service, url ? `--url=${ url }` : '' ), `${ service } ${ url }`.trim() ).toBe( '0' );
		}
	}

	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
	const avatarRequests = [];
	page.on( 'request', ( r ) => {
		if ( /gravatar\.com/i.test( r.url() ) ) {
			avatarRequests.push( r.url() );
		}
	} );
	await loginViaKeycloak( page, BASE, 'editor-user' );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	expect( await page.content(), 'the dashboard HTML names no avatar host' ).not.toMatch( /gravatar\.com/i );

	// The profile screen is where core prints the largest avatar.
	await page.goto( `${ BASE }/wp-admin/profile.php` );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	expect( await page.content(), 'nor does the profile screen' ).not.toMatch( /gravatar\.com/i );
	expect( avatarRequests, 'and the browser requested nothing from it' ).toEqual( [] );
} );
