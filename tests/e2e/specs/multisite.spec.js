// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, setUserGroups, wp } = require( './helpers' );

const BASE = 'http://localhost:8094';
const CLI = 'cli-multisite';
const NET_ADMIN = 'network-admin-user';
const NET_ADMIN_LOGIN = 'network-admin-user@example.test';

/**
 * Real WordPress multisite (network-converted by run.sh), network mode, a
 * role map with the network/superadmin syntax. This is the code path the
 * review called the riskiest in the repo (grant/revoke_super_admin,
 * per-site set_role loops) and until this file it was covered only by the
 * hand-shimmed unit tests.
 */
test.describe( 'Multisite network mode', () => {
	test( 'a CMS-Super member becomes a network super admin on first login', async ( { page, request } ) => {
		await setUserGroups( request, NET_ADMIN, [ 'CMS-Super' ] );
		// Force the first-login (creation) path, which now routes through the
		// same role application as later logins.
		try { wp( CLI, `user delete ${ NET_ADMIN_LOGIN } --network --yes` ); } catch ( e ) { /* not present yet */ }

		await loginViaKeycloak( page, BASE, NET_ADMIN );

		// The Network Admin item lives in the hover-only "My Sites" submenu, so
		// presence in the DOM is the assertion, not visibility; super-admin
		// list below is the authoritative one.
		await expect( page.locator( '#wp-admin-bar-network-admin' ), 'Network Admin menu is super-admin-only' ).toHaveCount( 1 );
		expect( wp( CLI, 'super-admin list' ) ).toContain( NET_ADMIN_LOGIN );
	} );

	test( 'a CMS-Editors member gets editor network-wide, and is not a super admin', async ( { page, request } ) => {
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );

		await loginViaKeycloak( page, BASE, 'editor-user' );

		await expect( page.locator( '#wp-admin-bar-network-admin' ) ).toHaveCount( 0 );
		expect( wp( CLI, 'user get editor-user@example.test --field=roles' ).trim() ).toBe( 'editor' );
		expect( wp( CLI, 'super-admin list' ) ).not.toContain( 'editor-user@example.test' );
	} );

	test( 'leaving the superadmin group revokes it on the next login, on the same account', async ( { page, request } ) => {
		await setUserGroups( request, NET_ADMIN, [ 'CMS-Super' ] );
		await loginViaKeycloak( page, BASE, NET_ADMIN );
		expect( wp( CLI, 'super-admin list' ) ).toContain( NET_ADMIN_LOGIN );
		const idBefore = wp( CLI, `user get ${ NET_ADMIN_LOGIN } --field=ID` ).trim();

		await setUserGroups( request, NET_ADMIN, [ 'CMS-Editors' ] );
		await page.context().clearCookies();
		await loginViaKeycloak( page, BASE, NET_ADMIN );

		expect( wp( CLI, 'super-admin list' ), 'superadmin revoked' ).not.toContain( NET_ADMIN_LOGIN );
		expect( wp( CLI, `user get ${ NET_ADMIN_LOGIN } --field=roles` ).trim() ).toBe( 'editor' );
		expect( wp( CLI, `user get ${ NET_ADMIN_LOGIN } --field=ID` ).trim(), 'same account, not re-provisioned' ).toBe( idBefore );

		await setUserGroups( request, NET_ADMIN, [ 'CMS-Super' ] ); // leave the realm as the fixture defines it
	} );
} );
