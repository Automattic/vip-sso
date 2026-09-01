// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, loginLocally, setUserGroups, wp } = require( './helpers' );

const BASE = 'http://localhost:8090';
const KILLED = 'http://localhost:8093';

/**
 * VIP's real forced-2FA code (two-factor.php from vip-go-mu-plugins-built,
 * mounted into every instance) against real logins. Enforcement scope is
 * the platform default (users with manage_options); a user without a
 * second factor is downgraded to read-only capabilities and shown
 * #vip-2fa-error, not blocked. The platform exempts any site where
 * upstream has a working config; Security\custom_sso_for_platform_2fa()
 * narrows that to sessions that authenticated through SAML.
 *
 * fixtures/client-mu-2fa-switch.php only turns the platform's own
 * local-testing filter on (enforcement never applies outside VIP without
 * it) and exposes the documented customer off-switch. Both reset here.
 */
test.describe( '2FA enforcement interplay (real VIP mu-plugins)', () => {
	const NOTICE = '#vip-2fa-error';

	for ( const cli of [ 'cli', 'cli-killswitch' ] ) {
		test.afterEach( () => {
			for ( const opt of [ 'e2e_2fa_enforce', 'e2e_2fa_filter_off' ] ) {
				try { wp( cli, `option delete ${ opt }` ); } catch ( e ) { /* absent */ }
			}
		} );
	}

	test( 'an SSO session is exempt: an administrator who came through SAML keeps full access', async ( { page, request } ) => {
		await setUserGroups( request, 'admin-sso-user', [ 'CMS-Admins' ] );
		wp( 'cli', 'option update e2e_2fa_enforce 1' );

		await loginViaKeycloak( page, BASE, 'admin-sso-user' );

		await expect( page.locator( NOTICE ) ).toHaveCount( 0 );
		await expect( page.locator( '#adminmenu' ), 'full administrator menu' ).toContainText( 'Plugins' );
	} );

	test( 'a password session is still enforced: the same site downgrades a local administrator', async ( { page } ) => {
		wp( 'cli', 'option update e2e_2fa_enforce 1' );

		await loginLocally( page, BASE );

		await expect( page.locator( NOTICE ), 'platform notice: account downgraded until 2FA is set up' ).toBeVisible();
		await expect( page.locator( '#adminmenu' ), 'capabilities stripped to read' ).not.toContainText( 'Plugins' );
	} );

	test( 'with the kill switch on, the platform enforces 2FA on its own (no SAML config, no exemption)', async ( { page } ) => {
		wp( 'cli-killswitch', 'option update e2e_2fa_enforce 1' );

		await loginLocally( page, KILLED );

		await expect( page.locator( NOTICE ) ).toBeVisible();
	} );

	test( 'the documented off-switch (wpcom_vip_is_two_factor_forced => false) lifts enforcement', async ( { page } ) => {
		wp( 'cli', 'option update e2e_2fa_enforce 1' );
		wp( 'cli', 'option update e2e_2fa_filter_off 1' );

		await loginLocally( page, BASE );

		await expect( page.locator( NOTICE ) ).toHaveCount( 0 );
		await expect( page.locator( '#adminmenu' ) ).toContainText( 'Plugins' );
	} );
} );
