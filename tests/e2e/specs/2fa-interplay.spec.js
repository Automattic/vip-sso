// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, wp } = require( './helpers' );

const BASE = 'http://localhost:8090';

/**
 * docs/2FA-INTERPLAY.md's two claims, against a real login: (1) this plugin
 * does nothing to suppress platform 2FA enforcement, so an SSO user still
 * gets challenged; (2) `wpcom_vip_is_two_factor_forced` returning false is
 * what switches the challenge off. fixtures/mu-2fa-stub.php models VIP's
 * documented mechanism (it is not VIP's real mu-plugin); the stub is off by
 * default and every branch here resets it, so the other specs on this
 * instance are unaffected.
 */
test.describe( '2FA enforcement interplay', () => {
	test.afterEach( () => {
		wp( 'cli', 'option delete e2e_2fa_enforce' ).toString();
		try { wp( 'cli', 'option delete e2e_2fa_filter_off' ); } catch ( e ) { /* absent */ }
	} );

	test( 'with platform 2FA enforced, an SSO login is still challenged - the plugin does not bypass it', async ( { page } ) => {
		wp( 'cli', 'option update e2e_2fa_enforce 1' );
		try {
			await loginViaKeycloak( page, BASE, 'editor-user' );
			await expect( page.getByText( 'E2E 2FA CHALLENGE' ) ).toBeVisible();
		} finally {
			wp( 'cli', 'option delete e2e_2fa_enforce' );
		}
	} );

	test( 'wpcom_vip_is_two_factor_forced => false lifts the challenge for the SSO user', async ( { page } ) => {
		wp( 'cli', 'option update e2e_2fa_enforce 1' );
		wp( 'cli', 'option update e2e_2fa_filter_off 1' );
		try {
			await loginViaKeycloak( page, BASE, 'editor-user' );
			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
			await expect( page.getByText( 'E2E 2FA CHALLENGE' ) ).toHaveCount( 0 );
		} finally {
			wp( 'cli', 'option delete e2e_2fa_enforce' );
			wp( 'cli', 'option delete e2e_2fa_filter_off' );
		}
	} );
} );
