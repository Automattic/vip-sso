// @ts-check
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { wp, lastLine, deleteWpUser } = require( '../lib/stack' );
const { loginViaOkta, startSignIn, completeAtOkta, watchAcs } = require( '../lib/okta-login' );
const { setUserGroups } = require( '../lib/okta-api' );

const MAIN = 'http://localhost:8194';
const SUB = 'http://sub.localhost:8194';
const CLI = 'cli-network';

const loaded = loadState();
const S = loaded.state;
const why = skipReason( loaded, { apps: [ 'network' ], users: [ 'editor', 'super' ] } );

/**
 * Network multisite (8194), one Okta app `network` at the main-site ACS.
 * Modeled on multisite and cross-site-delegation in tests/e2e: the main site
 * is the network's only SP, so a sign-in started on sub.localhost is verified
 * there and forwarded to the subsite.
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Okta: network multisite', () => {
	test.skip( Boolean( why ), why );

	test( 'a sign-in on the main site creates the account with the group role, bound to the network app', async ( { page } ) => {
		deleteWpUser( CLI, S.users.editor.login, true );
		await loginViaOkta( page, MAIN, S.users.editor );

		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
		expect( lastLine( wp( CLI, `user get ${ S.users.editor.login } --field=roles` ) ), 'editor from the editors group' ).toBe( 'editor' );
		expect( wp( CLI, 'super-admin list' ), 'an editor is not a super admin' ).not.toContain( S.users.editor.login );
		await expect( page.locator( '#wp-admin-bar-network-admin' ) ).toHaveCount( 0 );
		const id = lastLine( wp( CLI, `user get ${ S.users.editor.login } --field=ID` ) );
		expect( lastLine( wp( CLI, `user meta get ${ id } _vip_saml_name_id_idp` ) ), 'the binding records the network app issuer' ).toBe( S.apps.network.issuer );
	} );

	test( 'a sign-in started on sub.localhost is verified at the main-site ACS and lands on the subsite', async ( { page } ) => {
		await page.context().clearCookies();
		const verifyPosts = [];
		page.on( 'request', ( r ) => {
			if ( 'POST' === r.method() && r.url().includes( '/sso/verify' ) ) {
				verifyPosts.push( r.url() );
			}
		} );
		const posts = watchAcs( page );

		await startSignIn( page, SUB );
		await completeAtOkta( page, S.users.editor );
		await page.waitForURL( /sub\.localhost:8194\/wp-admin\//, { timeout: 40000 } );
		await expect( page.locator( '#wpadminbar' ), 'signed in on the subsite' ).toBeVisible();

		expect( verifyPosts.some( ( u ) => u.startsWith( `${ MAIN }/sso/verify` ) ), 'Okta posted to the main-site ACS' ).toBe( true );
		expect( verifyPosts.some( ( u ) => u.startsWith( `${ SUB }/sso/verify` ) ), 'the main site forwarded the response to the subsite' ).toBe( true );
		expect( posts.length ).toBeGreaterThanOrEqual( 2 );
		expect( wp( CLI, '--url=http://sub.localhost:8194/ user list --field=user_login' ), 'a member of the subsite' ).toContain( S.users.editor.login );
	} );

	test( 'the super group grants super admin on first sign-in', async ( { page } ) => {
		await page.context().clearCookies();
		deleteWpUser( CLI, S.users.super.login, true );
		await loginViaOkta( page, MAIN, S.users.super );

		await expect( page.locator( '#wp-admin-bar-network-admin' ), 'Network Admin is super-admin-only' ).toHaveCount( 1 );
		expect( wp( CLI, 'super-admin list' ) ).toContain( S.users.super.login );
	} );

	test( 'leaving the super group revokes it on the next sign-in, on the same account', async ( { page } ) => {
		const noToken = skipReason( loaded, { token: true } );
		test.skip( Boolean( noToken ), noToken );
		const login = S.users.super.login;
		try {
			await setUserGroups( S, 'super', [ 'super' ] );
			await page.context().clearCookies();
			await loginViaOkta( page, MAIN, S.users.super );
			expect( wp( CLI, 'super-admin list' ) ).toContain( login );
			const idBefore = lastLine( wp( CLI, `user get ${ login } --field=ID` ) );

			await setUserGroups( S, 'super', [ 'editor' ] );
			await page.context().clearCookies();
			await loginViaOkta( page, MAIN, S.users.super );

			expect( wp( CLI, 'super-admin list' ), 'super admin revoked' ).not.toContain( login );
			expect( lastLine( wp( CLI, `user get ${ login } --field=roles` ) ) ).toBe( 'editor' );
			expect( lastLine( wp( CLI, `user get ${ login } --field=ID` ) ), 'same account, not re-provisioned' ).toBe( idBefore );
		} finally {
			await setUserGroups( S, 'super', [ 'super' ] ); // leave the Okta fixture as setup made it
		}
	} );
} );
