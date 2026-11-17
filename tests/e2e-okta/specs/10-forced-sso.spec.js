// @ts-check
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { setEnvOverrides, clearEnvOverrides } = require( '../lib/stack' );
const { loginViaOkta, atOkta, hasSession } = require( '../lib/okta-login' );
const { inFreshContext } = require( '../lib/session' );

const BASE = 'http://localhost:8190';
const CLI = 'cli-single';
const LOCAL_USER = 'e2e-admin';          // fixture account run.sh installs, not an Okta user
const LOCAL_PASS = 'e2e-admin-pass';     // fixture password, local only

const loaded = loadState();
const S = loaded.state;
const why = skipReason( loaded, { apps: [ 'single' ], users: [ 'editor' ] } );

/**
 * Forced SSO on the Okta single site. The instance leaves SSO optional, so the
 * spec turns on VIP_SAML_FORCE for the cases with the env-override fixture
 * (option e2e_env_overrides, same fixture as the encrypted-assertion case) and
 * clears it in afterAll. Modeled on force-mode.spec.js in tests/e2e.
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Okta: forced SSO (single site)', () => {
	test.skip( Boolean( why ), why );

	test.beforeAll( () => {
		setEnvOverrides( CLI, { VIP_SAML_FORCE: 'true' } );
	} );

	test.afterAll( () => {
		clearEnvOverrides( CLI );
	} );

	test( 'wp-login.php goes straight to Okta with a SAMLRequest, and no local form is shown', async ( { browser } ) => {
		await inFreshContext( browser, async ( page ) => {
			const toOkta = [];
			page.on( 'request', ( r ) => {
				if ( atOkta( new URL( r.url() ) ) ) {
					toOkta.push( r.url() );
				}
			} );
			await page.goto( `${ BASE }/wp-login.php`, { waitUntil: 'commit' } );
			await page.waitForURL( atOkta, { timeout: 20000 } );
			expect( toOkta.some( ( u ) => u.includes( 'SAMLRequest=' ) ), 'the browser was sent to the Okta SSO URL with an AuthnRequest' ).toBe( true );
			await expect( page.getByLabel( /^\s*username\b/i ), 'Okta shows its own sign-in form' ).toBeVisible( { timeout: 30000 } );
			await expect( page.locator( '#user_login' ), 'no WordPress password form' ).toHaveCount( 0 );
		} );
	} );

	test( 'the Okta sign-in completes under forced SSO', async ( { browser } ) => {
		await inFreshContext( browser, async ( page ) => {
			await loginViaOkta( page, BASE, S.users.editor );
			await expect( page.locator( '#wpadminbar' ), 'lands authenticated in wp-admin' ).toBeVisible();
		} );
	} );

	test( 'a direct password POST to wp-login.php does not authenticate (and does when SSO is not forced)', async ( { browser } ) => {
		const form = { log: LOCAL_USER, pwd: LOCAL_PASS, 'wp-submit': 'Log In', redirect_to: `${ BASE }/wp-admin/` };
		const post = async () => {
			const context = await browser.newContext();
			try {
				const response = await context.request.post( `${ BASE }/wp-login.php`, { form, maxRedirects: 0 } );
				return { status: response.status(), location: response.headers().location || '', session: await hasSession( context ) };
			} finally {
				await context.close();
			}
		};

		// Control: the same POST signs in while SSO is not forced, so the refusal below is the forcing.
		setEnvOverrides( CLI, { VIP_SAML_FORCE: 'false' } );
		const control = await post();
		expect( control.session, 'control: with SSO optional, the local fixture account signs in with its password' ).toBe( true );

		setEnvOverrides( CLI, { VIP_SAML_FORCE: 'true' } );
		const forced = await post();
		expect( forced.session, 'forced: no WordPress auth cookie' ).toBe( false );
		expect( forced.location, 'forced: no redirect into wp-admin' ).not.toContain( '/wp-admin' );
		if ( forced.location ) {
			expect( atOkta( new URL( forced.location, BASE ) ), 'forced: any redirect goes to Okta' ).toBe( true );
		}
		test.info().annotations.push( { type: 'forced-post-status', description: String( forced.status ) } );
	} );
} );
