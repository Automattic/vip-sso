// @ts-check
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { setEnvOverrides, clearEnvOverrides, eventsSince, auditEvents } = require( '../lib/stack' );
const { orgHost, atOkta, completeAtOkta, hasSession } = require( '../lib/okta-login' );

const BASE = 'http://localhost:8190';
const CLI = 'cli-single';
const WEB = 'wordpress-single';
const UNIFORM = 'The sign-in response could not be accepted.';

const loaded = loadState();
const S = loaded.state;
const launch = S && S.apps && S.apps.single ? String( S.apps.single.launchUrl || '' ) : '';
const why = skipReason( loaded, { apps: [ 'single' ], users: [ 'editor' ] } )
	|| ( launch ? '' : 'the state file has no launchUrl for the single app (run okta.mjs refresh)' )
	|| ( launch && new URL( launch ).hostname.toLowerCase() === orgHost() ? '' : 'launchUrl is not on OKTA_ORG_HOST' );

/**
 * IdP-initiated sign-in (the user starts from Okta, not the site). Signing in
 * at the org host first would meet the Okta Dashboard app's org-level policy,
 * which asks for more than a password, and that policy is not ours to change.
 * So open the single app's launch link (`_links.appLinks[0]` of the Apps API,
 * stored by okta.mjs as launchUrl) with no Okta session: the widget shows in
 * the context of the app, whose policy is the password-only one. After the
 * sign-in Okta posts an unsolicited SAMLResponse (no InResponseTo) to the ACS. The plugin accepts it by default
 * and refuses it with VIP_SAML_REJECT_UNSOLICITED on.
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Okta: dashboard launch (IdP-initiated sign-in)', () => {
	test.skip( Boolean( why ), why );

	test.beforeEach( () => {
		clearEnvOverrides( CLI );
	} );
	test.afterEach( () => {
		clearEnvOverrides( CLI );
	} );

	/**
	 * Open the launch link with no Okta session, sign in at the app's widget, and
	 * return the ACS response. Skips when Okta never posts to the ACS (it asked
	 * for more than the password).
	 */
	async function launchAndSignIn( page ) {
		const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 60000 } ).catch( () => null );
		await page.goto( launch );
		await completeAtOkta( page, S.users.editor );
		const response = await acs;
		test.skip( ! response, 'Okta did not post to the ACS after the password sign-in at the app launch (it asked for more than a password)' );
		return response;
	}

	test( 'with VIP_SAML_REJECT_UNSOLICITED off the user lands signed in on wp-admin', async ( { page } ) => {
		await launchAndSignIn( page );
		await page.waitForURL( /localhost:8190\/wp-admin\//, { timeout: 40000 } );
		await expect( page.locator( '#wpadminbar' ), 'signed in on wp-admin' ).toBeVisible();
		expect( await hasSession( page.context() ) ).toBe( true );
	} );

	test( 'with VIP_SAML_REJECT_UNSOLICITED on the launch is refused: 400, unsolicited', async ( { page } ) => {
		setEnvOverrides( CLI, { VIP_SAML_REJECT_UNSOLICITED: 'true' } );
		const before = auditEvents( WEB ).length;
		const response = await launchAndSignIn( page );

		expect( response.status(), 'the ACS answers 400' ).toBe( 400 );
		await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
		expect( await hasSession( page.context() ), 'no WordPress session' ).toBe( false );
		expect( atOkta( new URL( page.url() ) ), 'the refusal page is the site\'s' ).toBe( false );
		const refused = ( await eventsSince( WEB, before ) ).filter( ( e ) => 'sign_in_response_refused' === e.event );
		expect( refused.map( ( e ) => e.reason ), 'audit reason' ).toContain( 'unsolicited' );
	} );
} );
