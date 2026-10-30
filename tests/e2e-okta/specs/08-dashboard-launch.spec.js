// @ts-check
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { setEnvOverrides, clearEnvOverrides, eventsSince, auditEvents } = require( '../lib/stack' );
const { orgHost, atOkta, signInToOktaDirect, hasSession } = require( '../lib/okta-login' );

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
 * IdP-initiated sign-in (the user starts on the Okta dashboard). Sign in to
 * Okta directly, then open the single app's launch link (`_links.appLinks[0]`
 * of the Apps API, stored by okta.mjs as launchUrl). Okta posts an unsolicited
 * SAMLResponse (no InResponseTo) to the ACS. The plugin accepts it by default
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

	test( 'with VIP_SAML_REJECT_UNSOLICITED off the user lands signed in on wp-admin', async ( { page } ) => {
		const ready = await signInToOktaDirect( page, S.users.editor );
		test.skip( ! ready, 'Okta asked for more than a password at its own sign-in (an org-level policy on the Okta Dashboard app); nothing to launch from' );

		await page.goto( launch );
		await page.waitForURL( /localhost:8190\/wp-admin\//, { timeout: 40000 } );
		await expect( page.locator( '#wpadminbar' ), 'signed in on wp-admin' ).toBeVisible();
		expect( await hasSession( page.context() ) ).toBe( true );
	} );

	test( 'with VIP_SAML_REJECT_UNSOLICITED on the launch is refused: 400, unsolicited', async ( { page } ) => {
		const ready = await signInToOktaDirect( page, S.users.editor );
		test.skip( ! ready, 'Okta asked for more than a password at its own sign-in (an org-level policy on the Okta Dashboard app); nothing to launch from' );
		setEnvOverrides( CLI, { VIP_SAML_REJECT_UNSOLICITED: 'true' } );

		const before = auditEvents( WEB ).length;
		const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 45000 } );
		await page.goto( launch );
		const response = await acs;

		expect( response.status(), 'the ACS answers 400' ).toBe( 400 );
		await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
		expect( await hasSession( page.context() ), 'no WordPress session' ).toBe( false );
		expect( atOkta( new URL( page.url() ) ), 'the refusal page is the site\'s' ).toBe( false );
		const refused = ( await eventsSince( WEB, before ) ).filter( ( e ) => 'sign_in_response_refused' === e.event );
		expect( refused.map( ( e ) => e.reason ), 'audit reason' ).toContain( 'unsolicited' );
	} );
} );
