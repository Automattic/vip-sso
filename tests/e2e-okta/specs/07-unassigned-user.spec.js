// @ts-check
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { wpResult } = require( '../lib/stack' );
const { startSignIn, atOkta, hasSession } = require( '../lib/okta-login' );

const BASE = 'http://localhost:8190';
const CLI = 'cli-single';

const loaded = loadState();
const S = loaded.state;
const why = skipReason( loaded, { apps: [ 'single' ], users: [ 'unassigned' ] } );

/**
 * A valid Okta user who is in no group and assigned to no app. Okta refuses
 * at the identifier step with an alert on its own Sign In page ("Connecting to
 * vip-sso-e2e-single"), so the browser never reaches the ACS. The exact message is
 * recorded in the test annotation (it confirms the setup guide's statement
 * about unassigned users).
 */
test( 'an Okta user assigned to no app ends on Okta\'s own error page and never reaches the ACS', async ( { page } ) => {
	test.skip( Boolean( why ), why );
	const acsPosts = [];
	page.on( 'request', ( r ) => {
		if ( r.url().startsWith( `${ BASE }/sso/verify` ) ) {
			acsPosts.push( r.method() );
		}
	} );

	await startSignIn( page, BASE );

	// Okta refuses at the identifier step, before any password field: the
	// widget shows an alert on the Sign In page. Enter the username and submit.
	const username = page.getByLabel( /^\s*username\b/i );
	await username.waitFor( { state: 'visible', timeout: 30000 } );
	await username.fill( S.users.unassigned.login );
	await username.press( 'Enter' );
	const alert = page.getByRole( 'alert' ).filter( { hasText: /\S/ } ).first();
	await expect( alert, 'Okta shows an alert for the unassigned user' ).toBeVisible( { timeout: 30000 } );

	await page.waitForTimeout( 5000 ); // room for a (wrong) redirect back to the site
	expect( atOkta( new URL( page.url() ) ), 'the browser is still on the Okta org host' ).toBe( true );
	expect( acsPosts, 'no request reached the ACS' ).toEqual( [] );
	expect( await hasSession( page.context() ), 'no WordPress session' ).toBe( false );

	// The exact alert text, whitespace collapsed. It holds no credential.
	const message = ( await alert.innerText() ).replace( /\s+/g, ' ' ).trim().slice( 0, 400 );
	test.info().annotations.push( { type: 'okta-message', description: message } );
	test.info().annotations.push( { type: 'okta-url-path', description: new URL( page.url() ).pathname } );

	expect( wpResult( CLI, `user get ${ S.users.unassigned.login } --field=ID` ).code, 'no WordPress account was created' ).not.toBe( 0 );
} );
