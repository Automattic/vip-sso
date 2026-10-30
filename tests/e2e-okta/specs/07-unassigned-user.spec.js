// @ts-check
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { wpResult } = require( '../lib/stack' );
const { startSignIn, completeAtOkta, atOkta, hasSession } = require( '../lib/okta-login' );

const BASE = 'http://localhost:8190';
const CLI = 'cli-single';

const loaded = loadState();
const S = loaded.state;
const why = skipReason( loaded, { apps: [ 'single' ], users: [ 'unassigned' ] } );

/**
 * A valid Okta user who is in no group and assigned to no app. Okta
 * authenticates the user and then refuses to issue a SAML response, on its own
 * error page, so the browser never reaches the ACS. The exact message is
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
	await completeAtOkta( page, S.users.unassigned );

	// Okta stays on its own host and shows an error instead of the app.
	await page.waitForLoadState( 'domcontentloaded' );
	await expect.poll( async () => ( await page.locator( 'body' ).innerText() ).trim().length, { timeout: 30000 } ).toBeGreaterThan( 0 );
	await page.waitForTimeout( 5000 ); // room for a (wrong) redirect back to the site
	expect( atOkta( new URL( page.url() ) ), 'the browser is still on the Okta org host' ).toBe( true );
	expect( acsPosts, 'no request reached the ACS' ).toEqual( [] );
	expect( await hasSession( page.context() ), 'no WordPress session' ).toBe( false );
	await expect( page.getByLabel( /^\s*password\b/i ), 'not the sign-in form again' ).toBeHidden();

	// The exact text, whitespace collapsed and capped. It holds no credential.
	const message = ( await page.locator( 'body' ).innerText() ).replace( /\s+/g, ' ' ).trim().slice( 0, 400 );
	test.info().annotations.push( { type: 'okta-message', description: message } );
	test.info().annotations.push( { type: 'okta-url-path', description: new URL( page.url() ).pathname } );

	expect( wpResult( CLI, `user get ${ S.users.unassigned.login } --field=ID` ).code, 'no WordPress account was created' ).not.toBe( 0 );
} );
