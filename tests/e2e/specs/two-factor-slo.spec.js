// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, kcAdminToken, loginViaKeycloak, auditEvents } = require( './helpers' );
const {
	CHALLENGE_ACTION,
	totp,
	setSettings,
	clearTwoFactorSettings,
	resetUser,
	seedTotp,
	challengeRecord,
	signInToChallenge,
	submitCode,
	hasLoggedInCookie,
	auditSince,
	provisionUser,
	userId,
} = require( './two-factor' );

/**
 * 0.17.0, plan 11 spec 7: an IdP-initiated logout while a sign-in waits for its second factor.
 * The challenge record is the only thing the pending sign-in has, and `end_logout_sessions()`
 * deletes it on every IdP-initiated path, so a code typed after the IdP ended its session finds
 * nothing: "This sign-in has expired." with no WordPress session.
 *
 * Two real paths, both made by Keycloak itself:
 * - front channel (8090, Redirect binding): a logout started at another site (8092) of the
 *   same Keycloak session makes Keycloak send a signed LogoutRequest to 8090's /sso/sls
 *   through the browser, as slo-idp-initiated.spec.js does for a live session;
 * - SOAP back channel (8096): an administrator ending the user's session in Keycloak
 *   (admin API `users/{id}/logout`), a server-to-server call with no browser, as
 *   slo-backchannel.spec.js does.
 *
 * Per-site narrowing and the POST binding are unit-tested; the record's site is the only
 * scope this stack can show.
 */
const USERNAME = 'editor-user';
const GROUPS = [ 'CMS-Editors' ];
const EXPIRED = 'This sign-in has expired. Sign in again.';

test.describe.configure( { mode: 'serial' } );

const INSTANCES = {
	front: { base: 'http://localhost:8090', cli: 'cli', web: 'wordpress' },
	soap: { base: 'http://localhost:8096', cli: 'cli-signed', web: 'wordpress-signed' },
};

/** @type {Record<string, number>} */
const ids = {};

function reset( key ) {
	const { cli } = INSTANCES[ key ];
	try { clearTwoFactorSettings( cli ); } catch ( e ) { /* best effort */ }
	if ( ids[ key ] ) {
		resetUser( cli, ids[ key ] );
	}
}

test.beforeAll( async ( { browser, request } ) => {
	for ( const key of Object.keys( INSTANCES ) ) {
		const { base, cli } = INSTANCES[ key ];
		reset( key );
		ids[ key ] = await provisionUser( browser, request, { base, cli, username: USERNAME, groups: GROUPS } );
	}
} );

test.afterEach( () => {
	for ( const key of Object.keys( INSTANCES ) ) {
		reset( key );
	}
} );

test( '7a. front channel: a logout at another site ends the waiting sign-in, and the code that follows is refused as expired', async ( { page, context } ) => {
	const { base, cli, web } = INSTANCES.front;
	const other = 'http://localhost:8092';
	const id = ids.front;

	setSettings( cli, { require_2fa: true } );
	const { secret } = seedTotp( cli, id );

	// One Keycloak session shared by two sites: signed in at 8092, then 8090 stops at its challenge.
	const siblingPage = await context.newPage();
	await loginViaKeycloak( siblingPage, other, USERNAME );
	await signInToChallenge( page, base, USERNAME );
	await expect( page.locator( '#authcode' ) ).toBeVisible();
	expect( challengeRecord( cli, id ).exists, 'a challenge is pending' ).toBe( true );

	const before = auditEvents( web ).length;

	// The logout, from the sibling site: Keycloak front-channels a LogoutRequest to 8090's /sso/sls.
	const visited = [];
	siblingPage.on( 'request', ( r ) => visited.push( r.url() ) );
	const href = await siblingPage.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
	await siblingPage.goto( /** @type {string} */ ( href ) );
	await expect( siblingPage ).toHaveURL( new RegExp( `^${ other }/?$` ) );
	expect( visited.some( ( u ) => u.startsWith( `${ base }/sso/sls` ) && u.includes( 'SAMLRequest=' ) ), 'Keycloak sent the LogoutRequest to the site holding the challenge' ).toBe( true );

	expect( challengeRecord( cli, id ).exists, 'the IdP logout deleted the record' ).toBe( false );

	// The page still shows the form. A correct code now gets nothing.
	const response = page.waitForResponse( ( r ) => r.url().includes( `action=${ CHALLENGE_ACTION }` ) && 'POST' === r.request().method() );
	await submitCode( page, totp( secret ) );
	expect( ( await response ).status() ).toBe( 400 );
	await expect( page.getByText( EXPIRED ) ).toBeVisible();
	expect( await hasLoggedInCookie( context, base ), 'no session was created' ).toBe( false );
	await page.goto( `${ base }/wp-admin/` );
	await expect( page ).toHaveURL( /wp-login\.php/ );

	const lines = await auditSince( web, before );
	expect( lines.some( ( e ) => 'slo_sessions_ended' === e.event && e.user_id === id ), 'the logout was handled for the user' ).toBe( true );
	expect( lines.some( ( e ) => 'two_factor_refused' === e.event && 'expired' === e.reason ), 'the late code is audited as expired' ).toBe( true );
	expect( lines.some( ( e ) => 'two_factor_passed' === e.event ), 'nothing passed' ).toBe( false );
	expect( userId( cli, USERNAME ), 'the account is untouched' ).toBe( id );
} );

test( '7b. SOAP back channel: the IdP ending the user\'s session (no browser) deletes the record, and the late code is refused', async ( { page, context, request } ) => {
	const { base, cli, web } = INSTANCES.soap;
	const id = ids.soap;

	setSettings( cli, { require_2fa: true } );
	const { secret } = seedTotp( cli, id );

	await signInToChallenge( page, base, USERNAME );
	await expect( page.locator( '#authcode' ) ).toBeVisible();
	expect( challengeRecord( cli, id ).exists, 'a challenge is pending' ).toBe( true );

	const before = auditEvents( web ).length;

	// What an administrator clicking "Sign out" on the user in Keycloak's console does: Keycloak
	// itself POSTs a signed SOAP LogoutRequest to the site. No cookies, no redirect.
	const token = await kcAdminToken( request );
	const [ user ] = await ( await request.get( `${ KC }/admin/realms/vip-e2e/users?username=${ USERNAME }&exact=true`, { headers: { Authorization: `Bearer ${ token }` } } ) ).json();
	expect( user, 'the Keycloak user exists' ).toBeTruthy();
	const ended = await request.post( `${ KC }/admin/realms/vip-e2e/users/${ user.id }/logout`, { headers: { Authorization: `Bearer ${ token }` } } );
	expect( ended.ok(), 'Keycloak accepted the admin logout' ).toBe( true );

	expect( challengeRecord( cli, id ).exists, 'the back-channel logout deleted the record' ).toBe( false );

	const response = page.waitForResponse( ( r ) => r.url().includes( `action=${ CHALLENGE_ACTION }` ) && 'POST' === r.request().method() );
	await submitCode( page, totp( secret ) );
	expect( ( await response ).status() ).toBe( 400 );
	await expect( page.getByText( EXPIRED ) ).toBeVisible();
	expect( await hasLoggedInCookie( context, base ), 'no session was created' ).toBe( false );

	const lines = await auditSince( web, before );
	expect( lines.some( ( e ) => 'slo_sessions_ended' === e.event && e.user_id === id ), 'the SOAP logout was handled for the user' ).toBe( true );
	expect( lines.some( ( e ) => 'two_factor_refused' === e.event && 'expired' === e.reason ), 'the late code is audited as expired' ).toBe( true );
	expect( userId( cli, USERNAME ), 'the account is untouched' ).toBe( id );
} );
