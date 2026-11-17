// @ts-check
const crypto = require( 'crypto' );
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { wp, lastLine, auditEvents, eventsSince, deleteWpUser } = require( '../lib/stack' );
const { loginViaOkta } = require( '../lib/okta-login' );
const { getUserNames, setUserNames } = require( '../lib/okta-api' );
const { inFreshContext } = require( '../lib/session' );

const BASE = 'http://localhost:8190';
const CLI = 'cli-single';
const WEB = 'wordpress-single';

const loaded = loadState();
const S = loaded.state;
const why = skipReason( loaded, { apps: [ 'single' ], users: [ 'editor' ], token: true } )
	|| ( S && S.apps.single.nameAttributes ? '' : 'the Okta app `single` does not send firstName/lastName (state file nameAttributes is not true): run okta.mjs setup again, or add the attribute statements by hand and run okta.mjs refresh' );

/**
 * Name sync at each sign-in (PA-vip-sso-153) against Okta. The Okta user's
 * firstName and lastName are changed through the Users API and restored in
 * afterAll. The app sends them as the attribute statements firstName
 * (user.firstName) and lastName (user.lastName), the plugin's default map.
 * Modeled on the Keycloak spec for the same ticket.
 *
 * ASSUMPTIONS about code that lands in parallel (not committed when this was
 * written): the audit line is `profile_updated` with `user_id` and the changed
 * field names (spelled first_name, last_name, display_name; this spec only looks
 * for the first two), never the values. display_name follows to "First Last"
 * only while it is still a default (here: equal to user_login).
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Okta: first and last name sync', () => {
	test.skip( Boolean( why ), why );

	const user = () => S.users.editor;
	const tag = crypto.randomBytes( 3 ).toString( 'hex' );
	const first = ( n ) => `Okta${ n }${ tag }`;
	const last = ( n ) => `Sync${ n }${ tag }`;
	/** @type {{ firstName: string, lastName: string }} */
	let original;
	/** @type {string} */
	let id;
	/** @type {string} */
	let login;

	const field = ( name ) => lastLine( wp( CLI, `user get ${ id } --field=${ name }` ) );
	const meta = ( key ) => lastLine( wp( CLI, `user meta get ${ id } ${ key }` ) );

	/** Sign in with a fresh browser context and return the audit lines about the account. */
	async function signIn( browser ) {
		const before = auditEvents( WEB ).length;
		await inFreshContext( browser, async ( page ) => {
			await loginViaOkta( page, BASE, user() );
			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
		} );
		return ( await eventsSince( WEB, before ) ).filter( ( e ) => String( e.user_id ) === String( id ) );
	}

	test.beforeAll( async () => {
		original = await getUserNames( S, 'editor' );
		deleteWpUser( CLI, user().login, false );
	} );

	test.afterAll( async () => {
		try {
			if ( original ) {
				await setUserNames( S, 'editor', original );
			}
		} finally {
			deleteWpUser( CLI, user().login, false );
		}
	} );

	test( 'an account created before it had names gets them at the next sign-in, and a default display name follows', async ( { browser } ) => {
		await signIn( browser ); // creates the account
		id = lastLine( wp( CLI, `user get ${ user().login } --field=ID` ) );
		login = field( 'user_login' );

		// The account as it was before the name attributes were configured: no names, display name is the login.
		wp( CLI, `user meta update ${ id } first_name ''` );
		wp( CLI, `user meta update ${ id } last_name ''` );
		wp( CLI, `user update ${ id } --display_name='${ login }'` );
		expect( field( 'display_name' ) ).toBe( login );

		await setUserNames( S, 'editor', { firstName: first( 1 ), lastName: last( 1 ) } );
		const events = await signIn( browser );

		expect( meta( 'first_name' ), 'first name from the Okta attribute' ).toBe( first( 1 ) );
		expect( meta( 'last_name' ), 'last name from the Okta attribute' ).toBe( last( 1 ) );
		expect( field( 'display_name' ), 'a default display name becomes "First Last"' ).toBe( `${ first( 1 ) } ${ last( 1 ) }` );

		const updated = events.filter( ( e ) => 'profile_updated' === e.event );
		expect( updated, 'one profile_updated line' ).toHaveLength( 1 );
		const line = JSON.stringify( updated[ 0 ] );
		expect( line, 'it names the changed fields' ).toContain( 'first_name' );
		expect( line ).toContain( 'last_name' );
		expect( line, 'never the values' ).not.toContain( tag );
		expect( JSON.stringify( events ), 'nor the address' ).not.toContain( user().login );
		expect( events.some( ( e ) => 'identity_refused' === e.event ) ).toBe( false );
	} );

	test( 'a changed name at Okta is picked up at the next sign-in, and a hand-edited display name is kept', async ( { browser } ) => {
		wp( CLI, `user update ${ id } --display_name='Hand Edited'` );
		await setUserNames( S, 'editor', { firstName: first( 2 ), lastName: last( 2 ) } );

		await signIn( browser );

		expect( meta( 'first_name' ) ).toBe( first( 2 ) );
		expect( meta( 'last_name' ) ).toBe( last( 2 ) );
		expect( field( 'display_name' ), 'a display name the user edited is not overwritten' ).toBe( 'Hand Edited' );
	} );

	test( 'a sign-in with nothing to change writes no profile_updated line', async ( { browser } ) => {
		const events = await signIn( browser );

		expect( meta( 'first_name' ) ).toBe( first( 2 ) );
		expect( events.filter( ( e ) => 'profile_updated' === e.event ), 'no change, no write, no audit line' ).toEqual( [] );
	} );
} );
