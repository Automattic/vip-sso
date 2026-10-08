// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, setUserGroups, wp, auditEvents } = require( './helpers' );

/**
 * The PubSec audit trail: structured `vip-sso audit {...}` lines, as they
 * actually land in the web container's error log (Apache's, which is where
 * VIP ships PHP error output from). Asserted on the parsed JSON, per event,
 * for the one user each test signs in.
 */

/** Audit events the service logs while fn runs. */
async function eventsDuring( service, fn ) {
	const before = auditEvents( service ).length;
	await fn();
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
	return auditEvents( service ).slice( before );
}

test.describe( 'Audit log', () => {
	test( 'a first SSO login logs user_provisioned then login; a second logs login only', async ( { page, request } ) => {
		const LOGIN = 'audit-user@example.test';
		await setUserGroups( request, 'audit-user', [ 'CMS-Editors' ] );
		try { wp( 'cli', `user delete ${ LOGIN } --yes` ); } catch ( e ) { /* first run */ }

		const first = await eventsDuring( 'wordpress', () => loginViaKeycloak( page, 'http://localhost:8090', 'audit-user' ) );
		let mine = first.filter( ( e ) => e.user_login === LOGIN );
		const id = Number( wp( 'cli', `user get ${ LOGIN } --field=ID` ).trim() );

		expect( mine.map( ( e ) => e.event ) ).toEqual( [ 'user_provisioned', 'login' ] );
		// PA-vip-sso-026: an account SSO creates is bound at creation. The line carries the user ID and a source, never the NameID or the address.
		expect( first.filter( ( e ) => e.user_id === id && 'identity_bound' === e.event ), 'bound at creation' ).toEqual( [ { event: 'identity_bound', user_id: id, source: 'created' } ] );
		expect( mine[ 0 ] ).toEqual( { event: 'user_provisioned', user_id: id, user_login: LOGIN } );
		expect( mine[ 1 ] ).toEqual( { event: 'login', user_id: id, user_login: LOGIN, forced_sso: false } );
		expect( JSON.stringify( mine ), 'SAML attributes are never logged' ).not.toContain( 'CMS-Editors' );

		await page.context().clearCookies();
		const second = await eventsDuring( 'wordpress', () => loginViaKeycloak( page, 'http://localhost:8090', 'audit-user' ) );
		mine = second.filter( ( e ) => e.user_login === LOGIN );
		expect( mine.map( ( e ) => e.event ), 'existing account: no second provisioning' ).toEqual( [ 'login' ] );
		expect( second.filter( ( e ) => e.user_id === id && String( e.event ).startsWith( 'identity_' ) ), 'a bound account signing in with its NameID writes no identity line' ).toEqual( [] );
	} );

	test( 'the forced-SSO instance logs forced_sso: true', async ( { page, request } ) => {
		const LOGIN = 'audit-user@example.test';
		await setUserGroups( request, 'audit-user', [ 'CMS-Editors' ] );

		const logins = ( await eventsDuring( 'wordpress-forced', () => loginViaKeycloak( page, 'http://localhost:8092', 'audit-user' ) ) )
			.filter( ( e ) => e.user_login === LOGIN && e.event === 'login' );
		expect( logins ).toHaveLength( 1 );
		expect( logins[ 0 ].forced_sso ).toBe( true );
	} );

	test( 'on the network, gaining and losing the super admin group is audited', async ( { page, request } ) => {
		const BASE = 'http://localhost:8094';
		const LOGIN = 'audit-super-user@example.test';
		await setUserGroups( request, 'audit-super-user', [ 'CMS-Super' ] );
		try { wp( 'cli-multisite', `user delete ${ LOGIN } --network --yes` ); } catch ( e ) { /* first run */ }

		let events = await eventsDuring( 'wordpress-multisite', () => loginViaKeycloak( page, BASE, 'audit-super-user' ) );
		const id = Number( wp( 'cli-multisite', `user get ${ LOGIN } --field=ID` ).trim() );
		expect( wp( 'cli-multisite', 'super-admin list' ) ).toContain( LOGIN );
		events = events.filter( ( e ) => e.user_id === id );
		// identity_bound (PA-vip-sso-026) follows role mapping and the creation line, and precedes the login line.
		expect( events.map( ( e ) => e.event ) ).toEqual( [ 'superadmin_granted', 'user_provisioned', 'identity_bound', 'login' ] );

		await setUserGroups( request, 'audit-super-user', [ 'CMS-Editors' ] );
		await page.context().clearCookies();
		events = ( await eventsDuring( 'wordpress-multisite', () => loginViaKeycloak( page, BASE, 'audit-super-user' ) ) )
			.filter( ( e ) => e.user_id === id );
		expect( wp( 'cli-multisite', 'super-admin list' ) ).not.toContain( LOGIN );
		expect( events.map( ( e ) => e.event ) ).toEqual( [ 'superadmin_revoked', 'login' ] );
		expect( events[ 0 ].reason ).toBe( 'mapped roles no longer grant superadmin' );

		await setUserGroups( request, 'audit-super-user', [ 'CMS-Super' ] ); // leave the realm as the fixture defines it
	} );
} );
