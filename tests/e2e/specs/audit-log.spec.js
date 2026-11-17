// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, loginViaKeycloak, setUserGroups, kcAdminToken, wp, wpResult, auditEvents } = require( './helpers' );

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

/** Set a Keycloak user's first and last name. Never blank: Keycloak stops a user with no names at "Update Account Information". */
async function setKeycloakNames( request, username, firstName, lastName ) {
	const headers = { Authorization: `Bearer ${ await kcAdminToken( request ) }`, 'Content-Type': 'application/json' };
	const [ user ] = await ( await request.get( `${ KC }/admin/realms/vip-e2e/users?username=${ username }&exact=true`, { headers } ) ).json();
	expect( user, `Keycloak user ${ username } exists` ).toBeTruthy();
	const r = await request.put( `${ KC }/admin/realms/vip-e2e/users/${ user.id }`, { headers, data: { ...user, firstName, lastName } } );
	expect( r.ok(), `update ${ username }` ).toBe( true );
}

/** The firstName and lastName mappers of a SAML client, as realm-export.json defines them. */
const NAME_MAPPERS = [ 'firstName', 'lastName' ].map( ( name ) => ( {
	name,
	protocol: 'saml',
	protocolMapper: 'saml-user-property-mapper',
	config: { 'attribute.name': name, 'user.attribute': name, 'friendly.name': name },
} ) );

/** The admin API URL of a client's protocol mappers, and the mappers it has now. */
async function clientMappers( request, clientId ) {
	const headers = { Authorization: `Bearer ${ await kcAdminToken( request ) }`, 'Content-Type': 'application/json' };
	const [ client ] = await ( await request.get( `${ KC }/admin/realms/vip-e2e/clients?clientId=${ encodeURIComponent( clientId ) }`, { headers } ) ).json();
	expect( client, `Keycloak client ${ clientId } exists` ).toBeTruthy();
	const url = `${ KC }/admin/realms/vip-e2e/clients/${ client.id }/protocol-mappers/models`;
	return { headers, url, mappers: await ( await request.get( url, { headers } ) ).json() };
}

/** Stop a client sending firstName and lastName: the assertion then carries no name attribute. */
async function removeNameMappers( request, clientId ) {
	const { headers, url, mappers } = await clientMappers( request, clientId );
	for ( const mapper of mappers.filter( ( m ) => NAME_MAPPERS.some( ( n ) => n.name === m.name ) ) ) {
		const r = await request.delete( `${ url }/${ mapper.id }`, { headers } );
		expect( r.ok(), `remove the ${ mapper.name } mapper of ${ clientId }` ).toBe( true );
	}
}

/** Put back whichever of the two mappers the client lacks. Safe to call when both are there. */
async function restoreNameMappers( request, clientId ) {
	const { headers, url, mappers } = await clientMappers( request, clientId );
	for ( const mapper of NAME_MAPPERS.filter( ( n ) => ! mappers.some( ( m ) => m.name === n.name ) ) ) {
		const r = await request.post( url, { headers, data: mapper } );
		expect( r.status(), `add the ${ mapper.name } mapper to ${ clientId }` ).toBe( 201 );
	}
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
	// PA-vip-sso-153: names follow the IdP at each sign-in; a hand-edited display name is kept.
	test( 'names added at the IdP show on the next sign-in; a hand-edited display name is kept', async ( { page, request } ) => {
		const BASE = 'http://localhost:8090';
		const LOGIN = 'profile-sync-user@example.test';
		const field = ( name ) => wp( 'cli', `user get ${ LOGIN } --field=${ name }` ).trim();
		// WP-CLI exits 1 with no output for an empty meta value, so read through wpResult().
		const meta = ( key ) => wpResult( 'cli', `user meta get ${ LOGIN } ${ key }` ).out.trim();
		const CLIENT = `${ BASE }/`;
		// The Keycloak user always has names (Keycloak requires them). "No names arrive" is the client not sending them.
		await setKeycloakNames( request, 'profile-sync-user', 'Pat', 'Sync' );
		try { wp( 'cli', `user delete ${ LOGIN } --yes` ); } catch ( e ) { /* first run */ }

		try {
			// First sign-in with no name attributes: the account is created with the address as its display name.
			await removeNameMappers( request, CLIENT );
			await loginViaKeycloak( page, BASE, 'profile-sync-user' );
			const id = Number( field( 'ID' ) );
			expect( field( 'display_name' ), 'no names from the IdP: the display name is a default' ).toBe( LOGIN );
			expect( meta( 'first_name' ) ).toBe( '' );

			// The IdP starts sending the attributes; the next sign-in shows them.
			await restoreNameMappers( request, CLIENT );
			await page.context().clearCookies();
			let events = await eventsDuring( 'wordpress', () => loginViaKeycloak( page, BASE, 'profile-sync-user' ) );
			expect( meta( 'first_name' ) ).toBe( 'Pat' );
			expect( meta( 'last_name' ) ).toBe( 'Sync' );
			expect( field( 'display_name' ), 'a default display name follows the names' ).toBe( 'Pat Sync' );
			const updated = events.filter( ( e ) => e.user_id === id && 'profile_updated' === e.event );
			expect( updated ).toEqual( [ { event: 'profile_updated', user_id: id, fields: [ 'first_name', 'last_name', 'display_name' ] } ] );
			expect( JSON.stringify( events ), 'values are never logged' ).not.toContain( 'Pat' );

			// A sign-in that changes nothing writes no profile line.
			await page.context().clearCookies();
			events = await eventsDuring( 'wordpress', () => loginViaKeycloak( page, BASE, 'profile-sync-user' ) );
			expect( events.filter( ( e ) => 'profile_updated' === e.event ) ).toEqual( [] );

			// A display name edited by hand is kept while the names still follow the IdP.
			wp( 'cli', `user update ${ LOGIN } --display_name="Patricia the Great"` );
			await setKeycloakNames( request, 'profile-sync-user', 'Patricia', 'Sync' );
			await page.context().clearCookies();
			events = await eventsDuring( 'wordpress', () => loginViaKeycloak( page, BASE, 'profile-sync-user' ) );
			expect( meta( 'first_name' ) ).toBe( 'Patricia' );
			expect( field( 'display_name' ), 'a hand-edited display name is kept' ).toBe( 'Patricia the Great' );
			expect( events.filter( ( e ) => e.user_id === id && 'profile_updated' === e.event ).map( ( e ) => e.fields ) ).toEqual( [ [ 'first_name' ] ] );
		} finally {
			// Leave the realm as the fixture defines it. Each step is independent: one failure must not skip the other.
			for ( const step of [
				() => restoreNameMappers( request, CLIENT ),
				() => setKeycloakNames( request, 'profile-sync-user', 'Pat', 'Sync' ),
			] ) {
				try { await step(); } catch ( e ) { console.warn( `audit-log cleanup: ${ e.message }` ); }
			}
		}
	} );
} );
