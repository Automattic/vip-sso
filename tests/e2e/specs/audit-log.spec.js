// @ts-check
const path = require( 'path' );
const { execSync, spawnSync } = require( 'child_process' );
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

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );

/** `wp option update <name>` on a sidecar with the value on stdin, so any text survives the shell. */
function setOption( service, name, value ) {
	execSync(
		`docker compose -f "${ COMPOSE }" exec -T ${ service } wp --path=/var/www/html --allow-root option update ${ name }`,
		{ input: value, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
	);
}

/** The `wp vip-sso preflight --format=json` report of a sidecar, from stdout alone (audit lines go to stderr there). */
function preflightReport( service ) {
	const cmd = `docker compose -f "${ COMPOSE }" exec -T ${ service } wp --path=/var/www/html --allow-root vip-sso preflight --format=json`;
	const r = spawnSync( '/bin/sh', [ '-c', cmd ], { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] } );
	let report;
	expect( () => { report = JSON.parse( `${ r.stdout || '' }`.trim() ); }, `stdout is one JSON object:\n${ r.stdout }\n${ r.stderr }` ).not.toThrow();
	return report;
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
		expect( first.filter( ( e ) => e.user_id === id && 'identity_bound' === e.event ), 'bound at creation' ).toEqual( [ { event: 'identity_bound', user_id: id, source: 'created', cert_source: 'primary' } ] );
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
	/*
	 * verify 0.12.1 r3 V3-02 (V2-04 for pasted metadata), on the instance
	 * whose identity provider comes from VIP_SAML_IDP_* settings (8090). The
	 * SSO IdP Metadata option holds text that is not XML. Before the fix the
	 * plugin's `wpsimplesaml_idp_metadata_xml` callback ran ahead of upstream's
	 * paste-box callback, which put the stored text back: /sso/login still
	 * redirected to Keycloak and the real sign-in was refused at /sso/verify
	 * ("Unable to get config from SAML plugin", `sign_in_response_refused`,
	 * `invalid_config`), with no `config_value_ignored` line and a passing
	 * preflight `config` check. Now the plugin's callback runs after
	 * upstream's, sets the unreadable document aside and both ends build from
	 * the settings.
	 *
	 * Written, not run, by the developer (tests run once at verify). The
	 * option is put back in `finally`, as it was or absent, so no later spec
	 * on 8090 sees the broken document.
	 */
	test( 'broken pasted IdP metadata with complete VIP_SAML_IDP_* settings: the real sign-in succeeds, config_value_ignored names sso_idp_metadata, and preflight warns', async ( { page, request } ) => {
		const BASE = 'http://localhost:8090';
		const LOGIN = 'audit-user@example.test';
		const BROKEN = 'this is not IdP metadata, it is not even XML';
		await setUserGroups( request, 'audit-user', [ 'CMS-Editors' ] );

		const before = wpResult( 'cli', 'option get sso_idp_metadata' );

		try {
			setOption( 'cli', 'sso_idp_metadata', BROKEN );
			expect( wp( 'cli', 'option get sso_idp_metadata' ), 'the broken document is stored' ).toContain( BROKEN );

			// The login end: still a redirect to the identity provider (it was before the fix too).
			const start = await request.get( `${ BASE }/sso/login`, { maxRedirects: 0 } );
			expect( start.status(), '/sso/login redirects' ).toBe( 302 );
			expect( start.headers().location, 'to Keycloak' ).toContain( 'localhost:8091/realms/vip-e2e/protocol/saml' );

			// The verify end: the real Keycloak sign-in lands on wp-admin (loginViaKeycloak() waits for it).
			const events = await eventsDuring( 'wordpress', () => loginViaKeycloak( page, BASE, 'audit-user' ) );
			await expect( page.locator( '#wpadminbar' ), 'signed in' ).toBeVisible();
			expect( page.url(), 'not stopped at /sso/verify' ).not.toContain( '/sso/verify' );

			expect( events.filter( ( e ) => 'login' === e.event && e.user_login === LOGIN ), 'one login line for the person' ).toHaveLength( 1 );
			expect( events.filter( ( e ) => 'sign_in_response_refused' === e.event ), 'the response is not refused as invalid_config' ).toEqual( [] );

			const ignored = events.filter( ( e ) => 'config_value_ignored' === e.event && 'sso_idp_metadata' === e.name );
			expect( ignored.length, 'the set-aside document is audited by its option name' ).toBeGreaterThanOrEqual( 1 );
			for ( const line of ignored ) {
				expect( line, 'the name only' ).toEqual( { event: 'config_value_ignored', name: 'sso_idp_metadata' } );
			}
			expect( JSON.stringify( events ), 'never the document' ).not.toContain( BROKEN );

			// Preflight says so: the config check warns and names what was set aside.
			const config = preflightReport( 'cli' ).checks.filter( ( c ) => 'config' === c.id );
			expect( config, 'config check present once' ).toHaveLength( 1 );
			expect( config[ 0 ].status, config[ 0 ].message ).toBe( 'warn' );
			expect( config[ 0 ].detail.metadata_set_aside ).toEqual( [ 'sso_idp_metadata' ] );
			expect( config[ 0 ].message ).toContain( 'sso_idp_metadata' );
			expect( config[ 0 ].message ).toContain( 'set aside' );
			expect( JSON.stringify( config[ 0 ] ), 'never the document' ).not.toContain( BROKEN );
		} finally {
			// Each step is independent: one failure must not skip the other.
			for ( const step of [
				() => {
					if ( 0 === before.code ) {
						setOption( 'cli', 'sso_idp_metadata', before.out.replace( /\n$/, '' ) );
					} else {
						wpResult( 'cli', 'option delete sso_idp_metadata' );
					}
				},
				() => page.context().clearCookies(),
			] ) {
				try { await step(); } catch ( e ) { console.warn( `audit-log cleanup: ${ e.message }` ); }
			}
		}

		// With the document gone (or back as it was) the check no longer reports one set aside.
		const after = preflightReport( 'cli' ).checks.filter( ( c ) => 'config' === c.id )[ 0 ];
		expect( after.detail.metadata_set_aside, 'restored' ).toBeUndefined();
	} );
} );
