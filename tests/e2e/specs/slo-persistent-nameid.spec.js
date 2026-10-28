// @ts-check
const crypto = require( 'crypto' );
const zlib = require( 'zlib' );
const { test, expect } = require( '@playwright/test' );
const { KC, kcAdminToken, loginViaKeycloak, setUserGroups, setClientAttributes, wp, auditEvents } = require( './helpers' );

/**
 * PA-vip-sso-114 (followups 38, PA-027 dev note): single logout for a user
 * whose NameID is persistent. A persistent NameID is an opaque value, not an
 * address or a login, so the email and login fallback cannot find the
 * account: only the NameID index (`_vip_saml_nid_<hash>`, hashed over Format
 * and value) can. Every other logout spec uses an email NameID.
 *
 * Setup per test: two fresh Keycloak users (so no binding made under another
 * Format exists), the Keycloak client switched to `saml_name_id_format`
 * `persistent`, and, in `finally`, everything undone: client attribute
 * restored, the Keycloak user and its WordPress accounts deleted.
 *
 * Each test signs the user in twice (two browser contexts, so two WordPress
 * sessions of one account) and a second user in once. The logout must end
 * both sessions of the first and leave the second alone: "every session of
 * the user the request names", not just the browser that logged out.
 *
 *  - Front channel (8090, with 8092 as the SP the user logs out of): Keycloak
 *    front-channels a signed LogoutRequest naming the persistent NameID to
 *    8090's /sso/sls through the browser.
 *  - SOAP back channel (8096): the realm admin API ends the user's session
 *    and Keycloak POSTs a signed SOAP LogoutRequest to 8096, no browser at
 *    all. 8096 advertises it: the client has a SOAP logout URL and
 *    frontchannelLogout off (slo-backchannel.spec.js).
 */
const PERSISTENT = 'persistent';
const EMAIL_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
const PASSWORD = 'editor-pass';

async function createKeycloakUser( request, username ) {
	const headers = { Authorization: `Bearer ${ await kcAdminToken( request ) }`, 'Content-Type': 'application/json' };
	const res = await request.post( `${ KC }/admin/realms/vip-e2e/users`, {
		headers,
		data: {
			username,
			email: `${ username }@example.test`,
			firstName: 'Persistent',
			lastName: 'NameId',
			enabled: true,
			emailVerified: true,
			credentials: [ { type: 'password', value: PASSWORD, temporary: false } ],
		},
	} );
	expect( res.status(), 'Keycloak created the user' ).toBe( 201 );
	await setUserGroups( request, username, [ 'CMS-Editors' ] );
	const [ user ] = await ( await request.get( `${ KC }/admin/realms/vip-e2e/users?username=${ username }&exact=true`, { headers } ) ).json();
	// The realm's default-roles composite gives every API-created user four roles, and the
	// role-list mapper then sends four `Role` attributes, which php-saml strict mode refuses
	// as a duplicated attribute name. Drop it, as the fixture users have no realm role
	// mappings, so each Role attribute is sent once.
	const dr = await ( await request.get( `${ KC }/admin/realms/vip-e2e/roles/default-roles-vip-e2e`, { headers } ) ).json();
	await request.delete( `${ KC }/admin/realms/vip-e2e/users/${ user.id }/role-mappings/realm`, { headers, data: [ dr ] } );
	return user.id;
}

async function deleteKeycloakUser( request, id ) {
	const token = await kcAdminToken( request );
	await request.delete( `${ KC }/admin/realms/vip-e2e/users/${ id }`, { headers: { Authorization: `Bearer ${ token }` } } );
}

const wpUserId = ( cli, username ) => Number( wp( cli, `user get ${ username }@example.test --field=ID` ).trim() );

function deleteWpUser( cli, username ) {
	try { wp( cli, `user delete ${ username }@example.test --yes` ); } catch ( e ) { /* never provisioned there */ }
}

/** The account is indexed under a persistent-format hash, not an email-format one. */
function expectPersistentIndex( cli, id, username ) {
	const meta = JSON.parse( wp( cli, `user meta list ${ id } --format=json` ).trim() );
	const hash = meta.find( ( m ) => m.meta_key === '_vip_saml_name_id_hash' );
	expect( hash, 'the account has a NameID hash' ).toBeTruthy();
	const emailHash = crypto.createHash( 'sha256' ).update( `${ EMAIL_FORMAT }|${ username }@example.test` ).digest( 'hex' );
	expect( hash.meta_value, 'indexed under the persistent NameID, not under the address' ).not.toBe( emailHash );
	expect( meta.some( ( m ) => m.meta_key === `_vip_saml_nid_${ hash.meta_value }` ), 'the lookup key exists' ).toBe( true );
}

const sessionsEnded = ( lines, id ) => lines.filter( ( e ) => e.event === 'slo_sessions_ended' && e.user_id === id );

async function expectSignedIn( page, base ) {
	await page.goto( `${ base }/wp-admin/` );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
}

async function expectSignedOut( page, base, why ) {
	await page.goto( `${ base }/wp-admin/` );
	await expect( page, why ).toHaveURL( /wp-login\.php/ );
}

test.describe.configure( { mode: 'serial' } );

test( 'front channel: a LogoutRequest naming a persistent NameID ends every session of that user and no one else\'s', async ( { browser, request } ) => {
	const A = 'http://localhost:8090';
	const B = 'http://localhost:8092';
	const username = `slo-pn-fc-${ Date.now() }`;
	const otherName = `${ username }-b`;
	const contexts = [];
	let kcId = null;
	let otherKcId = null;
	let previous = null;

	try {
		kcId = await createKeycloakUser( request, username );
		otherKcId = await createKeycloakUser( request, otherName );
		previous = await setClientAttributes( request, `${ A }/`, { saml_name_id_format: PERSISTENT } );

		// Session 1 (and the Keycloak session it shares with the other SP).
		const first = await browser.newContext();
		contexts.push( first );
		const page = await first.newPage();
		await loginViaKeycloak( page, A, username );
		await loginViaKeycloak( page, B, username );

		// Session 2 of the same account, a separate browser with its own Keycloak session.
		const second = await browser.newContext();
		contexts.push( second );
		const page2 = await second.newPage();
		await loginViaKeycloak( page2, A, username );

		// The other user, created above and bound as persistent after the format switch.
		const third = await browser.newContext();
		contexts.push( third );
		const page3 = await third.newPage();
		await loginViaKeycloak( page3, A, otherName );

		const id = wpUserId( 'cli', username );
		expectPersistentIndex( 'cli', id, username );
		await expectSignedIn( page, A );
		await expectSignedIn( page2, A );

		const visited = [];
		page.on( 'request', ( r ) => visited.push( r.url() ) );
		const seen = auditEvents( 'wordpress' ).length;

		// Log out at the other SP; Keycloak front-channels the request to 8090.
		await page.goto( B + '/wp-admin/' );
		const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
		await page.goto( href );

		const sls = visited.find( ( u ) => u.startsWith( `${ A }/sso/sls` ) && u.includes( 'SAMLRequest=' ) );
		expect( sls, 'Keycloak front-channelled a LogoutRequest to 8090' ).toBeTruthy();
		const encoded = new URL( sls ).searchParams.get( 'SAMLRequest' ) || '';
		const xml = zlib.inflateRawSync( Buffer.from( encoded, 'base64' ) ).toString( 'utf8' );
		expect( xml, 'the request names a persistent NameID' ).toContain( `nameid-format:${ PERSISTENT }` );
		expect( xml, 'not the address' ).not.toContain( `${ username }@example.test` );

		await expectSignedOut( page, A, 'the browser that logged out lost its 8090 session' );
		await expectSignedOut( page2, A, 'the same user\'s other session is ended too' );
		await expectSignedIn( page3, A );

		await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
		const ended = auditEvents( 'wordpress' ).slice( seen );
		expect( sessionsEnded( ended, id ), 'slo_sessions_ended for the named account' ).not.toHaveLength( 0 );
		expect( sessionsEnded( ended, wpUserId( 'cli', otherName ) ), 'none for the other user' ).toHaveLength( 0 );
	} finally {
		for ( const c of contexts ) { await c.close(); }
		if ( previous ) { await setClientAttributes( request, `${ A }/`, previous ); }
		for ( const name of [ username, otherName ] ) {
			deleteWpUser( 'cli', name );
			deleteWpUser( 'cli-forced', name );
		}
		if ( kcId ) { await deleteKeycloakUser( request, kcId ); }
		if ( otherKcId ) { await deleteKeycloakUser( request, otherKcId ); }
	}
} );

test( 'SOAP back channel: a LogoutRequest naming a persistent NameID ends every session of that user and no one else\'s', async ( { browser, request } ) => {
	const BASE = 'http://localhost:8096';
	const SERVICE = 'wordpress-signed';
	const username = `slo-pn-soap-${ Date.now() }`;
	const otherName = `${ username }-b`;
	const contexts = [];
	let kcId = null;
	let otherKcId = null;
	let previous = null;

	try {
		kcId = await createKeycloakUser( request, username );
		otherKcId = await createKeycloakUser( request, otherName );
		previous = await setClientAttributes( request, `${ BASE }/`, { saml_name_id_format: PERSISTENT } );

		const pages = [];
		for ( const who of [ username, username, otherName ] ) {
			const context = await browser.newContext();
			contexts.push( context );
			const page = await context.newPage();
			await loginViaKeycloak( page, BASE, who );
			pages.push( page );
		}

		const id = wpUserId( 'cli-signed', username );
		expectPersistentIndex( 'cli-signed', id, username );
		await expectSignedIn( pages[ 0 ], BASE );
		await expectSignedIn( pages[ 1 ], BASE );

		const seen = auditEvents( SERVICE ).length;

		// The realm admin API ends the user's Keycloak sessions; the only way a
		// SOAP client is ever told.
		const token = await kcAdminToken( request );
		const res = await request.post( `${ KC }/admin/realms/vip-e2e/users/${ kcId }/logout`, { headers: { Authorization: `Bearer ${ token }` } } );
		expect( res.ok(), 'Keycloak accepted the admin logout' ).toBe( true );
		await new Promise( ( resolve ) => setTimeout( resolve, 1500 ) ); // the SOAP call is Keycloak's, and the log driver lags

		await expectSignedOut( pages[ 0 ], BASE, 'session 1 ended through the SOAP back channel' );
		await expectSignedOut( pages[ 1 ], BASE, 'session 2 of the same user ended too' );
		await expectSignedIn( pages[ 2 ], BASE );

		const lines = auditEvents( SERVICE ).slice( seen );
		expect( lines.filter( ( e ) => e.event === 'slo_sessions_ended_via_soap' ), 'the SOAP request was accepted' ).not.toHaveLength( 0 );
		expect( sessionsEnded( lines, id ), 'slo_sessions_ended for the named account' ).not.toHaveLength( 0 );
		expect( sessionsEnded( lines, wpUserId( 'cli-signed', otherName ) ), 'none for the other user' ).toHaveLength( 0 );
	} finally {
		for ( const c of contexts ) { await c.close(); }
		if ( previous ) { await setClientAttributes( request, `${ BASE }/`, previous ); }
		deleteWpUser( 'cli-signed', username );
		deleteWpUser( 'cli-signed', otherName );
		if ( kcId ) { await deleteKeycloakUser( request, kcId ); }
		if ( otherKcId ) { await deleteKeycloakUser( request, otherKcId ); }
	}
} );
