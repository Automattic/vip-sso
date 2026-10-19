// @ts-check
const { test, expect } = require( '@playwright/test' );
const { wp, auditEvents } = require( './helpers' );

const FORCED = 'http://localhost:8092';     // VIP_SAML_FORCE=true
const OPTIONAL = 'http://localhost:8090';   // SSO configured but not forced

/**
 * PA-vip-sso-061 (follow-up to PA-vip-sso-044, I-13): the Jetpack user-token
 * refusal on Jetpack's XML-RPC endpoint (`xmlrpc.php?for=jetpack`) and on
 * `jetpack.jsonAPI`, which forced-alt-auth.spec.js covers for REST only.
 *
 * Jetpack isn't loaded here, so fixtures/client-mu-jetpack-connection-stub.php
 * plays its first signature verification (`jetpack_signature_check_token` on
 * plugins_loaded 2) and exposes `jetpack.e2eEcho` and `jetpack.jsonAPI` on
 * `xmlrpc_methods` unless the verification was refused. No signature is made
 * and nothing leaves the machine: `e2e_jetpack_token=user|blog` and
 * `e2e_jetpack_user` stand for what WordPress.com's signature would prove. There
 * is no connection owner on this stack, so every user is refused while SSO is
 * forced.
 *
 * A refused user-token request is treated as unsigned: the method is not
 * exposed, so the call faults and never returns the `e2e-jetpack-ok` marker.
 */

const OK = 'e2e-jetpack-ok';
const JSON_API_OK = 'e2e-json-api-ok';

/** Build a methodCall body: params is the list of already-encoded XML-RPC values. */
function methodCall( name, params = [] ) {
	return `<?xml version="1.0"?><methodCall><methodName>${ name }</methodName><params>${ params.map( ( p ) => `<param><value>${ p }</value></param>` ).join( '' ) }</params></methodCall>`;
}

/** `jetpack.jsonAPI` arguments: the request, then the user it acts as (`[ 'internal', $id ]`). */
function jsonApiCall( userId ) {
	return methodCall( 'jetpack.jsonAPI', [
		'<array><data><value><string>/sites/1/posts</string></value></data></array>',
		`<array><data><value><string>internal</string></value><value><int>${ userId }</int></value></data></array>`,
	] );
}

async function xmlrpc( request, base, query, body ) {
	const res = await request.post( `${ base }/xmlrpc.php?for=jetpack${ query }`, {
		headers: { 'Content-Type': 'text/xml' },
		data: body,
	} );

	return { status: res.status(), text: await res.text() };
}

function userId( cli ) {
	return Number( wp( cli, 'user get e2e-admin --field=ID' ).trim().split( '\n' ).pop() );
}

/** `jetpack_token_refused` lines written to a service's log since `before`. */
function refusals( service, before ) {
	return auditEvents( service ).slice( before ).filter( ( e ) => e.event === 'jetpack_token_refused' );
}

const USER_TOKEN = '&e2e_jetpack_user=e2e-admin';
const BLOG_TOKEN = '&e2e_jetpack_token=blog';

test.describe( 'forced SSO: Jetpack XML-RPC', () => {
	test( 'a user-token request to xmlrpc.php?for=jetpack is refused and audited', async ( { request } ) => {
		const adminId = userId( 'cli-forced' );
		const before = auditEvents( 'wordpress-forced' ).length;

		const res = await xmlrpc( request, FORCED, USER_TOKEN, methodCall( 'jetpack.e2eEcho' ) );

		expect( res.text, 'the method was not served' ).not.toContain( OK );
		expect( res.text, 'answered as an XML-RPC fault' ).toContain( 'faultCode' );
		expect( refusals( 'wordpress-forced', before ) ).toEqual( [ { event: 'jetpack_token_refused', user_id: adminId, transport: 'xmlrpc' } ] );
	} );

	test( 'a user-token jetpack.jsonAPI call is refused and audited', async ( { request } ) => {
		const adminId = userId( 'cli-forced' );
		const before = auditEvents( 'wordpress-forced' ).length;

		const res = await xmlrpc( request, FORCED, USER_TOKEN, jsonApiCall( adminId ) );

		expect( res.text ).not.toContain( JSON_API_OK );
		expect( res.text ).toContain( 'faultCode' );
		expect( refusals( 'wordpress-forced', before ) ).toEqual( [ { event: 'jetpack_token_refused', user_id: adminId, transport: 'xmlrpc' } ] );
	} );

	test( 'a blog-token request is not refused, and writes no refusal line', async ( { request } ) => {
		const before = auditEvents( 'wordpress-forced' ).length;

		const res = await xmlrpc( request, FORCED, BLOG_TOKEN, methodCall( 'jetpack.e2eEcho' ) );

		expect( res.status ).toBe( 200 );
		expect( res.text, 'served for the site itself' ).toContain( `${ OK }:blog:0` );
		expect( refusals( 'wordpress-forced', before ) ).toEqual( [] );
	} );

	test( 'a blog-token jetpack.jsonAPI call that names no user is not refused', async ( { request } ) => {
		const before = auditEvents( 'wordpress-forced' ).length;

		const res = await xmlrpc( request, FORCED, BLOG_TOKEN, jsonApiCall( 0 ) );

		expect( res.text ).toContain( `${ JSON_API_OK }:0` );
		expect( refusals( 'wordpress-forced', before ) ).toEqual( [] );
	} );

	test( 'a blog-token jetpack.jsonAPI call that acts as a user is refused with a 403 fault, audited with the method', async ( { request } ) => {
		const adminId = userId( 'cli-forced' );
		const before = auditEvents( 'wordpress-forced' ).length;

		const res = await xmlrpc( request, FORCED, BLOG_TOKEN, jsonApiCall( adminId ) );

		expect( res.text, 'Jetpack\'s callback never ran' ).not.toContain( JSON_API_OK );
		expect( res.text ).toMatch( /<int>403<\/int>/ );
		expect( res.text ).toContain( 'vip_sso_forced' );
		expect( refusals( 'wordpress-forced', before ) ).toEqual( [
			{ event: 'jetpack_token_refused', user_id: adminId, transport: 'xmlrpc', method: 'jetpack.jsonAPI' },
		] );
	} );

	test( 'the audit lines carry IDs only, never a token, signature or address', async ( { request } ) => {
		const adminId = userId( 'cli-forced' );
		const before = auditEvents( 'wordpress-forced' ).length;

		await xmlrpc( request, FORCED, USER_TOKEN, methodCall( 'jetpack.e2eEcho' ) );
		await xmlrpc( request, FORCED, BLOG_TOKEN, jsonApiCall( adminId ) );

		const lines = refusals( 'wordpress-forced', before );
		expect( lines.length ).toBe( 2 );
		for ( const line of lines ) {
			expect( Object.keys( line ).sort().filter( ( k ) => ! [ 'event', 'user_id', 'transport', 'method' ].includes( k ) ) ).toEqual( [] );
			expect( JSON.stringify( line ) ).not.toMatch( /@|token_key|signature/ );
		}
	} );
} );

test.describe( 'forced SSO: Jetpack REST, blog token', () => {
	test( 'a blog-token REST request is not refused as unsigned and writes no refusal line', async ( { request } ) => {
		const before = auditEvents( 'wordpress-forced' ).length;

		const res = await request.get( `${ FORCED }/wp-json/wp/v2/users/me?_for=jetpack${ BLOG_TOKEN }` );

		// Verified as the site (no user), so not the 400 an unsigned request gets.
		expect( res.status() ).not.toBe( 400 );
		expect( refusals( 'wordpress-forced', before ) ).toEqual( [] );
	} );
} );

test.describe( 'optional SSO: Jetpack XML-RPC controls', () => {
	test( 'the same user-token request is served, proving the stub exposes a real bypass', async ( { request } ) => {
		const adminId = userId( 'cli' );
		const before = auditEvents( 'wordpress' ).length;

		const res = await xmlrpc( request, OPTIONAL, USER_TOKEN, methodCall( 'jetpack.e2eEcho' ) );

		expect( res.text ).toContain( `${ OK }:user:${ adminId }` );
		expect( refusals( 'wordpress', before ) ).toEqual( [] );
	} );

	test( 'the same user-token jetpack.jsonAPI call is served', async ( { request } ) => {
		const adminId = userId( 'cli' );

		const res = await xmlrpc( request, OPTIONAL, USER_TOKEN, jsonApiCall( adminId ) );

		expect( res.text ).toContain( `${ JSON_API_OK }:${ adminId }` );
	} );
} );

/**
 * PA-vip-sso-049 (red-team 0.8.0 V-02): forcing that only a theme adds, after
 * plugins_loaded 2 has made Jetpack's first verification on an unforced site.
 * `e2e_late_force=1` makes the stub add `wpsimplesaml_force` on
 * `after_setup_theme`, as such a theme would. The refusal then has to happen
 * at dispatch, with the same audit line. The jsonAPI case already holds on the
 * 0.8.0 guard (it decides when the call is served); the XML-RPC and REST
 * user-token cases are red until PA-vip-sso-049.
 */
test.describe( 'forcing added late by a theme (PA-vip-sso-049)', () => {
	const LATE = '&e2e_late_force=1';

	test( 'a user-token XML-RPC request is refused at dispatch and audited', async ( { request } ) => {
		const adminId = userId( 'cli' );
		const before = auditEvents( 'wordpress' ).length;

		const res = await xmlrpc( request, OPTIONAL, `${ USER_TOKEN }${ LATE }`, methodCall( 'jetpack.e2eEcho' ) );

		expect( res.text, 'not served for the linked user' ).not.toContain( OK );
		expect( refusals( 'wordpress', before ) ).toEqual( [ { event: 'jetpack_token_refused', user_id: adminId, transport: 'xmlrpc' } ] );
	} );

	test( 'a user-token REST request is refused at dispatch and audited', async ( { request } ) => {
		const adminId = userId( 'cli' );
		const before = auditEvents( 'wordpress' ).length;

		const res = await request.get( `${ OPTIONAL }/wp-json/wp/v2/users/me?_for=jetpack${ USER_TOKEN }${ LATE }` );

		expect( res.status(), 'not authenticated as the linked user' ).toBeGreaterThanOrEqual( 400 );
		expect( refusals( 'wordpress', before ) ).toEqual( [ { event: 'jetpack_token_refused', user_id: adminId, transport: 'rest' } ] );
	} );

	test( 'a blog-token jetpack.jsonAPI call that acts as a user is refused, audited with the method', async ( { request } ) => {
		const adminId = userId( 'cli' );
		const before = auditEvents( 'wordpress' ).length;

		const res = await xmlrpc( request, OPTIONAL, `${ BLOG_TOKEN }${ LATE }`, jsonApiCall( adminId ) );

		expect( res.text ).not.toContain( JSON_API_OK );
		expect( res.text ).toMatch( /<int>403<\/int>/ );
		expect( refusals( 'wordpress', before ) ).toEqual( [
			{ event: 'jetpack_token_refused', user_id: adminId, transport: 'xmlrpc', method: 'jetpack.jsonAPI' },
		] );
	} );

	test( 'control: a blog-token request is still served when forcing is added late', async ( { request } ) => {
		const res = await xmlrpc( request, OPTIONAL, `${ BLOG_TOKEN }${ LATE }`, methodCall( 'jetpack.e2eEcho' ) );

		expect( res.text ).toContain( `${ OK }:blog:0` );
	} );
} );
