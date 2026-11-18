// @ts-check
const path = require( 'path' );
const crypto = require( 'crypto' );
const { spawnSync } = require( 'child_process' );
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, setUserGroups, wp, wpResult, auditEvents } = require( './helpers' );

/**
 * PA-vip-sso-026: an account is bound to the NameID of the identity provider
 * identity that signs in to it, and in the default strict mode an existing
 * administrator-level account is bound only by an operator.
 *
 * The scenario the ticket exists for, on the default instance (8090, no
 * VIP_SAML_IDENTITY_BINDING set, so strict): a local administrator already
 * exists, SSO is switched on, and a Keycloak user in CMS-Admins (role map
 * CMS-Admins -> administrator) signs in with that administrator's email
 * address. The sign-in must be refused until an operator binds the account,
 * must be refused again for any other identity, and must work for exactly the
 * identity the operator approved.
 *
 * Operator actions are the real WP-CLI commands in the cli sidecar. The audit
 * lines the sign-in writes are read from the web container's log. The
 * commands' own audit lines (identity_unbound, the operator-side
 * identity_bound and identity_bind_approved) are written by the CLI process,
 * not the web server, so they are covered by unit tests, not here.
 *
 * The spec never asserts on a NameID or an email address appearing anywhere
 * except where it is the input: CLI output and audit lines must not carry
 * them.
 */

const BASE = 'http://localhost:8090';
const SERVICE = 'cli';
const WEB = 'wordpress';
const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );

const USER = 'bind-admin-user';
const EMAIL = `${ USER }@example.test`;
const OTHER_IDENTITY = 'other-identity@example.test';
const UNIFORM = 'This sign-in could not be matched to an account.';

const BINDING_META = '_vip_saml_name_id_hash';
const INDEX_PREFIX = '_vip_saml_nid_';
const APPROVAL_META = '_vip_saml_bind_next';

/** wp-cli stdout and the exit code (helpers.wp() merges stderr into the output). */
function wpStdout( args ) {
	const cmd = `docker compose -f "${ COMPOSE }" exec -T ${ SERVICE } wp --path=/var/www/html --allow-root ${ args }`;
	const r = spawnSync( '/bin/sh', [ '-c', cmd ], { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] } );
	return { code: r.status, stdout: `${ r.stdout || '' }`, stderr: `${ r.stderr || '' }` };
}

/** Every user meta row of an account as { key: value[] }. */
function metaOf( id ) {
	const rows = JSON.parse( wp( SERVICE, `user meta list ${ id } --format=json` ).trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '[' ) ) || '[]' );
	const meta = {};
	for ( const row of rows ) {
		( meta[ row.meta_key ] = meta[ row.meta_key ] || [] ).push( row.meta_value );
	}
	return meta;
}

const bindingOf = ( id ) => ( metaOf( id )[ BINDING_META ] || [] )[ 0 ] || '';
const indexKeys = ( id ) => Object.keys( metaOf( id ) ).filter( ( k ) => k.startsWith( INDEX_PREFIX ) );
const rolesOf = ( id ) => wp( SERVICE, `user get ${ id } --field=roles` ).trim().split( '\n' ).pop();

/** Container clock, so an approval can be backdated without trusting the host's clock. */
const containerNow = () => Number( wp( SERVICE, 'eval "echo time();"' ).trim().split( '\n' ).pop() );

/** The audit lines the web container writes about one account while fn runs. */
async function eventsFor( id, fn ) {
	const before = auditEvents( WEB ).length;
	await fn();
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
	return auditEvents( WEB ).slice( before ).filter( ( e ) => e.user_id === id );
}

async function loggedIn( context ) {
	return ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
}

/**
 * SP-initiated sign-in at Keycloak that stops at the ACS POST and returns that
 * response, for a sign-in the plugin is expected to refuse (loginViaKeycloak
 * waits for wp-admin, which a refusal never reaches).
 */
async function signInToAcs( page, username ) {
	const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 30000 } );
	await page.goto( `${ BASE }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}
	return acs;
}

/** A refused sign-in: HTTP 400, the one message every identity refusal shares, and no session. */
async function expectRefused( page, response ) {
	expect( response.status(), 'the ACS answers 400' ).toBe( 400 );
	await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
	expect( await loggedIn( page.context() ), 'no auth cookie' ).toBe( false );
}

test.describe.configure( { mode: 'serial' } );

test.describe( 'PA-026 account binding: a pre-existing local administrator', () => {
	/** @type {number} */
	let id;
	/** @type {string} */
	let eAdminId;

	test.beforeAll( async ( { request } ) => {
		await setUserGroups( request, USER, [ 'CMS-Admins' ] );
		try { wp( SERVICE, `user delete ${ EMAIL } --yes` ); } catch ( e ) { /* first run */ }
		const password = crypto.randomBytes( 18 ).toString( 'hex' );
		id = Number( wp( SERVICE, `user create ${ USER } ${ EMAIL } --role=administrator --user_pass=${ password } --porcelain` ).trim().split( '\n' ).pop() );
		eAdminId = wp( SERVICE, 'user get e2e-admin --field=ID' ).trim().split( '\n' ).pop();
		expect( id, 'the local administrator was created' ).toBeGreaterThan( 0 );
		expect( metaOf( id )[ BINDING_META ], 'a new local account starts unbound' ).toBeUndefined();
	} );

	test.afterAll( () => {
		try { wp( SERVICE, `user delete ${ EMAIL } --yes` ); } catch ( e ) { /* already gone */ }
	} );

	test( 'EO1: strict is the default, and an unbound administrator is refused: 400, the uniform message, no cookie, no role or binding written', async ( { page } ) => {
		const status = wp( SERVICE, 'vip-sso status' );
		expect( status, 'strict is the default and says so' ).toMatch( /identity_binding[\s|]+strict \(default\)/ );

		const rolesBefore = rolesOf( id );
		let response;
		const events = await eventsFor( id, async () => {
			response = await signInToAcs( page, USER );
		} );

		await expectRefused( page, response );
		const refused = events.filter( ( e ) => 'identity_refused' === e.event );
		expect( refused, 'one identity_refused line' ).toHaveLength( 1 );
		expect( refused[ 0 ] ).toMatchObject( { reason: 'unbound_privileged', user_id: id, mode: 'strict' } );
		expect( events.some( ( e ) => 'identity_bound' === e.event ), 'no binding was logged' ).toBe( false );
		expect( JSON.stringify( events ), 'the address and the login are never logged' ).not.toContain( USER );

		expect( bindingOf( id ), 'no binding written' ).toBe( '' );
		expect( indexKeys( id ), 'no logout index row written' ).toEqual( [] );
		expect( rolesOf( id ), 'no role change' ).toBe( rolesBefore );
	} );

	test( 'EO2: bound to a different identity, the real sign-in is refused as identity_mismatch and the binding is unchanged; a bound account needs --replace', async ( { page } ) => {
		const bind = wpResult( SERVICE, `vip-sso bind ${ id } --name-id=${ OTHER_IDENTITY }` );
		expect( bind.code, bind.out ).toBe( 0 );
		expect( bind.out ).toContain( `Bound user ${ id }` );
		expect( bind.out, 'the command never prints the NameID or the address' ).not.toContain( OTHER_IDENTITY );
		expect( bind.out ).not.toContain( EMAIL );

		const bound = bindingOf( id );
		expect( bound, 'the binding is a SHA-256 hash, not the NameID' ).toMatch( /^[0-9a-f]{64}$/ );

		const again = wpResult( SERVICE, `vip-sso bind ${ id } --name-id=${ EMAIL }` );
		expect( again.code, 'bind without --replace does not move a binding' ).not.toBe( 0 );
		expect( bindingOf( id ) ).toBe( bound );

		let response;
		const events = await eventsFor( id, async () => {
			response = await signInToAcs( page, USER );
		} );

		await expectRefused( page, response );
		const refused = events.filter( ( e ) => 'identity_refused' === e.event );
		expect( refused ).toHaveLength( 1 );
		expect( refused[ 0 ] ).toMatchObject( { reason: 'identity_mismatch', user_id: id, mode: 'strict' } );
		expect( refused[ 0 ].detail, 'an ordinary mismatch has no detail' ).toBeUndefined();
		expect( bindingOf( id ), 'the stored binding is unchanged' ).toBe( bound );
	} );

	test( 'EO3: bind --replace --next-sign-in lets the real sign-in through as an administrator and binds it; the approval is used up', async ( { page } ) => {
		const before = bindingOf( id );
		const approve = wpResult( SERVICE, `vip-sso bind ${ id } --replace --next-sign-in` );
		expect( approve.code, approve.out ).toBe( 0 );
		expect( approve.out ).toContain( `Approved the next sign-in for user ${ id }` );
		expect( approve.out ).not.toContain( EMAIL );
		expect( metaOf( id )[ APPROVAL_META ], 'an approval is pending' ).toHaveLength( 1 );
		expect( wpStdout( 'vip-sso bindings --status=pending --format=ids' ).stdout.split( /\s+/ ), 'listed as pending' ).toContain( String( id ) );

		const events = await eventsFor( id, async () => {
			await loginViaKeycloak( page, BASE, USER );
		} );

		await expect( page.locator( '#adminmenu' ), 'signed in as an administrator' ).toContainText( 'Plugins' );
		expect( events.some( ( e ) => 'identity_refused' === e.event ) ).toBe( false );
		expect( events.filter( ( e ) => 'identity_bound' === e.event ) ).toEqual( [ { event: 'identity_bound', user_id: id, source: 'approved', replaced: true, cert_source: 'primary' } ] );

		const after = bindingOf( id );
		expect( after, 'bound to the identity that actually signed in' ).toMatch( /^[0-9a-f]{64}$/ );
		expect( after, 'the old binding was replaced' ).not.toBe( before );
		expect( metaOf( id )[ APPROVAL_META ], 'the approval was consumed' ).toBeUndefined();
		expect( indexKeys( id ), 'the logout index row follows the binding' ).toEqual( [ `${ INDEX_PREFIX }${ after }` ] );

		const listing = wpStdout( 'vip-sso bindings --status=bound --format=json' );
		expect( listing.code, listing.stderr ).toBe( 0 );
		const rows = JSON.parse( listing.stdout.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '[' ) ) );
		const mine = rows.find( ( r ) => String( r.ID ) === String( id ) );
		expect( mine, 'bindings lists the account as bound' ).toBeTruthy();
		expect( mine.source ).toBe( 'approved' );
		expect( listing.stdout, 'bindings never prints the address or the login' ).not.toContain( USER );
	} );

	test( 'EO4: a second sign-in with the same NameID passes and writes nothing', async ( { page } ) => {
		const bound = bindingOf( id );
		const rolesBefore = rolesOf( id );

		const events = await eventsFor( id, async () => {
			await loginViaKeycloak( page, BASE, USER );
		} );

		await expect( page.locator( '#adminmenu' ) ).toContainText( 'Plugins' );
		expect( events.filter( ( e ) => String( e.event ).startsWith( 'identity_' ) ), 'a bound account signing in again writes no identity line' ).toEqual( [] );
		expect( bindingOf( id ) ).toBe( bound );
		expect( rolesOf( id ), 'roles are as mapped' ).toBe( rolesBefore );
	} );

	test( 'EO5: after unbind the account follows the unbound rules and is refused again', async ( { page } ) => {
		const unbind = wpResult( SERVICE, `vip-sso unbind ${ id } --yes` );
		expect( unbind.code, unbind.out ).toBe( 0 );
		expect( bindingOf( id ), 'the binding is gone' ).toBe( '' );
		expect( indexKeys( id ), 'and so is its logout index row' ).toEqual( [] );

		let response;
		const events = await eventsFor( id, async () => {
			response = await signInToAcs( page, USER );
		} );

		await expectRefused( page, response );
		const refused = events.filter( ( e ) => 'identity_refused' === e.event );
		expect( refused ).toHaveLength( 1 );
		expect( refused[ 0 ] ).toMatchObject( { reason: 'unbound_privileged', user_id: id } );
		expect( bindingOf( id ), 'a refusal binds nothing' ).toBe( '' );
	} );

	test( 'EO6: preflight warns about the unbound administrators and stays ready; status shows the mode; bindings lists them', () => {
		const run = wpStdout( 'vip-sso preflight --format=json' );
		expect( run.code, `preflight is ready, a warning does not fail it:\n${ run.stdout }\n${ run.stderr }` ).toBe( 0 );
		const report = JSON.parse( run.stdout.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '{' ) ) );
		const check = report.checks.find( ( c ) => 'identity_binding' === c.id );

		expect( report.ready ).toBe( true );
		expect( check, 'the identity_binding check is in the report' ).toBeTruthy();
		expect( check.status ).toBe( 'warn' );
		expect( check.detail.mode ).toBe( 'strict' );
		expect( check.detail.unbound_count ).toBeGreaterThanOrEqual( 2 );
		expect( check.detail.unbound_ids.map( String ), 'the local administrator the instance always has' ).toContain( eAdminId );
		expect( check.detail.unbound_ids.map( String ), 'and the one under test' ).toContain( String( id ) );
		expect( check.message, 'the message names the fix' ).toContain( 'wp vip-sso bind' );
		expect( JSON.stringify( report ), 'the report never carries an address' ).not.toContain( EMAIL );

		const unbound = wpStdout( 'vip-sso bindings --format=ids' );
		expect( unbound.code, unbound.stderr ).toBe( 0 );
		expect( unbound.stdout.split( /\s+/ ), 'bindings defaults to the unbound accounts' ).toEqual( expect.arrayContaining( [ eAdminId, String( id ) ] ) );
	} );

	test( 'EO3 window: an approval that has run out is refused as unbound, with approval_expired, and is cleaned up', async ( { page } ) => {
		const approve = wpResult( SERVICE, `vip-sso bind ${ id } --next-sign-in --window=1` );
		expect( approve.code, approve.out ).toBe( 0 );

		wp( SERVICE, `user meta update ${ id } ${ APPROVAL_META } ${ containerNow() - 3600 }` );

		let response;
		const events = await eventsFor( id, async () => {
			response = await signInToAcs( page, USER );
		} );

		await expectRefused( page, response );
		const refused = events.filter( ( e ) => 'identity_refused' === e.event );
		expect( refused ).toHaveLength( 1 );
		expect( refused[ 0 ] ).toMatchObject( { reason: 'unbound_privileged', user_id: id, detail: 'approval_expired' } );
		expect( bindingOf( id ), 'an expired approval binds nothing' ).toBe( '' );
		expect( metaOf( id )[ APPROVAL_META ], 'and is removed when seen' ).toBeUndefined();
	} );

	test( 'EO2 match: bind --name-id with the exact email NameID and format hashes the way the live assertion does, so the sign-in works', async ( { page } ) => {
		const bind = wpResult( SERVICE, `vip-sso bind ${ id } --name-id=${ EMAIL }` );
		expect( bind.code, bind.out ).toBe( 0 );
		expect( bind.out ).not.toContain( EMAIL );
		const bound = bindingOf( id );
		expect( bound ).toMatch( /^[0-9a-f]{64}$/ );

		const events = await eventsFor( id, async () => {
			await loginViaKeycloak( page, BASE, USER );
		} );

		await expect( page.locator( '#adminmenu' ), 'signed in as an administrator' ).toContainText( 'Plugins' );
		expect( events.filter( ( e ) => 'identity_refused' === e.event ) ).toEqual( [] );
		expect( events.filter( ( e ) => String( e.event ).startsWith( 'identity_' ) ), 'the operator bound it, the sign-in only matched' ).toEqual( [] );
		expect( bindingOf( id ), 'the binding was not touched by the sign-in' ).toBe( bound );

		const rows = JSON.parse( wpStdout( 'vip-sso bindings --status=bound --format=json' ).stdout.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '[' ) ) );
		expect( rows.find( ( r ) => String( r.ID ) === String( id ) ).source ).toBe( 'operator' );
	} );
} );
