// @ts-check
const crypto = require( 'crypto' );
const { execSync } = require( 'child_process' );
const path = require( 'path' );
const { test, expect, request: pwRequest } = require( '@playwright/test' );
const { KC, wp, wpResult, auditEvents } = require( './helpers' );
const {
	PASSWORD,
	createKcUser,
	deleteKcUser,
	createSiteClient,
	deleteSiteClient,
	signingCerts,
	descriptor,
	fingerprint,
	lastLine,
} = require( './keycloak-objects' );

/**
 * PA-vip-sso-160 and PA-vip-sso-161 (0.13.0, plan 3.1 and 3.2, decisions D2 and D4):
 * every write to a binding row happens under that account's lock, and `unbind`
 * frees a NameID that a dead request left claimed.
 *
 * Part 1, the refresh path, on the three modes (a block each): an operator-bound
 * account (`wp vip-sso bind --name-id`: a binding row, its index row, its claim,
 * the entityId of the IdP the site is configured with, and no certificate row:
 * an operator's bind has no response to take one from) signs in for the first
 * time. The sign-in records the certificate set it verified under, leaves the
 * IdP row at the verifying IdP, keeps the one index row, and leaves no lock row. Then the account is reset to that state and its lock is
 * held by a request that does not finish (the spec takes it through the store's
 * own `lock_account()` in a WP-CLI process that exits without releasing):
 * the sign-in, which now has something to record, is refused `binding_busy`
 * (D2: 400, the uniform message, `identity_mismatch` with `detail` `binding_busy`),
 * writes nothing and creates no session. After the lock is released the same
 * sign-in is accepted and records the set. Red on 0.12.1, whose writers take no
 * lock and so accept the sign-in while the lock is held.
 *
 *   single site   8090 (`VIP_SAML_*` constants, an administrator)
 *   network mode  8094 main site (an editor)
 *   per-site      8100 main site (`VIP_SAML_NETWORK_MODE=false`, the site's own
 *                 metadata and Keycloak client, an editor)
 *
 * Part 2, the dead holder: an account with no binding rows holds a NameID claim
 * (the state a request that died between its claim and its binding row leaves).
 * Binding another account to that NameID is refused, and the message names the
 * claiming account; `wp vip-sso unbind` on the claiming account releases its
 * claims at once, and the bind then succeeds. On 0.12.1 the claim stays until
 * the 300 second repair and the message names nobody.
 *
 * Not claimed here: the stalled-holder matrix (cases 3 to 8) is the unit tests
 * and S10 shape D of the load harness; a live stall cannot be placed from a
 * browser.
 *
 * Read against the code at the 0.13.0 assembly: `Store\lock_account()` returns
 * `state` and `token`, `Store\unlock_account()` takes that token,
 * `Store\is_claimed()` reads the lock row by `KIND_BINDING_LOCK` and the user ID,
 * `Store\claim_name_id()` and `Store\name_id_owner()` take the scope ('' with one
 * IdP) and the hash. The refusal is `identity_refused` with `reason`
 * `identity_mismatch`, `detail` `binding_busy`, `user_id` and `mode`. The CLI's
 * duplicate message ("User N holds the claim on that NameID and format ...") is
 * only asserted to name the claiming account's ID.
 *
 * The Keycloak users and the per-site client are this spec's own: made on a
 * request context the spec owns, removed in afterAll step by step.
 */

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
const UNIFORM = 'This sign-in could not be matched to an account.';
const BINDING_META = '_vip_saml_name_id_hash';
const INDEX_PREFIX = '_vip_saml_nid_';
const IDP_META = '_vip_saml_name_id_idp';
const CERT_META = '_vip_saml_name_id_cert';
const ENTITY = `${ KC }/realms/vip-e2e`;

const INSTANCES = [
	{ key: 'single', cli: 'cli', web: 'wordpress', base: 'http://localhost:8090', group: 'CMS-Admins', role: 'administrator', perSite: false },
	{ key: 'network', cli: 'cli-multisite', web: 'wordpress-multisite', base: 'http://localhost:8094', group: 'CMS-Editors', role: 'editor', perSite: false },
	{ key: 'persite', cli: 'cli-persite', web: 'wordpress-persite', base: 'http://localhost:8100', group: 'CMS-Editors', role: 'editor', perSite: true },
];

test.describe.configure( { mode: 'serial' } );

const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );
const sha256 = ( text ) => crypto.createHash( 'sha256' ).update( text ).digest( 'hex' );

/** Every user meta row of an account as { key: value[] }. */
function metaOf( cli, id ) {
	const out = wp( cli, `user meta list ${ id } --format=json` );
	const rows = JSON.parse( out.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '[' ) ) || '[]' );
	const meta = {};
	for ( const row of rows ) {
		( meta[ row.meta_key ] = meta[ row.meta_key ] || [] ).push( row.meta_value );
	}
	return meta;
}

/** Run PHP with `wp eval` and return the value after `tag:` on the line that starts with it. */
function evalTag( cli, tag, php ) {
	const out = wp( cli, `eval '${ php }'` );
	const line = out.split( '\n' ).find( ( l ) => l.startsWith( `${ tag }:` ) );
	expect( line, `eval printed a ${ tag } line (got: ${ out })` ).toBeTruthy();
	return line.slice( tag.length + 1 ).trim();
}

/** Whether the account's binding lock row is there. */
const lockHeld = ( cli, id ) => 'true' === evalTag( cli, 'LOCKED', `echo "LOCKED:" . var_export( \\WPVIP\\SSO\\Store\\is_claimed( \\WPVIP\\SSO\\Store\\KIND_BINDING_LOCK, "${ id }" ), true );` );

/** Take the account's binding lock in a process that exits holding it; returns the token to release it with. */
function holdLock( cli, id ) {
	const json = evalTag( cli, 'LOCK', `echo "LOCK:" . wp_json_encode( \\WPVIP\\SSO\\Store\\lock_account( ${ id } ) );` );
	const lock = JSON.parse( json );
	expect( lock.state, 'the spec took the binding lock' ).toBe( 'claimed' );
	return Number( lock.token );
}

const releaseLock = ( cli, id, token ) => evalTag( cli, 'UNLOCK', `echo "UNLOCK:" . var_export( \\WPVIP\\SSO\\Store\\unlock_account( ${ id }, ${ token } ), true );` );

function setOption( cli, name, value ) {
	execSync(
		`docker compose -f "${ COMPOSE }" exec -T ${ cli } wp --path=/var/www/html --allow-root option update ${ name }`,
		{ input: value, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
	);
}

/** SP-initiated sign-in at Keycloak that stops at the ACS POST and returns it. */
async function signInToAcs( page, base, username ) {
	const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ base }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 30000 } );
	await page.goto( `${ base }/wp-login.php` );
	const link = page.locator( '#login-via-sso' );
	if ( await link.count() ) {
		await link.click();
	}
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( PASSWORD );
		await page.locator( '#kc-login' ).click();
	}
	return acs;
}

async function eventsDuring( web, fn ) {
	const before = auditEvents( web ).length;
	await fn();
	await sleep( 1000 ); // let the log driver catch up
	return auditEvents( web ).slice( before );
}

const loggedIn = async ( context ) => ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );

for ( const inst of INSTANCES ) {
	test.describe( `PA-160 ${ inst.key }: a sign-in that has to record something takes the account lock`, () => {
		// No hyphen: multisite refuses a username that is not lowercase letters and numbers (verify 0.13.0 r1 V1-01).
		const USER = `refresh${ inst.key }`;
		const EMAIL = `${ USER }@example.test`;
		/** @type {import('@playwright/test').APIRequestContext} */
		let api;
		let id = 0;
		let activeFp = '';
		let allFps = [];

		const bindingOf = () => ( metaOf( inst.cli, id )[ BINDING_META ] || [] )[ 0 ] || '';
		const certRows = () => ( metaOf( inst.cli, id )[ CERT_META ] || [] ).slice().sort();
		const idpOf = () => ( metaOf( inst.cli, id )[ IDP_META ] || [] )[ 0 ] || '';
		const indexKeys = () => Object.keys( metaOf( inst.cli, id ) ).filter( ( k ) => k.startsWith( INDEX_PREFIX ) );

		/** Delete and re-create the binding the way an operator makes it: a binding row, its index row, its claim, nothing else. */
		function operatorBind( replace ) {
			const run = wpResult( inst.cli, `vip-sso bind ${ id } ${ replace ? '--replace ' : '' }--name-id=${ EMAIL } --format=${ FORMAT }` );
			expect( run.code, run.out ).toBe( 0 );
			expect( run.out ).toContain( `Bound user ${ id }` );
		}

		test.beforeAll( async () => {
			api = await pwRequest.newContext();
			const certs = await signingCerts( api );
			activeFp = fingerprint( certs.active );
			allFps = [ activeFp, ...certs.others.map( fingerprint ) ];
			if ( inst.perSite ) {
				// Site A of the per-site network trusts realm vip-e2e through its own metadata and its own client.
				await createSiteClient( api, inst.base );
				setOption( inst.cli, 'sso_idp_metadata', await descriptor( api ) );
				wp( inst.cli, 'option update sso_enabled link' );
			}
			await createKcUser( api, USER, EMAIL, [ inst.group ] );
			try { wp( inst.cli, `user delete ${ EMAIL } ${ inst.key === 'single' ? '' : '--network ' }--yes` ); } catch ( e ) { /* first run */ }
			const password = crypto.randomBytes( 18 ).toString( 'hex' );
			id = Number( lastLine( wp( inst.cli, `user create ${ USER } ${ EMAIL } --role=${ inst.role } --user_pass=${ password } --porcelain` ) ) );
			expect( id, 'the local account was created' ).toBeGreaterThan( 0 );
			operatorBind( false );
		} );

		test.afterAll( async () => {
			// Each step is independent: one failure must not skip the rest.
			const steps = [
				async () => { wp( inst.cli, `vip-sso unbind ${ id } --yes` ); },
				async () => { wp( inst.cli, `user delete ${ EMAIL } ${ inst.key === 'single' ? '' : '--network ' }--yes` ); },
				async () => { if ( inst.perSite ) { wpResult( inst.cli, 'option delete sso_idp_metadata' ); } },
				async () => { if ( inst.perSite ) { wpResult( inst.cli, 'option delete sso_enabled' ); } },
				async () => { if ( api ) { await deleteKcUser( api, USER ); } },
				async () => { if ( api && inst.perSite ) { await deleteSiteClient( api, inst.base ); } },
				async () => { if ( api ) { await api.dispose(); } },
			];
			for ( const step of steps ) {
				try { await step(); } catch ( e ) { /* already gone */ }
			}
		} );

		test( 'the operator-bound account starts with a binding and nothing to show for the certificate', () => {
			expect( bindingOf(), 'bound by hash' ).toMatch( /^[0-9a-f]{64}$/ );
			expect( certRows(), 'no certificate row: nothing has signed in' ).toEqual( [] );
			expect( indexKeys(), 'one logout index row' ).toEqual( [ `${ INDEX_PREFIX }${ bindingOf() }` ] );
			expect( lockHeld( inst.cli, id ), 'no lock row' ).toBe( false );
		} );

		test( 'its first sign-in records the certificate set, keeps the IdP row and one index row and leaves no lock', async ( { browser } ) => {
			const context = await browser.newContext();
			try {
				const page = await context.newPage();
				const bound = bindingOf();
				const events = await eventsDuring( inst.web, async () => {
					const response = await signInToAcs( page, inst.base, USER );
					expect( response.status(), 'accepted' ).toBeLessThan( 400 );
					await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
					await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
				} );

				const certs = certRows();
				expect( certs, 'the set holds the certificate that signed' ).toContain( activeFp );
				expect( certs.every( ( fp ) => allFps.includes( fp ) ), 'and only certificates of the realm' ).toBe( true );
				expect( idpOf(), 'the IdP row names the verifying IdP' ).toBe( ENTITY );
				expect( bindingOf(), 'the binding is the same one' ).toBe( bound );
				expect( indexKeys(), 'still one index row' ).toEqual( [ `${ INDEX_PREFIX }${ bound }` ] );
				expect( lockHeld( inst.cli, id ), 'the lock was given back' ).toBe( false );
				expect( events.filter( ( e ) => 'identity_refused' === e.event && e.user_id === id ), 'nothing refused' ).toEqual( [] );
				expect( JSON.stringify( events ), 'no address, no fingerprint in any line' ).not.toContain( EMAIL );
			} finally {
				await context.close();
			}
		} );

		test( 'with the account lock held by another request, the sign-in that must record is refused binding_busy and writes nothing', async ( { browser } ) => {
			// Back to the operator-bound state: a binding, its index row, claim and IdP row, no certificate.
			operatorBind( true );
			expect( certRows(), 'reset: no certificate row' ).toEqual( [] );
			const before = metaOf( inst.cli, id );

			const token = holdLock( inst.cli, id );
			const context = await browser.newContext();
			try {
				expect( lockHeld( inst.cli, id ), 'the lock row is there' ).toBe( true );
				const page = await context.newPage();
				let response;
				const events = await eventsDuring( inst.web, async () => {
					response = await signInToAcs( page, inst.base, USER );
				} );

				expect( response.status(), '0.12.1 writes without the lock and accepts' ).toBe( 400 );
				await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
				expect( await loggedIn( context ), 'no session' ).toBe( false );
				const refused = events.filter( ( e ) => 'identity_refused' === e.event );
				expect( refused.length, 'exactly one identity_refused line' ).toBe( 1 );
				expect( refused[ 0 ] ).toMatchObject( { reason: 'identity_mismatch', detail: 'binding_busy', user_id: id } );
				expect( JSON.stringify( events ), 'no address in any line' ).not.toContain( EMAIL );
				expect( metaOf( inst.cli, id ), 'nothing was written for the account' ).toEqual( before );
			} finally {
				await context.close();
				expect( releaseLock( inst.cli, id, token ), 'the spec gave the lock back' ).toBe( 'true' );
			}

			// The person signs in again, as the refusal says to, and the record is made.
			const retry = await browser.newContext();
			try {
				const page = await retry.newPage();
				const response = await signInToAcs( page, inst.base, USER );
				expect( response.status(), 'accepted once the lock is free' ).toBeLessThan( 400 );
				await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
				expect( certRows(), 'the certificate set is recorded now' ).toContain( activeFp );
				expect( lockHeld( inst.cli, id ), 'and the lock was given back' ).toBe( false );
			} finally {
				await retry.close();
			}
		} );
	} );
}

test.describe( 'PA-161: unbind frees a NameID that a dead request left claimed', () => {
	const CLI = 'cli';
	const HOLDER = 'orphan-holder';
	const WANTER = 'orphan-wanter';
	const HOLDER_EMAIL = `${ HOLDER }@example.test`;
	const WANTER_EMAIL = `${ WANTER }@example.test`;
	// A value no real sign-in uses, so no other spec's account holds its claim.
	const NAME_ID = `orphan-nameid-${ Date.now() }@example.test`;
	const HASH = sha256( `${ FORMAT }|${ NAME_ID }` );
	let holder = 0;
	let wanter = 0;

	const create = ( login, email ) => {
		const password = crypto.randomBytes( 18 ).toString( 'hex' );
		return Number( lastLine( wp( CLI, `user create ${ login } ${ email } --role=subscriber --user_pass=${ password } --porcelain` ) ) );
	};
	const owner = () => evalTag( CLI, 'OWNER', `$o = \\WPVIP\\SSO\\Store\\name_id_owner( "", "${ HASH }" ); echo "OWNER:" . ( is_array( $o ) ? $o["user_id"] : "none" );` );

	test.beforeAll( () => {
		for ( const email of [ HOLDER_EMAIL, WANTER_EMAIL ] ) {
			try { wp( CLI, `user delete ${ email } --yes` ); } catch ( e ) { /* first run */ }
		}
		holder = create( HOLDER, HOLDER_EMAIL );
		wanter = create( WANTER, WANTER_EMAIL );
	} );

	test.afterAll( () => {
		const steps = [
			() => wp( CLI, `vip-sso unbind ${ wanter } --yes` ),
			() => wp( CLI, `vip-sso unbind ${ holder } --yes` ),
			() => wp( CLI, `user delete ${ WANTER_EMAIL } --yes` ),
			() => wp( CLI, `user delete ${ HOLDER_EMAIL } --yes` ),
		];
		for ( const step of steps ) {
			try { step(); } catch ( e ) { /* already gone */ }
		}
	} );

	test( 'a claim with no binding behind it refuses another account, and the message names the claimant', () => {
		const claimed = evalTag( CLI, 'CLAIM', `echo "CLAIM:" . \\WPVIP\\SSO\\Store\\claim_name_id( "", "${ HASH }", ${ holder } );` );
		expect( claimed, 'the holder took the claim' ).toBe( 'claimed' );
		expect( metaOf( CLI, holder )[ BINDING_META ], 'and has no binding row: the request died after its claim' ).toBeUndefined();
		expect( owner() ).toBe( String( holder ) );

		const bind = wpResult( CLI, `vip-sso bind ${ wanter } --name-id=${ NAME_ID } --format=${ FORMAT }` );
		expect( bind.code, 'the bind is refused' ).not.toBe( 0 );
		expect( bind.out, 'the message names the claiming account (0.12.1 names nobody)' ).toMatch( new RegExp( `\\b${ holder }\\b` ) );
		expect( bind.out, 'and never prints the NameID' ).not.toContain( NAME_ID );
		expect( metaOf( CLI, wanter )[ BINDING_META ], 'nothing was written for the other account' ).toBeUndefined();
	} );

	test( 'unbind on the claimant releases its claim at once, and the NameID can be bound', () => {
		const unbind = wpResult( CLI, `vip-sso unbind ${ holder } --yes` );
		expect( unbind.code, unbind.out ).toBe( 0 );
		expect( owner(), '0.12.1 keeps the claim until the 300 second repair' ).toBe( 'none' );

		const bind = wpResult( CLI, `vip-sso bind ${ wanter } --name-id=${ NAME_ID } --format=${ FORMAT }` );
		expect( bind.code, bind.out ).toBe( 0 );
		expect( bind.out ).toContain( `Bound user ${ wanter }` );
		expect( owner(), 'the other account holds it now' ).toBe( String( wanter ) );
	} );
} );
