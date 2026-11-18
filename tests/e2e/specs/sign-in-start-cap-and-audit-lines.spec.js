// @ts-check
const crypto = require( 'crypto' );
const { test, expect, request: pwRequest } = require( '@playwright/test' );
const { KC, loginViaKeycloak, loginLocally, wp, wpResult, auditEvents } = require( './helpers' );
const { PASSWORD, createKcUser, deleteKcUser, lastLine } = require( './keycloak-objects' );

/**
 * PA-vip-sso-170 for PA-vip-sso-169 (0.13.1): the sign-in path's small fixes.
 *
 *  1. VAL-06. With VIP_SAML_REJECT_UNSOLICITED on (the setting that makes a
 *     /sso/login start write option rows), a browser that already has a live
 *     outstanding request is sent on again with no new rows; a browser with
 *     none starts a request as before; once the site's hourly cap on new
 *     starts is spent a start is refused with a 429 retry page and writes no
 *     row, while a browser with a live request still passes. The cap counts
 *     in the object cache, so the cap blocks need a persistent one; this
 *     stack has none, and they say so and skip (see the report).
 *  2. The settled rebind. An account bound to a NameID whose logout index row
 *     and claim are gone (an unbind undone by a row that landed after it) is
 *     made whole by its next sign-in, which writes one `identity_bound` line,
 *     `source` `first_login`, with `settled` true. An ordinary first login
 *     writes the same line without `settled`.
 *  3. The kill switch's line limit: anonymous requests refused while the
 *     switch is on write at most one `kill_switch_blocked` line per site and
 *     action per hour; a signed-in user's refusal stays one line each. Also
 *     needs a persistent object cache.
 *  4. `wp vip-sso status` says the metadata URL answers 503 while the kill
 *     switch is on, and prints the URL as before when it is off.
 *
 * Written, not run, by the test engineer (verify runs the suite once). Every
 * block makes its own contexts and cleans up in independent steps. Usernames
 * have no hyphens (multisite refuses them) and empty WP-CLI values are read
 * through wpResult().
 */

const BASE = 'http://localhost:8090';
const KILL = 'http://localhost:8093';
const COOKIE = '__Host-vip_sso_sign_in';
const BINDING_META = '_vip_saml_name_id_hash';
const IDP_META = '_vip_saml_name_id_idp';
const INDEX_PREFIX = '_vip_saml_nid_';
/** The option rows a /sso/login start writes (src/sign-in-binding.php: SIGN_IN_REQUEST_PREFIX and SIGN_IN_INDEX_PREFIX share this stem). */
const START_ROWS = 'vip_sso_authn_*';
/** What the 429 retry page says; reconcile with PA-vip-sso-169's wording. */
const RETRY_PAGE = /try again/i;
/** Never expected to be reached: the loop that spends the cap stops at the first 429. */
const MAX_STARTS = 2000;

test.describe.configure( { mode: 'serial' } );

const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );

/** Turn VIP_SAML_REJECT_UNSOLICITED on or off on 8090 through the env-override fixture. */
function setReject( on ) {
	if ( on ) {
		wp( 'cli', `option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_REJECT_UNSOLICITED: 'true' } ) }' --format=json` );
	} else {
		wpResult( 'cli', 'option delete e2e_env_overrides' );
	}
}

/** How many sign-in start rows the site holds, read through wpResult() (an empty list prints nothing). */
function startRows( cli = 'cli' ) {
	const r = wpResult( cli, `option list --search='${ START_ROWS }' --format=count` );
	expect( r.code, r.out ).toBe( 0 );
	const n = Number( lastLine( r.out ) );
	expect( Number.isInteger( n ), `a row count (got: ${ r.out })` ).toBe( true );
	return n;
}

/** Remove every start row and the rate counters a spec left behind. */
function clearStartState( cli = 'cli' ) {
	const list = wpResult( cli, `option list --search='${ START_ROWS }' --field=option_name` );
	for ( const name of list.out.split( '\n' ).map( ( l ) => l.trim() ).filter( ( l ) => /^vip_sso_authn_/.test( l ) ) ) {
		wpResult( cli, `option delete ${ name }` );
	}
	wpResult( cli, 'cache flush' );
}

/** Whether the sidecar's WordPress has a persistent object cache (the hourly limits need one). */
function hasPersistentCache( cli ) {
	const r = wpResult( cli, 'eval \'echo "EXT:" . ( wp_using_ext_object_cache() ? "yes" : "no" );\'' );
	return r.out.split( '\n' ).some( ( l ) => 'EXT:yes' === l.trim() );
}

const NO_CACHE = 'the hourly limit counts in the object cache and this stack has no persistent one (wp_using_ext_object_cache() is false), so a limit across requests cannot show here; the unit tests cover it';

const signedIn = async ( context ) => ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
const bindingCookie = async ( context ) => ( await context.cookies( BASE ) ).find( ( c ) => c.name === COOKIE );

// --- 1. VAL-06: reuse of an outstanding request, the cap ----------------------

test.describe( 'PA-169 VAL-06: /sso/login starts with VIP_SAML_REJECT_UNSOLICITED on', () => {
	test.beforeAll( () => {
		clearStartState();
		setReject( true );
	} );

	test.afterAll( () => {
		for ( const step of [ () => setReject( false ), () => clearStartState() ] ) {
			try { step(); } catch ( e ) { console.warn( `sign-in start cleanup: ${ e.message }` ); }
		}
	} );

	test( 'a browser that has a live outstanding request is sent on again with no new rows; a browser with none starts one', async ( { browser } ) => {
		const first = await browser.newContext();
		const second = await browser.newContext();

		try {
			const a = await first.newPage();
			await a.goto( `${ BASE }/sso/login` );
			await a.waitForURL( /localhost:8091/, { timeout: 15000 } );
			const cookie = await bindingCookie( first );
			expect( cookie, 'the start set the binding cookie' ).toBeTruthy();
			const afterStart = startRows();
			expect( afterStart, 'the first start wrote its rows' ).toBeGreaterThan( 0 );

			// Same browser, request still live: no new rows, the same cookie, on to the IdP again.
			await a.goto( `${ BASE }/sso/login` );
			await a.waitForURL( /localhost:8091/, { timeout: 15000 } );
			expect( startRows(), 'no new rows for the same browser' ).toBe( afterStart );
			expect( ( await bindingCookie( first ) ).value, 'the same outstanding request' ).toBe( cookie.value );

			// Another browser has none: its start is a start (concurrent sign-ins stay possible).
			const b = await second.newPage();
			await b.goto( `${ BASE }/sso/login` );
			await b.waitForURL( /localhost:8091/, { timeout: 15000 } );
			expect( startRows(), 'a browser with no live request adds its own rows' ).toBeGreaterThan( afterStart );
			expect( ( await bindingCookie( second ) ).value, 'with its own request' ).not.toBe( cookie.value );
		} finally {
			await first.close();
			await second.close();
		}
	} );

	test( 'once the hourly cap on new starts is spent, a start is refused with a 429 retry page and no rows; a live request still passes', async ( { browser } ) => {
		test.skip( ! hasPersistentCache( 'cli' ), NO_CACHE );
		clearStartState();

		const holder = await browser.newContext();
		const strangers = await pwRequest.newContext();

		try {
			const held = await holder.newPage();
			await held.goto( `${ BASE }/sso/login` );
			await held.waitForURL( /localhost:8091/, { timeout: 15000 } );
			expect( await bindingCookie( holder ), 'this browser has a live request before the cap is spent' ).toBeTruthy();

			// Spend the cap with anonymous starts that carry no cookie.
			let refused = null;
			let starts = 0;
			while ( ! refused && starts < MAX_STARTS ) {
				const r = await strangers.get( `${ BASE }/sso/login`, { maxRedirects: 0 } );
				starts += 1;
				if ( 429 === r.status() ) {
					refused = r;
				} else {
					expect( r.status(), `start ${ starts } redirects to the IdP while under the cap` ).toBe( 302 );
				}
			}
			expect( refused, `a 429 within ${ MAX_STARTS } starts: the site has a cap` ).toBeTruthy();

			expect( await refused.text(), 'a retry page' ).toMatch( RETRY_PAGE );
			expect( refused.headers().location || '', 'never sent to the IdP' ).not.toContain( 'localhost:8091' );

			const rows = startRows();
			for ( let i = 0; i < 3; i += 1 ) {
				const again = await strangers.get( `${ BASE }/sso/login`, { maxRedirects: 0 } );
				expect( again.status(), 'still refused' ).toBe( 429 );
			}
			expect( startRows(), 'a refusal writes no row' ).toBe( rows );

			// The browser that started before the cap was spent is not caught by it.
			await held.goto( `${ BASE }/sso/login` );
			await held.waitForURL( /localhost:8091/, { timeout: 15000 } );
			expect( startRows(), 'and reusing its request writes no row either' ).toBe( rows );
		} finally {
			await holder.close();
			await strangers.dispose();
		}
	} );
} );

// --- 2. The settled rebind line ----------------------------------------------

test.describe( 'PA-169: an index-less claim settled by a sign-in writes identity_bound with settled true', () => {
	const KEY = 'settled' + crypto.randomBytes( 3 ).toString( 'hex' );
	const USER = KEY; // no hyphen: multisite refuses one
	const EMAIL = `${ USER }@example.test`;
	/** @type {import('@playwright/test').APIRequestContext} */
	let api;
	let id = 0;

	/** Every user meta row of an account as { key: value[] }. */
	function metaOf() {
		const out = wp( 'cli', `user meta list ${ id } --format=json` );
		const rows = JSON.parse( out.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '[' ) ) || '[]' );
		const meta = {};
		for ( const row of rows ) {
			( meta[ row.meta_key ] = meta[ row.meta_key ] || [] ).push( row.meta_value );
		}
		return meta;
	}

	const indexKeys = () => Object.keys( metaOf() ).filter( ( k ) => k.startsWith( INDEX_PREFIX ) );

	/** Sign in through Keycloak as USER on a context of its own and return the audit lines it wrote. */
	async function signInAndLines( browser ) {
		const context = await browser.newContext();
		try {
			const page = await context.newPage();
			const before = auditEvents( 'wordpress' ).length;
			await loginViaKeycloak( page, BASE, USER, PASSWORD );
			await expect( page.locator( '#wpadminbar' ), 'signed in' ).toBeVisible();
			await sleep( 1000 ); // let the log driver catch up
			return auditEvents( 'wordpress' ).slice( before );
		} finally {
			await context.close();
		}
	}

	test.beforeAll( async () => {
		api = await pwRequest.newContext();
		await createKcUser( api, USER, EMAIL, [ 'CMS-Editors' ] );
		const password = crypto.randomBytes( 18 ).toString( 'hex' );
		id = Number( lastLine( wp( 'cli', `user create ${ USER } ${ EMAIL } --role=editor --user_pass=${ password } --porcelain` ) ) );
		expect( id, 'the local account was created' ).toBeGreaterThan( 0 );
	} );

	test.afterAll( async () => {
		// Each step is independent: one failure must not skip the rest.
		for ( const step of [
			async () => { wpResult( 'cli', `vip-sso unbind ${ id } --yes` ); },
			async () => { wpResult( 'cli', `user delete ${ EMAIL } --yes` ); },
			async () => { if ( api ) { await deleteKcUser( api, USER ); } },
			async () => { if ( api ) { await api.dispose(); } },
		] ) {
			try { await step(); } catch ( e ) { /* already gone */ }
		}
	} );

	test( 'control: a first login that binds the account writes identity_bound without settled', async ( { browser } ) => {
		const events = await signInAndLines( browser );
		const bound = events.filter( ( e ) => 'identity_bound' === e.event && e.user_id === id );

		expect( bound, 'one identity_bound line for this account' ).toHaveLength( 1 );
		expect( bound[ 0 ].source ).toBe( 'first_login' );
		expect( bound[ 0 ], 'an ordinary first login is not a settlement' ).not.toHaveProperty( 'settled' );
		expect( indexKeys(), 'the account is bound with its index row' ).toHaveLength( 1 );
	} );

	test( 'an ordinary sign-in of the bound account writes no identity_bound line', async ( { browser } ) => {
		const events = await signInAndLines( browser );

		expect( events.filter( ( e ) => 'identity_bound' === e.event && e.user_id === id ), 'nothing to settle' ).toEqual( [] );
	} );

	test( 'a binding row with no index row and no claim is settled by the next sign-in, which writes one line saying so', async ( { browser } ) => {
		// The state an unbind undone by a late row leaves: the binding and IdP rows back, the index row and the claim gone.
		const meta = metaOf();
		const hash = ( meta[ BINDING_META ] || [] )[ 0 ];
		const idp = ( meta[ IDP_META ] || [] )[ 0 ];
		expect( hash, 'the account has a binding row' ).toMatch( /^[0-9a-f]{64}$/ );
		expect( idp, 'and the IdP it was bound under' ).toBeTruthy();

		wp( 'cli', `vip-sso unbind ${ id } --yes` );
		wp( 'cli', `user meta add ${ id } ${ BINDING_META } ${ hash }` );
		wp( 'cli', `user meta add ${ id } ${ IDP_META } ${ idp }` );
		expect( indexKeys(), 'reset: no index row' ).toEqual( [] );
		expect( ( metaOf()[ BINDING_META ] || [] )[ 0 ], 'reset: the binding row is back' ).toBe( hash );

		const events = await signInAndLines( browser );
		const bound = events.filter( ( e ) => 'identity_bound' === e.event && e.user_id === id );

		expect( bound, 'one line, for this account' ).toHaveLength( 1 );
		expect( bound[ 0 ] ).toMatchObject( { event: 'identity_bound', user_id: id, source: 'first_login', settled: true } );
		expect( events.filter( ( e ) => 'identity_refused' === e.event && e.user_id === id ), 'not refused' ).toEqual( [] );
		expect( indexKeys(), 'the binding is whole again: its index row is back' ).toEqual( [ `${ INDEX_PREFIX }${ hash }` ] );
		expect( JSON.stringify( events ), 'no address in any line' ).not.toContain( EMAIL );
	} );
} );

// --- 3. Kill switch line limit -------------------------------------------------

test.describe( 'PA-169: kill_switch_blocked is limited for anonymous requests, not for a signed-in user', () => {
	const blocked = ( events ) => events.filter( ( e ) => 'kill_switch_blocked' === e.event && 'login' === e.action );

	test( 'anonymous /sso/login requests are all refused with 503 and write at most one line an hour', async () => {
		test.skip( ! hasPersistentCache( 'cli-killswitch' ), NO_CACHE );
		const strangers = await pwRequest.newContext();

		try {
			const from = auditEvents( 'wordpress-killswitch' ).length;
			for ( let i = 0; i < 5; i += 1 ) {
				const r = await strangers.get( `${ KILL }/sso/login/`, { maxRedirects: 0 } );
				expect( r.status(), `anonymous request ${ i + 1 } is refused` ).toBe( 503 );
			}
			await sleep( 1000 );
			expect( blocked( auditEvents( 'wordpress-killswitch' ).slice( from ) ).length, 'five requests, at most one line' ).toBeLessThanOrEqual( 1 );
		} finally {
			await strangers.dispose();
		}
	} );

	test( 'a signed-in user is refused with one line each', async ( { browser } ) => {
		test.skip( ! hasPersistentCache( 'cli-killswitch' ), NO_CACHE );
		const context = await browser.newContext();

		try {
			const page = await context.newPage();
			await loginLocally( page, KILL );
			const from = auditEvents( 'wordpress-killswitch' ).length;
			for ( let i = 0; i < 3; i += 1 ) {
				const r = await context.request.get( `${ KILL }/sso/login/`, { maxRedirects: 0 } );
				expect( r.status(), `signed-in request ${ i + 1 } is refused` ).toBe( 503 );
			}
			await sleep( 1000 );
			expect( blocked( auditEvents( 'wordpress-killswitch' ).slice( from ) ), 'three requests, three lines' ).toHaveLength( 3 );
		} finally {
			await context.close();
		}
	} );
} );

// --- 4. status wording ---------------------------------------------------------

test.describe( 'PA-169: wp vip-sso status and the metadata URL', () => {
	test( 'with the kill switch on, the metadata_url row says the URL answers 503', () => {
		const out = wp( 'cli-killswitch', 'vip-sso status' );

		expect( out ).toMatch( /kill_switch[\s|]+ON/ );
		expect( out, 'the row says 503' ).toMatch( /metadata_url[\s|]+[^\n]*503/ );
	} );

	test( 'with the kill switch off, the row is the metadata URL and does not mention 503', () => {
		const out = wp( 'cli', 'vip-sso status' );
		const row = out.split( '\n' ).find( ( l ) => /metadata_url/.test( l ) ) || '';

		expect( row, 'the row is there' ).toContain( '/sso/metadata' );
		expect( row ).not.toContain( '503' );
	} );
} );
