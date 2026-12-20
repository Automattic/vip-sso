// @ts-check
const crypto = require( 'crypto' );
const { test, expect, request: pwRequest } = require( '@playwright/test' );
const { KC, loginViaKeycloak, loginLocally, setUserGroups, wp, wpResult, auditEvents } = require( './helpers' );
const { PASSWORD, createKcUser, deleteKcUser, lastLine } = require( './keycloak-objects' );
const cache = require( './cache-instance' );

const { WEB, CLI, COOKIE, TOKEN_FORM, NONCE_FORM, PER_CLIENT, WINDOW, startRows, clearStartState, hasPersistentCache, spendCeiling, samlRequestOf, configureCacheSites, restoreCacheSites } = cache;

/**
 * For (0.13.1): the sign-in path's small fixes, and (0.14.0):
 * the same blocks on the cache instance, and the ceiling as the signed-cookie path.
 *
 *  1. VAL-06. With VIP_SAML_REJECT_UNSOLICITED on (the setting that makes a
 *     /sso/login start write option rows), a browser that already has a live
 *     outstanding request is sent on again with no new rows (a second click
 *     on the login link sends the same AuthnRequest, and the Keycloak sign-in
 *     then completes: an IdP that refused a repeated request ID would fail
 *     there); a browser with none starts a request as before; another site's
 *     start is still ended with the 0.13.0 409 page, request reused or not.
 *     0.14.0: a `same-site` start (a sibling subdomain) is kept out the same way.
 *     The start budgets (red team 0.13.1 VAL-02): one client (REMOTE_ADDR)
 *     past 120 starts that write rows in 60 s is refused with HTTP 429
 *     "Sign-in is busy" and a Retry-After header, writes no row and one
 *     `sign_in_start_capped` line (`site_id`, `cap` `client`, no address).
 *     0.15.1 (red team 0.15.1 CH-06): a browser with a live request is sent
 *     on again only inside the budget when the managed signing key signs the
 *     request it resends; with no managed signing key (VIP_SAML_SIGN_REQUESTS
 *     false, or an operator keypair) the resend is still not counted.
 *     0.14.0 (plan 3.3): past the ceiling (6,000 per options table in 60 s) a
 *     new start is no longer the 429 of 0.13.1. It gets a redirect to the IdP
 *     and a signed cookie (`v1.<payload>.<mac>`, under 300 bytes, in the same
 *     `__Host-` cookie), writes no row, and writes one `sign_in_start_cookie_bound`
 *     line an hour (and no `sign_in_start_capped` for the ceiling); a browser with
 *     a live request still reuses it and signs in; and one client past 120 starts
 *     a minute still gets the 429 at the ceiling (the per-client budget caps
 *     request building and signing). Every request here comes from one address,
 *     so "another client is not refused" is the unit tests' (SignInBindingTest)
 *     and the load cell S11's. The signed cookie's own cases are
 *     sign-in-cookie-binding.spec.js.
 *     The budgets count in the object cache, so blocks 1 and 3 run on the cache
 *     instance (8103: memcached through VIP's drop-in, VIP_SAML_REJECT_UNSOLICITED
 *     a constant; see tests/e2e/cache-instance.sh). They used to skip on a stack
 *     with no persistent cache; here a missing cache is a failure, not a skip.
 *  2. The settled rebind. An account bound to a NameID whose logout index row
 *     and claim are gone (an unbind undone by a row that landed after it) is
 *     made whole by its next sign-in, which writes one `identity_bound` line,
 *     `source` `first_login`, with `settled` true. An ordinary first login
 *     writes the same line without `settled`.
 *  3. The kill switch's line limit: anonymous requests refused while the
 *     switch is on write at most one `kill_switch_blocked` line per site and
 *     action per hour (needs a persistent object cache, so it runs on the cache
 *     instance with the switch set per request by the env-override fixture); a
 *     signed-in user's refusal stays one line each, with or without one (verify
 *     0.13.1 r1 V1-03), so that case runs on the kill switch instance.
 *  1b. 0.13.1 (red team 0.13.1 CH-02): on the 8101 shared-cookie per-site
 *     subdirectory network, a start on site B by a browser with a sign-in
 *     outstanding on site A goes to site B's own IdP with its own request.
 *  4. `wp vip-sso status` says the metadata URL answers 503 while the kill
 *     switch is on, and prints the URL as before when it is off.
 *
 * Written, not run, by the test engineer (verify runs the suite once). Every
 * block makes its own contexts and cleans up in independent steps. Usernames
 * have no hyphens (multisite refuses them) and empty WP-CLI values are read
 * through wpResult().
 */

/** The cache instance (blocks 1 and 3). */
const BASE = cache.BASE;
/** The default instance (block 2). */
const DEFAULT_BASE = 'http://localhost:8090';
const KILL = 'http://localhost:8093';
const BINDING_META = '_vip_saml_name_id_hash';
const IDP_META = '_vip_saml_name_id_idp';
const INDEX_PREFIX = '_vip_saml_nid_';
/** The 429 page's title and text (src/sign-in-binding.php refuse_capped_sign_in_start()). */
const BUSY_TITLE = 'Sign-in is busy';
const RETRY_PAGE = /Wait a minute, then try again/;
/** The 429 text for the client's limit (the ceiling's text, "Too many sign-ins are starting on this site right now.", is gone with the 429 for it). */
const CLIENT_TEXT = 'Too many sign-ins have started from your network in the last minute.';

test.describe.configure( { mode: 'serial' } );

const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );

/**
 * Verify 0.15.1 r2 R2-01: the start budgets count per wall-clock minute on the
 * server (src/sign-in-binding.php sign_in_rate_key(): floor( time() / 60 )). A
 * spend that crosses a minute boundary splits across two windows, finishes all
 * 120 starts without a 429, and the starts meant to be refused land in the
 * fresh window. So before a test spends the budget, wait by the server's clock
 * until at least `need` seconds of the current window are left. The spend of
 * 120 starts takes about 6 s; everything a test counts, up to its last
 * refusal, fits in 40 s. The wait (at most one window) is added to the
 * test's timeout.
 *
 * @param {number} need Seconds of the window the test needs.
 */
async function startInsideOneWindow( need = 40 ) {
	const { left } = await serverWindow();
	if ( left < need * 1000 ) {
		test.info().setTimeout( test.info().timeout + left + 2000 );
		await sleep( left + 1000 );
	}
}

/**
 * The server's rate-limit window right now: its number (floor( time() / 60 ),
 * as src/sign-in-binding.php sign_in_rate_key() counts) and the milliseconds
 * left in it. The server read its clock somewhere between the two local reads;
 * the earliest is assumed, so `left` errs short.
 */
async function serverWindow() {
	const before = Date.now();
	const r = wpResult( CLI, 'eval \'echo "NOW:" . microtime( true );\'' );
	const after = Date.now();
	const m = r.out.match( /NOW:([0-9.]+)/ );
	expect( m, `the server clock (got ${ r.out.trim() })` ).toBeTruthy();
	const span = WINDOW * 1000;
	const offset = Number( m[ 1 ] ) * 1000 - before;
	const now = after + offset;

	return { id: Math.floor( now / span ), left: span - ( now % span ) };
}

/**
 * Skip, with the reason, when the rate-limit window turned since `firstWindow`.
 * A test that spends the budget and then counts refusals only means something
 * inside one window: on a slow runner the window can turn between the spend and
 * the last refusal, so a start passes and writes rows (CI run on e75a18c).
 * A turn is skipped, never passed; anything else is judged as usual.
 *
 * @param {number} firstWindow The window id read before the spend.
 */
async function skipIfWindowRolled( firstWindow ) {
	const rolled = ( await serverWindow() ).id !== firstWindow;
	test.skip( rolled, 'the rate-limit window rolled before the last refusal (a slow runner), so the spend and the refusals were not counted in one window' );
}

/** One cookie-less /sso/login from this address, on a request context of its own (no cookie carried over). */
async function freshStart() {
	const ctx = await pwRequest.newContext();
	try {
		const r = await ctx.get( `${ BASE }/sso/login`, { maxRedirects: 0 } );
		return { status: r.status(), headers: r.headers(), body: await r.text() };
	} finally {
		await ctx.dispose();
	}
}

/** The binding cookie's value in a Set-Cookie header ('' when it is not set). */
const cookieValueIn = ( setCookie ) => {
	const m = String( setCookie || '' ).match( new RegExp( `${ COOKIE }=([^;\\s]*)` ) );
	return m ? m[ 1 ] : '';
};

const signedIn = async ( context ) => ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
const bindingCookie = async ( context ) => ( await context.cookies( BASE ) ).find( ( c ) => c.name === COOKIE );

// --- 1. VAL-06: reuse of an outstanding request, the cap ----------------------

test.describe( 'VAL-06 and red team 0.13.1 VAL-02, on the cache instance: /sso/login starts with VIP_SAML_REJECT_UNSOLICITED on', () => {
	/** @type {any} */
	let sites;

	test.beforeAll( async ( { request } ) => {
		expect( hasPersistentCache(), 'the cache instance has a persistent object cache: wp_using_ext_object_cache() is false, so the memcached extension or VIP\'s drop-in did not load (tests/e2e/cache/Dockerfile, fixtures/object-cache-vip-memcached.php)' ).toBe( true );
		sites = await configureCacheSites( request );
		// The reuse of an outstanding request is off by default since 0.15.0; these specs exercise it.
		wp( CLI, `--url=${ BASE }/ option update e2e_reuse_sign_in_start 1` );
		clearStartState();
	} );

	test.afterAll( async ( { request } ) => {
		for ( const step of [ () => wpResult( CLI, `--url=${ BASE }/ option delete e2e_reuse_sign_in_start` ), () => restoreCacheSites( request, sites ), () => clearStartState() ] ) {
			try { await step(); } catch ( e ) { console.warn( `sign-in start cleanup: ${ e.message }` ); }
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
			expect( afterStart, 'the first start wrote its rows: four (record and index, each with its timeout row)' ).toBe( 4 );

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

	test( 'another site\'s start (cross-site or same-site) is still ended with the 409 page while a request is outstanding; the browser\'s own start then reuses it', async ( { browser } ) => {
		const context = await browser.newContext();

		try {
			const first = await context.request.get( `${ BASE }/sso/login/`, { maxRedirects: 0 } );
			expect( first.status(), 'a start' ).toBe( 302 );
			const sent = samlRequestOf( first.headers().location );
			expect( sent, 'an AuthnRequest' ).toBeTruthy();
			const rows = startRows();
			expect( rows, 'the start wrote rows, so "no row" below is a real comparison' ).toBeGreaterThan( 0 );

			const kept = await context.request.get( `${ BASE }/sso/login/`, { headers: { 'Sec-Fetch-Site': 'cross-site' }, maxRedirects: 0 } );
			expect( kept.status(), 'the 0.13.0 rule comes first: nothing is started or sent again' ).toBe( 409 );
			expect( await kept.text() ).toContain( 'A sign-in is already in progress in this browser.' );
			expect( kept.headers().location, 'the request is shown to nobody' ).toBeUndefined();
			expect( ( kept.headers()[ 'set-cookie' ] || '' ).includes( COOKIE ), 'the binding cookie is not touched' ).toBe( false );
			expect( startRows(), 'no row' ).toBe( rows );

			// 0.14.0 (plan 3.3, 0.13.1 red team info): a sibling subdomain is `same-site`, not `cross-site`, and replaced a live record in its last 120 s.
			const sibling = await context.request.get( `${ BASE }/sso/login/`, { headers: { 'Sec-Fetch-Site': 'same-site' }, maxRedirects: 0 } );
			expect( sibling.status(), 'a same-site start is kept out like a cross-site one' ).toBe( 409 );
			expect( await sibling.text() ).toContain( 'A sign-in is already in progress in this browser.' );
			expect( sibling.headers().location, 'the request is shown to nobody' ).toBeUndefined();
			expect( ( sibling.headers()[ 'set-cookie' ] || '' ).includes( COOKIE ), 'the binding cookie is not touched' ).toBe( false );
			expect( startRows(), 'no row' ).toBe( rows );

			const own = await context.request.get( `${ BASE }/sso/login/`, { headers: { 'Sec-Fetch-Site': 'same-origin' }, maxRedirects: 0 } );
			expect( own.status() ).toBe( 302 );
			expect( samlRequestOf( own.headers().location ), 'the same AuthnRequest, sent again' ).toBe( sent );
			expect( startRows(), 'still no row' ).toBe( rows );
		} finally {
			await context.close();
		}
	} );

	test( 'a second click on the login link within the reuse window sends the same request, and the Keycloak sign-in then completes', async ( { browser, request } ) => {
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
		const context = await browser.newContext();

		try {
			const page = await context.newPage();
			const sent = [];
			page.on( 'request', ( r ) => {
				if ( /localhost:8091/.test( r.url() ) && samlRequestOf( r.url() ) ) {
					sent.push( samlRequestOf( r.url() ) );
				}
			} );

			await page.goto( `${ BASE }/wp-login.php` );
			await page.locator( '#login-via-sso' ).click();
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
			const rows = startRows();
			expect( rows, 'the first click wrote rows' ).toBeGreaterThan( 0 );

			// The person comes back and clicks again before signing in.
			await page.goto( `${ BASE }/wp-login.php` );
			await page.locator( '#login-via-sso' ).click();
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );

			expect( sent, 'two trips to the IdP' ).toHaveLength( 2 );
			expect( sent[ 1 ], 'with the same AuthnRequest' ).toBe( sent[ 0 ] );
			expect( startRows(), 'the second click wrote no row' ).toBe( rows );

			// The IdP replay check: Keycloak takes the repeated request ID and the sign-in completes.
			const before = auditEvents( WEB ).length;
			await page.locator( '#username' ).fill( 'editor-user' );
			await page.locator( '#password' ).fill( 'editor-pass' );
			await page.locator( '#kc-login' ).click();
			await page.waitForURL( /localhost:8103\/wp-admin\//, { timeout: 15000 } );
			await expect( page.locator( '#wpadminbar' ), 'signed in' ).toBeVisible();
			expect( await signedIn( context ) ).toBe( true );
			await sleep( 1000 );
			expect( auditEvents( WEB ).slice( before ).filter( ( e ) => 'sign_in_response_refused' === e.event ), 'not refused' ).toEqual( [] );
		} finally {
			await context.close();
		}
	} );

	test( 'past its budget of 120 starts a minute, one client is refused with 429 "Sign-in is busy", Retry-After, no rows and one audit line; a live request the managed key would sign again is refused too', async ( { browser } ) => {
		clearStartState();
		await startInsideOneWindow(); // R2-01: the held start, the spend and every refusal below count in one window.
		const firstWindow = ( await serverWindow() ).id;

		const holder = await browser.newContext();

		try {
			const held = await holder.newPage();
			await held.goto( `${ BASE }/sso/login` );
			await held.waitForURL( /localhost:8091/, { timeout: 15000 } );
			expect( await bindingCookie( holder ), 'this browser has a live request before the budget is spent' ).toBeTruthy();

			// Spend the rest of this address's budget with real starts (no cookie: each writes its rows).
			let spent = 1;
			for ( ; spent < PER_CLIENT; spent += 1 ) {
				if ( 302 !== ( await freshStart() ).status ) {
					break; // an early refusal; startInsideOneWindow() keeps the window from turning during the spend.
				}
			}
			const rows = startRows();
			expect( rows, 'the starts inside the budget wrote rows' ).toBeGreaterThan( 0 );
			const before = auditEvents( WEB ).length;

			let refusedSeen = 0;
			for ( let i = 0; i < 4; i += 1 ) {
				const refused = await freshStart();
				if ( 302 === refused.status ) {
					continue; // not expected inside one window; the refusedSeen check below fails if none was refused.
				}
				refusedSeen += 1;
				expect( refused.status, `start ${ i + 1 } past the budget` ).toBe( 429 );
				const body = refused.body;
				expect( body, 'the page title' ).toContain( BUSY_TITLE );
				expect( body, 'a retry page' ).toMatch( RETRY_PAGE );
				expect( body, 'the client\'s limit' ).toContain( CLIENT_TEXT );
				expect( body, 'with a link to start again' ).toContain( '/sso/login/?redirect_to=' );
				const retry = Number( refused.headers[ 'retry-after' ] );
				expect( Number.isInteger( retry ) && retry >= 1 && retry <= WINDOW, `Retry-After is the rest of the window (got ${ refused.headers[ 'retry-after' ] })` ).toBe( true );
				expect( refused.headers.location || '', 'never sent to the IdP' ).not.toContain( 'localhost:8091' );
				expect( ( refused.headers[ 'set-cookie' ] || '' ).includes( COOKIE ), 'no binding cookie' ).toBe( false );
			}
			await skipIfWindowRolled( firstWindow );
			expect( refusedSeen, 'at least one start was refused' ).toBeGreaterThan( 0 );
			expect( startRows(), 'a refusal writes no row' ).toBe( rows );

			await sleep( 1000 );
			const capped = auditEvents( WEB ).slice( before ).filter( ( e ) => 'sign_in_start_capped' === e.event );
			expect( capped, 'refusals, one line, the site and the limit only' ).toEqual( [ { event: 'sign_in_start_capped', site_id: 1, cap: 'client' } ] );

			// 0.15.1 (red team 0.15.1 CH-06): sending the browser's live request again
			// signs it with the managed key, a private key operation, so it is counted
			// in the same budget and refused past it. Without a managed signing key it
			// is still exempt (the next test).
			const again = await held.goto( `${ BASE }/sso/login` );
			if ( 429 !== again.status() ) {
				await skipIfWindowRolled( firstWindow ); // the one-second wait above can cross the window's end.
			}
			expect( again.status(), 'the browser with a live request is refused like any start that signs' ).toBe( 429 );
			expect( await held.content(), 'the client\'s limit' ).toContain( CLIENT_TEXT );
			expect( held.url(), 'never sent to the IdP' ).not.toContain( 'localhost:8091' );
			expect( startRows(), 'and the refusal writes no row' ).toBe( rows );
		} finally {
			await holder.close();
			clearStartState();
		}
	} );

	test( 'without a managed signing key (VIP_SAML_SIGN_REQUESTS false), a browser with a live request still passes after its address spent the budget', async ( { browser } ) => {
		clearStartState();
		// Set before the first start: the reuse context names the signing mode, so the request must be made unsigned to be sent again unsigned.
		wp( CLI, `option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_SIGN_REQUESTS: 'false' } ) }' --format=json` );
		await startInsideOneWindow( 50 ); // R2-01: the held start, the spend and the refusals count in one window; extra room for a slow runner.

		const holder = await browser.newContext();

		try {
			const held = await holder.newPage();
			const sent = [];
			held.on( 'request', ( r ) => {
				if ( /localhost:8091/.test( r.url() ) && samlRequestOf( r.url() ) ) {
					sent.push( r.url() );
				}
			} );
			await held.goto( `${ BASE }/sso/login` );
			await held.waitForURL( /localhost:8091/, { timeout: 15000 } );
			expect( sent, 'an AuthnRequest went to the IdP' ).toHaveLength( 1 );
			expect( new URL( sent[ 0 ] ).searchParams.has( 'Signature' ), 'unsigned: no managed key signs' ).toBe( false );
			expect( await bindingCookie( holder ), 'this browser has a live request before the budget is spent' ).toBeTruthy();
			// The window the held start counted in; checked again after the spend, because a slow runner can roll it (CI run 50432664213).
			const firstWindow = ( await serverWindow() ).id;

			let spent = 1;
			for ( ; spent < PER_CLIENT; spent += 1 ) {
				if ( 302 !== ( await freshStart() ).status ) {
					break;
				}
			}
			const rows = startRows();

			let refusedSeen = 0;
			for ( let i = 0; i < 2; i += 1 ) {
				const refused = await freshStart();
				if ( 302 === refused.status ) {
					continue; // not expected inside one window; checked below.
				}
				refusedSeen += 1;
				expect( refused.status, 'a new start past the budget is still refused' ).toBe( 429 );
			}
			if ( 0 === refusedSeen ) {
				// Nothing was refused. If the window rolled during the spend, the 120 starts split across two windows and
				// there is nothing to judge: skip with the reason instead of failing on a slow runner. Otherwise it is a real failure.
				const rolled = ( await serverWindow() ).id !== firstWindow;
				test.skip( rolled, 'the rate-limit window rolled during the spend (a slow runner), so the budget was never spent inside one window' );
			}
			expect( refusedSeen, 'the budget was spent' ).toBeGreaterThan( 0 );

			// Sending the unsigned request again costs no private key operation and writes nothing: not counted.
			await held.goto( `${ BASE }/sso/login` );
			await held.waitForURL( /localhost:8091/, { timeout: 15000 } );
			expect( sent, 'sent to the IdP again' ).toHaveLength( 2 );
			expect( samlRequestOf( sent[ 1 ] ), 'the same AuthnRequest' ).toBe( samlRequestOf( sent[ 0 ] ) );
			expect( new URL( sent[ 1 ] ).searchParams.has( 'Signature' ), 'still unsigned' ).toBe( false );
			expect( startRows(), 'and reusing its request writes no row either' ).toBe( rows );
		} finally {
			for ( const step of [ () => holder.close(), () => wpResult( CLI, 'option delete e2e_env_overrides' ), () => clearStartState() ] ) {
				try { await step(); } catch ( e ) { console.warn( `signing-off budget cleanup: ${ e.message }` ); }
			}
		}
	} );

	test( 'past the ceiling a new start is not refused: it gets a signed cookie and the redirect to the IdP, writes no row and one audit line an hour; a browser with a live request still reuses it and signs in', async ( { browser, request } ) => {
		clearStartState();
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );

		const holder = await browser.newContext();

		try {
			// A browser that starts before the ceiling fills.
			const page = await holder.newPage();
			await page.goto( `${ BASE }/wp-login.php` );
			await page.locator( '#login-via-sso' ).click();
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
			const rows = startRows();
			expect( rows, 'a start under the ceiling writes rows' ).toBe( 4 );
			const nonce = ( await bindingCookie( holder ) ).value;
			expect( nonce, 'under the ceiling the cookie is the row path\'s nonce, never a token' ).toMatch( NONCE_FORM );

			spendCeiling();
			const before = auditEvents( WEB ).length;
			const tokens = [];

			for ( let i = 0; i < 3; i += 1 ) {
				const started = await freshStart();
				expect( started.status, `new start ${ i + 1 } past the ceiling is a redirect, not the 429 of 0.13.1` ).toBe( 302 );
				expect( started.headers.location, 'to the site\'s own IdP' ).toContain( `${ KC }/realms/vip-e2e/` );
				const setCookie = String( started.headers[ 'set-cookie' ] || '' );
				const token = cookieValueIn( setCookie );
				expect( token, 'the cookie is a signed token' ).toMatch( TOKEN_FORM );
				expect( token.length, 'under 300 bytes' ).toBeLessThan( 300 );
				expect( token, 'never a row nonce' ).not.toMatch( NONCE_FORM );
				expect( setCookie, 'the same cookie attributes as the row path' ).toMatch( /HttpOnly/i );
				expect( setCookie ).toMatch( /Secure/i );
				expect( setCookie ).toMatch( /path=\/(;|\s|$)/i );
				expect( setCookie ).not.toMatch( /domain=/i );
				tokens.push( token );
			}
			expect( new Set( tokens ).size, 'each start made a request of its own' ).toBe( 3 );
			expect( startRows(), 'no row past the ceiling' ).toBe( rows );

			// The browser with a live request: its second click sends it again (the row path's reuse comes first), and the sign-in completes.
			await page.goto( `${ BASE }/wp-login.php` );
			await page.locator( '#login-via-sso' ).click();
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
			expect( startRows(), 'reuse writes no row' ).toBe( rows );
			expect( ( await bindingCookie( holder ) ).value, 'with the same nonce, not a token' ).toBe( nonce );
			await page.locator( '#username' ).fill( 'editor-user' );
			await page.locator( '#password' ).fill( 'editor-pass' );
			await page.locator( '#kc-login' ).click();
			await page.waitForURL( /localhost:8103\/wp-admin\//, { timeout: 15000 } );
			await expect( page.locator( '#wpadminbar' ), 'signed in' ).toBeVisible();

			await sleep( 1000 );
			const events = auditEvents( WEB ).slice( before );
			expect( events.filter( ( e ) => 'sign_in_response_refused' === e.event ), 'not refused' ).toEqual( [] );
			expect( events.filter( ( e ) => 'sign_in_start_capped' === e.event ), 'the ceiling no longer writes the capped line' ).toEqual( [] );
			const bound = events.filter( ( e ) => 'sign_in_start_cookie_bound' === e.event );
			expect( bound, 'three starts, one line an hour' ).toHaveLength( 1 );
			expect( bound[ 0 ].site_id, 'naming the site' ).toBe( 1 );
			for ( const token of tokens ) {
				expect( JSON.stringify( events ), 'no token data in any line' ).not.toContain( token );
			}
			expect( JSON.stringify( events ), 'no address in any line' ).not.toMatch( /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/ );
		} finally {
			await holder.close();
			clearStartState();
		}
	} );

	test( 'past the ceiling one client past its budget of 120 starts a minute still gets 429 "Sign-in is busy" and the client\'s text, with no cookie and no row', async () => {
		clearStartState();
		await startInsideOneWindow(); // R2-01: the ceiling's count, the spend and every refusal below in one window.
		const firstWindow = ( await serverWindow() ).id;
		spendCeiling();
		const rows = startRows();
		const before = auditEvents( WEB ).length;

		try {
			// The per-client budget counts every start that builds a request, the signed ones too.
			let spent = 0;
			for ( ; spent < PER_CLIENT; spent += 1 ) {
				if ( 302 !== ( await freshStart() ).status ) {
					break; // a count made earlier; startInsideOneWindow() keeps the window from turning during the spend.
				}
			}

			let refusedSeen = 0;
			for ( let i = 0; i < 4; i += 1 ) {
				const refused = await freshStart();
				if ( 302 === refused.status ) {
					continue; // not expected inside one window; the refusedSeen check below fails if none was refused.
				}
				refusedSeen += 1;
				expect( refused.status, `start ${ i + 1 } past the client's budget, at the ceiling` ).toBe( 429 );
				expect( refused.body ).toContain( BUSY_TITLE );
				expect( refused.body, 'a retry page' ).toMatch( RETRY_PAGE );
				expect( refused.body, 'the client\'s limit' ).toContain( CLIENT_TEXT );
				const retry = Number( refused.headers[ 'retry-after' ] );
				expect( Number.isInteger( retry ) && retry >= 1 && retry <= WINDOW, `Retry-After is the rest of the window (got ${ refused.headers[ 'retry-after' ] })` ).toBe( true );
				expect( ( refused.headers[ 'set-cookie' ] || '' ).includes( COOKIE ), 'no cookie' ).toBe( false );
				expect( refused.headers.location || '', 'never sent to the IdP' ).not.toContain( 'localhost:8091' );
			}
			await skipIfWindowRolled( firstWindow );
			expect( refusedSeen, 'at least one start was refused' ).toBeGreaterThan( 0 );
			expect( startRows(), 'no row' ).toBe( rows );

			await sleep( 1000 );
			const capped = auditEvents( WEB ).slice( before ).filter( ( e ) => 'sign_in_start_capped' === e.event );
			expect( capped, 'one line, the site and the client limit only' ).toEqual( [ { event: 'sign_in_start_capped', site_id: 1, cap: 'client' } ] );
		} finally {
			clearStartState();
		}
	} );

} );

// --- 1b. 0.13.1 CH-02: the reuse is scoped to the site and its IdP ------------

/**
 * Red team 0.13.1 CH-02 / PR-01 on the 8101 shared-cookie instance: a
 * SUBDIRECTORY network in per-site mode, so localhost:8101/ and
 * localhost:8101/forced/ share the host and with it the browser's one
 * __Host- binding cookie and its one record. Site A (main) trusts realm
 * vip-e2e, site B (/forced/) realm vip-e2e-b, each from its live descriptor.
 * With a sign-in outstanding on site A, the same browser's start on site B
 * goes to site B's own identity provider with a request of its own (site B's
 * ACS, another ID), never site A's. A start back on site A then makes a new
 * request too (the record now names site B's). Only the redirects are
 * checked (maxRedirects 0), so no Keycloak client is needed. Site B is not
 * forced here; the spec puts back both sites' metadata and the overrides.
 */
test.describe( '0.13.1 CH-02: on a shared-cookie subdirectory network, a start on site B never sends site A\'s request', () => {
	const SHARED = 'http://localhost:8101';
	const SHARED_B = `${ SHARED }/forced`;
	const SHARED_CLI = 'cli-sharedcookie';
	const COMPOSE_FILE = require( 'path' ).join( __dirname, '..', 'docker-compose.yml' );
	const SITES = [ { url: `${ SHARED }/`, realm: 'vip-e2e' }, { url: `${ SHARED_B }/`, realm: 'vip-e2e-b' } ];
	/** @type {Record<string, string|null>} */
	const previous = {};

	/** `wp option update` on one site of 8101 with the value on stdin, so XML and quotes survive. */
	const setSiteOption = ( url, name, value ) => require( 'child_process' ).execSync(
		`docker compose -f "${ COMPOSE_FILE }" exec -T ${ SHARED_CLI } wp --path=/var/www/html --allow-root --url=${ url } option update ${ name }`,
		{ input: value, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
	);

	/** The ID and ACS URL of the AuthnRequest a redirect carries (HTTP-Redirect binding, deflated). */
	const requestOf = ( url ) => {
		const xml = require( 'zlib' ).inflateRawSync( Buffer.from( samlRequestOf( url ), 'base64' ) ).toString( 'utf8' );
		return {
			id: ( xml.match( /\sID="([^"]+)"/ ) || [] )[ 1 ] || '',
			acs: ( xml.match( /AssertionConsumerServiceURL="([^"]+)"/ ) || [] )[ 1 ] || '',
		};
	};

	test.beforeAll( async ( { request } ) => {
		for ( const site of SITES ) {
			const had = wpResult( SHARED_CLI, `--url=${ site.url } option get sso_idp_metadata` );
			previous[ site.url ] = 0 === had.code ? had.out : null;
			const descriptor = await ( await request.get( `${ KC }/realms/${ site.realm }/protocol/saml/descriptor` ) ).text();
			expect( descriptor, `${ site.realm } descriptor` ).toContain( 'EntityDescriptor' );
			setSiteOption( site.url, 'sso_idp_metadata', descriptor );
			wp( SHARED_CLI, `--url=${ site.url } option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_REJECT_UNSOLICITED: 'true' } ) }' --format=json` );
			// The same site may reuse its own request: the reuse is off by default since 0.15.0.
			wp( SHARED_CLI, `--url=${ site.url } option update e2e_reuse_sign_in_start 1` );
		}
		clearStartState( SHARED_CLI );
	} );

	test.afterAll( () => {
		for ( const site of SITES ) {
			for ( const step of [
				() => wpResult( SHARED_CLI, `--url=${ site.url } option delete e2e_env_overrides` ),
				() => wpResult( SHARED_CLI, `--url=${ site.url } option delete e2e_reuse_sign_in_start` ),
				() => ( null === previous[ site.url ] ? wpResult( SHARED_CLI, `--url=${ site.url } option delete sso_idp_metadata` ) : setSiteOption( site.url, 'sso_idp_metadata', /** @type {string} */ ( previous[ site.url ] ) ) ),
			] ) {
				try { step(); } catch ( e ) { console.warn( `shared-cookie cleanup: ${ e.message }` ); }
			}
		}
		try { clearStartState( SHARED_CLI ); } catch ( e ) { console.warn( `shared-cookie cleanup: ${ e.message }` ); }
	} );

	test( 'two sites, same browser: the second site\'s start goes to its own IdP with its own request', async ( { browser } ) => {
		const context = await browser.newContext();
		const own = { headers: { 'Sec-Fetch-Site': 'same-origin' }, maxRedirects: 0 };

		try {
			const a = await context.request.get( `${ SHARED }/sso/login/`, own );
			expect( a.status(), 'site A starts a sign-in' ).toBe( 302 );
			expect( a.headers().location, 'at site A\'s realm' ).toContain( `${ KC }/realms/vip-e2e/` );
			const first = requestOf( a.headers().location );
			const cookie = ( await context.cookies( SHARED ) ).find( ( c ) => c.name === COOKIE );
			expect( cookie, 'the host-wide binding cookie' ).toBeTruthy();
			const rows = startRows( SHARED_CLI );
			expect( rows, 'site A\'s start wrote rows (on the main site\'s table)' ).toBeGreaterThan( 0 );

			const b = await context.request.get( `${ SHARED_B }/sso/login/`, own );
			expect( b.status(), 'site B starts a sign-in' ).toBe( 302 );
			expect( b.headers().location, 'at site B\'s own realm' ).toContain( `${ KC }/realms/vip-e2e-b/` );
			const second = requestOf( b.headers().location );
			expect( second.id, 'not site A\'s request' ).not.toBe( first.id );
			expect( samlRequestOf( b.headers().location ) ).not.toBe( samlRequestOf( a.headers().location ) );
			expect( second.acs, 'with site B\'s ACS' ).toContain( '/forced/' );
			expect( startRows( SHARED_CLI ), 'a start of its own writes its own rows (0.13.0)' ).toBeGreaterThan( rows );
			expect( ( await context.cookies( SHARED ) ).find( ( c ) => c.name === COOKIE ).value, 'the same browser nonce' ).toBe( cookie.value );

			// Control: site B again, its request young and its own, is sent on with the same request.
			const again = await context.request.get( `${ SHARED_B }/sso/login/`, own );
			expect( again.status() ).toBe( 302 );
			expect( samlRequestOf( again.headers().location ), 'the same site may reuse its own request' ).toBe( samlRequestOf( b.headers().location ) );

			// Back on site A: site B's request is not offered to site A's IdP either.
			const back = await context.request.get( `${ SHARED }/sso/login/`, own );
			expect( back.status() ).toBe( 302 );
			expect( back.headers().location ).toContain( `${ KC }/realms/vip-e2e/` );
			expect( requestOf( back.headers().location ).id, 'a new request for site A' ).not.toBe( second.id );
		} finally {
			await context.close();
		}
	} );
} );

// --- 2. The settled rebind line ----------------------------------------------

test.describe( 'an index-less claim settled by a sign-in writes identity_bound with settled true', () => {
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
			await loginViaKeycloak( page, DEFAULT_BASE, USER, PASSWORD );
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

test.describe( 'kill_switch_blocked is limited for anonymous requests, not for a signed-in user', () => {
	const blocked = ( events ) => events.filter( ( e ) => 'kill_switch_blocked' === e.event && 'login' === e.action );

	test( 'anonymous /sso/login requests are all refused with 503 and write exactly one line an hour (cache instance, the switch set per request)', async () => {
		expect( hasPersistentCache(), 'the cache instance has a persistent object cache (the line limit counts in it)' ).toBe( true );
		clearStartState(); // forgets an hourly flag an earlier run set
		wp( CLI, `option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_KILL_SWITCH: 'true' } ) }' --format=json` );
		const strangers = await pwRequest.newContext();

		try {
			const from = auditEvents( WEB ).length;
			for ( let i = 0; i < 5; i += 1 ) {
				const r = await strangers.get( `${ BASE }/sso/login/`, { maxRedirects: 0 } );
				expect( r.status(), `anonymous request ${ i + 1 } is refused` ).toBe( 503 );
			}
			await sleep( 1000 );
			expect( blocked( auditEvents( WEB ).slice( from ) ).length, 'five requests, one line' ).toBe( 1 );
		} finally {
			await strangers.dispose();
			wpResult( CLI, 'option delete e2e_env_overrides' );
			clearStartState();
		}
	} );

	test( 'a signed-in user is refused with one line each', async ( { browser } ) => {
		// No skip: a signed-in user's refusal is one line each with or without a persistent cache (verify 0.13.1 r1 V1-03).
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

test.describe( 'wp vip-sso status and the metadata URL', () => {
	test( 'with the kill switch on, the metadata_url row says the URL answers 503', () => {
		const out = wp( 'cli-killswitch', 'vip-sso status' );

		expect( out ).toMatch( /kill_switch[\s|]+ON/ );
		expect( out, 'the row says 503' ).toMatch( /metadata_url[\s|]+\(answers 503 while the kill switch is on\)/ );
	} );

	test( 'with the kill switch off, the row is the metadata URL and does not mention 503', () => {
		const out = wp( 'cli', 'vip-sso status' );
		const row = out.split( '\n' ).find( ( l ) => /metadata_url/.test( l ) ) || '';

		expect( row, 'the row is there' ).toContain( '/sso/metadata' );
		expect( row ).not.toContain( '503' );
	} );
} );
