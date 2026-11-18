// @ts-check
const crypto = require( 'crypto' );
const { test, expect, request: pwRequest } = require( '@playwright/test' );
const { KC, loginViaKeycloak, loginLocally, setUserGroups, wp, wpResult, auditEvents } = require( './helpers' );
const { PASSWORD, createKcUser, deleteKcUser, lastLine } = require( './keycloak-objects' );

/**
 * PA-vip-sso-170 for PA-vip-sso-169 (0.13.1): the sign-in path's small fixes.
 *
 *  1. VAL-06. With VIP_SAML_REJECT_UNSOLICITED on (the setting that makes a
 *     /sso/login start write option rows), a browser that already has a live
 *     outstanding request is sent on again with no new rows (a second click
 *     on the login link sends the same AuthnRequest, and the Keycloak sign-in
 *     then completes: an IdP that refused a repeated request ID would fail
 *     there); a browser with none starts a request as before; another site's
 *     start is still ended with the 0.13.0 409 page, request reused or not.
 *     Once the site's cap on new starts (6,000 per site in 60 s) is spent, a
 *     start is refused with HTTP 429 "Sign-in is busy" and a Retry-After
 *     header, writes no row and one `sign_in_start_capped` line (`site_id`
 *     only, once per site per hour), while a browser with a live request
 *     still passes. The cap counts in the object cache, so the cap block
 *     needs a persistent one; this stack has none, and it says so and skips:
 *     the unit tests cover it.
 *  2. The settled rebind. An account bound to a NameID whose logout index row
 *     and claim are gone (an unbind undone by a row that landed after it) is
 *     made whole by its next sign-in, which writes one `identity_bound` line,
 *     `source` `first_login`, with `settled` true. An ordinary first login
 *     writes the same line without `settled`.
 *  3. The kill switch's line limit: anonymous requests refused while the
 *     switch is on write at most one `kill_switch_blocked` line per site and
 *     action per hour; a signed-in user's refusal stays one line each. Also
 *     needs a persistent object cache.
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

const BASE = 'http://localhost:8090';
const KILL = 'http://localhost:8093';
const COOKIE = '__Host-vip_sso_sign_in';
const BINDING_META = '_vip_saml_name_id_hash';
const IDP_META = '_vip_saml_name_id_idp';
const INDEX_PREFIX = '_vip_saml_nid_';
/** The option rows a /sso/login start writes (src/sign-in-binding.php: SIGN_IN_REQUEST_PREFIX and SIGN_IN_INDEX_PREFIX share this stem). */
const START_ROWS = 'vip_sso_authn_*';
/** The 429 page's title and text (src/sign-in-binding.php refuse_capped_sign_in_start()). */
const BUSY_TITLE = 'Sign-in is busy';
const RETRY_PAGE = /Wait a minute, then try again/;
/** The cap and its window (SIGN_IN_STARTS_PER_WINDOW, SIGN_IN_STARTS_WINDOW). */
const CAP = 6000;
const WINDOW = 60;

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

const NO_CACHE = 'the limit counts in the object cache and this stack has no persistent one (wp_using_ext_object_cache() is false), so a limit across requests cannot show here; the unit tests cover them (SignInBindingTest for the start cap and its line, KillSwitchTest for the kill switch line limit)';

/**
 * Put the site's count of sign-in starts at the cap, in this window and the next (a test that crosses the
 * minute), as src/sign-in-binding.php sign_in_start_capped() keys it. Spending 6,000 real starts inside one
 * 60 s window is not something this stack can do reliably; the count is what the cap reads.
 */
function spendCap( cli = 'cli' ) {
	const php = [
		'$w = (int) floor( time() / \\WPVIP\\SSO\\Security\\SIGN_IN_STARTS_WINDOW );',
		'foreach ( array( 0, 1 ) as $o ) {',
		'wp_cache_set( hash( "sha256", "starts|" . get_current_blog_id() . "|" . ( $w + $o ) ), \\WPVIP\\SSO\\Security\\SIGN_IN_STARTS_PER_WINDOW, \\WPVIP\\SSO\\Security\\SIGN_IN_RATE_GROUP, 2 * \\WPVIP\\SSO\\Security\\SIGN_IN_STARTS_WINDOW );',
		'}',
		'echo "CAP:" . \\WPVIP\\SSO\\Security\\SIGN_IN_STARTS_PER_WINDOW . ":" . \\WPVIP\\SSO\\Security\\SIGN_IN_STARTS_WINDOW;',
	].join( ' ' );
	const r = wpResult( cli, `eval '${ php }'` );
	expect( r.out, 'the cap and window are the ones this spec knows' ).toContain( `CAP:${ CAP }:${ WINDOW }` );
}

/** The SAMLRequest a /sso/login redirect carries. */
const samlRequestOf = ( url ) => new URL( url ).searchParams.get( 'SAMLRequest' ) || '';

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

	test( 'another site\'s start is still ended with the 409 page while a request is outstanding; the browser\'s own start then reuses it', async ( { browser } ) => {
		const context = await browser.newContext();

		try {
			const first = await context.request.get( `${ BASE }/sso/login/`, { maxRedirects: 0 } );
			expect( first.status(), 'a start' ).toBe( 302 );
			const sent = samlRequestOf( first.headers().location );
			expect( sent, 'an AuthnRequest' ).toBeTruthy();
			const rows = startRows();

			const kept = await context.request.get( `${ BASE }/sso/login/`, { headers: { 'Sec-Fetch-Site': 'cross-site' }, maxRedirects: 0 } );
			expect( kept.status(), 'the 0.13.0 rule comes first: nothing is started or sent again' ).toBe( 409 );
			expect( await kept.text() ).toContain( 'A sign-in is already in progress in this browser.' );
			expect( kept.headers().location, 'the request is shown to nobody' ).toBeUndefined();
			expect( ( kept.headers()[ 'set-cookie' ] || '' ).includes( COOKIE ), 'the binding cookie is not touched' ).toBe( false );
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

			// The person comes back and clicks again before signing in.
			await page.goto( `${ BASE }/wp-login.php` );
			await page.locator( '#login-via-sso' ).click();
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );

			expect( sent, 'two trips to the IdP' ).toHaveLength( 2 );
			expect( sent[ 1 ], 'with the same AuthnRequest' ).toBe( sent[ 0 ] );
			expect( startRows(), 'the second click wrote no row' ).toBe( rows );

			// The IdP replay check: Keycloak takes the repeated request ID and the sign-in completes.
			const before = auditEvents( 'wordpress' ).length;
			await page.locator( '#username' ).fill( 'editor-user' );
			await page.locator( '#password' ).fill( 'editor-pass' );
			await page.locator( '#kc-login' ).click();
			await page.waitForURL( /localhost:8090\/wp-admin\//, { timeout: 15000 } );
			await expect( page.locator( '#wpadminbar' ), 'signed in' ).toBeVisible();
			expect( await signedIn( context ) ).toBe( true );
			await sleep( 1000 );
			expect( auditEvents( 'wordpress' ).slice( before ).filter( ( e ) => 'sign_in_response_refused' === e.event ), 'not refused' ).toEqual( [] );
		} finally {
			await context.close();
		}
	} );

	test( 'once the cap on new starts is spent, a start is refused with 429 "Sign-in is busy", Retry-After, no rows and one audit line; a live request still passes', async ( { browser } ) => {
		test.skip( ! hasPersistentCache( 'cli' ), NO_CACHE );
		clearStartState();

		const holder = await browser.newContext();
		const strangers = await pwRequest.newContext();

		try {
			const held = await holder.newPage();
			await held.goto( `${ BASE }/sso/login` );
			await held.waitForURL( /localhost:8091/, { timeout: 15000 } );
			expect( await bindingCookie( holder ), 'this browser has a live request before the cap is spent' ).toBeTruthy();

			spendCap();
			const rows = startRows();
			const before = auditEvents( 'wordpress' ).length;

			for ( let i = 0; i < 4; i += 1 ) {
				const refused = await strangers.get( `${ BASE }/sso/login`, { maxRedirects: 0 } );
				expect( refused.status(), `start ${ i + 1 } past the cap` ).toBe( 429 );
				const body = await refused.text();
				expect( body, 'the page title' ).toContain( BUSY_TITLE );
				expect( body, 'a retry page' ).toMatch( RETRY_PAGE );
				expect( body, 'with a link to start again' ).toContain( '/sso/login/?redirect_to=' );
				const retry = Number( refused.headers()[ 'retry-after' ] );
				expect( Number.isInteger( retry ) && retry >= 1 && retry <= WINDOW, `Retry-After is the rest of the window (got ${ refused.headers()[ 'retry-after' ] })` ).toBe( true );
				expect( refused.headers().location || '', 'never sent to the IdP' ).not.toContain( 'localhost:8091' );
				expect( ( refused.headers()[ 'set-cookie' ] || '' ).includes( COOKIE ), 'no binding cookie' ).toBe( false );
			}
			expect( startRows(), 'a refusal writes no row' ).toBe( rows );

			await sleep( 1000 );
			const capped = auditEvents( 'wordpress' ).slice( before ).filter( ( e ) => 'sign_in_start_capped' === e.event );
			expect( capped, 'four refusals, one line, the site only' ).toEqual( [ { event: 'sign_in_start_capped', site_id: 1 } ] );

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
		}
		clearStartState( SHARED_CLI );
	} );

	test.afterAll( () => {
		for ( const site of SITES ) {
			for ( const step of [
				() => wpResult( SHARED_CLI, `--url=${ site.url } option delete e2e_env_overrides` ),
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
		expect( out, 'the row says 503' ).toMatch( /metadata_url[\s|]+\(answers 503 while the kill switch is on\)/ );
	} );

	test( 'with the kill switch off, the row is the metadata URL and does not mention 503', () => {
		const out = wp( 'cli', 'vip-sso status' );
		const row = out.split( '\n' ).find( ( l ) => /metadata_url/.test( l ) ) || '';

		expect( row, 'the row is there' ).toContain( '/sso/metadata' );
		expect( row ).not.toContain( '503' );
	} );
} );
