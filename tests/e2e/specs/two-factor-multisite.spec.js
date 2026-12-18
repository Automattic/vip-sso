// @ts-check
const { execSync } = require( 'child_process' );
const path = require( 'path' );
const { test, expect, request: pwRequest } = require( '@playwright/test' );
const { KC, loginViaKeycloak, wp, wpResult, setUserGroups, auditEvents } = require( './helpers' );
const { REALM, kc, siteClient, deleteSiteClient } = require( './keycloak-objects' );
const {
	CHALLENGE_ACTION,
	totp,
	evalJson,
	setSettings,
	clearTwoFactorSettings,
	resetUser,
	seedTotp,
	clearTotpHistory,
	challengeRecord,
	sessionKeys,
	signInToChallenge,
	submitCode,
	cookieHeaderFor,
	hasLoggedInCookie,
	auditSince,
	provisionUser,
	userId,
} = require( './two-factor' );

/**
 * 0.17.0, plan 11 spec 13, the two network shapes. The only thing a multisite adds to this
 * feature is "which site wrote this?" (Lessons 0.13.1): the challenge record names its site,
 * the cookie carries the blog ID, and the session gate is per site.
 *
 * 13a. Network mode (8094, subdomain network; the option is one network setting). A sign-in
 *      started on the subsite is verified at the main-site ACS and forwarded to the subsite
 *      (cross-site delegation). The challenge runs on the subsite: its URL, its cookie
 *      (`vip_sso_2fa_<subsite blog ID>`) and its record, and the code lands on the subsite.
 * 13b. Per-site mode (8101, subdirectory network with one shared sign-in cookie). The option
 *      is on for one site only. A plain SAML session made on the sibling where the option is
 *      off is refused on the site where it is on, while the sibling still accepts it; a sign-in
 *      on the site where it is on is challenged there, and the main site's challenge URL does
 *      not accept that site's cookie.
 *
 * The Keycloak clients for the 8101 sites are made from each site's own SP metadata through the
 * admin API and removed afterwards (the realm export is untouched), as persite-session-origin
 * does. The user is `editor-user` (CMS-Editors); multisite account names are the email.
 */
const USERNAME = 'editor-user';
const GROUPS = [ 'CMS-Editors' ];
const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const EXPIRED = 'This sign-in has expired. Sign in again.';

test.describe.configure( { mode: 'serial' } );

// --- 13a: network mode --------------------------------------------------------------

test.describe( '13a. network mode: the challenge runs on the subsite', () => {
	const MAIN = 'http://localhost:8094';
	const SUB = 'http://sub.localhost:8094';
	const CLI = 'cli-multisite';
	const WEB = 'wordpress-multisite';

	/** @type {number} */ let id;
	/** @type {number} */ let subId;

	function reset() {
		try { clearTwoFactorSettings( CLI ); } catch ( e ) { /* best effort */ }
		if ( id ) {
			resetUser( CLI, id );
		}
	}

	test.beforeAll( async ( { browser, request } ) => {
		reset();
		subId = Number( wp( CLI, 'site list --field=blog_id --domain=sub.localhost:8094' ).trim() );
		expect( subId, 'the subsite exists' ).toBeGreaterThan( 1 );
		id = await provisionUser( browser, request, { base: SUB, cli: CLI, username: USERNAME, groups: GROUPS } );
	} );

	test.afterAll( () => {
		reset();
	} );

	test( 'a sign-in started on the subsite is challenged on the subsite and lands on the subsite', async ( { page, context } ) => {
		setSettings( CLI, { require_2fa: true } );
		const { secret } = seedTotp( CLI, id );
		const before = auditEvents( WEB ).length;

		await signInToChallenge( page, SUB, USERNAME );

		expect( new URL( page.url() ).origin, 'the challenge is on the subsite, not the main site' ).toBe( SUB );
		await expect( page.locator( '#authcode' ) ).toBeVisible();

		const cookies = await context.cookies( SUB );
		expect( cookies.map( ( c ) => c.name ), 'the challenge cookie names the subsite' ).toContain( `vip_sso_2fa_${ subId }` );
		expect( cookies.some( ( c ) => /^wordpress_logged_in_/.test( c.name ) ), 'no session yet' ).toBe( false );
		expect( await context.cookies( MAIN ), 'the main site never saw a challenge cookie' ).toEqual( [] );
		expect( challengeRecord( CLI, id ), 'the record names the subsite' ).toEqual( { exists: true, site: subId, outcome: 'challenge' } );

		clearTotpHistory( CLI, id );
		await submitCode( page, totp( secret ) );
		await page.waitForURL( new RegExp( `^${ SUB.replace( /\./g, '\\.' ) }/wp-admin/` ), { timeout: 20000 } );
		await expect( page.locator( '#wp-admin-bar-my-account' ), 'signed in on the subsite' ).toBeVisible();

		expect( challengeRecord( CLI, id ).exists ).toBe( false );
		const keys = sessionKeys( CLI, id ).flat();
		expect( keys ).toContain( 'vip_saml_2fa' );
		expect( keys ).toContain( 'vip_saml' );

		const lines = await auditSince( WEB, before );
		const issued = lines.find( ( e ) => 'two_factor_challenge_issued' === e.event && e.user_id === id );
		expect( issued, 'issued' ).toBeTruthy();
		expect( issued.site_id, 'on the subsite' ).toBe( subId );
		expect( lines.some( ( e ) => 'two_factor_passed' === e.event && e.user_id === id && e.site_id === subId ) ).toBe( true );
	} );

	test( 'Q13: a delegated sign-in holds no session on the target site until the code', async ( { page, context } ) => {
		setSettings( CLI, { require_2fa: true } );
		seedTotp( CLI, id );
		const sessionsBefore = sessionKeys( CLI, id ).length; // earlier tests leave sessions; this one must add none

		/** @type {string[]} */ const verifyPosts = [];
		page.on( 'request', ( r ) => {
			if ( 'POST' === r.method() && r.url().includes( '/sso/verify' ) ) {
				verifyPosts.push( r.url() );
			}
		} );

		await signInToChallenge( page, SUB, USERNAME );

		// The sign-in really was delegated: the IdP posted to the main-site ACS, which forwarded it to the subsite.
		expect( verifyPosts.some( ( u ) => u.startsWith( `${ MAIN }/sso/verify` ) ), 'the IdP posted to the main-site ACS' ).toBe( true );
		expect( verifyPosts.some( ( u ) => u.startsWith( `${ SUB }/sso/verify` ) ), 'the main site forwarded the response to the subsite' ).toBe( true );

		expect( new URL( page.url() ).origin, 'the challenge is on the target site' ).toBe( SUB );
		await expect( page.locator( '#authcode' ), 'the target site shows its 2FA challenge' ).toBeVisible();

		// No full session on either site before the code.
		expect( await hasLoggedInCookie( context, SUB ), 'no logged-in cookie on the target site' ).toBe( false );
		expect( await hasLoggedInCookie( context, MAIN ), 'no logged-in cookie on the main site' ).toBe( false );
		const admin = await context.request.get( `${ SUB }/wp-admin/`, { maxRedirects: 0 } );
		expect( admin.status(), '/wp-admin/ on the target site redirects' ).toBe( 302 );
		expect( admin.headers().location || '', '/wp-admin/ goes to the sign-in screen' ).toMatch( /wp-login\.php/ );
		const mainAdmin = await context.request.get( `${ MAIN }/wp-admin/`, { maxRedirects: 0 } );
		expect( mainAdmin.status(), '/wp-admin/ on the main site redirects too' ).toBe( 302 );

		// The challenge's own cookie and record belong to the target site.
		const names = ( await context.cookies( SUB ) ).map( ( c ) => c.name );
		expect( names, 'the cookie names the target site' ).toContain( `vip_sso_2fa_${ subId }` );
		expect( names, 'and is not the main site\'s' ).not.toContain( 'vip_sso_2fa_1' );
		expect( challengeRecord( CLI, id ), 'the record names the target site' ).toEqual( { exists: true, site: subId, outcome: 'challenge' } );

		// The front end is anonymous too: no admin bar.
		await page.goto( `${ SUB }/` );
		await expect( page.locator( '#wp-admin-bar-my-account' ), 'not signed in before the code' ).toHaveCount( 0 );
		expect( sessionKeys( CLI, id ).length, 'the user gained no session before the code' ).toBe( sessionsBefore );
	} );

	test( 'Q13: a challenge cookie from one site does not complete the challenge on the other', async ( { browser } ) => {
		setSettings( CLI, { require_2fa: true } );
		const { secret } = seedTotp( CLI, id );
		const challengeUrl = ( base ) => `${ base }/wp-login.php?action=${ CHALLENGE_ACTION }`;

		/**
		 * Plant a challenge cookie value under another site's cookie name and try the code there.
		 *
		 * @param {string} from      Site that issued the challenge.
		 * @param {string} fromName  Cookie name on that site.
		 * @param {string} to        Site that receives the planted cookie.
		 * @param {string} toName    Cookie name on that site.
		 */
		async function plant( from, fromName, to, toName ) {
			const origin = await browser.newContext();
			const target = await browser.newContext();
			try {
				await signInToChallenge( await origin.newPage(), from, USERNAME );
				const issued = ( await origin.cookies( from ) ).find( ( c ) => c.name === fromName );
				expect( issued, `${ from } issued ${ fromName }` ).toBeTruthy();

				await target.addCookies( [ { name: toName, value: /** @type {{ value: string }} */ ( issued ).value, url: to, httpOnly: true } ] );
				const page = await target.request.get( challengeUrl( to ) );
				expect( await page.text(), `${ to } does not read the other site's challenge` ).toContain( EXPIRED );
				await target.request.post( challengeUrl( to ), { form: { authcode: totp( secret ), provider: 'Two_Factor_Totp' }, maxRedirects: 0 } );
				expect( await hasLoggedInCookie( target, to ), `the code does not complete on ${ to }` ).toBe( false );
				const admin = await target.request.get( `${ to }/wp-admin/`, { maxRedirects: 0 } );
				expect( admin.status(), `${ to }/wp-admin/ still redirects` ).toBe( 302 );
				expect( admin.headers().location || '' ).toMatch( /wp-login\.php/ );
			} finally {
				await origin.close();
				await target.close();
			}
		}

		// Site 1's challenge cookie presented on the subsite (named for the subsite so the name check passes).
		await plant( MAIN, 'vip_sso_2fa_1', SUB, `vip_sso_2fa_${ subId }` );
		// The subsite's challenge cookie presented on the main site.
		clearTotpHistory( CLI, id );
		await plant( SUB, `vip_sso_2fa_${ subId }`, MAIN, 'vip_sso_2fa_1' );
	} );
} );

// --- 13b: per-site mode -------------------------------------------------------------

test.describe( '13b. per-site mode: the option on one site refuses a sibling\'s unchallenged session there', () => {
	const MAIN = 'http://localhost:8101';
	const FORCED = `${ MAIN }/forced`;
	const FORCED_FLAG = `--url=${ FORCED }/`;
	const CLI = 'cli-sharedcookie';
	const WEB = 'wordpress-sharedcookie';

	/** @type {import('@playwright/test').APIRequestContext} */ let api;
	/** @type {number} */ let id;
	/** @type {number} */ let forcedId;
	/** @type {Record<string, Record<string, string|null>>} */ const previous = {};
	/** @type {string[]} */ const clientIds = [];

	/** `wp option update` on one site with the value on stdin, so XML survives the shell. */
	function setSiteOption( site, name, value ) {
		execSync(
			`docker compose -f "${ COMPOSE }" exec -T ${ CLI } wp --path=/var/www/html --allow-root --url=${ site }/ option update ${ name }`,
			{ input: value, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
		);
	}

	async function createClientFor( site ) {
		const sp = await api.get( `${ site }/sso/metadata/` );
		expect( sp.ok(), `${ site } serves SP metadata once its IdP is stored` ).toBe( true );
		const xml = await sp.text();
		const entity = xml.match( /entityID="([^"]+)"/ );
		const acs = xml.match( /<md:AssertionConsumerService[^>]*Location="([^"]+)"/ );
		expect( entity && acs, 'SP metadata carries an entityID and an ACS URL' ).toBeTruthy();
		const client = siteClient( site );
		client.clientId = /** @type {RegExpMatchArray} */ ( entity )[ 1 ];
		client.attributes.saml_assertion_consumer_url_post = /** @type {RegExpMatchArray} */ ( acs )[ 1 ];
		for ( const found of await ( await kc( api, 'GET', `/clients?clientId=${ encodeURIComponent( client.clientId ) }` ) ).json() ) {
			await kc( api, 'DELETE', `/clients/${ found.id }` );
		}
		const created = await kc( api, 'POST', '/clients', client );
		expect( created.ok(), `create the Keycloak client for ${ client.clientId }` ).toBe( true );
		clientIds.push( client.clientId );
	}

	function resetSettings() {
		for ( const site of [ MAIN, FORCED ] ) {
			try { clearTwoFactorSettings( CLI, site ); } catch ( e ) { /* best effort */ }
		}
		if ( id ) {
			resetUser( CLI, id );
		}
	}

	test.beforeAll( async () => {
		api = await pwRequest.newContext();
		forcedId = Number( evalJson( CLI, 'echo "E2E:" . get_current_blog_id();', FORCED ) );
		expect( forcedId, 'the second site exists' ).toBeGreaterThan( 1 );
		resetSettings();

		const descriptor = await ( await api.get( `${ KC }/realms/${ REALM }/protocol/saml/descriptor` ) ).text();
		expect( descriptor ).toContain( 'EntityDescriptor' );
		for ( const site of [ MAIN, FORCED ] ) {
			previous[ site ] = {};
			for ( const name of [ 'sso_idp_metadata', 'sso_enabled' ] ) {
				const had = wpResult( CLI, `--url=${ site }/ option get ${ name }` );
				previous[ site ][ name ] = 0 === had.code ? had.out : null;
			}
			setSiteOption( site, 'sso_idp_metadata', descriptor );
			wp( CLI, `--url=${ site }/ option update sso_enabled link` );
		}
		await createClientFor( MAIN );
		await createClientFor( FORCED );
		wpResult( CLI, `user delete ${ USERNAME }@example.test --network --yes` );
	} );

	test.afterAll( async () => {
		resetSettings();
		for ( const [ site, options ] of Object.entries( previous ) ) {
			for ( const [ name, value ] of Object.entries( options ) ) {
				try {
					if ( null === value ) {
						wpResult( CLI, `--url=${ site }/ option delete ${ name }` );
					} else {
						setSiteOption( site, name, value );
					}
				} catch ( e ) { /* best effort */ }
			}
		}
		for ( const clientId of clientIds ) {
			try {
				for ( const found of await ( await kc( api, 'GET', `/clients?clientId=${ encodeURIComponent( clientId ) }` ) ).json() ) {
					await kc( api, 'DELETE', `/clients/${ found.id }` );
				}
			} catch ( e ) { /* best effort */ }
		}
		wpResult( CLI, `user delete ${ USERNAME }@example.test --network --yes` );
		await api.dispose();
		expect( deleteSiteClient ).toBeTruthy();
	} );

	test( 'the sibling\'s unchallenged SAML session is refused where the option is on, and still accepted where it is off', async ( { browser, request } ) => {
		await setUserGroups( request, USERNAME, GROUPS );
		const context = await browser.newContext();
		try {
			const page = await context.newPage();
			await loginViaKeycloak( page, MAIN, USERNAME ); // the option is off everywhere: a plain SAML session on the main site
			id = /** @type {number} */ ( userId( CLI, USERNAME ) );
			expect( id, 'the sign-in created the account' ).toBeTruthy();
			wp( CLI, `${ FORCED_FLAG } user set-role ${ id } editor` ); // a member of the second site too

			const cookie = await cookieHeaderFor( context, MAIN );
			const headers = { Cookie: cookie };

			const control = await request.get( `${ FORCED }/wp-admin/`, { headers, maxRedirects: 0 } );
			expect( control.status(), 'control: the shared cookie opens the second site while its option is off' ).toBe( 200 );

			// On for the second site only: the setting is per site.
			setSettings( CLI, { require_2fa: true }, FORCED );
			expect( evalJson( CLI, 'echo "E2E:" . wp_json_encode( \\WPVIP\\SSO\\TwoFactor\\required() );', FORCED ), 'required on the second site' ).toBe( true );
			expect( evalJson( CLI, 'echo "E2E:" . wp_json_encode( \\WPVIP\\SSO\\TwoFactor\\required() );', MAIN ), 'not required on the main site' ).toBe( false );

			const before = auditEvents( WEB ).length;
			const refused = await request.get( `${ FORCED }/wp-admin/`, { headers, maxRedirects: 0 } );
			expect( refused.status(), 'the second site refuses the session' ).toBe( 302 );
			expect( refused.headers().location || '' ).toMatch( /\/forced\/wp-login\.php/ );

			const kept = await request.get( `${ MAIN }/wp-admin/`, { headers, maxRedirects: 0 } );
			expect( kept.status(), 'the main site, where the option is off, still accepts it' ).toBe( 200 );

			const lines = await auditSince( WEB, before );
			const note = lines.find( ( e ) => 'two_factor_session_refused' === e.event && e.user_id === id );
			expect( note, 'the refusal is audited' ).toBeTruthy();
			expect( note.reason ).toBe( 'unchallenged' );
			expect( note.site_id, 'on the second site' ).toBe( forcedId );
		} finally {
			await context.close();
		}
	} );

	test( 'a sign-in on the site with the option on is challenged there, and the other site\'s challenge URL does not accept its cookie', async ( { browser, request } ) => {
		await setUserGroups( request, USERNAME, GROUPS );
		setSettings( CLI, { require_2fa: true }, FORCED );
		const { secret } = seedTotp( CLI, id );
		// A WP-CLI enable writes a trust row no site counts (by design), and this site is already
		// in refuse mode. The user stands for one who enrolled before the roll-out: no row is a
		// factor that predates trust tracking, so every site counts it (R4-02).
		evalJson( CLI, `delete_user_meta( ${ id }, "_vip_sso_2fa_trust" ); echo "E2E:true";`, FORCED );

		const context = await browser.newContext();
		try {
			const page = await context.newPage();
			await signInToChallenge( page, FORCED, USERNAME );

			expect( page.url(), 'the challenge is on the second site' ).toContain( '/forced/wp-login.php' );
			const names = ( await context.cookies( FORCED ) ).map( ( c ) => c.name );
			expect( names, 'its cookie carries the second site\'s blog ID' ).toContain( `vip_sso_2fa_${ forcedId }` );
			expect( names ).not.toContain( 'vip_sso_2fa_1' );
			expect( challengeRecord( CLI, id ), 'the record names the second site' ).toEqual( { exists: true, site: forcedId, outcome: 'challenge' } );

			// The main site has the option off, but the point is the cookie: it names another blog, so the main site's endpoint finds nothing.
			await page.goto( `${ MAIN }/wp-login.php?action=${ CHALLENGE_ACTION }` );
			await expect( page.getByText( EXPIRED ), 'the main site does not read the second site\'s challenge' ).toBeVisible();
			expect( challengeRecord( CLI, id ).exists, 'and did not delete it' ).toBe( true );

			await page.goBack();
			clearTotpHistory( CLI, id );
			await page.goto( `${ FORCED }/wp-login.php?action=${ CHALLENGE_ACTION }` );
			await submitCode( page, totp( secret ) );
			await page.waitForURL( /\/forced\/wp-admin\//, { timeout: 20000 } );
			await expect( page.locator( '#wp-admin-bar-my-account' ) ).toBeVisible();
			expect( await hasLoggedInCookie( context, FORCED ) ).toBe( true );
			expect( challengeRecord( CLI, id ).exists ).toBe( false );
		} finally {
			await context.close();
		}
	} );

	test( 'RT-P-07: a setup session cookie from one site is refused on its sibling', async ( { browser, request } ) => {
		await setUserGroups( request, USERNAME, GROUPS );
		resetUser( CLI, id ); // no factor left from the previous test
		for ( const site of [ MAIN, FORCED ] ) {
			setSettings( CLI, { require_2fa: true }, site ); // refuse mode (the default) on both sites
		}
		wp( CLI, `--url=${ MAIN }/ vip-sso two-factor allow-setup ${ id } --hours=1` );

		const context = await browser.newContext();
		try {
			const page = await context.newPage();
			await signInToChallenge( page, MAIN, USERNAME );
			await page.getByRole( 'button', { name: 'Continue to set up' } ).click();
			await page.waitForURL( /\/wp-admin\/profile\.php/, { timeout: 15000 } );
			expect( sessionKeys( CLI, id ).flat(), 'a setup session was made on the main site' ).toContain( 'vip_saml_2fa_setup' );

			// Every WordPress cookie the browser holds for the network, sent by hand to the sibling.
			const jar = await context.cookies( [ MAIN, `${ MAIN }/wp-admin/`, FORCED, `${ FORCED }/wp-admin/` ] );
			const seen = new Set();
			const pairs = [];
			for ( const c of jar ) {
				if ( /^wordpress_/.test( c.name ) && ! seen.has( c.name ) ) {
					seen.add( c.name );
					pairs.push( `${ c.name }=${ c.value }` );
				}
			}
			expect( pairs.length, 'the setup session has auth and logged-in cookies' ).toBeGreaterThanOrEqual( 2 );
			const headers = { Cookie: pairs.join( '; ' ) };

			const control = await request.get( `${ MAIN }/wp-admin/profile.php`, { headers, maxRedirects: 0 } );
			expect( control.status(), 'control: the setup session opens the profile on the site that granted it' ).toBe( 200 );

			const before = auditEvents( WEB ).length;
			for ( const screen of [ 'profile.php', 'index.php' ] ) {
				const refused = await request.get( `${ FORCED }/wp-admin/${ screen }`, { headers, maxRedirects: 0 } );
				expect( refused.status(), `the sibling refuses the setup cookie on ${ screen }` ).not.toBe( 200 );
				expect( [ 302, 401, 403 ], `${ screen } on the sibling: ${ refused.status() }` ).toContain( refused.status() );
			}
			const rest = await request.get( `${ FORCED }/wp-json/wp/v2/users/me`, { headers, maxRedirects: 0 } );
			expect( rest.ok(), 'REST on the sibling does not know the user from the setup cookie' ).toBe( false );

			const lines = await auditSince( WEB, before );
			const note = lines.find( ( e ) => 'two_factor_session_refused' === e.event && e.user_id === id && e.site_id === forcedId );
			expect( note, 'the sibling audits the refusal' ).toBeTruthy();
			expect( note.reason, 'a setup session is valid only on the site that granted it' ).toBe( 'setup_site' );
		} finally {
			await context.close();
		}
	} );
} );
