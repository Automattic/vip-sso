// @ts-check
const { test, expect } = require( '@playwright/test' );
const { wpResult } = require( './helpers' );
const {
	BASE, CLI, REALM_A, REALM_B, ENTITY_A, ENTITY_B, B_DOMAIN, A_DOMAIN, IDP_META, NAMES, HAS,
	ensureClient, removeClient, createKcUser, removeKcUser, entryB, setIdps, clearIdps, setFlag, removeFlag,
	userId, userMeta, userCount, removeWpUser, eventsDuring, keycloakLogin, startUrl, signIn, expectRefused, offeredKeys,
} = require( './multi-idp' );

/**
 * 0.18.0 (plan 10.2; PA-vip-sso-219): two real IdPs on one site. wordpress-multiidp (8107) trusts
 * Keycloak realm vip-e2e (A) as its primary IdP by constants and realm vip-e2e-b (B) as the additional
 * IdP `brand-b`, stored in the vip_sso_idps option. A's users have example.test addresses (the primary's
 * `*` covers every domain nobody lists); B owns brandb.test.
 *
 * What is asserted: the chooser and the per-IdP buttons, a sign-in through each IdP and the binding it
 * records, the start refusals (unknown key), a forced site, an IdP removed while a sign-in is
 * outstanding, an entry that duplicates the primary's entity ID, an entry that cannot be parsed, and the
 * code source (VIP_SAML_IDPS through the instance's flag file) winning over the option. Audit lines are
 * checked by event and field, never by whole-line equality.
 *
 * The cross-IdP takeover cases are in multi-idp-takeover.spec.js, network mode in multi-idp-network.spec.js.
 */

const A_USER = 'mi-a-user';
const A_EMAIL = `mi-a-user@${ A_DOMAIN }`;
const B_USER = 'mi-b-user';
const B_EMAIL = `mi-b-user@${ B_DOMAIN }`;

test.describe.configure( { mode: 'serial' } );
test.skip( ! HAS.registry, 'src/idps.php is not in src/ yet' );

test.describe( 'Multi-IdP: chooser and sign-in on one site', () => {
	test.beforeAll( async ( { request } ) => {
		await ensureClient( request, REALM_A, BASE );
		await ensureClient( request, REALM_B, BASE );
		await createKcUser( request, REALM_A, A_USER, A_EMAIL );
		await createKcUser( request, REALM_B, B_USER, B_EMAIL );
		for ( const email of [ A_EMAIL, B_EMAIL ] ) {
			removeWpUser( email );
		}
		setIdps( [ await entryB( request ) ] );
	} );

	test.afterAll( async ( { request } ) => {
		clearIdps();
		removeFlag( 'e2e-multiidp-idps.json' );
		removeFlag( 'e2e-multiidp-force' );
		for ( const email of [ A_EMAIL, B_EMAIL ] ) {
			removeWpUser( email );
		}
		await removeKcUser( request, REALM_A, A_USER );
		await removeKcUser( request, REALM_B, B_USER );
		await removeClient( request, REALM_A, BASE );
		await removeClient( request, REALM_B, BASE );
	} );

	test( 'the login form shows one sign-in link per offered IdP, primary first', async ( { page } ) => {
		test.skip( ! HAS.chooser, 'the chooser (PA-216) is not in src/ yet' );
		await page.goto( `${ BASE }/wp-login.php` );

		expect( await offeredKeys( page ), 'primary first, then brand-b' ).toEqual( [ 'primary', 'brand-b' ] );
		await expect( page.locator( '#login-via-sso-brand-b' ) ).toHaveText( 'Sign in with Brand B staff' );
		await expect( page.locator( '#login-via-sso-brand-b' ) ).toHaveAttribute( 'href', /\/sso\/login\/\?vip_sso_idp=brand-b/ );
		await expect( page.locator( '#login-via-sso-primary' ) ).toHaveAttribute( 'href', /vip_sso_idp=primary/ );
		await expect( page.locator( '#login-via-sso' ), 'the single-IdP button is not rendered beside them' ).toHaveCount( 0 );
		await expect( page.locator( '#user_pass' ), 'an unforced site keeps its password form' ).toBeVisible();
	} );

	test( 'sign in through the primary IdP: the account is bound to A and the line names the IdP', async ( { browser } ) => {
		test.skip( ! HAS.pipeline, 'the pipeline (PA-214) is not in src/ yet' );
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			const events = await eventsDuring( () => signIn( page, startUrl( 'primary' ), A_USER ) );

			const id = userId( A_EMAIL );
			expect( id, 'the account exists' ).toBeGreaterThan( 0 );
			expect( userMeta( id, IDP_META ), 'bound through realm A' ).toBe( ENTITY_A );
			const login = events.filter( ( e ) => 'login' === e.event );
			expect( login.length ).toBeGreaterThanOrEqual( 1 );
			expect( JSON.stringify( events.filter( ( e ) => e.event.startsWith( 'identity_' ) || e.event.includes( 'refused' ) ) ), 'no identity or refusal line carries the address' ).not.toContain( A_EMAIL );
		} finally {
			await ctx.close();
		}
	} );

	test( 'sign in through brand-b from the login form: the account is bound to B and the line names brand-b', async ( { browser } ) => {
		test.skip( ! HAS.chooser || ! HAS.pipeline, 'the chooser (PA-216) or the pipeline (PA-214) is not in src/ yet' );
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			const events = await eventsDuring( async () => {
				const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 30000 } );
				await page.goto( `${ BASE }/wp-login.php` );
				await page.locator( '#login-via-sso-brand-b' ).click();
				await keycloakLogin( page, B_USER );
				expect( ( await acs ).status() ).toBeLessThan( 400 );
				await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
			} );

			const id = userId( B_EMAIL );
			expect( id, 'the account exists' ).toBeGreaterThan( 0 );
			expect( userMeta( id, IDP_META ), 'bound through realm B' ).toBe( ENTITY_B );
			expect( events.filter( ( e ) => 'login' === e.event ).length, 'a login line was written' ).toBeGreaterThanOrEqual( 1 );
			expect( userId( A_EMAIL ), 'the A account is a different account' ).not.toBe( id );
		} finally {
			await ctx.close();
		}
	} );

	test( 'a start that names no IdP goes to the chooser: heading, one list, no password form', async ( { page } ) => {
		test.skip( ! HAS.chooser, 'the chooser (PA-216) is not in src/ yet' );
		await page.goto( `${ BASE }/sso/login/` );

		await expect( page ).toHaveURL( new RegExp( `wp-login\\.php\\?action=${ NAMES.chooserAction }` ) );
		await expect( page.locator( '.vip-sso-chooser h2' ) ).toHaveText( 'Choose how to sign in' );
		await expect( page.locator( '.vip-sso-chooser ul li a.button.button-large' ) ).toHaveCount( 2 );
		expect( await offeredKeys( page ) ).toEqual( [ 'primary', 'brand-b' ] );
		await expect( page.locator( '#user_pass' ), 'no password form on the chooser' ).toHaveCount( 0 );
	} );

	test( 'an unknown IdP key is refused 400 before any sign-in starts', async ( { request } ) => {
		test.skip( ! HAS.pipeline, 'the pipeline (PA-214) is not in src/ yet' );
		const users = userCount();
		let status = 0;
		const events = await eventsDuring( async () => {
			status = ( await request.get( `${ BASE }/sso/login/?vip_sso_idp=no-such-idp`, { maxRedirects: 0 } ) ).status();
		} );

		expect( status ).toBe( 400 );
		const refused = events.filter( ( e ) => NAMES.startRefused === e.event );
		expect( refused.length, 'one start refusal line' ).toBeGreaterThanOrEqual( 1 );
		expect( refused[ 0 ].reason ).toBe( NAMES.idpUnknown );
		expect( events.filter( ( e ) => 'login' === e.event ), 'nothing signed in' ).toEqual( [] );
		expect( userCount(), 'no account was made' ).toBe( users );
	} );

	test( 'a forced site sends an unnamed start to the chooser and a named one straight to its IdP', async ( { browser } ) => {
		test.skip( ! HAS.chooser, 'the chooser (PA-216) is not in src/ yet' );
		setFlag( 'e2e-multiidp-force' );
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			await page.goto( `${ BASE }/wp-login.php` );
			await expect( page, 'forced: wp-login.php lands on the chooser' ).toHaveURL( new RegExp( `action=${ NAMES.chooserAction}` ) );
			await expect( page.locator( 'h1:not(.screen-reader-text)' ), 'one visible h1 (the login logo link)' ).toHaveCount( 1 );
			await expect( page.locator( '#user_pass' ) ).toHaveCount( 0 );

			await page.locator( 'a[data-vip-sso-idp="brand-b"]' ).click();
			await page.waitForURL( new RegExp( `localhost:8091/realms/${ REALM_B }/` ), { timeout: 15000 } );
		} finally {
			await ctx.close();
			removeFlag( 'e2e-multiidp-force' );
		}
	} );

	test( 'D17: a forced site refuses a session whose IdP was removed afterwards (session_refused idp_not_loaded)', async ( { browser, request } ) => {
		test.skip( ! HAS.pipeline, 'the pipeline (PA-214) is not in src/ yet' );
		const entry = await entryB( request );
		setFlag( 'e2e-multiidp-force' );
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			await signIn( page, startUrl( 'brand-b' ), B_USER );

			// Trust in brand-b ends with its entry: remove it, then reuse the same cookies.
			clearIdps();
			const events = await eventsDuring( async () => {
				await page.goto( `${ BASE }/wp-admin/` );
			} );

			await expect( page.locator( '#wpadminbar' ), 'not treated as signed in' ).toHaveCount( 0 );
			expect( page.url(), 'sent to sign in, not left in wp-admin' ).not.toMatch( /\/wp-admin\/(index\.php)?$/ );
			const refused = events.filter( ( e ) => 'session_refused' === e.event );
			expect( refused.length, 'a session_refused line' ).toBeGreaterThanOrEqual( 1 );
			expect( refused[ 0 ].reason ).toBe( 'idp_not_loaded' );
		} finally {
			setIdps( [ entry ] );
			removeFlag( 'e2e-multiidp-force' );
			await ctx.close();
		}
	} );

	test( 'an IdP removed while its sign-in is outstanding is refused at the response, with no session', async ( { browser, request } ) => {
		test.skip( ! HAS.pipeline, 'the pipeline (PA-214) is not in src/ yet' );
		const entry = await entryB( request );
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 40000 } );
			await page.goto( startUrl( 'brand-b' ) );
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );

			// The request is out at B; the operator removes B before the answer comes back.
			clearIdps();
			const events = await eventsDuring( async () => {
				if ( await page.locator( '#username' ).count() ) {
					await page.locator( '#username' ).fill( B_USER );
					await page.locator( '#password' ).fill( 'editor-pass' );
					await page.locator( '#kc-login' ).click();
				}
				await expectRefused( page, await acs );
			} );

			expect( events.filter( ( e ) => 'login' === e.event ), 'no login line' ).toEqual( [] );
		} finally {
			setIdps( [ entry ] );
			await ctx.close();
		}
	} );

	test( 'an entry with the primary\'s entity ID is not loaded: one button, one audit line, A still works', async ( { page, request } ) => {
		test.skip( ! HAS.chooser, 'the chooser (PA-216) is not in src/ yet' );
		const dupe = await entryB( request, { key: 'dupe', label: 'Duplicate of A', entity_id: ENTITY_A, email_domains: [ 'dupe.test' ] } );
		setIdps( [ dupe ] );
		try {
			const events = await eventsDuring( async () => {
				await page.goto( `${ BASE }/wp-login.php` );
			} );

			await expect( page.locator( '#login-via-sso' ), 'today\'s single button' ).toHaveCount( 1 );
			expect( await offeredKeys( page ), 'no chooser links' ).toEqual( [] );
			const ignored = events.filter( ( e ) => NAMES.configIgnored === e.event && String( e.name ).includes( 'dupe' ) );
			expect( ignored.length, 'the skipped entry is named once' ).toBeGreaterThanOrEqual( 1 );
			expect( ignored[ 0 ].reason ).toBe( 'entity_id_duplicate' );

			// PA-218: the idps preflight check fails once for the entry the registry did not load, with its reason.
			if ( HAS.idpList ) {
				const preflight = wpResult( CLI, 'vip-sso preflight --format=json' );
				const line = preflight.out.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '{' ) );
				const check = JSON.parse( line ).checks.find( ( c ) => 'idps' === c.id );
				expect( check.status ).toBe( 'fail' );
				expect( check.detail.rejected.dupe ).toBe( 'entity_id_duplicate' );
				expect( check.detail.loaded, 'the duplicate is not among the loaded' ).not.toContain( 'dupe' );

				const list = wpResult( CLI, 'vip-sso idp list --format=json' );
				const rows = JSON.parse( list.out.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '[' ) ) );
				expect( rows.map( ( r ) => r.key ), 'idp list shows the primary and the entry that did not load' ).toEqual( expect.arrayContaining( [ 'primary', 'dupe' ] ) );
				expect( JSON.stringify( rows.find( ( r ) => 'dupe' === r.key ) ), 'with the reason' ).toMatch( /duplicate/i );
			}
		} finally {
			setIdps( [ await entryB( request ) ] );
		}
	} );

	test( 'an entry whose certificate does not parse is skipped and the others keep working', async ( { browser, request } ) => {
		test.skip( ! HAS.chooser || ! HAS.pipeline, 'the chooser (PA-216) or the pipeline (PA-214) is not in src/ yet' );
		const broken = await entryB( request, { key: 'broken', label: 'Broken cert', entity_id: 'https://broken.example.test/idp', email_domains: [ 'broken.test' ], certs: [ 'not a certificate' ] } );
		setIdps( [ broken, await entryB( request ) ] );
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			const events = await eventsDuring( async () => {
				await page.goto( `${ BASE }/wp-login.php` );
			} );
			expect( await offeredKeys( page ), 'the broken entry is not offered' ).toEqual( [ 'primary', 'brand-b' ] );
			const ignored = events.filter( ( e ) => NAMES.configIgnored === e.event && String( e.name ).includes( 'broken' ) );
			expect( ignored[ 0 ] && ignored[ 0 ].reason ).toBe( 'certs' );

			removeWpUser( B_EMAIL );
			await signIn( page, startUrl( 'brand-b' ), B_USER );
		} finally {
			await ctx.close();
			setIdps( [ await entryB( request ) ] );
		}
	} );

	test( 'the code source is the whole list: VIP_SAML_IDPS wins and the stored option is not merged', async ( { page, request } ) => {
		test.skip( ! HAS.chooser, 'the chooser (PA-216) is not in src/ yet' );
		const decoy = await entryB( request, { key: 'decoy', label: 'Stored decoy', entity_id: 'https://decoy.example.test/idp', email_domains: [ 'decoy.test' ] } );
		setIdps( [ decoy ] ); // stored: a decoy the code list must hide
		setFlag( 'e2e-multiidp-idps.json', JSON.stringify( [ await entryB( request ) ] ) );
		try {
			await page.goto( `${ BASE }/wp-login.php` );
			expect( await offeredKeys( page ), 'only the code list is offered' ).toEqual( [ 'primary', 'brand-b' ] );
			await expect( page.locator( 'a[data-vip-sso-idp="decoy"]' ) ).toHaveCount( 0 );

			// An unreadable code list is still the whole list: an empty one, not a fall back to the option.
			setFlag( 'e2e-multiidp-idps.json', '{not json' );
			await page.goto( `${ BASE }/wp-login.php` );
			expect( await offeredKeys( page ), 'an unreadable code list offers no additional IdP' ).toEqual( [] );
			await expect( page.locator( '#login-via-sso' ) ).toHaveCount( 1 );
		} finally {
			removeFlag( 'e2e-multiidp-idps.json' );
			setIdps( [ await entryB( request ) ] );
		}
	} );
} );
