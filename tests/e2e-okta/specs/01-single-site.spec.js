// @ts-check
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason, groupName } = require( '../lib/state' );
const { wp, wpResult, lastLine, setEnvOverrides, clearEnvOverrides, eventsSince, auditEvents, deleteWpUser } = require( '../lib/stack' );
const { loginViaOkta, atOkta, startSignIn, completeAtOkta, watchAcs, decodedResponse, samlResponseField, signInToAcs, hasSession } = require( '../lib/okta-login' );
const { setUserGroups } = require( '../lib/okta-api' );
const { configurePersite, resetPersite, SITE_A } = require( '../lib/persite' );

const BASE = 'http://localhost:8190';
const CLI = 'cli-single';
const WEB = 'wordpress-single';
const UNIFORM = 'The sign-in response could not be accepted.';
const IDP_META = '_vip_saml_name_id_idp';

const loaded = loadState();
const S = loaded.state;
const asUser = ( role ) => S.users[ role ];

/**
 * Single site (8190) against the Okta app `single`. Modeled on sso-login,
 * logout, encrypted-assertions and assertion-signing-default in tests/e2e.
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Okta: single site', () => {
	test.skip( Boolean( skipReason( loaded, { apps: [ 'single' ], users: [ 'editor', 'admin' ] } ) ), skipReason( loaded, { apps: [ 'single' ], users: [ 'editor', 'admin' ] } ) );

	test( 'SP-initiated sign-in creates the account with the role mapped from the Okta group', async ( { page } ) => {
		deleteWpUser( CLI, asUser( 'editor' ).login, false ); // force the creation path
		await loginViaOkta( page, BASE, asUser( 'editor' ) );

		await expect( page.locator( '#wpadminbar' ), 'lands authenticated in wp-admin' ).toBeVisible();
		expect( lastLine( wp( CLI, `user get ${ asUser( 'editor' ).login } --field=roles` ) ), 'role from the editors group' ).toBe( 'editor' );
		await expect( page.locator( '#adminmenu' ) ).toContainText( 'Posts' );
		await expect( page.locator( '#adminmenu' ), 'an editor has no Plugins menu' ).not.toContainText( 'Plugins' );
		const id = lastLine( wp( CLI, `user get ${ asUser( 'editor' ).login } --field=ID` ) );
		expect( lastLine( wp( CLI, `user meta get ${ id } ${ IDP_META }` ) ), 'the binding records the Okta app issuer' ).toBe( S.apps.single.issuer );
	} );

	test( 'a second sign-in after a group change re-syncs the role on the same account', async ( { page } ) => {
		const why = skipReason( loaded, { token: true } );
		test.skip( Boolean( why ), why );
		const login = asUser( 'editor' ).login;
		try {
			await setUserGroups( S, 'editor', [ 'editor' ] );
			await loginViaOkta( page, BASE, asUser( 'editor' ) );
			expect( lastLine( wp( CLI, `user get ${ login } --field=roles` ) ) ).toBe( 'editor' );
			const idBefore = lastLine( wp( CLI, `user get ${ login } --field=ID` ) );

			await setUserGroups( S, 'editor', [ 'admin' ] );
			await page.context().clearCookies(); // also ends the Okta session, so the form shows again
			await loginViaOkta( page, BASE, asUser( 'editor' ) );

			expect( lastLine( wp( CLI, `user get ${ login } --field=roles` ) ), `moved to ${ groupName( S, 'admin' ) }` ).toBe( 'administrator' );
			expect( lastLine( wp( CLI, `user get ${ login } --field=ID` ) ), 'same account, not a new one' ).toBe( idBefore );
		} finally {
			await setUserGroups( S, 'editor', [ 'editor' ] );
		}
	} );

	test( 'a signature that covers the assertion is required and accepted', async ( { page } ) => {
		await page.context().clearCookies();
		const posts = watchAcs( page );
		await loginViaOkta( page, BASE, asUser( 'editor' ) );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

		const xml = decodedResponse( posts );
		const encrypted = /<(?:\w+:)?EncryptedAssertion\b/.test( xml );
		const assertion = ( xml.match( /<(?:\w+:)?Assertion\b[\s\S]*<\/(?:\w+:)?Assertion>/ ) || [ '' ] )[ 0 ];
		// Everything outside the plain Assertion: a Signature there is on the Response (PA-vip-sso-177, 0.15.0).
		const responseSigned = /<(?:\w+:)?Signature\b/.test( xml.replace( assertion, '' ) );
		if ( encrypted ) {
			// The sign-in above was accepted, which is the proof: the plugin refuses an encrypted assertion that no
			// verified signature covers. Which element carries it is not readable in transit.
			test.info().annotations.push( { type: 'note', description: `Okta encryption is on for this app; a signature inside the assertion is not readable in transit (Response signed: ${ responseSigned }).` } );
		} else {
			// Okta signs the assertion by default and may sign the response as well; the plugin's covering default
			// accepts either, so assert that at least one of the two signatures is there.
			expect( responseSigned || /<(?:\w+:)?Signature\b/.test( assertion ), 'the Response or the Assertion carries a signature' ).toBe( true );
		}
		// The 0.15.0 default is the `covering` mode: a verified signature on the Response or the Assertion is
		// accepted (no VIP_SAML_WANT_ASSERTIONS_SIGNED override on this instance).
		expect( wpResult( CLI, 'eval \'echo defined("VIP_SAML_WANT_ASSERTIONS_SIGNED") ? "set" : "default";\'' ).out, 'the instance leaves the signature-mode default alone' ).toContain( 'default' );
	} );

	test( 'with VIP_SAML_WANT_ASSERTIONS_ENCRYPTED and Okta assertion encryption on, sign-in works', async ( { page } ) => {
		test.skip( '1' !== process.env.OKTA_ENCRYPTION_ON && true !== S.apps.single.assertionEncryption, 'Okta assertion encryption is not on for the app: neither OKTA_ENCRYPTION_ON=1 nor assertionEncryption in the state file (setup/refresh reports it); see README.md for the manual path' );
		try {
			setEnvOverrides( CLI, { VIP_SAML_WANT_ASSERTIONS_ENCRYPTED: 'true' } );
			await page.context().clearCookies();
			const posts = watchAcs( page );
			await loginViaOkta( page, BASE, asUser( 'editor' ) );

			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
			const xml = decodedResponse( posts );
			expect( /<(?:\w+:)?EncryptedAssertion\b/.test( xml ), 'the response carries an EncryptedAssertion' ).toBe( true );
			expect( xml.includes( asUser( 'editor' ).login ), 'nothing readable in transit: no address' ).toBe( false );
			expect( xml.includes( groupName( S, 'editor' ) ), 'nothing readable in transit: no group' ).toBe( false );
		} finally {
			clearEnvOverrides( CLI );
		}
	} );

	/**
	 * Two clicks on the login link before the person signs in at Okta, with VIP_SAML_REJECT_UNSOLICITED on.
	 * `sent` collects the SAMLRequest of every trip to Okta; the sign-in is then completed and must be accepted.
	 *
	 * @param {import('@playwright/test').Browser} browser
	 * @param {( sent: string[] ) => void}         checkRequests What the two trips must show.
	 */
	async function twoClicksThenSignIn( browser, checkRequests ) {
		const context = await browser.newContext();
		try {
			setEnvOverrides( CLI, { VIP_SAML_REJECT_UNSOLICITED: 'true' } );
			const page = await context.newPage();
			const sent = [];
			page.on( 'request', ( r ) => {
				const url = new URL( r.url() );
				if ( atOkta( url ) && url.searchParams.get( 'SAMLRequest' ) ) {
					sent.push( url.searchParams.get( 'SAMLRequest' ) );
				}
			} );

			await startSignIn( page, BASE );
			await startSignIn( page, BASE ); // the person comes back and clicks again before signing in

			expect( sent, 'two trips to Okta' ).toHaveLength( 2 );
			checkRequests( sent );

			const before = auditEvents( WEB ).length;
			await completeAtOkta( page, asUser( 'editor' ) );
			await page.waitForURL( /localhost:8190\/wp-admin\//, { timeout: 30000 } );
			await expect( page.locator( '#wpadminbar' ), 'signed in' ).toBeVisible();
			expect( await hasSession( context ) ).toBe( true );
			const refused = ( await eventsSince( WEB, before ) ).filter( ( e ) => 'sign_in_response_refused' === e.event );
			expect( refused, 'not refused' ).toEqual( [] );
		} finally {
			try { clearEnvOverrides( CLI ); } catch ( e ) { console.warn( `env override cleanup: ${ e.message }` ); }
			await context.close();
		}
	}

	/**
	 * 0.15.0 default (PA-vip-sso-181, D-R1): `vip_sso_reuse_sign_in_start` is false, so a second click starts a new
	 * AuthnRequest. Okta answers the second one and the sign-in completes.
	 */
	test( 'a second click on the login link sends a new request by default, and the Okta sign-in then completes', async ( { browser } ) => {
		await twoClicksThenSignIn( browser, ( sent ) => {
			expect( sent[ 1 ], 'a different AuthnRequest: reuse is off by default since 0.15.0' ).not.toBe( sent[ 0 ] );
		} );
	} );

	/**
	 * 0.13.1 (PA-vip-sso-169), now opt-in: with the reuse filter on (the env-override fixture's
	 * `e2e_reuse_sign_in_start` option), a second click while the first request is outstanding sends that same
	 * AuthnRequest to Okta again. The sign-in must then complete: an IdP that refuses a repeated AuthnRequest ID
	 * would fail here.
	 */
	test( 'with the reuse filter on, a second click within the reuse window sends the same request, and the Okta sign-in then completes', async ( { browser } ) => {
		wp( CLI, 'option update e2e_reuse_sign_in_start 1' );
		try {
			await twoClicksThenSignIn( browser, ( sent ) => {
				expect( sent[ 1 ], 'with the same AuthnRequest' ).toBe( sent[ 0 ] );
			} );
		} finally {
			try { wpResult( CLI, 'option delete e2e_reuse_sign_in_start' ); } catch ( e ) { console.warn( `reuse option cleanup: ${ e.message }` ); }
		}
	} );

	test( 'SP-initiated logout completes the round trip: LogoutRequest to Okta, LogoutResponse POSTed to /sso/sls, home, both sessions gone', async ( { page } ) => {
		const slo = S.apps.single.sloUrl;
		test.skip( ! slo, 'Okta SLO is not configured for the app (no sloUrl in the state file).' );
		await page.context().clearCookies();
		await loginViaOkta( page, BASE, asUser( 'editor' ) );
		const visited = [];
		const slsAnswers = [];
		page.on( 'request', ( r ) => {
			visited.push( r.url() );
			// The LogoutResponse is in the query string (redirect) or in the form body (POST).
			if ( r.url().startsWith( `${ BASE }/sso/sls` ) && ( r.url().includes( 'SAMLResponse=' ) || ( r.postData() || '' ).includes( 'SAMLResponse=' ) ) ) {
				slsAnswers.push( r.method() );
			}
		} );

		const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
		expect( href ).toContain( 'action=logout' );
		await page.goto( href );
		// Let the round trip finish: WordPress -> Okta -> /sso/sls -> back on the site.
		await page.waitForURL( ( u ) => u.href.startsWith( BASE ) && ! u.href.includes( '/sso/sls' ), { timeout: 20000 } );

		expect( visited.some( ( u ) => u.startsWith( slo ) && u.includes( 'SAMLRequest=' ) ), 'a LogoutRequest went to Okta' ).toBe( true );
		expect( slsAnswers, 'Okta POSTed its LogoutResponse to /sso/sls' ).toContain( 'POST' );
		expect( slsAnswers, 'and sent none in a query string' ).not.toContain( 'GET' );
		await expect( page, 'landed on the site home page' ).toHaveURL( new RegExp( `^${ BASE }/?$` ) );
		await expect( page.locator( '.wp-die-message' ), 'no error page' ).toHaveCount( 0 );

		await page.goto( `${ BASE }/wp-admin/` );
		await expect( page, 'the WordPress session is gone' ).toHaveURL( /wp-login\.php/ );

		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( atOkta, { timeout: 20000 } );
		await expect( page.getByLabel( /^\s*username\b/i ), 'Okta shows its sign-in form again: the Okta session ended' ).toBeVisible();
	} );

	test( 'a response from the site-a app posted to the single-site ACS is refused', async ( { browser } ) => {
		const why = skipReason( loaded, { apps: [ 'site-a' ], users: [ 'editor' ] } );
		test.skip( Boolean( why ), why );
		configurePersite( S );

		// A genuine site-a response: sign in on the per-site instance and keep the POST.
		const ctxA = await browser.newContext();
		let samlResponse = '';
		try {
			const pageA = await ctxA.newPage();
			const posts = watchAcs( pageA );
			await signInToAcs( pageA, SITE_A, asUser( 'editor' ) );
			samlResponse = samlResponseField( posts );
		} finally {
			await ctxA.close();
			resetPersite();
		}
		expect( samlResponse.length, 'captured a site-a SAMLResponse' ).toBeGreaterThan( 0 );

		const ctx = await browser.newContext();
		try {
			deleteWpUser( CLI, asUser( 'editor' ).login, false );
			const before = auditEvents( WEB ).length;
			const res = await ctx.request.post( `${ BASE }/sso/verify/`, { form: { SAMLResponse: samlResponse }, maxRedirects: 0 } );
			const body = await res.text();
			expect( res.status() ).toBe( 400 );
			expect( body.includes( UNIFORM ), 'the uniform message' ).toBe( true );
			expect( await hasSession( ctx ), 'no WordPress session' ).toBe( false );

			const events = await eventsSince( WEB, before );
			const refused = events.filter( ( e ) => 'sign_in_response_refused' === e.event );
			expect( refused.length, 'a sign_in_response_refused line' ).toBeGreaterThanOrEqual( 1 );
			test.info().annotations.push( { type: 'refusal', description: refused.map( ( e ) => `${ e.reason }:${ e.error }` ).join( ' ' ) } );
			expect( events.some( ( e ) => 'identity_refused' === e.event ), 'refused before any account matching' ).toBe( false );
			expect( wpResult( CLI, `user get ${ asUser( 'editor' ).login } --field=ID` ).code, 'no account was created' ).not.toBe( 0 );
		} finally {
			await ctx.close();
		}
	} );
} );
