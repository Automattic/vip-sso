// @ts-check
const path = require( 'path' );
const { execSync } = require( 'child_process' );
const { test, expect, request: pwRequest } = require( '@playwright/test' );
const AxeBuilder = require( '@axe-core/playwright' ).default;
const { KC, kcAdminToken, loginViaKeycloak, setUserGroups, wp, wpResult, auditEvents } = require( './helpers' );

/**
 * Single logout over the HTTP-POST binding
 * on both multisite modes, and the page that answers an IdP over POST.
 *
 * Keycloak sends its logout messages by POST when a client has a POST logout
 * URL, no Redirect one, and "Force POST binding" on (slo-post-binding.spec.js).
 * Its IdP-initiated messages go through the browser (front channel) only when
 * the client's `frontchannelLogout` is on, so that is switched here too. Every
 * client change is undone in `finally` or `afterAll`.
 *
 * 1. Network mode (8094, `wordpress-multisite`): the main site is the
 *    network's only SP, so every LogoutResponse is POSTed to the main-site
 *    /sso/sls. IdP-initiated: a logout at 8090 (another SP of the same realm
 *    and Keycloak session) makes Keycloak POST a signed LogoutRequest to the
 *    main site, which ends the user's sessions on the whole network.
 *
 * 2. Per-site mode (8100, `wordpress-persite`, the cross-idp-refusal.spec.js
 *    setup): site A (localhost:8100) trusts realm `vip-e2e`, site B
 *    (sub.localhost:8100) realm `vip-e2e-b`. Realm B's IdP-initiated logout
 *    is started at Keycloak's own logout endpoint, which logs out every
 *    client of the session over its front channel, so realm B POSTs its
 *    signed LogoutRequest to site B. One naming an account bound through
 *    realm A is accepted on site B and ends none of its sessions (the
 *    front-channel POST twin of cross-idp-refusal's SOAP case); one naming a
 *    realm-B-only user ends that user's session; an SP-initiated sign-out on
 *    site B lands on its home page.
 *
 * 3. The answer form: site A's IdP metadata is given only a POST
 *    SingleLogoutService for the test, so site A answers a POSTed
 *    LogoutRequest with its auto-submitting LogoutResponse form
 *    (Security\post_logout_response_form()). With script, it submits itself;
 *    the page is a titled document with a language, a status line and a
 *    named Continue button, axe (WCAG 2.0 to 2.2 A/AA) finds nothing, and the
 *    keyboard reaches the button. Without script it waits on that visible
 *    button, which submits it, and a RelayState carrying markup is echoed only
 *    as an escaped value.
 *
 * Capture: a browser POST is held by routing it and answering 204 (the page
 * stays where it is) or by aborting it (the genuine message stays unused).
 */
test.describe.configure( { mode: 'serial' } );

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const PASSWORD = 'editor-pass';
const OTHER = 'http://localhost:8090'; // another SP of realm vip-e2e

const decode = ( value ) => Buffer.from( value, 'base64' ).toString( 'utf8' );
const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );
const REFUSAL_EVENT = /^slo_(request_|response_)?rejected$/;

// --- Keycloak admin API (realm-parameterized; helpers.js hard-codes vip-e2e) ---

async function kc( request, method, realm, apiPath, data ) {
	const headers = { Authorization: `Bearer ${ await kcAdminToken( request ) }` };
	return request.fetch( `${ KC }/admin/realms/${ realm }${ apiPath }`, { method, headers, data } );
}

async function kcClient( request, realm, clientId ) {
	const [ client ] = await ( await kc( request, 'GET', realm, `/clients?clientId=${ encodeURIComponent( clientId ) }` ) ).json();
	expect( client, `Keycloak client ${ clientId } exists in ${ realm }` ).toBeTruthy();
	return client;
}

/**
 * Overwrite attributes and top-level fields of a Keycloak client; returns a
 * function that puts the previous values back. An attribute that was absent
 * is restored as '' (Keycloak removes an attribute updated to empty).
 */
async function switchClient( request, realm, clientId, attrs, fields = {} ) {
	const client = await kcClient( request, realm, clientId );
	const previous = { attrs: {}, fields: {} };
	for ( const [ k, v ] of Object.entries( attrs ) ) {
		previous.attrs[ k ] = client.attributes[ k ] ?? '';
		client.attributes[ k ] = v;
	}
	for ( const [ k, v ] of Object.entries( fields ) ) {
		previous.fields[ k ] = client[ k ];
		client[ k ] = v;
	}
	expect( ( await kc( request, 'PUT', realm, `/clients/${ client.id }`, client ) ).ok(), `update ${ clientId }` ).toBe( true );

	return async () => {
		const current = await kcClient( request, realm, clientId );
		Object.assign( current.attributes, previous.attrs );
		for ( const [ k, v ] of Object.entries( previous.fields ) ) {
			current[ k ] = v;
		}
		expect( ( await kc( request, 'PUT', realm, `/clients/${ current.id }`, current ) ).ok(), `restore ${ clientId }` ).toBe( true );
	};
}

/** The client attributes that make Keycloak use POST for a client's logout messages. */
const postLogout = ( base ) => ( {
	saml_single_logout_service_url_post: `${ base }/sso/sls`,
	saml_single_logout_service_url_redirect: '',
	'saml.force.post.binding': 'true',
} );

/** The realm's live IdP descriptor. */
async function descriptor( request, realm ) {
	const r = await request.get( `${ KC }/realms/${ realm }/protocol/saml/descriptor` );
	expect( r.ok(), `descriptor of ${ realm }` ).toBe( true );
	const xml = await r.text();
	expect( xml ).toContain( 'EntityDescriptor' );
	return xml;
}

/** The descriptor with every SingleLogoutService but the HTTP-POST one removed. */
function postOnlyDescriptor( xml ) {
	const out = xml.replace( /<md:SingleLogoutService\b[^>]*?(?:\/>|>[\s\S]*?<\/md:SingleLogoutService>)/g, ( el ) => ( el.includes( 'bindings:HTTP-POST"' ) ? el : '' ) );
	const left = out.match( /<md:SingleLogoutService\b[^>]*>/g ) || [];
	expect( left.length, 'exactly one SingleLogoutService is kept' ).toBe( 1 );
	expect( left[ 0 ], 'and it is the HTTP-POST one' ).toContain( 'bindings:HTTP-POST"' );
	return out;
}

/** Keycloak's own logout endpoint: confirm, and every client of the session is logged out (front channel where enabled). */
async function idpLogout( page, realm ) {
	await page.goto( `${ KC }/realms/${ realm }/protocol/openid-connect/logout` );
	await page.locator( '#kc-logout' ).click();
}

/**
 * Collect the browser's POSTs to an /sso/sls URL and the site's answer to
 * each: method, which message the body carries, whether the query carries
 * one, and the response status.
 */
function watchSls( page, sls ) {
	const seen = [];
	page.on( 'request', ( r ) => {
		if ( r.url().startsWith( sls ) ) {
			const body = new URLSearchParams( r.postData() || '' );
			seen.push( {
				request: r,
				method: r.method(),
				SAMLRequest: body.get( 'SAMLRequest' ),
				SAMLResponse: body.get( 'SAMLResponse' ),
				query: /SAML(Request|Response)=/.test( new URL( r.url() ).search ),
				status: null,
			} );
		}
	} );
	page.on( 'response', ( res ) => {
		const entry = seen.find( ( s ) => s.request === res.request() );
		if ( entry ) {
			entry.status = res.status();
		}
	} );
	return seen;
}

/** Hold the first browser POST to `sls` (aborted, so the genuine message stays unused) and return its form fields. */
async function capturePost( page, sls, trigger ) {
	let captured = null;
	await page.route( ( url ) => url.href.startsWith( sls ), async ( route ) => {
		if ( 'POST' === route.request().method() && ! captured ) {
			captured = new URLSearchParams( route.request().postData() || '' );
			await route.abort();
		} else {
			await route.continue();
		}
	} );
	try {
		await trigger().catch( () => {} ); // the aborted navigation rejects
		await expect.poll( () => captured, { message: `Keycloak POSTed a message to ${ sls }`, timeout: 20000 } ).not.toBeNull();
	} finally {
		await page.unroute( ( url ) => url.href.startsWith( sls ) );
	}
	return captured;
}

async function logoutHref( page ) {
	const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
	expect( href ).toContain( 'action=logout' );
	return href;
}

function lastLine( out ) {
	return out.trim().split( '\n' ).pop().trim();
}

// ---------------------------------------------------------------------------
// 1. Network mode
// ---------------------------------------------------------------------------

test.describe( 'Network mode (8094): POST-binding logout from the main site, the subsite and the IdP', () => {
	const MAIN = 'http://localhost:8094';
	const SUB = 'http://sub.localhost:8094';
	const SLS = `${ MAIN }/sso/sls`;
	const CLI = 'cli-multisite';
	const WEB = 'wordpress-multisite';

	/** Switch the 8094 client to POST front-channel logout for the duration of `fn`. */
	async function withPostLogout( request, fn ) {
		const restore = await switchClient( request, 'vip-e2e', `${ MAIN }/`, postLogout( MAIN ), { frontchannelLogout: true } );
		try {
			await fn();
		} finally {
			await restore();
		}
	}

	/** Signed in on the subsite (forwarded from the main-site ACS), then on the main site: two host-only sessions. */
	async function signInOnBoth( page ) {
		await page.goto( `${ SUB }/wp-login.php` );
		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		if ( await page.locator( '#username' ).count() ) {
			await page.locator( '#username' ).fill( 'editor-user' );
			await page.locator( '#password' ).fill( PASSWORD );
			await page.locator( '#kc-login' ).click();
		}
		await page.waitForURL( /sub\.localhost:8094\/wp-admin\//, { timeout: 20000 } );
		await loginViaKeycloak( page, MAIN, 'editor-user' );
		await expect( page.locator( '#wpadminbar' ), 'signed in on the main site too' ).toBeVisible();
		const hosts = ( await page.context().cookies() ).filter( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ).map( ( c ) => c.domain );
		expect( hosts.sort(), 'two host-only sessions' ).toEqual( [ 'localhost', 'sub.localhost' ] );
	}

	async function expectSignedOut( page, base, why ) {
		await page.goto( `${ base }/wp-admin/` );
		await expect( page, why ).toHaveURL( /wp-login\.php/ );
	}

	async function expectIdpSessionGone( page ) {
		await page.goto( `${ MAIN }/wp-login.php` );
		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		await expect( page.locator( '#username' ), 'Keycloak session gone: login form shown' ).toBeVisible();
	}

	/** The SP-initiated answer: POSTed (not in a query string) to the main-site /sso/sls, home, no error page. */
	async function expectPostedAnswerAndHome( page, seen ) {
		await expect( page, 'landed on the main-site home page' ).toHaveURL( new RegExp( `^${ MAIN }/?$` ), { timeout: 20000 } );
		expect( seen.some( ( s ) => 'POST' === s.method && s.SAMLResponse ), 'the LogoutResponse was POSTed to the main-site /sso/sls' ).toBe( true );
		expect( seen.some( ( s ) => s.query ), 'and not sent in a query string' ).toBe( false );
		expect( seen.filter( ( s ) => s.SAMLResponse ).map( ( s ) => s.status ).every( ( st ) => null !== st && st < 400 ), 'accepted' ).toBe( true );
		await expect( page.locator( '.wp-die-message' ), 'no error page' ).toHaveCount( 0 );
	}

	test.beforeEach( async ( { page, request } ) => {
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
		await page.context().clearCookies();
	} );

	test( 'SP-initiated on the subsite: LogoutResponse POSTed to the main site, home, both WordPress sessions and the Keycloak session gone', async ( { page, request } ) => {
		await withPostLogout( request, async () => {
			await signInOnBoth( page );

			await page.goto( `${ SUB }/wp-admin/` );
			const href = await logoutHref( page );
			const seen = watchSls( page, SLS );
			const before = auditEvents( WEB ).length;
			await page.goto( href );
			await expectPostedAnswerAndHome( page, seen );
			await sleep( 1000 ); // let the log driver catch up
			expect( auditEvents( WEB ).slice( before ).filter( ( e ) => REFUSAL_EVENT.test( e.event ) ), 'no refusal' ).toEqual( [] );

			await expectSignedOut( page, SUB, 'signed out of the subsite' );
			await expectSignedOut( page, MAIN, 'and of the main site' );
			await expectIdpSessionGone( page );
		} );
	} );

	test( 'SP-initiated on the main site: LogoutResponse POSTed to the main site, home, both WordPress sessions and the Keycloak session gone', async ( { page, request } ) => {
		await withPostLogout( request, async () => {
			await signInOnBoth( page );

			await page.goto( `${ MAIN }/wp-admin/` );
			const href = await logoutHref( page );
			const seen = watchSls( page, SLS );
			await page.goto( href );
			await expectPostedAnswerAndHome( page, seen );

			await expectSignedOut( page, MAIN, 'signed out of the main site' );
			// Ended before the browser left for the IdP, as an IdP logout would.
			await expectSignedOut( page, SUB, 'and of the subsite' );
			await expectIdpSessionGone( page );
		} );
	} );

	test( 'IdP-initiated: a logout at 8090 makes Keycloak POST a signed LogoutRequest to the main site, and the user\'s sessions on the network end', async ( { page, request } ) => {
		await withPostLogout( request, async () => {
			await signInOnBoth( page );
			await loginViaKeycloak( page, OTHER, 'editor-user' ); // same Keycloak session
			const userId = Number( lastLine( wp( CLI, 'user get editor-user@example.test --field=ID' ) ) );

			const href = await logoutHref( page );
			const seen = watchSls( page, SLS );
			const before = auditEvents( WEB ).length;
			await page.goto( href );
			await expect( page, 'the 8090 sign-out completes on its home page' ).toHaveURL( new RegExp( `^${ OTHER }/?$` ), { timeout: 20000 } );

			const posted = seen.filter( ( s ) => 'POST' === s.method && s.SAMLRequest );
			expect( posted.length, 'Keycloak front-channelled a POST LogoutRequest to the main site' ).toBeGreaterThan( 0 );
			const xml = decode( posted[ 0 ].SAMLRequest );
			expect( xml ).toContain( 'LogoutRequest' );
			expect( xml, 'Keycloak signed it' ).toMatch( /<(\w+:)?Signature[\s>]/ );
			expect( posted[ 0 ].status, 'accepted' ).toBeLessThan( 400 );

			await sleep( 1000 ); // let the log driver catch up
			const events = auditEvents( WEB ).slice( before );
			expect( events.filter( ( e ) => REFUSAL_EVENT.test( e.event ) ), 'no refusal' ).toEqual( [] );
			expect( events.some( ( e ) => 'slo_sessions_ended' === e.event && e.user_id === userId ), 'the account\'s sessions ended' ).toBe( true );

			await expectSignedOut( page, MAIN, 'main-site session ended' );
			await expectSignedOut( page, SUB, 'subsite session ended' );
		} );
	} );
} );

// ---------------------------------------------------------------------------
// 2 and 3. Per-site mode, and the answer form
// ---------------------------------------------------------------------------

test.describe( 'Per-site mode (8100): POST-binding logout keeps each IdP to its own accounts; the POST answer form', () => {
	const SITE_A = 'http://localhost:8100';
	const SITE_B = 'http://sub.localhost:8100';
	const SITE_B_FLAG = `--url=${ SITE_B }/`;
	const SLS_A = `${ SITE_A }/sso/sls`;
	const SLS_B = `${ SITE_B }/sso/sls`;
	const CLI = 'cli-persite';
	const WEB = 'wordpress-persite';

	const REALM_1 = 'vip-e2e';
	const REALM_2 = 'vip-e2e-b';
	const ENTITY_2 = `${ KC }/realms/${ REALM_2 }`;
	const KC_SAML_1 = `${ KC }/realms/${ REALM_1 }/protocol/saml`;

	// The cross-idp-refusal.spec.js identities (that spec also creates and removes USER_1).
	const SHARED_EMAIL = 'xidp-user@example.test';
	const USER_1 = 'xidp-user'; // realm 1 only, created here
	const USER_2 = 'xidp-user-b'; // realm 2 (realm-export-b.json), same email as USER_1
	const USER_2_ONLY = 'xidp-b-only'; // realm 2, an address realm 1 does not know
	const USER_2_ONLY_EMAIL = 'xidp-b-only@example.test';
	const FORM_USER_EMAIL = 'editor-user@example.test'; // realm 1, signs in on site A and 8090

	const UNIFORM = 'This sign-in could not be matched to an account.';
	const TAGS = [ 'wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa' ];

	/** @type {() => Promise<void>} */
	let restoreRealm2Client = async () => {};
	/**
	 * One APIRequestContext for every Keycloak admin call and restore in this
	 * block. The `request` fixture of beforeAll is disposed when the hook ends,
	 * so a restore closure built on it throws in afterAll (verify 0.12.0 r6 V6-01).
	 * @type {import('@playwright/test').APIRequestContext|null}
	 */
	let api = null;
	let siteADescriptor = '';
	const previousOptions = {};

	/** The client shape keycloak/realm-export.json uses, with POST front-channel logout. */
	function siteClient( base ) {
		return {
			clientId: `${ base }/`,
			protocol: 'saml',
			enabled: true,
			publicClient: false,
			frontchannelLogout: true,
			clientAuthenticatorType: 'client-secret',
			redirectUris: [ `${ base }/sso/*` ],
			attributes: {
				'saml.assertion.signature': 'true',
				'saml.server.signature': 'true',
				'saml.client.signature': 'false',
				'saml.authnstatement': 'true',
				saml_name_id_format: 'email',
				saml_force_name_id_format: 'true',
				saml_assertion_consumer_url_post: `${ base }/sso/verify/`,
				...postLogout( base ),
			},
			protocolMappers: [
				{
					name: 'groups',
					protocol: 'saml',
					protocolMapper: 'saml-group-membership-mapper',
					config: { 'attribute.name': 'groups', 'friendly.name': 'groups', single: 'true', 'full.path': 'false' },
				},
				{
					name: 'email',
					protocol: 'saml',
					protocolMapper: 'saml-user-property-mapper',
					config: { 'attribute.name': 'email', 'user.attribute': 'email', 'friendly.name': 'email' },
				},
			],
		};
	}

	async function deleteClient( request, realm, clientId ) {
		const found = await ( await kc( request, 'GET', realm, `/clients?clientId=${ encodeURIComponent( clientId ) }` ) ).json();
		for ( const client of found ) {
			await kc( request, 'DELETE', realm, `/clients/${ client.id }` );
		}
	}

	async function kcUser( request, realm, username ) {
		const [ user ] = await ( await kc( request, 'GET', realm, `/users?username=${ username }&exact=true` ) ).json();
		return user || null;
	}

	async function deleteRealm1User( request, username ) {
		const user = await kcUser( request, REALM_1, username );
		if ( user ) {
			await kc( request, 'DELETE', REALM_1, `/users/${ user.id }` );
		}
	}

	/** A realm-1 user without the realm's default roles (see cross-idp-refusal.spec.js: duplicate Role attributes). */
	async function createRealm1User( request, username, email ) {
		await deleteRealm1User( request, username );
		const r = await kc( request, 'POST', REALM_1, '/users', {
			username,
			email,
			enabled: true,
			emailVerified: true,
			firstName: 'Xid',
			lastName: 'Post',
			credentials: [ { type: 'password', value: PASSWORD, temporary: false } ],
		} );
		expect( r.ok(), `create realm-1 user ${ username }` ).toBe( true );
		const { id } = await kcUser( request, REALM_1, username );
		const mapped = await ( await kc( request, 'GET', REALM_1, `/users/${ id }/role-mappings/realm` ) ).json();
		if ( mapped.length ) {
			expect( ( await kc( request, 'DELETE', REALM_1, `/users/${ id }/role-mappings/realm`, mapped ) ).ok(), 'drop default roles' ).toBe( true );
		}
		await setUserGroups( request, username, [ 'CMS-Editors' ] );
	}

	/** `wp option update <name>` with the value on stdin, so XML and quotes survive. */
	function setOption( siteFlag, name, value ) {
		execSync(
			`docker compose -f "${ COMPOSE }" exec -T ${ CLI } wp --path=/var/www/html --allow-root ${ siteFlag } option update ${ name }`,
			{ input: value, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
		);
	}

	function getOption( siteFlag, name ) {
		const r = wpResult( CLI, `${ siteFlag } option get ${ name }` );
		return 0 === r.code ? r.out.replace( /\n$/, '' ) : null;
	}

	function userId( email ) {
		return Number( lastLine( wp( CLI, `user get ${ email } --field=ID` ) ) );
	}

	function sessionCount( id ) {
		const r = wpResult( CLI, `user session list ${ id } --format=count` );
		const n = 0 === r.code ? Number( lastLine( r.out ) ) : 0;
		return Number.isFinite( n ) ? n : 0;
	}

	function deleteWpUser( email ) {
		wpResult( CLI, `user delete ${ email } --network --yes` );
	}

	async function waitForEvent( before, predicate, timeoutMs = 20000 ) {
		const deadline = Date.now() + timeoutMs;
		for ( ;; ) {
			const fresh = auditEvents( WEB ).slice( before );
			if ( fresh.some( predicate ) || Date.now() > deadline ) {
				return fresh;
			}
			await sleep( 500 );
		}
	}

	/** SP-initiated sign-in that stops at the ACS POST and returns that response. */
	async function signInToAcs( page, base, username ) {
		const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ base }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 30000 } );
		await page.goto( `${ base }/wp-login.php` );
		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		if ( await page.locator( '#username' ).count() ) {
			await page.locator( '#username' ).fill( username );
			await page.locator( '#password' ).fill( PASSWORD );
			await page.locator( '#kc-login' ).click();
		}
		return acs;
	}

	async function signIn( page, base, username ) {
		const response = await signInToAcs( page, base, username );
		expect( response.status(), `${ username } is accepted at ${ base }` ).toBeLessThan( 400 );
		await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	}

	/** Realm 2's front-channel logout of this browser's session; returns the POST it sent site B, once answered. */
	async function realm2LogoutPostedToSiteB( page ) {
		const seen = watchSls( page, SLS_B );
		await idpLogout( page, REALM_2 );
		await expect.poll( () => seen.find( ( s ) => 'POST' === s.method && s.SAMLRequest && null !== s.status ), { message: 'realm 2 POSTed a LogoutRequest to site B and site B answered', timeout: 20000 } ).toBeTruthy();
		return seen.find( ( s ) => 'POST' === s.method && s.SAMLRequest );
	}

	test.beforeAll( async () => {
		api = await pwRequest.newContext();
		const request = api;
		// Realm 1 learns site A, with POST front-channel logout.
		await deleteClient( request, REALM_1, `${ SITE_A }/` );
		expect( ( await kc( request, 'POST', REALM_1, '/clients', siteClient( SITE_A ) ) ).ok(), 'create the realm-1 client for site A' ).toBe( true );
		await createRealm1User( request, USER_1, SHARED_EMAIL );
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );

		// Realm 2's client for site B: POST front-channel logout instead of SOAP.
		restoreRealm2Client = await switchClient( request, REALM_2, `${ SITE_B }/`, { ...postLogout( SITE_B ), saml_single_logout_service_url_soap: '' }, { frontchannelLogout: true } );

		for ( const [ flag, name ] of [ [ '', 'sso_idp_metadata' ], [ '', 'sso_enabled' ], [ SITE_B_FLAG, 'sso_idp_metadata' ], [ SITE_B_FLAG, 'sso_enabled' ] ] ) {
			previousOptions[ `${ flag }|${ name }` ] = getOption( flag, name );
		}
		siteADescriptor = await descriptor( request, REALM_1 );
		setOption( '', 'sso_idp_metadata', siteADescriptor );
		setOption( SITE_B_FLAG, 'sso_idp_metadata', await descriptor( request, REALM_2 ) );
		wp( CLI, 'option update sso_enabled link' );
		wp( CLI, `${ SITE_B_FLAG } option update sso_enabled link` );

		for ( const email of [ SHARED_EMAIL, USER_2_ONLY_EMAIL, FORM_USER_EMAIL ] ) {
			deleteWpUser( email );
		}
	} );

	test.afterAll( async () => {
		// Each step is independent: one failure must not skip the rest.
		const steps = [
			async () => {
				for ( const email of [ SHARED_EMAIL, USER_2_ONLY_EMAIL, FORM_USER_EMAIL ] ) {
					deleteWpUser( email );
				}
			},
			async () => restoreRealm2Client(),
			async () => deleteRealm1User( api, USER_1 ),
			async () => deleteClient( api, REALM_1, `${ SITE_A }/` ),
			async () => {
				for ( const [ key, value ] of Object.entries( previousOptions ) ) {
					const [ flag, name ] = key.split( '|' );
					try {
						if ( null === value ) {
							wpResult( CLI, `${ flag } option delete ${ name }` );
						} else {
							setOption( flag, name, value );
						}
					} catch ( e ) {
						errors.push( e );
					}
				}
			},
		];
		const errors = [];
		for ( const step of steps ) {
			try {
				await step();
			} catch ( e ) {
				errors.push( e );
			}
		}
		try {
			if ( api ) {
				await api.dispose();
			}
		} finally {
			api = null;
		}
		if ( errors.length ) {
			throw errors[ 0 ];
		}
	} );

	test( 'a realm-2 POST LogoutRequest naming an account bound through realm 1 is accepted on site B and ends none of its sessions', async ( { browser } ) => {
		const ctxA = await browser.newContext();
		const ctx2 = await browser.newContext();
		try {
			// The account, bound through realm 1 on site A.
			const pageA = await ctxA.newPage();
			await signIn( pageA, SITE_A, USER_1 );
			const idA = userId( SHARED_EMAIL );
			const sessionsOnA = sessionCount( idA );
			expect( sessionsOnA, 'the account has a session' ).toBeGreaterThanOrEqual( 1 );

			// Realm 2 authenticates its user with the same address; site B refuses the account.
			const page2 = await ctx2.newPage();
			const acs = await signInToAcs( page2, SITE_B, USER_2 );
			expect( acs.status(), 'site B refuses the realm-2 sign-in' ).toBe( 400 );
			await expect( page2.locator( '.wp-die-message' ) ).toContainText( UNIFORM );

			// Realm 2 ends its session for that address: front channel, POST.
			const before = auditEvents( WEB ).length;
			const posted = await realm2LogoutPostedToSiteB( page2 );
			const xml = decode( posted.SAMLRequest );
			expect( xml ).toContain( 'LogoutRequest' );
			expect( xml, 'issued by realm 2' ).toContain( `>${ ENTITY_2 }<` );
			expect( xml, 'naming the shared address' ).toContain( SHARED_EMAIL );
			expect( xml, 'Keycloak signed it' ).toMatch( /<(\w+:)?Signature[\s>]/ );
			expect( posted.status, 'site B accepted it (no 400)' ).toBeLessThan( 400 );

			await sleep( 1500 ); // a wrongly ended session would be logged by now
			const events = auditEvents( WEB ).slice( before );
			expect( events.filter( ( e ) => REFUSAL_EVENT.test( e.event ) ), 'not refused: it verified against realm 2' ).toEqual( [] );
			expect( events.filter( ( e ) => 'slo_sessions_ended' === e.event && e.user_id === idA ), 'no session of the realm-1 account was ended' ).toEqual( [] );
			expect( JSON.stringify( events ), 'no audit line carries the address' ).not.toContain( SHARED_EMAIL );

			expect( sessionCount( idA ), 'every realm-1 session is still there' ).toBe( sessionsOnA );
			await pageA.goto( `${ SITE_A }/wp-admin/` );
			await expect( pageA.locator( '#wpadminbar' ), 'the realm-1 browser is still signed in on site A' ).toBeVisible();
		} finally {
			await ctxA.close();
			await ctx2.close();
		}
	} );

	test( 'control: a realm-2-only user\'s POST LogoutRequest on site B ends that user\'s session', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			await signIn( page, SITE_B, USER_2_ONLY );
			const id = userId( USER_2_ONLY_EMAIL );

			const before = auditEvents( WEB ).length;
			const posted = await realm2LogoutPostedToSiteB( page );
			expect( decode( posted.SAMLRequest ), 'naming the realm-2-only user' ).toContain( USER_2_ONLY_EMAIL );
			expect( posted.status, 'accepted' ).toBeLessThan( 400 );

			const events = await waitForEvent( before, ( e ) => 'slo_sessions_ended' === e.event && e.user_id === id );
			expect( events.some( ( e ) => 'slo_sessions_ended' === e.event && e.user_id === id ), 'a same-realm logout ends the account' ).toBe( true );
			expect( events.filter( ( e ) => REFUSAL_EVENT.test( e.event ) ), 'no refusal' ).toEqual( [] );
			expect( sessionCount( id ), 'no session left' ).toBe( 0 );
			// Site B's answer to the LogoutRequest redirects the page onward (to Keycloak with a SAMLResponse).
			// Wait for that navigation to land before navigating again, or the goto is interrupted by it.
			await page.waitForLoadState( 'load' );
			await expect.poll( () => /^https?:\/\/localhost:(8091|8094)\//.test( page.url() ), { message: 'the answer redirect has landed', timeout: 20000 } ).toBe( true );
			await page.waitForLoadState( 'load' );
			await page.goto( `${ SITE_B }/wp-admin/` );
			await expect( page, 'the session on site B is gone' ).toHaveURL( /wp-login\.php/ );
		} finally {
			await ctx.close();
		}
	} );

	test( 'SP-initiated on site B: realm 2 POSTs the LogoutResponse to site B, which lands on its home page signed out', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			await signIn( page, SITE_B, USER_2_ONLY );

			const href = await logoutHref( page );
			const seen = watchSls( page, SLS_B );
			await page.goto( href );
			await expect( page, 'landed on site B\'s home page' ).toHaveURL( new RegExp( `^${ SITE_B }/?$` ), { timeout: 20000 } );
			expect( seen.some( ( s ) => 'POST' === s.method && s.SAMLResponse ), 'the LogoutResponse was POSTed to site B' ).toBe( true );
			expect( seen.some( ( s ) => s.query ), 'and not sent in a query string' ).toBe( false );
			await expect( page.locator( '.wp-die-message' ), 'no error page' ).toHaveCount( 0 );

			await page.goto( `${ SITE_B }/wp-admin/` );
			await expect( page, 'WordPress session gone' ).toHaveURL( /wp-login\.php/ );
			await page.locator( '#login-via-sso' ).click();
			await page.waitForURL( new RegExp( `localhost:8091/realms/${ REALM_2 }/` ), { timeout: 15000 } );
			await expect( page.locator( '#username' ), 'realm-2 session gone: login form shown' ).toBeVisible();
		} finally {
			await ctx.close();
		}
	} );

	// --- 3. The answer form ---------------------------------------------------

	/** Site A's IdP metadata lists only a POST SingleLogoutService for `fn`, so site A answers by form. */
	async function withPostOnlyMetadata( fn ) {
		setOption( '', 'sso_idp_metadata', postOnlyDescriptor( siteADescriptor ) );
		try {
			await fn();
		} finally {
			setOption( '', 'sso_idp_metadata', siteADescriptor );
		}
	}

	/** Signed in on site A and 8090 in one Keycloak session; ends on 8090's wp-admin. */
	async function signInOnSiteAAndOther( page ) {
		await signIn( page, SITE_A, 'editor-user' );
		await loginViaKeycloak( page, OTHER, 'editor-user' );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	}

	/** Hold the LogoutResponse a page POSTs to realm 1 (answered 204, so the page stays put); returns a getter. */
	async function holdAnswerToRealm1( page ) {
		let answer = null;
		await page.route( ( url ) => url.href.startsWith( KC_SAML_1 ), async ( route ) => {
			const r = route.request();
			const body = new URLSearchParams( r.postData() || '' );
			if ( 'POST' === r.method() && body.get( 'SAMLResponse' ) && ! answer ) {
				answer = { fields: body, origin: r.headers().origin || '' };
				await route.fulfill( { status: 204, body: '' } );
			} else {
				await route.continue();
			}
		} );
		return () => answer;
	}

	async function expectNoAxeViolations( page, label ) {
		const results = await new AxeBuilder( { page } ).withTags( TAGS ).analyze();
		const found = results.violations.map( ( v ) => ( { id: v.id, nodes: v.nodes.map( ( n ) => n.target.join( ' ' ) ) } ) );
		expect( found, `${ label }: axe WCAG 2.2 AA violations` ).toEqual( [] );
	}

	/** What the page must show and do whether or not script runs. */
	async function expectAccessibleAnswerPage( page ) {
		await expect( page, 'a page title' ).toHaveTitle( 'Signing out' );
		expect( await page.locator( 'html' ).getAttribute( 'lang' ), 'a language' ).toMatch( /^en(-[A-Z]{2})?$/ );
		await expect( page.getByText( 'Finishing sign-out at your identity provider.', { exact: true } ), 'a line saying what is happening' ).toBeVisible();
		const button = page.getByRole( 'button', { name: 'Continue', exact: true } );
		await expect( button, 'a visible, named submit button' ).toBeVisible();
		await expect( button ).toHaveAttribute( 'type', 'submit' );
		expect( await page.locator( '#vip-sso-slo-response' ).getAttribute( 'action' ), 'posts to the IdP\'s SLO URL' ).toBe( KC_SAML_1 );
		await page.keyboard.press( 'Tab' );
		await expect( button, 'the keyboard reaches the button first' ).toBeFocused();
		return button;
	}

	test( 'answer form, with script: site A answers realm 1\'s POST LogoutRequest with a form that submits itself; the page passes axe and the keyboard reaches its button', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			await withPostOnlyMetadata( async () => {
				const page = await ctx.newPage();
				await signInOnSiteAAndOther( page );

				const answer = await holdAnswerToRealm1( page );
				const seen = watchSls( page, SLS_A );
				await page.goto( await logoutHref( page ) ); // 8090 signs out; Keycloak front-channels site A

				await expect.poll( answer, { message: 'site A\'s form submitted itself to realm 1', timeout: 20000 } ).not.toBeNull();
				const delivered = seen.find( ( s ) => 'POST' === s.method && s.SAMLRequest );
				expect( delivered, 'Keycloak POSTed a LogoutRequest to site A' ).toBeTruthy();
				expect( delivered.status, 'site A answered with a page, not a redirect or an error' ).toBe( 200 );

				const response = decode( answer().fields.get( 'SAMLResponse' ) );
				const requestId = ( decode( delivered.SAMLRequest ).match( /\bID="([^"]+)"/ ) || [] )[ 1 ];
				expect( response ).toContain( 'LogoutResponse' );
				expect( response, 'answers the LogoutRequest' ).toContain( `InResponseTo="${ requestId }"` );
				expect( answer().origin, 'posted from site A\'s page' ).toBe( SITE_A );

				// The 204 left the answer page in place.
				await expect( page ).toHaveURL( SLS_A );
				await expectAccessibleAnswerPage( page );
				await expectNoAxeViolations( page, 'POST LogoutResponse answer page' );

				await page.unroute( ( url ) => url.href.startsWith( KC_SAML_1 ) );
				await page.goto( `${ SITE_A }/wp-admin/` );
				await expect( page, 'the POSTed LogoutRequest ended the session on site A' ).toHaveURL( /wp-login\.php/ );
			} );
		} finally {
			await ctx.close();
		}
	} );

	test( 'answer form, without script: it waits on the visible Continue button, which submits it, and echoes a RelayState only escaped', async ( { browser } ) => {
		const RELAY = '"><b id="vip-sso-echo">x</b>'; // under the 80-byte echo limit
		const DELIVER = 'http://e2e-deliver.localhost/';
		const ctxCapture = await browser.newContext();
		const ctxOff = await browser.newContext( { javaScriptEnabled: false } );
		try {
			await withPostOnlyMetadata( async () => {
				// A genuine realm-1 LogoutRequest for site A, held unused.
				const capturePage = await ctxCapture.newPage();
				await signInOnSiteAAndOther( capturePage );
				const href = await logoutHref( capturePage );
				const held = await capturePost( capturePage, SLS_A, () => capturePage.goto( href ) );
				const message = held.get( 'SAMLRequest' ) || '';
				expect( message.length, 'captured a SAMLRequest' ).toBeGreaterThan( 0 );

				// Deliver it from a script-free browser: a plain form, submitted by a click.
				const page = await ctxOff.newPage();
				const escape = ( s ) => s.replace( /&/g, '&amp;' ).replace( /"/g, '&quot;' ).replace( /</g, '&lt;' ).replace( />/g, '&gt;' );
				await page.route( DELIVER, ( route ) => route.fulfill( {
					contentType: 'text/html',
					body: `<!DOCTYPE html><html lang="en"><head><title>deliver</title></head><body><form method="post" action="${ SLS_A }"><input type="hidden" name="SAMLRequest" value="${ escape( message ) }"><input type="hidden" name="RelayState" value="${ escape( RELAY ) }"><button id="deliver" type="submit">Deliver</button></form></body></html>`,
				} ) );
				const answer = await holdAnswerToRealm1( page );
				await page.goto( DELIVER );
				await page.locator( '#deliver' ).click();
				await page.waitForURL( SLS_A, { timeout: 15000 } );

				await sleep( 1500 );
				expect( answer(), 'nothing is submitted without script or a click' ).toBeNull();
				const button = await expectAccessibleAnswerPage( page );

				// The RelayState is a value, never markup.
				await expect( page.locator( '#vip-sso-echo' ), 'no element injected' ).toHaveCount( 0 );
				await expect( page.locator( 'input[type="hidden"][name="RelayState"]' ), 'echoed as the exact value' ).toHaveValue( RELAY );
				expect( await page.content(), 'not echoed raw' ).not.toContain( '<b id="vip-sso-echo">' );

				// Enter on the focused button submits the form.
				await button.press( 'Enter' );
				await expect.poll( answer, { message: 'the button submitted the form to realm 1', timeout: 15000 } ).not.toBeNull();
				expect( decode( answer().fields.get( 'SAMLResponse' ) ) ).toContain( 'LogoutResponse' );
				expect( answer().fields.get( 'RelayState' ), 'RelayState sent back unchanged' ).toBe( RELAY );
			} );
		} finally {
			await ctxCapture.close();
			await ctxOff.close();
		}
	} );
} );
