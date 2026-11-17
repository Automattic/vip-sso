// @ts-check
const fs = require( 'fs' );
const path = require( 'path' );
const { execSync } = require( 'child_process' );
const { test, expect } = require( '@playwright/test' );
const { KC, kcAdminToken, setUserGroups, wp, wpResult, auditEvents } = require( './helpers' );

/**
 * PA-vip-sso-062 (follow-up to PA-vip-sso-046): the cross-identity-provider
 * refusal, proven end to end with two real Keycloak realms.
 *
 * `wordpress-persite` (8100) is a subdomain multisite in per-site mode
 * (VIP_SAML_NETWORK_MODE=false). Site A (localhost:8100) trusts realm
 * `vip-e2e`; site B (sub.localhost:8100) trusts realm `vip-e2e-b`
 * (keycloak/realm-export-b.json). Each site's IdP is its own
 * `sso_idp_metadata` option, set here from the realm's live descriptor
 * (Keycloak regenerates its keys on every import, so nothing is baked in).
 *
 * Both realms know the same email address, so both identity providers assert
 * the same email NameID. An account bound through realm 1 on site A:
 *  - is not reachable by a realm-2 sign-in on site B: HTTP 400, the uniform
 *    message, no session, and one `identity_refused` line (`identity_mismatch`,
 *    `mismatch` `idp`) that carries no email;
 *  - keeps its realm-1 sessions when realm 2 later ends its own session for
 *    that address: Keycloak's real SOAP back-channel LogoutRequest reaches
 *    site B, verifies against realm 2's key, and ends nothing (no
 *    `slo_sessions_ended` for the account).
 *
 * Controls, so the refusals cannot be a misconfiguration: a realm-2-only user
 * signs in on site B, and realm 2's SOAP logout does end that user's session.
 *
 * Realm 1 users and the two site clients are created here through the admin
 * API and removed afterwards, so keycloak/realm-export.json is untouched.
 *
 * The last describe block is PA-vip-sso-055 (the binding also records the
 * IdP signing certificate's fingerprint): a different certificate under the
 * same entityId is refused `idp_cert_mismatch`. It is skipped while src/ has
 * no such reason, so the spec runs on a head without 055 and the 055 case
 * activates the moment 055 is merged.
 */

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const SRC = path.join( __dirname, '..', '..', '..', 'src' );

const SITE_A = 'http://localhost:8100';
const SITE_B = 'http://sub.localhost:8100';
const SITE_B_FLAG = `--url=${ SITE_B }/`;
const CLI = 'cli-persite';
const WEB = 'wordpress-persite';

const REALM_1 = 'vip-e2e';
const REALM_2 = 'vip-e2e-b';
const ENTITY_1 = `${ KC }/realms/${ REALM_1 }`;
const ENTITY_2 = `${ KC }/realms/${ REALM_2 }`;

const SHARED_EMAIL = 'xidp-user@example.test';
const USER_1 = 'xidp-user'; // realm 1 only, created by this spec
const USER_2 = 'xidp-user-b'; // realm 2, same email as USER_1
const USER_2_ONLY = 'xidp-b-only'; // realm 2, an address realm 1 does not know
const USER_2_ONLY_EMAIL = 'xidp-b-only@example.test';
const ROTATION_USER = 'xidp-rot-user'; // realm 1 only, PA-vip-sso-055
const ROTATION_EMAIL = 'xidp-rot-user@example.test';
const PASSWORD = 'editor-pass';

const UNIFORM = 'This sign-in could not be matched to an account.';
const IDP_META = '_vip_saml_name_id_idp';

test.describe.configure( { mode: 'serial' } );

// --- Keycloak admin API (realm-parameterized; helpers.js hard-codes vip-e2e) ---

async function kc( request, method, realm, apiPath, data ) {
	const headers = { Authorization: `Bearer ${ await kcAdminToken( request ) }` };
	return request.fetch( `${ KC }/admin/realms/${ realm }${ apiPath }`, { method, headers, data } );
}

async function kcUserId( request, realm, username ) {
	const [ user ] = await ( await kc( request, 'GET', realm, `/users?username=${ username }&exact=true` ) ).json();
	expect( user, `Keycloak user ${ username } exists in ${ realm }` ).toBeTruthy();
	return user.id;
}

/** The client shape keycloak/realm-export.json uses for the other instances. */
function siteClient( base ) {
	return {
		clientId: `${ base }/`,
		protocol: 'saml',
		enabled: true,
		publicClient: false,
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

async function deleteRealm1Client( request, base ) {
	const found = await ( await kc( request, 'GET', REALM_1, `/clients?clientId=${ encodeURIComponent( `${ base }/` ) }` ) ).json();
	for ( const client of found ) {
		await kc( request, 'DELETE', REALM_1, `/clients/${ client.id }` );
	}
}

async function deleteRealm1User( request, username ) {
	const found = await ( await kc( request, 'GET', REALM_1, `/users?username=${ username }&exact=true` ) ).json();
	for ( const user of found ) {
		await kc( request, 'DELETE', REALM_1, `/users/${ user.id }` );
	}
}

/**
 * A user made through the admin API gets the realm's default roles, and the
 * default `role_list` client scope then emits one `Role` Attribute per role.
 * php-saml refuses an assertion with duplicated Attribute names, so the
 * realm-1 users here carry no realm roles (users imported from the realm
 * exports get none).
 */
async function dropDefaultRoles( request, username ) {
	const id = await kcUserId( request, REALM_1, username );
	const mapped = await ( await kc( request, 'GET', REALM_1, `/users/${ id }/role-mappings/realm` ) ).json();
	if ( mapped.length ) {
		const r = await kc( request, 'DELETE', REALM_1, `/users/${ id }/role-mappings/realm`, mapped );
		expect( r.ok(), `remove the default roles of ${ username }` ).toBe( true );
	}
}

async function createRealm1User( request, username, email ) {
	await deleteRealm1User( request, username );
	const r = await kc( request, 'POST', REALM_1, '/users', {
		username,
		email,
		enabled: true,
		emailVerified: true,
		firstName: 'Xid',
		lastName: 'Alpha',
		credentials: [ { type: 'password', value: PASSWORD, temporary: false } ],
	} );
	expect( r.ok(), `create realm-1 user ${ username }` ).toBe( true );
	await dropDefaultRoles( request, username );
	await setUserGroups( request, username, [ 'CMS-Editors' ] );
}

/** The realm's live IdP descriptor. */
async function descriptor( request, realm ) {
	const r = await request.get( `${ KC }/realms/${ realm }/protocol/saml/descriptor` );
	expect( r.ok(), `descriptor of ${ realm }` ).toBe( true );
	const xml = await r.text();
	expect( xml ).toContain( 'EntityDescriptor' );
	return xml;
}

/** The active RS256 signing certificate of a realm, as the admin API lists it. */
async function activeCert( request, realm ) {
	const keys = await ( await kc( request, 'GET', realm, '/keys' ) ).json();
	const active = keys.active.RS256;
	const key = keys.keys.find( ( k ) => k.kid === active );
	expect( key && key.certificate, `${ realm } has an active signing certificate` ).toBeTruthy();
	return String( key.certificate );
}

/** The descriptor with only the signing KeyDescriptor holding `cert` (and no encryption keys). */
function descriptorWithCert( xml, cert ) {
	const out = xml.replace( /<md:KeyDescriptor\b[\s\S]*?<\/md:KeyDescriptor>/g, ( block ) => {
		const m = block.match( /<ds:X509Certificate>([^<]+)<\/ds:X509Certificate>/ );
		return m && 'signing' === ( block.match( /use="(\w+)"/ ) || [] )[ 1 ] && m[ 1 ].trim() === cert ? block : '';
	} );
	expect( ( out.match( /<md:KeyDescriptor\b/g ) || [] ).length, 'exactly one signing certificate is kept' ).toBe( 1 );
	return out;
}

// --- WordPress side ---

/** `wp option update <name>` with the value on stdin, so XML and quotes survive. */
function setOption( siteFlag, name, value ) {
	execSync(
		`docker compose -f "${ COMPOSE }" exec -T ${ CLI } wp --path=/var/www/html --allow-root ${ siteFlag } option update ${ name }`,
		{ input: value, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
	);
}

function lastLine( out ) {
	return out.trim().split( '\n' ).pop().trim();
}

function userId( email ) {
	return Number( lastLine( wp( CLI, `user get ${ email } --field=ID` ) ) );
}

function boundIdp( id ) {
	return lastLine( wp( CLI, `user meta get ${ id } ${ IDP_META }` ) );
}

function sessionCount( id ) {
	const r = wpResult( CLI, `user session list ${ id } --format=count` );
	const n = 0 === r.code ? Number( lastLine( r.out ) ) : 0;
	return Number.isFinite( n ) ? n : 0;
}

function deleteWpUser( email ) {
	try { wp( CLI, `user delete ${ email } --network --yes` ); } catch ( e ) { /* not present */ }
}

const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );

/** The audit lines the persite web container writes while fn runs. */
async function eventsDuring( fn ) {
	const before = auditEvents( WEB ).length;
	await fn();
	await sleep( 1000 ); // let the log driver catch up
	return auditEvents( WEB ).slice( before );
}

/** Wait until the web container has logged a matching audit line after `before`; returns the new lines. */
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

async function loggedIn( context ) {
	return ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
}

/**
 * SP-initiated sign-in through Keycloak that stops at the ACS POST and returns
 * that response (an accepted sign-in redirects on; a refused one is a 400).
 */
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

/** A sign-in the site accepts: ends in wp-admin with the admin bar. */
async function signIn( page, base, username ) {
	const response = await signInToAcs( page, base, username );
	expect( response.status(), `${ username } is accepted at ${ base }` ).toBeLessThan( 400 );
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
}

/** A refused sign-in: HTTP 400, the uniform identity message, no session. */
async function expectRefused( page, response ) {
	expect( response.status(), 'the ACS answers 400' ).toBe( 400 );
	await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
	expect( await loggedIn( page.context() ), 'no auth cookie' ).toBe( false );
}

test.describe( 'Per-site mode: a binding made through one realm refuses the other realm (PA-vip-sso-062)', () => {
	/** @type {import('@playwright/test').BrowserContext} */
	let ctxA;
	/** @type {import('@playwright/test').Page} */
	let pageA;
	let idA = 0;
	let sessionsOnA = 0;

	test.beforeAll( async ( { browser, request } ) => {
		// Realm 1 learns site A, and the account that will be bound through it.
		await deleteRealm1Client( request, SITE_A );
		const created = await kc( request, 'POST', REALM_1, '/clients', siteClient( SITE_A ) );
		expect( created.ok(), 'create the realm-1 client for site A' ).toBe( true );
		await createRealm1User( request, USER_1, SHARED_EMAIL );

		// Each site trusts its own realm: the live descriptor as the site's IdP metadata.
		setOption( '', 'sso_idp_metadata', await descriptor( request, REALM_1 ) );
		setOption( SITE_B_FLAG, 'sso_idp_metadata', await descriptor( request, REALM_2 ) );
		wp( CLI, 'option update sso_enabled link' );
		wp( CLI, `${ SITE_B_FLAG } option update sso_enabled link` );

		for ( const email of [ SHARED_EMAIL, USER_2_ONLY_EMAIL ] ) {
			deleteWpUser( email );
		}

		ctxA = await browser.newContext();
		pageA = await ctxA.newPage();
	} );

	test.afterAll( async ( { request } ) => {
		if ( ctxA ) {
			await ctxA.close();
		}
		for ( const email of [ SHARED_EMAIL, USER_2_ONLY_EMAIL ] ) {
			deleteWpUser( email );
		}
		await deleteRealm1User( request, USER_1 );
		await deleteRealm1Client( request, SITE_A );
		// wordpress-persite belongs to this spec: put both sites back to unconfigured.
		for ( const flag of [ '', SITE_B_FLAG ] ) {
			wpResult( CLI, `${ flag } option delete sso_idp_metadata` );
			wpResult( CLI, `${ flag } option delete sso_enabled` );
		}
	} );

	test( 'a realm-1 sign-in on site A creates the account and binds it to realm 1', async () => {
		await signIn( pageA, SITE_A, USER_1 );

		idA = userId( SHARED_EMAIL );
		expect( idA, 'the account exists' ).toBeGreaterThan( 0 );
		expect( boundIdp( idA ), 'the binding records realm 1 as its identity provider' ).toBe( ENTITY_1 );
		sessionsOnA = sessionCount( idA );
		expect( sessionsOnA, 'the account has a session' ).toBeGreaterThanOrEqual( 1 );
	} );

	test( 'control: a realm-2-only user signs in on site B and is bound to realm 2', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			await signIn( page, SITE_B, USER_2_ONLY );
			const id = userId( USER_2_ONLY_EMAIL );
			expect( boundIdp( id ), 'bound to realm 2' ).toBe( ENTITY_2 );
			expect( sessionCount( id ), 'has a session' ).toBeGreaterThanOrEqual( 1 );
		} finally {
			await ctx.close();
		}
	} );

	// Realm b's client posts the SOAP LogoutRequest to
	// http://sub.localhost:8100/sso/sls. The keycloak service pins sub.localhost
	// to the Docker host (extra_hosts host-gateway) in docker-compose.yml, where
	// wordpress-persite publishes 8100, so the request reaches site B.
	test( 'control: the SOAP logout from realm 2 ends the realm-2-only user\'s session on site B', async ( { browser, request } ) => {
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			await signIn( page, SITE_B, USER_2_ONLY );
			const id = userId( USER_2_ONLY_EMAIL );

			// Keycloak's own SOAP back-channel LogoutRequest to the subsite.
			const before = auditEvents( WEB ).length;
			const kcId = await kcUserId( request, REALM_2, USER_2_ONLY );
			const res = await kc( request, 'POST', REALM_2, `/users/${ kcId }/logout` );
			expect( res.ok(), 'Keycloak accepted the realm-2 admin logout' ).toBe( true );
			const events = await waitForEvent( before, ( e ) => 'slo_sessions_ended' === e.event && e.user_id === id );

			expect( events.some( ( e ) => 'slo_sessions_ended_via_soap' === e.event ), 'the SOAP request reached site B and was accepted' ).toBe( true );
			expect( events.some( ( e ) => 'slo_sessions_ended' === e.event && e.user_id === id ), 'a same-realm logout ends the account' ).toBe( true );
			await page.goto( `${ SITE_B }/wp-admin/` );
			await expect( page, 'the session on site B is gone' ).toHaveURL( /wp-login\.php/ );
		} finally {
			await ctx.close();
		}
	} );

	test( 'a realm-2 assertion for the same email on site B is refused, and the realm-1 session survives', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			let response;
			const events = await eventsDuring( async () => {
				response = await signInToAcs( page, SITE_B, USER_2 );
				await expectRefused( page, response );
			} );

			const refused = events.filter( ( e ) => 'identity_refused' === e.event );
			expect( refused.length, 'exactly one identity_refused line' ).toBe( 1 );
			expect( refused[ 0 ].reason ).toBe( 'identity_mismatch' );
			expect( refused[ 0 ].mismatch ).toBe( 'idp' );
			expect( refused[ 0 ].user_id ).toBe( idA );
			expect( JSON.stringify( events ), 'no audit line carries the address' ).not.toContain( SHARED_EMAIL );
			expect( events.filter( ( e ) => 'slo_sessions_ended' === e.event ), 'the refusal ends no session' ).toEqual( [] );

			expect( boundIdp( idA ), 'the binding still records realm 1' ).toBe( ENTITY_1 );
			expect( userId( SHARED_EMAIL ), 'still one account for the address' ).toBe( idA );
			expect( sessionCount( idA ), 'the realm-1 session count is unchanged' ).toBe( sessionsOnA );

			await pageA.goto( `${ SITE_A }/wp-admin/` );
			await expect( pageA.locator( '#wpadminbar' ), 'the realm-1 browser is still signed in on site A' ).toBeVisible();
		} finally {
			await ctx.close();
		}
	} );

	test( 'realm 2 ending its session for that address (SOAP) reaches site B and ends none of the realm-1 sessions', async ( { request } ) => {
		// The refused sign-in above left a realm-2 session for USER_2 at Keycloak
		// (it authenticated the user before the site refused the account).
		const before = auditEvents( WEB ).length;
		const kcId = await kcUserId( request, REALM_2, USER_2 );
		const res = await kc( request, 'POST', REALM_2, `/users/${ kcId }/logout` );
		expect( res.ok(), 'Keycloak accepted the realm-2 admin logout' ).toBe( true );

		await waitForEvent( before, ( e ) => 'slo_sessions_ended_via_soap' === e.event );
		await sleep( 1000 ); // a wrongly ended session would be logged by now
		const all = auditEvents( WEB ).slice( before );
		expect( all.some( ( e ) => 'slo_sessions_ended_via_soap' === e.event ), 'the SOAP LogoutRequest reached site B and verified against realm 2' ).toBe( true );
		expect( all.filter( ( e ) => 'slo_sessions_ended' === e.event && e.user_id === idA ), 'no session of the realm-1 account was ended' ).toEqual( [] );
		expect( JSON.stringify( all ), 'no audit line carries the address' ).not.toContain( SHARED_EMAIL );

		expect( sessionCount( idA ), 'every realm-1 session is still there' ).toBe( sessionsOnA );
		await pageA.goto( `${ SITE_A }/wp-admin/` );
		await expect( pageA.locator( '#wpadminbar' ), 'the realm-1 browser is still signed in on site A' ).toBeVisible();
	} );
} );

/**
 * PA-vip-sso-055: a binding also records the fingerprint of the IdP signing
 * certificate that verified the sign-in. Realm 1's second key (staged by
 * run.sh as `e2e-rotation`) is promoted to active, and site A is given a
 * descriptor that carries only that key: the same entityId, a different
 * certificate. The bound account is refused `idp_cert_mismatch`. The realm and
 * site A are restored in `finally`. Not a rotation case: VIP_SAML_IDP_CERT_NEW
 * does not apply to metadata-configured sites (idp_from_env() needs the whole
 * env set), so the allowed-rotation path is covered by 055's own tests.
 */
const HAS_055 = fs.readdirSync( SRC ).filter( ( f ) => f.endsWith( '.php' ) ).some( ( f ) => fs.readFileSync( path.join( SRC, f ), 'utf8' ).includes( 'idp_cert_mismatch' ) );

test.describe( 'PA-vip-sso-055: a different certificate under the same entityId is refused', () => {
	test.skip( ! HAS_055, 'PA-vip-sso-055 (certificate fingerprint binding) is not in src/ yet; this case runs once it is merged.' );

	test( 'PA-vip-sso-055 cert mismatch: a binding made with one realm-1 key refuses a sign-in verified by the other key', async ( { browser, request } ) => {
		const rotation = ( await ( await kc( request, 'GET', REALM_1, '/components?type=org.keycloak.keys.KeyProvider' ) ).json() ).find( ( c ) => 'e2e-rotation' === c.name );
		expect( rotation, 'run.sh staged the e2e-rotation key' ).toBeTruthy();
		const originalCert = await activeCert( request, REALM_1 );
		const originalDescriptor = await descriptor( request, REALM_1 );

		await deleteRealm1Client( request, SITE_A );
		const created = await kc( request, 'POST', REALM_1, '/clients', siteClient( SITE_A ) );
		expect( created.ok(), 'create the realm-1 client for site A' ).toBe( true );
		await createRealm1User( request, ROTATION_USER, ROTATION_EMAIL );
		deleteWpUser( ROTATION_EMAIL );

		const first = await browser.newContext();
		const second = await browser.newContext();
		try {
			// 1. Site A trusts realm 1 through its first key only; the sign-in binds the account with that certificate.
			setOption( '', 'sso_idp_metadata', descriptorWithCert( originalDescriptor, originalCert ) );
			wp( CLI, 'option update sso_enabled link' );
			await signIn( await first.newPage(), SITE_A, ROTATION_USER );
			const id = userId( ROTATION_EMAIL );
			expect( boundIdp( id ), 'bound to realm 1' ).toBe( ENTITY_1 );

			// 2. Realm 1 starts signing with its other key; site A is given that key only.
			rotation.config.priority = [ '200' ];
			expect( ( await kc( request, 'PUT', REALM_1, `/components/${ rotation.id }`, rotation ) ).ok(), 'promote the staged key' ).toBe( true );
			const newCert = await activeCert( request, REALM_1 );
			expect( newCert, 'Keycloak now signs with the other certificate' ).not.toBe( originalCert );
			setOption( '', 'sso_idp_metadata', descriptorWithCert( await descriptor( request, REALM_1 ), newCert ) );

			// 3. The same account, the same entityId, a different certificate.
			const page = await second.newPage();
			let response;
			const events = await eventsDuring( async () => {
				response = await signInToAcs( page, SITE_A, ROTATION_USER );
				await expectRefused( page, response );
			} );
			const refused = events.filter( ( e ) => 'identity_refused' === e.event );
			expect( refused.length, 'exactly one identity_refused line' ).toBe( 1 );
			expect( refused[ 0 ].reason ).toBe( 'idp_cert_mismatch' );
			expect( refused[ 0 ].user_id ).toBe( id );
			expect( JSON.stringify( events ), 'no audit line carries the address' ).not.toContain( ROTATION_EMAIL );
		} finally {
			rotation.config.priority = [ '50' ];
			await kc( request, 'PUT', REALM_1, `/components/${ rotation.id }`, rotation );
			// Site A had no IdP stored when this test began (the describe above
			// deletes both options in its afterAll). Leave it that way: writing
			// the realm-1 descriptor back left site A configured for every
			// later spec on this instance (0.12.0 verify r7 R7-01).
			wpResult( CLI, 'option delete sso_idp_metadata' );
			wpResult( CLI, 'option delete sso_enabled' );
			await first.close();
			await second.close();
			deleteWpUser( ROTATION_EMAIL );
			await deleteRealm1User( request, ROTATION_USER );
			await deleteRealm1Client( request, SITE_A );
		}
		expect( await activeCert( request, REALM_1 ), 'realm 1 restored for later specs' ).toBe( originalCert );
	} );
} );
