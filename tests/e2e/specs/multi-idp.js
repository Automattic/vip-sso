// @ts-check
// Shared pieces of the multi-IdP specs (0.18.0, plan 10.2; PA-vip-sso-219). Not a spec: the
// multi-idp-*.spec.js files require it, as keycloak-objects.js is required elsewhere.
//
// Three real IdPs plus one look-alike:
//   A  Keycloak realm vip-e2e    the PRIMARY IdP of wordpress-multiidp (8107), by constants.
//   B  Keycloak realm vip-e2e-b  an additional IdP, stored in the vip_sso_idps option by a spec.
//   S  the Shibboleth container  an additional IdP (multi-idp-shibboleth.spec.js).
//   X  the "spoof" look-alike    claims A's entity ID with its own key (multi-idp-wrong-issuer.spec.js).
//
// Everything a spec makes at Keycloak (clients, users) is made through the admin API and removed
// afterwards, so keycloak/realm-export.json and realm-export-b.json stay untouched. Additional IdPs are
// configured through the option (WP-CLI) or a flag file, never through the admin screen, except in
// multi-idp-admin.spec.js. Audit assertions never use exact equality on a whole line (lines gain fields).
const fs = require( 'fs' );
const path = require( 'path' );
const { execSync } = require( 'child_process' );
const { expect } = require( '@playwright/test' );
const { KC, kcAdminToken, wp, wpResult, auditEvents } = require( './helpers' );

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const SRC = path.join( __dirname, '..', '..', '..', 'src' );

const BASE = 'http://localhost:8107';
const CLI = 'cli-multiidp';
const WEB = 'wordpress-multiidp';
const CONTENT = '/var/www/html/wp-content';

const REALM_A = 'vip-e2e';
const REALM_B = 'vip-e2e-b';
const ENTITY_A = `${ KC }/realms/${ REALM_A }`;
const ENTITY_B = `${ KC }/realms/${ REALM_B }`;
const PASSWORD = 'editor-pass';
const B_DOMAIN = 'brandb.test';
const A_DOMAIN = 'example.test';
const IDP_META = '_vip_saml_name_id_idp';

/** Names the plan fixes (section 5). One place to adjust when a ticket lands with a different spelling. */
const NAMES = {
	startRefused: 'sign_in_start_refused',
	responseRefused: 'sign_in_response_refused',
	identityRefused: 'identity_refused',
	idpUnknown: 'idp_unknown',
	idpNotOffered: 'idp_not_offered',
	idpDomain: 'idp_domain',
	mismatch: 'identity_mismatch',
	configIgnored: 'config_value_ignored',
	chooserAction: 'vip-sso-choose',
};

/**
 * Which tickets are in src/ yet. A spec whose target has not landed skips with the reason, as
 * cross-idp-refusal.spec.js does for 055, and runs the moment the code is assembled.
 */
function srcContains( needle, except = [] ) {
	return fs.readdirSync( SRC ).filter( ( f ) => f.endsWith( '.php' ) && ! except.includes( f ) )
		.some( ( f ) => fs.readFileSync( path.join( SRC, f ), 'utf8' ).includes( needle ) );
}
const HAS = {
	registry: fs.existsSync( path.join( SRC, 'idps.php' ) ),
	pipeline: srcContains( NAMES.startRefused, [ 'idps.php' ] ),
	chooser: srcContains( NAMES.chooserAction ),
	domain: srcContains( NAMES.idpDomain, [ 'idps.php' ] ),
	bindIdp: srcContains( "'idp'", [ 'idps.php' ] ) && /--idp=<key>/.test( fs.readFileSync( path.join( SRC, 'class-cli.php' ), 'utf8' ) ),
	admin: fs.existsSync( path.join( SRC, 'admin-idps.php' ) ),
	idpList: /@subcommand idp-list|idp list/.test( fs.readFileSync( path.join( SRC, 'class-cli.php' ), 'utf8' ) ),
};

const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );
const lastLine = ( out ) => out.trim().split( '\n' ).pop().trim();

// --- Keycloak admin API, realm-parameterized (helpers.js hard-codes vip-e2e) ---

async function kc( request, method, realm, apiPath, data ) {
	const headers = { Authorization: `Bearer ${ await kcAdminToken( request ) }` };
	return request.fetch( `${ KC }/admin/realms/${ realm }${ apiPath }`, { method, headers, data } );
}

/** The SAML client shape the other instances use, for a site at `base` (no trailing slash). */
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
			{ name: 'groups', protocol: 'saml', protocolMapper: 'saml-group-membership-mapper', config: { 'attribute.name': 'groups', 'friendly.name': 'groups', single: 'true', 'full.path': 'false' } },
			{ name: 'email', protocol: 'saml', protocolMapper: 'saml-user-property-mapper', config: { 'attribute.name': 'email', 'user.attribute': 'email', 'friendly.name': 'email' } },
		],
	};
}

async function removeClient( request, realm, base ) {
	const found = await ( await kc( request, 'GET', realm, `/clients?clientId=${ encodeURIComponent( `${ base }/` ) }` ) ).json();
	for ( const client of found ) {
		await kc( request, 'DELETE', realm, `/clients/${ client.id }` );
	}
}

/** Replace the realm's client for `base` with a fresh one. Realm A's export already holds some; those are left alone by passing keep. */
async function ensureClient( request, realm, base ) {
	await removeClient( request, realm, base );
	const created = await kc( request, 'POST', realm, '/clients', siteClient( base ) );
	expect( created.ok(), `create the ${ realm } client for ${ base }` ).toBe( true );
}

async function kcUserId( request, realm, username ) {
	const [ user ] = await ( await kc( request, 'GET', realm, `/users?username=${ username }&exact=true` ) ).json();
	expect( user, `Keycloak user ${ username } exists in ${ realm }` ).toBeTruthy();
	return user.id;
}

async function removeKcUser( request, realm, username ) {
	for ( const user of await ( await kc( request, 'GET', realm, `/users?username=${ username }&exact=true` ) ).json() ) {
		await kc( request, 'DELETE', realm, `/users/${ user.id }` );
	}
}

/**
 * A user made through the admin API. Default realm roles are removed (the default `role_list` scope
 * would emit one `Role` Attribute per role, and php-saml refuses duplicated Attribute names), and the
 * user is put in exactly the named groups (realm A: CMS-Editors, CMS-Admins; realm B: CMS-Editors).
 */
async function createKcUser( request, realm, username, email, groups = [ 'CMS-Editors' ] ) {
	await removeKcUser( request, realm, username );
	const r = await kc( request, 'POST', realm, '/users', {
		username, email, enabled: true, emailVerified: true, firstName: 'Multi', lastName: 'Idp',
		credentials: [ { type: 'password', value: PASSWORD, temporary: false } ],
	} );
	expect( r.ok(), `create ${ realm } user ${ username }` ).toBe( true );
	const id = await kcUserId( request, realm, username );
	const mapped = await ( await kc( request, 'GET', realm, `/users/${ id }/role-mappings/realm` ) ).json();
	if ( mapped.length ) {
		expect( ( await kc( request, 'DELETE', realm, `/users/${ id }/role-mappings/realm`, mapped ) ).ok(), `drop default roles of ${ username }` ).toBe( true );
	}
	const all = await ( await kc( request, 'GET', realm, '/groups' ) ).json();
	for ( const g of all ) {
		if ( groups.includes( g.name ) ) {
			await kc( request, 'PUT', realm, `/users/${ id }/groups/${ g.id }` );
		}
	}
}

/** A realm's active RS256 signing certificate (base64 body), from the admin API. */
async function activeCert( request, realm ) {
	const keys = await ( await kc( request, 'GET', realm, '/keys' ) ).json();
	const key = keys.keys.find( ( k ) => k.kid === keys.active.RS256 );
	expect( key && key.certificate, `${ realm } has an active signing certificate` ).toBeTruthy();
	return String( key.certificate );
}

/** The realm's HTTP-Redirect SSO URL, from its live descriptor. */
async function descriptorOf( request, realm ) {
	const r = await request.get( `${ KC }/realms/${ realm }/protocol/saml/descriptor` );
	expect( r.ok(), `descriptor of ${ realm }` ).toBe( true );
	return r.text();
}

async function ssoUrl( request, realm ) {
	const xml = await descriptorOf( request, realm );
	const m = xml.match( /<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="([^"]+)"/ );
	expect( m, `${ realm } descriptor has a Redirect SSO URL` ).toBeTruthy();
	return m[ 1 ];
}

// --- the additional-IdP list ---

/** An entry for realm B, as the option stores it (plan 4.1). */
async function entryB( request, overrides = {} ) {
	return {
		key: 'brand-b',
		label: 'Brand B staff',
		entity_id: ENTITY_B,
		sso_url: await ssoUrl( request, REALM_B ),
		certs: [ await activeCert( request, REALM_B ) ],
		slo_url: '',
		email_domains: [ B_DOMAIN ],
		sites: [],
		enabled: true,
		...overrides,
	};
}

/** The Shibboleth IdP's entry, read from the metadata file run.sh generated (never a constant). */
function entryShib( overrides = {} ) {
	const file = path.join( __dirname, '..', '.shib-idp-metadata.xml' );
	expect( fs.existsSync( file ), 'run.sh wrote .shib-idp-metadata.xml' ).toBe( true );
	const xml = fs.readFileSync( file, 'utf8' );
	const cert = ( xml.match( /<KeyDescriptor use="signing">[\s\S]*?<ds:X509Certificate>([^<]+)</ ) || [] )[ 1 ];
	const sso = ( xml.match( /Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="([^"]+)"/ ) || [] )[ 1 ];
	const id = ( xml.match( /entityID="([^"]+)"/ ) || [] )[ 1 ];
	expect( cert && sso && id, 'the Shibboleth metadata names a certificate, an SSO URL and an entity ID' ).toBeTruthy();
	return { key: 'shib', label: 'Shibboleth campus', entity_id: id, sso_url: sso, certs: [ cert.trim() ], slo_url: '', email_domains: [ 'e2e.example.test' ], sites: [], enabled: true, ...overrides };
}

/** Write a value to a WP-CLI command's stdin (XML, JSON and quotes survive). */
function wpStdin( service, args, input ) {
	return execSync(
		`docker compose -f "${ COMPOSE }" exec -T ${ service } wp --path=/var/www/html --allow-root ${ args }`,
		{ input, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
	);
}

/**
 * Store the additional-IdP list the way the screen would. `scope` is WP-CLI's `--url=` for a
 * network (the main site), '' for the single site; a network stores a network option.
 */
function setIdps( entries, { service = CLI, network = false, url = '' } = {} ) {
	const flag = url ? `--url=${ url } ` : '';
	wpStdin( service, `${ flag }${ network ? 'site option' : 'option' } update vip_sso_idps --format=json`, JSON.stringify( { version: 1, idps: entries } ) );
}

function clearIdps( { service = CLI, network = false, url = '' } = {} ) {
	const flag = url ? `--url=${ url } ` : '';
	wpResult( service, `${ flag }${ network ? 'site option' : 'option' } delete vip_sso_idps` );
}

/** Make or remove a flag file in wp-content (multiidp-instance.sh honors two of them). */
function setFlag( name, content = '1' ) {
	execSync( `docker compose -f "${ COMPOSE }" exec -T -u root ${ CLI } sh -c ${ JSON.stringify( `cat > ${ CONTENT }/${ name } && chmod 644 ${ CONTENT }/${ name }` ) }`, { input: content, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] } );
}
function removeFlag( name ) {
	try {
		execSync( `docker compose -f "${ COMPOSE }" exec -T -u root ${ CLI } rm -f ${ CONTENT }/${ name }`, { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] } );
	} catch ( e ) { /* already gone */ }
}

// --- WordPress side ---

const userId = ( email, service = CLI ) => {
	const r = wpResult( service, `user get ${ email } --field=ID` );
	return 0 === r.code ? Number( lastLine( r.out ) ) : 0;
};
const userMeta = ( id, key, service = CLI ) => lastLine( wpResult( service, `user meta get ${ id } ${ key }` ).out );
const userCount = ( service = CLI ) => Number( lastLine( wp( service, 'user list --format=count' ) ) );
function removeWpUser( email, service = CLI ) {
	wpResult( service, `user delete ${ email } --yes` );
	wpResult( service, `user delete ${ email } --network --yes` );
}
function sessionCount( id, service = CLI ) {
	const r = wpResult( service, `user session list ${ id } --format=count` );
	const n = 0 === r.code ? Number( lastLine( r.out ) ) : 0;
	return Number.isFinite( n ) ? n : 0;
}

/** The audit lines the instance's web container writes while fn runs. */
async function eventsDuring( fn, service = WEB ) {
	const before = auditEvents( service ).length;
	await fn();
	await sleep( 1000 ); // let the log driver catch up
	return auditEvents( service ).slice( before );
}

// --- the browser ---

async function loggedIn( context ) {
	return ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
}

/** Fill Keycloak's login form when it is shown (a live Keycloak session posts straight back). */
async function keycloakLogin( page, username ) {
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( PASSWORD );
		await page.locator( '#kc-login' ).click();
	}
}

/**
 * Open `startUrl` (a /sso/login/?vip_sso_idp=<key> link, or any page whose click starts a sign-in)
 * and sign in at Keycloak; resolves with the response to the ACS POST at `acsBase`. An accepted
 * sign-in redirects on; a refused one is a 400.
 */
async function signInToAcs( page, startUrl, username, acsBase = BASE ) {
	const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ acsBase }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 30000 } );
	await page.goto( startUrl );
	await keycloakLogin( page, username );
	return acs;
}

/** The link a sign-in starts from, for one IdP key. */
const startUrl = ( key, base = BASE ) => `${ base }/sso/login/?vip_sso_idp=${ key }`;

/** A sign-in the site accepts: ends in wp-admin with the admin bar. */
async function signIn( page, url, username, acsBase = BASE ) {
	const response = await signInToAcs( page, url, username, acsBase );
	expect( response.status(), `${ username } is accepted` ).toBeLessThan( 400 );
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
}

/** A refused sign-in: HTTP 400 at the ACS, a die page, and no session. The message wording is the ticket's, not asserted. */
async function expectRefused( page, response ) {
	expect( response.status(), 'the ACS answers 400' ).toBe( 400 );
	await expect( page.locator( '.wp-die-message' ) ).toBeVisible();
	expect( await loggedIn( page.context() ), 'no auth cookie' ).toBe( false );
}

/** The chooser links on wp-login.php (2+ IdPs offered): data-vip-sso-idp keys, in page order. */
async function offeredKeys( page ) {
	return page.locator( 'a[data-vip-sso-idp]' ).evaluateAll( ( els ) => els.map( ( el ) => el.getAttribute( 'data-vip-sso-idp' ) ) );
}

module.exports = {
	KC, BASE, CLI, WEB, CONTENT, REALM_A, REALM_B, ENTITY_A, ENTITY_B, PASSWORD, B_DOMAIN, A_DOMAIN, IDP_META, NAMES, HAS,
	sleep, lastLine, kc, siteClient, ensureClient, removeClient, kcUserId, createKcUser, removeKcUser, activeCert, descriptorOf, ssoUrl,
	entryB, entryShib, setIdps, clearIdps, setFlag, removeFlag, wpStdin,
	userId, userMeta, userCount, removeWpUser, sessionCount, eventsDuring,
	loggedIn, keycloakLogin, signInToAcs, startUrl, signIn, expectRefused, offeredKeys,
};
