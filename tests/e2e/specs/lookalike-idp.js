// @ts-check
// Shared helpers for the look-alike IdP specs (PA-vip-sso-186). Not a spec: the
// lookalike-*.spec.js files require it, as keycloak-objects.js is required elsewhere.
//
// One SimpleSAMLphp container (idp-lookalike, host port 8220) hosts four IdPs on four
// virtual hosts; one WordPress instance per IdP points at it (8210 to 8213). The IdPs'
// behavior is each vendor's documented default; a spec switches one IdP to another
// documented option through the container's mode endpoint and puts it back in `finally`.
const path = require( 'path' );
const zlib = require( 'zlib' );
const { spawnSync } = require( 'child_process' );
const { expect } = require( '@playwright/test' );
const { wp, wpResult, auditEvents } = require( './helpers' );

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const IDP_PORT = 8220;
const PASSWORD = 'lookalike-pass';
const UNIFORM = 'The sign-in response could not be accepted.';
const ENTRA_TENANT = '7c0b1a52-3d8e-4f6a-9b21-5e4d8c0a6f13';

/** The four look-alike IdPs and the WordPress instance that trusts each. */
const INSTANCES = {
	entra: { idp: 'entra', base: 'http://localhost:8210', service: 'wordpress-entra', cli: 'cli-entra', entityId: `https://sts.windows.net/${ ENTRA_TENANT }/` },
	adfs: { idp: 'adfs', base: 'http://localhost:8211', service: 'wordpress-adfs', cli: 'cli-adfs', entityId: 'http://adfs.example.test/adfs/services/trust' },
	google: { idp: 'google', base: 'http://localhost:8212', service: 'wordpress-google', cli: 'cli-google', entityId: 'https://accounts.google.com/o/saml2?idpid=C0e2elook' },
	auth0: { idp: 'auth0', base: 'http://localhost:8213', service: 'wordpress-auth0', cli: 'cli-auth0', entityId: 'urn:e2e-lookalike.auth0.com' },
};

const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );

/** The IdP's own origin, on its virtual host. */
const idpOrigin = ( inst ) => `http://${ inst.idp }.localhost:${ IDP_PORT }`;

/**
 * Switch what one look-alike IdP does on its next sign-in (sign, encrypt, algo, nameid,
 * slo; see lookalike/lib/lookalike.php). Merges into the current mode.
 */
async function setMode( request, inst, set ) {
	const r = await request.post( `http://localhost:${ IDP_PORT }/lookalike/mode.php?idp=${ inst.idp }`, { data: { set } } );
	expect( r.ok(), `mode ${ JSON.stringify( set ) } for ${ inst.idp }: ${ await r.text() }` ).toBe( true );
}

/** Put one IdP back on its vendor's defaults. */
async function resetMode( request, inst ) {
	const r = await request.post( `http://localhost:${ IDP_PORT }/lookalike/mode.php?idp=${ inst.idp }`, { data: { reset: true } } );
	expect( r.ok(), `reset ${ inst.idp }` ).toBe( true );
}

/**
 * A real SP-initiated sign-in through the look-alike IdP's login form. Returns the ACS
 * response (whatever the site did with the IdP's POST) and getters for the messages the
 * browser carried: the AuthnRequest it sent to the IdP and the SAMLResponse it posted back.
 * With a live IdP session in this context there is no form and the IdP posts straight back.
 */
async function signIn( page, inst, username ) {
	const acsPosts = [];
	const idpRequests = [];
	page.on( 'request', ( r ) => {
		if ( r.method() === 'POST' && r.url().startsWith( `${ inst.base }/sso/verify` ) ) {
			acsPosts.push( r );
		}
		if ( r.url().startsWith( `${ idpOrigin( inst ) }/simplesaml/` ) && r.url().includes( 'SAMLRequest=' ) ) {
			idpRequests.push( r.url() );
		}
	} );
	// Listen first: with a live IdP session the response is posted before a later listener would exist.
	const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ inst.base }/sso/verify` ) && r.request().method() === 'POST', { timeout: 30000 } );
	await page.goto( `${ inst.base }/wp-login.php` );
	const link = page.locator( '#login-via-sso' );
	if ( await link.count() ) {
		await link.click();
	}
	await page.waitForURL( new RegExp( `localhost:${ IDP_PORT }|/sso/verify|/wp-admin/` ), { timeout: 15000 } );
	if ( page.url().includes( `localhost:${ IDP_PORT }` ) && await page.locator( 'input[name="username"]' ).count() ) {
		await page.locator( 'input[name="username"]' ).fill( username );
		await page.locator( 'input[name="password"]' ).fill( PASSWORD );
		await page.locator( 'input[name="password"]' ).press( 'Enter' );
	}

	return {
		acs: await acs,
		/** The decoded SAMLResponse the browser posted to the ACS URL. */
		samlResponse: () => {
			expect( acsPosts.length, 'the browser posted a SAMLResponse to the ACS URL' ).toBeGreaterThan( 0 );
			const params = new URLSearchParams( acsPosts[ acsPosts.length - 1 ].postData() || '' );
			return Buffer.from( params.get( 'SAMLResponse' ) || '', 'base64' ).toString( 'utf8' );
		},
		/** The decoded AuthnRequest the site sent the IdP over HTTP-Redirect. */
		authnRequest: () => {
			expect( idpRequests.length, 'the browser sent a SAMLRequest to the IdP' ).toBeGreaterThan( 0 );
			return inflateRedirect( new URL( idpRequests[ 0 ] ).searchParams.get( 'SAMLRequest' ) || '' );
		},
	};
}

/** Inflate an HTTP-Redirect message (base64 of raw deflate). */
function inflateRedirect( encoded ) {
	return zlib.inflateRawSync( Buffer.from( encoded, 'base64' ) ).toString( 'utf8' );
}

// --- Reading what an IdP sent. Regular expressions on the serialized XML: prefixes differ by library.

const NS = '(?:[A-Za-z0-9]+:)?';

/** Issuer text of the first Issuer element. */
const issuerOf = ( xml ) => ( new RegExp( `<${ NS }Issuer[^>]*>([^<]*)<`, 'i' ).exec( xml ) || [] )[ 1 ];

/** Attribute names (the Name of each Attribute element) in document order. */
const attributeNames = ( xml ) => [ ...xml.matchAll( new RegExp( `<${ NS }Attribute\\s[^>]*?Name="([^"]+)"`, 'g' ) ) ].map( ( m ) => m[ 1 ] );

/** The NameID in a plain assertion: its format and value. */
function nameIdOf( xml ) {
	const m = new RegExp( `<${ NS }NameID([^>]*)>([^<]*)<`, 'i' ).exec( xml );
	const format = m ? ( /Format="([^"]*)"/.exec( m[ 1 ] ) || [] )[ 1 ] || '' : '';
	return m ? { format, value: m[ 2 ] } : null;
}

/** SignatureMethod and DigestMethod algorithm URIs, in document order. */
const signatureMethods = ( xml ) => [ ...xml.matchAll( new RegExp( `<${ NS }SignatureMethod[^>]*Algorithm="([^"]+)"`, 'g' ) ) ].map( ( m ) => m[ 1 ] );

/**
 * Which element the signature(s) cover, by the Reference IDs: `response` (the root) and
 * `assertion` (a plain assertion; an encrypted one cannot be read, so it is false).
 */
function signedElements( xml ) {
	const refs = [ ...xml.matchAll( new RegExp( `<${ NS }Reference[^>]*URI="#([^"]+)"`, 'g' ) ) ].map( ( m ) => m[ 1 ] );
	const rootId = ( new RegExp( `<${ NS }Response[^>]*\\sID="([^"]+)"` ).exec( xml ) || [] )[ 1 ];
	const assertionId = ( new RegExp( `<${ NS }Assertion[^>]*\\sID="([^"]+)"` ).exec( xml ) || [] )[ 1 ];
	return { response: !! rootId && refs.includes( rootId ), assertion: !! assertionId && refs.includes( assertionId ) };
}

/** Whether the response carries an EncryptedAssertion, and the data-encryption algorithm URI. */
function encryptionOf( xml ) {
	const encrypted = new RegExp( `<${ NS }EncryptedAssertion` ).test( xml );
	const data = ( /<(?:[A-Za-z0-9]+:)?EncryptedData[\s\S]*?<(?:[A-Za-z0-9]+:)?EncryptionMethod[^>]*Algorithm="([^"]+)"/.exec( xml ) || [] )[ 1 ];
	return { encrypted, dataAlgorithm: data || '' };
}

// --- WordPress side.

const loggedIn = async ( context ) => ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );

/** The WordPress user with this email, or null. */
function findUser( inst, email ) {
	const r = wpResult( inst.cli, `user get ${ email } --format=json` );
	// wp() merges stderr into stdout; take the JSON object, whatever a notice printed around it.
	return r.code === 0 && r.out.includes( '{' ) ? JSON.parse( r.out.slice( r.out.indexOf( '{' ), r.out.lastIndexOf( '}' ) + 1 ) ) : null;
}

/** Remove a user by email so the next sign-in provisions it fresh. Idempotent. */
function deleteUser( inst, email ) {
	const user = findUser( inst, email );
	if ( user ) {
		wp( inst.cli, `user delete ${ user.ID } --yes` );
	}
}

/** One user meta value, trimmed. */
const userMeta = ( inst, id, key ) => wpResult( inst.cli, `user meta get ${ id } ${ key }` ).out.trim();

/** Set (or, with null, remove) the e2e env-override option: VIP_SAML_* values the plugin reads per request. */
function setEnvOverrides( inst, values ) {
	if ( values === null ) {
		try { wp( inst.cli, 'option delete e2e_env_overrides' ); } catch ( e ) { /* already absent */ }
		return;
	}
	wp( inst.cli, `option update e2e_env_overrides '${ JSON.stringify( values ) }' --format=json` );
}

/** The audit lines a container wrote after `seen` lines, after the log driver has caught up. */
async function auditSince( inst, seen ) {
	await sleep( 1000 );
	return auditEvents( inst.service ).slice( seen );
}

const refusals = ( lines ) => lines.filter( ( e ) => e.event === 'sign_in_response_refused' );
const warnings = ( lines ) => lines.filter( ( e ) => e.event === 'sign_in_response_warning' );

/** `wp vip-sso preflight --format=json` on an instance's sidecar: stdout only, parsed. */
function preflight( inst ) {
	const r = spawnSync( '/bin/sh', [ '-c', `docker compose -f "${ COMPOSE }" exec -T ${ inst.cli } wp --path=/var/www/html --allow-root vip-sso preflight --format=json` ], { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ], maxBuffer: 16 * 1024 * 1024 } );
	let report;
	expect( () => { report = JSON.parse( ( r.stdout || '' ).trim() ); }, `preflight printed one JSON object:\n${ r.stdout }\n${ r.stderr }` ).not.toThrow();
	return report;
}

/** The `idp_profile` the config check reports (plan 0.15.0 section 5, PA-vip-sso-184). */
function idpProfile( inst ) {
	const config = preflight( inst ).checks.filter( ( c ) => c.id === 'config' );
	expect( config, 'the config check is present once' ).toHaveLength( 1 );
	expect( config[ 0 ].detail && config[ 0 ].detail.idp_profile, 'the config check carries idp_profile' ).toBeTruthy();
	return config[ 0 ].detail.idp_profile;
}

/** Expect a refused sign-in: the uniform 400 page, no auth cookie. */
async function expectUniformRefusal( page, acs ) {
	expect( acs.status(), 'a refused sign-in is a client error' ).toBe( 400 );
	await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
	expect( await loggedIn( page.context() ), 'no auth cookie' ).toBe( false );
}

/** Expect an accepted sign-in: wp-admin with the admin bar and an auth cookie. */
async function expectSignedIn( page, acs ) {
	expect( acs.status(), 'ACS POST accepted' ).toBeLessThan( 400 );
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	expect( await loggedIn( page.context() ) ).toBe( true );
}

module.exports = {
	INSTANCES,
	IDP_PORT,
	UNIFORM,
	ENTRA_TENANT,
	sleep,
	idpOrigin,
	setMode,
	resetMode,
	signIn,
	inflateRedirect,
	issuerOf,
	attributeNames,
	nameIdOf,
	signatureMethods,
	signedElements,
	encryptionOf,
	loggedIn,
	findUser,
	deleteUser,
	userMeta,
	setEnvOverrides,
	auditSince,
	refusals,
	warnings,
	preflight,
	idpProfile,
	expectUniformRefusal,
	expectSignedIn,
	auditEvents,
	wp,
	wpResult,
};
