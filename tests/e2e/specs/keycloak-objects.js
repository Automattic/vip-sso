// @ts-check
const crypto = require( 'crypto' );
const { expect } = require( '@playwright/test' );
const { KC, kcAdminToken, setUserGroups } = require( './helpers' );

/**
 * Keycloak objects the 0.13.0 specs make for themselves (PA-vip-sso-165): users in
 * realm `vip-e2e`, a client for a WordPress site the realm export does not know,
 * the realm's signing certificates and the IdP descriptor. Not a spec file.
 *
 * Every function takes the request context the calling spec owns. A spec makes
 * that context with `request.newContext()` (the `request` export of
 * @playwright/test) in beforeAll and disposes it in afterAll, so the objects are
 * made and removed on a context that outlives each test, and every cleanup step
 * of the spec runs on its own (one failure must not skip the rest).
 */

const REALM = 'vip-e2e';
const PASSWORD = 'editor-pass';

async function kc( request, method, apiPath, data ) {
	const headers = { Authorization: `Bearer ${ await kcAdminToken( request ) }` };
	return request.fetch( `${ KC }/admin/realms/${ REALM }${ apiPath }`, { method, headers, data } );
}

/** Delete the realm's user of this name, if there is one. Never throws on a missing user. */
async function deleteKcUser( request, username ) {
	const found = await ( await kc( request, 'GET', `/users?username=${ encodeURIComponent( username ) }&exact=true` ) ).json();
	for ( const user of found ) {
		await kc( request, 'DELETE', `/users/${ user.id }` );
	}
}

/**
 * Create a realm user with the fixture password, no realm roles and the given groups.
 * A user made through the admin API gets the realm's default-roles composite, which the
 * role-list mapper sends as several `Role` attributes, and php-saml refuses an assertion
 * with a repeated attribute name; the users of the realm export have none.
 */
async function createKcUser( request, username, email, groups ) {
	await deleteKcUser( request, username );
	const created = await kc( request, 'POST', '/users', {
		username,
		email,
		firstName: 'Zed',
		lastName: 'Tester',
		enabled: true,
		emailVerified: true,
		credentials: [ { type: 'password', value: PASSWORD, temporary: false } ],
	} );
	expect( created.status(), `Keycloak created ${ username }` ).toBe( 201 );
	const [ user ] = await ( await kc( request, 'GET', `/users?username=${ encodeURIComponent( username ) }&exact=true` ) ).json();
	const mapped = await ( await kc( request, 'GET', `/users/${ user.id }/role-mappings/realm` ) ).json();
	if ( mapped.length ) {
		const removed = await kc( request, 'DELETE', `/users/${ user.id }/role-mappings/realm`, mapped );
		expect( removed.ok(), `remove the default roles of ${ username }` ).toBe( true );
	}
	await setUserGroups( request, username, groups );
}

/** The client shape keycloak/realm-export.json uses for the other instances (the one cross-idp-refusal.spec.js makes). */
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

async function deleteSiteClient( request, base ) {
	const found = await ( await kc( request, 'GET', `/clients?clientId=${ encodeURIComponent( `${ base }/` ) }` ) ).json();
	for ( const client of found ) {
		await kc( request, 'DELETE', `/clients/${ client.id }` );
	}
}

async function createSiteClient( request, base ) {
	await deleteSiteClient( request, base );
	const created = await kc( request, 'POST', '/clients', siteClient( base ) );
	expect( created.ok(), `create the realm client for ${ base }` ).toBe( true );
}

/**
 * The realm's RS256 signing certificates (base64 as the admin API lists them): the active one, and the
 * others. run.sh stages a second key ("e2e-rotation") so there is always one other.
 */
async function signingCerts( request ) {
	const keys = await ( await kc( request, 'GET', '/keys' ) ).json();
	const sig = keys.keys.filter( ( k ) => 'RS256' === k.algorithm && ( ! k.use || 'SIG' === k.use ) && k.certificate );
	const active = sig.find( ( k ) => k.kid === keys.active.RS256 );
	expect( active, 'the realm has an active RS256 signing key' ).toBeTruthy();
	return {
		active: String( active.certificate ),
		others: sig.filter( ( k ) => k.kid !== active.kid ).map( ( k ) => String( k.certificate ) ),
	};
}

/** The staged rotation key's provider component (run.sh creates it, priority 50, so it is not active). */
async function rotationComponent( request ) {
	const comps = await ( await kc( request, 'GET', '/components?type=org.keycloak.keys.KeyProvider' ) ).json();
	return comps.find( ( c ) => 'e2e-rotation' === c.name );
}

/** Set the staged key's priority: 200 makes it the realm's active signing key, 50 puts the original one back. */
async function setRotationPriority( request, priority ) {
	const component = await rotationComponent( request );
	expect( component, 'run.sh staged the e2e-rotation key' ).toBeTruthy();
	component.config.priority = [ String( priority ) ];
	const r = await kc( request, 'PUT', `/components/${ component.id }`, component );
	expect( r.ok(), `set the e2e-rotation priority to ${ priority }` ).toBe( true );
}

/** The realm's live IdP descriptor. */
async function descriptor( request ) {
	const r = await request.get( `${ KC }/realms/${ REALM }/protocol/saml/descriptor` );
	expect( r.ok(), 'the realm descriptor answers' ).toBe( true );
	const xml = await r.text();
	expect( xml ).toContain( 'EntityDescriptor' );
	return xml;
}

/**
 * The descriptor with exactly the signing KeyDescriptors holding `certs`, in that order, and no encryption key.
 * The first listed is the primary certificate php-saml hands the plugin; the rest are metadata extras.
 */
function descriptorWithCerts( xml, certs ) {
	const blocks = xml.match( /<md:KeyDescriptor\b[\s\S]*?<\/md:KeyDescriptor>/g ) || [];
	const byCert = new Map();
	for ( const block of blocks ) {
		const m = block.match( /<ds:X509Certificate>([^<]+)<\/ds:X509Certificate>/ );
		if ( m && 'signing' === ( block.match( /use="(\w+)"/ ) || [] )[ 1 ] ) {
			byCert.set( m[ 1 ].trim(), block );
		}
	}
	const chosen = certs.map( ( cert ) => byCert.get( cert ) );
	expect( chosen.every( Boolean ), 'the descriptor lists every requested signing certificate' ).toBe( true );
	const stripped = xml.replace( /<md:KeyDescriptor\b[\s\S]*?<\/md:KeyDescriptor>/g, '' );
	const opened = stripped.replace( /(<md:IDPSSODescriptor\b[^>]*>)/, `$1${ chosen.join( '' ) }` );
	expect( opened, 'the keys went into the IDPSSODescriptor' ).not.toBe( stripped );
	return opened;
}

/** The SHA-256 fingerprint of a certificate (base64 DER body), as the plugin records it. */
function fingerprint( certBody ) {
	return crypto.createHash( 'sha256' ).update( Buffer.from( certBody.replace( /\s+/g, '' ), 'base64' ) ).digest( 'hex' );
}

/** The last line of a wp-cli run that prints one value. */
const lastLine = ( out ) => out.trim().split( '\n' ).pop().trim();

module.exports = {
	REALM,
	PASSWORD,
	kc,
	createKcUser,
	deleteKcUser,
	siteClient,
	createSiteClient,
	deleteSiteClient,
	signingCerts,
	setRotationPriority,
	descriptor,
	descriptorWithCerts,
	fingerprint,
	lastLine,
};
