// Pure helpers for okta.mjs (PA-vip-sso-140). Nothing here touches the network,
// the filesystem or the environment, so `node --test` can exercise it offline.
import { createHash } from 'node:crypto';

export const PREFIX = 'vip-sso-e2e-';
export const USER_DOMAIN = 'example.test';
export const ROLES = [ 'admin', 'editor', 'super' ];
// PA-vip-sso-149: a fourth user in no group and assigned to no app.
export const UNASSIGNED = 'unassigned';
export const USER_KEYS = [ ...ROLES, UNASSIGNED ];
export const GROUP_FOR_ROLE = { admin: 'admins', editor: 'editors', super: 'super' };
export const GROUP_ATTRIBUTE = 'groups';
// PA-vip-sso-155: the SAML attribute names the plugin maps to first_name and
// last_name by default (get_attribute_map() in the upstream plugin), and the
// Okta expressions that fill them.
export const NAME_ATTRIBUTES = [
	{ name: 'firstName', expression: 'user.firstName' },
	{ name: 'lastName', expression: 'user.lastName' },
];
const ATTR_NAMESPACE = 'urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified';

const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:okta|oktapreview)\.com$/;

/**
 * Accept only a bare `<label>.okta.com` or `<label>.oktapreview.com` host name.
 * No scheme, port, path, userinfo or whitespace. Returns the lower-cased host.
 *
 * @param {unknown} host Raw OKTA_ORG_HOST value.
 * @returns {string}
 */
export function assertOktaHost( host ) {
	if ( typeof host !== 'string' || host === '' ) {
		throw new Error( 'OKTA_ORG_HOST is missing' );
	}
	const h = host.trim().toLowerCase();
	if ( ! HOST_RE.test( h ) ) {
		throw new Error( 'OKTA_ORG_HOST must be a bare *.okta.com or *.oktapreview.com host name' );
	}
	return h;
}

export const isE2eName = ( name ) => typeof name === 'string' && name.startsWith( PREFIX );

export const isE2eUser = ( login ) =>
	typeof login === 'string' && login.startsWith( PREFIX ) && login.endsWith( '@' + USER_DOMAIN );

/**
 * Keep only fixtures this suite owns. `nameOf` picks the name field.
 *
 * @template T
 * @param {T[]} items Okta objects.
 * @param {(item: T) => string} nameOf Name accessor.
 * @returns {T[]}
 */
export const filterE2e = ( items, nameOf ) => ( items || [] ).filter( ( i ) => isE2eName( nameOf( i ) ) );

export const userLogin = ( role ) => `${ PREFIX }${ role }@${ USER_DOMAIN }`;
export const groupName = ( role ) => `${ PREFIX }${ GROUP_FOR_ROLE[ role ] }`;
export const appLabel = ( key ) => `${ PREFIX }${ key }`;
export const POLICY_NAME = `${ PREFIX }password-only`;

/**
 * SP-side URLs for one local WordPress base URL. These mirror the plugin's
 * canonical form since PA-vip-sso-152: entity ID is the site root with a
 * trailing slash, ACS is /sso/verify with NO trailing slash, SLO is /sso/sls.
 * The ACS is also registered with a trailing slash on request (the variant the
 * Recipient check must keep accepting).
 *
 * @param {string} base e.g. http://localhost:8190
 * @param {{ acsSlash?: boolean }} [opts] acsSlash true: the ACS ends in a slash.
 */
export function spUrls( base, opts = {} ) {
	const b = base.replace( /\/+$/, '' );
	return { entityId: `${ b }/`, acs: `${ b }/sso/verify${ opts.acsSlash ? '/' : '' }`, slo: `${ b }/sso/sls`, metadata: `${ b }/sso/metadata/` };
}

/** Attribute statements that send the user's first and last name (PA-vip-sso-153 reads them). */
export const nameAttributeStatements = () =>
	NAME_ATTRIBUTES.map( ( a ) => ( { type: 'EXPRESSION', name: a.name, namespace: ATTR_NAMESPACE, values: [ a.expression ] } ) );

/** True when the app reports both name attribute statements with the expected expressions. */
export const hasNameAttributes = ( app ) => {
	const list = ( app && app.settings && app.settings.signOn && app.settings.signOn.attributeStatements ) || [];
	return NAME_ATTRIBUTES.every( ( a ) => list.some( ( s ) => s && s.name === a.name && Array.isArray( s.values ) && s.values.includes( a.expression ) ) );
};

/** `slash`, `noslash` or `other` for the ACS an app is registered with (ssoAcsUrl, recipient and destination must agree). */
export function acsForm( app, base ) {
	const so = ( app && app.settings && app.settings.signOn ) || {};
	const want = { slash: spUrls( base, { acsSlash: true } ).acs, noslash: spUrls( base ).acs };
	for ( const form of [ 'slash', 'noslash' ] ) {
		if ( [ so.ssoAcsUrl, so.recipient, so.destination ].every( ( u ) => u === want[ form ] ) ) {
			return form;
		}
	}
	return 'other';
}

/**
 * A copy of an existing app with its ACS, recipient and destination set to the
 * slash or no-slash form. Nothing else changes.
 *
 * @param {any} app Existing app object from Okta.
 * @param {string} base Local WordPress base URL.
 * @param {boolean} slash True registers the trailing-slash form.
 */
export function withAcs( app, base, slash ) {
	const acs = spUrls( base, { acsSlash: slash } ).acs;
	const out = { ...app, settings: { ...( app.settings || {} ) } };
	out.settings.signOn = { ...( ( app.settings || {} ).signOn || {} ), ssoAcsUrl: acs, recipient: acs, destination: acs };
	return out;
}

/**
 * ASSUMPTION (to confirm on the first run): Okta's published Apps API model
 * (SamlApplicationSettingsSignOn) lists slo, participateSlo and spCertificate
 * but not assertion encryption. The admin console stores it as
 * settings.signOn.assertionEncryption { enabled, encryptionAlgorithm,
 * keyTransportAlgorithm, x5c }; those names are not in the public reference.
 * okta.mjs sends them best effort, reads the app back, and says plainly if
 * Okta did not keep them (the manual path in README.md stays).
 *
 * @param {string} cert Bare base64 SP certificate.
 */
export const encryptionBlock = ( cert ) => ( {
	enabled: true,
	encryptionAlgorithm: 'AES256_GCM',
	keyTransportAlgorithm: 'RSA_OAEP',
	x5c: [ cert ],
} );

/**
 * Bare base64 body of a PEM certificate file; throws when it is not one.
 *
 * @param {string} pem Contents of .state/sp.crt.
 */
export function parseSpCert( pem ) {
	if ( ! /-----BEGIN CERTIFICATE-----/.test( String( pem ) ) ) {
		throw new Error( 'sp.crt is not a PEM certificate' );
	}
	const body = normalizeCert( pem );
	if ( ! /^[A-Za-z0-9+/]+={0,2}$/.test( body ) || body.length < 200 ) {
		throw new Error( 'sp.crt is not a PEM certificate' );
	}
	return body;
}

/** First app launch link (`_links.appLinks[0].href`), or '' when absent or off the org host. */
export function launchLink( app, host ) {
	const links = app && app._links && app._links.appLinks;
	const href = Array.isArray( links ) && links[ 0 ] && links[ 0 ].href;
	if ( typeof href !== 'string' ) {
		return '';
	}
	try {
		const u = new URL( href );
		return u.protocol === 'https:' && ( ! host || u.hostname.toLowerCase() === host ) ? href : '';
	} catch {
		return '';
	}
}

/** True when the app reports assertion encryption on. */
export const encryptionEnabled = ( app ) =>
	Boolean( app && app.settings && app.settings.signOn && app.settings.signOn.assertionEncryption && app.settings.signOn.assertionEncryption.enabled === true );

/** True when the app's SP certificate is the given bare base64 certificate. */
export const hasSpCert = ( app, cert ) =>
	Boolean( cert ) && ( ( ( app && app.settings && app.settings.signOn && app.settings.signOn.spCertificate && app.settings.signOn.spCertificate.x5c ) || [] ).map( normalizeCert ).includes( cert ) );

function summarize( value ) {
	const text = JSON.stringify( value, ( key, v ) =>
		key === 'x5c' && Array.isArray( v ) ? v.map( ( c ) => 'cert:sha256:' + createHash( 'sha256' ).update( normalizeCert( c ) ).digest( 'hex' ).slice( 0, 12 ) ) : v ) ?? 'undefined';
	return text.length > 140 ? text.slice( 0, 137 ) + '...' : text;
}

/**
 * What a PUT would change: the label and every settings.signOn key whose value
 * differs. Certificates print as a short fingerprint, never in full.
 *
 * @returns {string[]} One line per change (empty when nothing changes).
 */
export function diffSignOn( before, after ) {
	const lines = [];
	if ( before.label !== after.label ) {
		lines.push( `label: ${ summarize( before.label ) } -> ${ summarize( after.label ) }` );
	}
	const a = ( before.settings && before.settings.signOn ) || {};
	const b = ( after.settings && after.settings.signOn ) || {};
	for ( const key of [ ...new Set( [ ...Object.keys( a ), ...Object.keys( b ) ] ) ].sort() ) {
		if ( JSON.stringify( a[ key ] ) !== JSON.stringify( b[ key ] ) ) {
			lines.push( `signOn.${ key }: ${ summarize( a[ key ] ) } -> ${ summarize( b[ key ] ) }` );
		}
	}
	return lines;
}

/**
 * Body for POST/PUT /api/v1/apps (Custom SAML 2.0 app: no `name`, Okta assigns one).
 *
 * @param {string} key  App key (single, network, site-a, site-b).
 * @param {string} base Local WordPress base URL the app signs in to.
 * @param {{ slo?: boolean, spCert?: string, encryption?: boolean, acsSlash?: boolean }} [opts] slo false omits the SLO block.
 *   acsSlash true registers the ACS (and recipient and destination) with a
 *   trailing slash; the default is the canonical form without one.
 *   spCert (bare base64 of the SP certificate, PA-vip-sso-149) is sent as
 *   settings.signOn.spCertificate.x5c next to `slo`: Okta refuses SLO without
 *   an SP signing certificate. encryption true also asks for assertion
 *   encryption (settings.signOn.assertionEncryption; see ENCRYPTION_BLOCK).
 */
export function buildSamlAppBody( key, base, opts = {} ) {
	const sp = spUrls( base, { acsSlash: opts.acsSlash === true } );
	const signOn = {
		ssoAcsUrl: sp.acs,
		recipient: sp.acs,
		destination: sp.acs,
		audience: sp.entityId,
		subjectNameIdTemplate: '${user.email}',
		subjectNameIdFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
		responseSigned: true,
		assertionSigned: true,
		signatureAlgorithm: 'RSA_SHA256',
		digestAlgorithm: 'SHA256',
		honorForceAuthn: true,
		authnContextClassRef: 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport',
		attributeStatements: [
			{
				type: 'GROUP',
				name: GROUP_ATTRIBUTE,
				namespace: 'urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified',
				filterType: 'STARTS_WITH',
				filterValue: PREFIX,
			},
			// PA-vip-sso-155: the name attributes the plugin syncs at each sign-in.
			...nameAttributeStatements(),
		],
	};
	if ( opts.slo !== false ) {
		signOn.slo = { enabled: true, issuer: sp.entityId, logoutUrl: sp.slo };
	}
	if ( opts.spCert ) {
		signOn.spCertificate = { x5c: [ opts.spCert ] };
		if ( opts.encryption ) {
			signOn.assertionEncryption = encryptionBlock( opts.spCert );
		}
	}
	return {
		label: appLabel( key ),
		signOnMode: 'SAML_2_0',
		visibility: { autoSubmitToolbar: false, hide: { iOS: false, web: false } },
		accessibility: { selfService: false },
		credentials: { userNameTemplate: { template: '${source.login}', type: 'BUILT_IN' } },
		settings: { signOn },
	};
}

/**
 * Merge desired signOn settings into an existing app object for PUT (Okta's
 * PUT replaces the app, so the existing credentials, kid and links stay).
 */
export function mergeAppForUpdate( existing, desired ) {
	const out = { ...existing };
	out.label = desired.label;
	const current = ( existing.settings || {} ).signOn || {};
	const signOn = { ...current, ...desired.settings.signOn };
	// Object blocks (slo, spCertificate, assertionEncryption) merge one level
	// down, so a hand-made sub-field Okta returned is kept.
	for ( const key of [ 'slo', 'spCertificate', 'assertionEncryption' ] ) {
		if ( desired.settings.signOn[ key ] && current[ key ] && typeof current[ key ] === 'object' ) {
			signOn[ key ] = { ...current[ key ], ...desired.settings.signOn[ key ] };
		}
	}
	out.settings = { ...( existing.settings || {} ), signOn };
	if ( desired.settings.signOn.slo === undefined ) {
		delete out.settings.signOn.slo;
	}
	return out;
}

/** Body for the "password only" ACCESS_POLICY rule. */
export function buildPolicyRuleBody() {
	return {
		type: 'ACCESS_POLICY',
		name: POLICY_NAME,
		priority: 0,
		conditions: { network: { connection: 'ANYWHERE' } },
		actions: {
			appSignOn: {
				access: 'ALLOW',
				verificationMethod: {
					factorMode: '1FA',
					type: 'ASSURANCE',
					reauthenticateIn: 'PT12H',
					constraints: [ { knowledge: { types: [ 'password' ] } } ],
				},
			},
		},
	};
}

export function buildUserBody( role, password ) {
	return {
		profile: {
			firstName: 'VIP SSO',
			lastName: `E2E ${ role }`,
			email: userLogin( role ),
			login: userLogin( role ),
		},
		credentials: { password: { value: password } },
	};
}

/**
 * Random password that satisfies Okta's default policy (8+ chars, upper,
 * lower, digit, symbol). Uses the supplied byte source so callers inject
 * crypto.randomBytes and tests inject a stub.
 *
 * @param {(n: number) => Uint8Array} randomBytes Byte source.
 * @param {number} [len] Length, at least 16.
 */
export function generatePassword( randomBytes, len = 28 ) {
	const sets = [ 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '-_!#' ];
	const all = sets.join( '' );
	const n = Math.max( len, 16 );
	const bytes = randomBytes( n * 2 );
	const out = [];
	for ( let i = 0; i < sets.length; i++ ) {
		out.push( sets[ i ][ bytes[ i ] % sets[ i ].length ] );
	}
	for ( let i = sets.length; i < n; i++ ) {
		out.push( all[ bytes[ i ] % all.length ] );
	}
	// Fisher-Yates with the spare bytes so the guaranteed characters move.
	for ( let i = out.length - 1; i > 0; i-- ) {
		const j = bytes[ n + i ] % ( i + 1 );
		[ out[ i ], out[ j ] ] = [ out[ j ], out[ i ] ];
	}
	return out.join( '' );
}

const unescapeXml = ( s ) =>
	s.replace( /&lt;/g, '<' ).replace( /&gt;/g, '>' ).replace( /&quot;/g, '"' ).replace( /&apos;/g, "'" ).replace( /&amp;/g, '&' );

function attrs( tag ) {
	const out = {};
	for ( const m of tag.matchAll( /([A-Za-z_][\w.:-]*)\s*=\s*"([^"]*)"|([A-Za-z_][\w.:-]*)\s*=\s*'([^']*)'/g ) ) {
		out[ m[ 1 ] ?? m[ 3 ] ] = unescapeXml( m[ 2 ] ?? m[ 4 ] );
	}
	return out;
}

/** Strip PEM armor and whitespace, leaving the base64 body. */
export const normalizeCert = ( s ) =>
	String( s || '' ).replace( /-----(?:BEGIN|END) CERTIFICATE-----/g, '' ).replace( /\s+/g, '' );

const HTTP_POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
const HTTP_REDIRECT = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';

/**
 * Parse an IdP metadata document (namespace-prefix tolerant, no XML library).
 * Signing certs: every KeyDescriptor that is not use="encryption".
 *
 * @param {string} xml IdP metadata.
 * @returns {{ issuer: string, ssoUrl: string, ssoUrlRedirect: string, sloUrl: string, certs: string[] }}
 */
export function parseSamlMetadata( xml ) {
	if ( typeof xml !== 'string' || ! /EntityDescriptor/.test( xml ) ) {
		throw new Error( 'not SAML metadata' );
	}
	const ed = xml.match( /<(?:[\w.-]+:)?EntityDescriptor\b[^>]*>/ );
	const issuer = ed ? attrs( ed[ 0 ] ).entityID || '' : '';
	const services = ( name ) =>
		[ ...xml.matchAll( new RegExp( `<(?:[\\w.-]+:)?${ name }\\b[^>]*>`, 'g' ) ) ].map( ( m ) => attrs( m[ 0 ] ) );
	const sso = services( 'SingleSignOnService' );
	const slo = services( 'SingleLogoutService' );
	const pick = ( list, binding ) => ( list.find( ( s ) => s.Binding === binding ) || {} ).Location || '';
	const certs = [];
	for ( const m of xml.matchAll( /<(?:[\w.-]+:)?KeyDescriptor\b([^>]*)>([\s\S]*?)<\/(?:[\w.-]+:)?KeyDescriptor>/g ) ) {
		if ( attrs( '<x ' + m[ 1 ] + '>' ).use === 'encryption' ) {
			continue;
		}
		for ( const c of m[ 2 ].matchAll( /<(?:[\w.-]+:)?X509Certificate>([\s\S]*?)<\/(?:[\w.-]+:)?X509Certificate>/g ) ) {
			const body = normalizeCert( c[ 1 ] );
			if ( body && ! certs.includes( body ) ) {
				certs.push( body );
			}
		}
	}
	return {
		issuer,
		ssoUrl: pick( sso, HTTP_POST ) || pick( sso, HTTP_REDIRECT ),
		ssoUrlRedirect: pick( sso, HTTP_REDIRECT ),
		sloUrl: pick( slo, HTTP_REDIRECT ) || pick( slo, HTTP_POST ),
		certs,
	};
}

/** Next-page URL from an Okta `Link` header, or null. */
export function parseNextLink( header ) {
	if ( ! header ) {
		return null;
	}
	for ( const part of String( header ).split( /,\s*(?=<)/ ) ) {
		const m = part.match( /<([^>]+)>\s*;\s*rel="next"/ );
		if ( m ) {
			return m[ 1 ];
		}
	}
	return null;
}

/** Remove secrets from text bound for output. Longest secret first. */
export function redact( text, secrets ) {
	let out = String( text ?? '' );
	for ( const s of [ ...( secrets || [] ) ].filter( ( x ) => x && x.length >= 6 ).sort( ( a, b ) => b.length - a.length ) ) {
		out = out.split( s ).join( '[redacted]' );
	}
	return out;
}

/**
 * Per-app isolation facts the suite relies on: issuer, SSO URL and signing cert
 * must all differ between apps. Returns a list of problems (empty when fine).
 *
 * @param {Record<string, { issuer: string, ssoUrl: string, certs: string[] }>} apps State apps.
 */
export function isolationProblems( apps ) {
	const problems = [];
	for ( const field of [ 'issuer', 'ssoUrl' ] ) {
		const seen = new Map();
		for ( const [ key, a ] of Object.entries( apps ) ) {
			if ( seen.has( a[ field ] ) ) {
				problems.push( `${ key } and ${ seen.get( a[ field ] ) } share the same ${ field }` );
			}
			seen.set( a[ field ], key );
		}
	}
	const seenCert = new Map();
	for ( const [ key, a ] of Object.entries( apps ) ) {
		const c = ( a.certs || [] )[ 0 ];
		if ( c && seenCert.has( c ) ) {
			problems.push( `${ key } and ${ seenCert.get( c ) } share the same signing certificate` );
		}
		if ( c ) {
			seenCert.set( c, key );
		}
	}
	return problems;
}

/** True when an Okta error on a policy step means "this plan or org cannot do it". */
export function isPolicyForbidden( status, code ) {
	return [ 400, 403, 404, 405 ].includes( status ) || [ 'E0000015', 'E0000038', 'E0000022' ].includes( code );
}
