// Pure helpers for okta.mjs (PA-vip-sso-140). Nothing here touches the network,
// the filesystem or the environment, so `node --test` can exercise it offline.

export const PREFIX = 'vip-sso-e2e-';
export const USER_DOMAIN = 'example.test';
export const ROLES = [ 'admin', 'editor', 'super' ];
export const GROUP_FOR_ROLE = { admin: 'admins', editor: 'editors', super: 'super' };
export const GROUP_ATTRIBUTE = 'groups';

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
 * SP-side URLs for one local WordPress base URL. These mirror
 * build_from_env() in src/config.php: entity ID is the site root with a
 * trailing slash, ACS is /sso/verify/, SLO is /sso/sls.
 *
 * @param {string} base e.g. http://localhost:8190
 */
export function spUrls( base ) {
	const b = base.replace( /\/+$/, '' );
	return { entityId: `${ b }/`, acs: `${ b }/sso/verify/`, slo: `${ b }/sso/sls`, metadata: `${ b }/sso/metadata/` };
}

/**
 * Body for POST/PUT /api/v1/apps (Custom SAML 2.0 app: no `name`, Okta assigns one).
 *
 * @param {string} key  App key (single, network, site-a, site-b).
 * @param {string} base Local WordPress base URL the app signs in to.
 * @param {{ slo?: boolean }} [opts] slo false omits the SLO block.
 */
export function buildSamlAppBody( key, base, opts = {} ) {
	const sp = spUrls( base );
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
		],
	};
	if ( opts.slo !== false ) {
		signOn.slo = { enabled: true, issuer: sp.entityId, logoutUrl: sp.slo };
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
	out.settings = { ...( existing.settings || {} ), signOn: { ...( ( existing.settings || {} ).signOn || {} ), ...desired.settings.signOn } };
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
