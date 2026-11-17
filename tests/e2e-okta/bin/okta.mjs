#!/usr/bin/env node
// Okta fixtures for the opt-in Okta e2e suite (PA-vip-sso-140).
//
//   okta.mjs setup [--acs-slash]            create or update every vip-sso-e2e-* fixture, write the state file
//                                           (--acs-slash registers every ACS with a trailing slash)
//   okta.mjs acs <app> slash|noslash        re-register one app's ACS, recipient and destination (PA-vip-sso-155)
//   okta.mjs teardown                       delete every vip-sso-e2e-* fixture and the state file
//   okta.mjs status                         list what exists (names and ids only)
//   okta.mjs refresh                        re-read every app's metadata and launch link (read-only)
//   okta.mjs metadata <app>                 print the app's metadata (no kid) as JSON: issuer and certs
//   okta.mjs rotate <app> generate|activate|restore
//                                           signing certificate rotation for one app
//
// PA-vip-sso-149: when tests/e2e-okta/.state/sp.crt exists, setup sends it as
// settings.signOn.spCertificate.x5c next to settings.signOn.slo, so every app
// gets single logout (Okta refuses SLO without an SP signing certificate), and
// asks for assertion encryption on `single` only (settings.signOn.assertionEncryption,
// see okta-lib.mjs). A fourth user, vip-sso-e2e-unassigned@example.test, is in no
// group and assigned to no app. The first app link (_links.appLinks[0].href)
// is stored as launchUrl for the IdP-initiated sign-in spec.
//
// PA-vip-sso-155: every app also sends the user's first and last name as the
// attribute statements firstName (user.firstName) and lastName (user.lastName),
// and registers the canonical ACS without a trailing slash (PA-vip-sso-152).
// `acs` flips one app between the two forms for the ACS-slash spec.
//
// Needs OKTA_ORG_HOST and OKTA_API_TOKEN in the environment (bin/env.sh fills
// them from bw-secret). This is the ONLY test code allowed to make outbound
// requests, and only to https://$OKTA_ORG_HOST (a *.okta.com or
// *.oktapreview.com host). It never runs from composer test, tests/e2e/run.sh
// or CI. It prints names and ids, never a password or the token.
//
// Okta Management API endpoints used (all under https://$OKTA_ORG_HOST):
//   GET    /api/v1/apps?q=vip-sso-e2e-                (and filter=status eq "INACTIVE")
//   POST   /api/v1/apps                               create Custom SAML 2.0 app (no name field)
//   GET    /api/v1/apps/{id}                          read app (credentials.signing.kid)
//   PUT    /api/v1/apps/{id}                          update app, switch signing kid, switch ACS form
//   POST   /api/v1/apps/{id}/lifecycle/deactivate     teardown
//   DELETE /api/v1/apps/{id}                          teardown
//   GET    /api/v1/apps/{id}/sso/saml/metadata?kid=   IdP metadata: issuer, SSO/SLO URL, certs
//   GET    /api/v1/apps/{id}/users/{uid}              is the user assigned (unassigned user check)
//   DELETE /api/v1/apps/{id}/users/{uid}              unassign (unassigned user only)
//   POST   /api/v1/apps/{id}/credentials/keys/generate?validityYears=10   rotation
//   POST   /api/v1/apps/{id}/users                    assign user (id, scope USER)
//   PUT    /api/v1/apps/{id}/policies/{policyId}      assign authentication policy
//   GET    /api/v1/groups?q=vip-sso-e2e-
//   POST   /api/v1/groups
//   DELETE /api/v1/groups/{id}
//   PUT    /api/v1/groups/{gid}/users/{uid}           add member
//   DELETE /api/v1/groups/{gid}/users/{uid}           remove member
//   GET    /api/v1/users/{login}                      lookup by login
//   GET    /api/v1/users?search=profile.login sw "vip-sso-e2e-"
//   GET    /api/v1/users/{id}/groups
//   POST   /api/v1/users?activate=true                create user with password
//   POST   /api/v1/users/{id}                         partial update (set password)
//   POST   /api/v1/users/{id}/lifecycle/deactivate    teardown
//   DELETE /api/v1/users/{id}                         teardown (second DELETE after deactivate)
//   GET    /api/v1/policies?type=ACCESS_POLICY        authentication policies
//   POST   /api/v1/policies                           create policy
//   GET|POST|PUT /api/v1/policies/{id}/rules[/{rid}]  password-only rule
//   DELETE /api/v1/policies/{id}                      teardown

import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
	GROUP_ATTRIBUTE, POLICY_NAME, PREFIX, ROLES, UNASSIGNED, USER_KEYS,
	acsForm, hasNameAttributes, withAcs,
	appLabel, assertOktaHost, buildPolicyRuleBody, buildSamlAppBody, buildUserBody, diffSignOn, encryptionEnabled, filterE2e, generatePassword,
	groupName, hasSpCert, isE2eName, isE2eUser, isPolicyForbidden, isolationProblems, launchLink, mergeAppForUpdate, normalizeCert,
	parseNextLink, parseSamlMetadata, parseSpCert, redact, spUrls, userLogin,
} from './okta-lib.mjs';

/*
 * Local WordPress instances each Okta SAML app signs in to. PA-141 (the
 * Playwright suite and its run.sh / compose project `e2e-okta`) must publish
 * these exact base URLs, or change them here. The Okta suite has its own ports
 * so it never collides with the Keycloak stack (8090-8102).
 *
 *   key      instance                           ACS (audience / SLO derive the same way)
 *   single   single site                        http://localhost:8190/sso/verify
 *   network  multisite network, main site       http://localhost:8194/sso/verify
 *            (sub.localhost:8194 delegates to the main-site ACS, so no app of its own)
 *   site-a   per-site multisite, main site      http://localhost:8200/sso/verify
 *   site-b   per-site multisite, subsite        http://sub.localhost:8200/sso/verify
 *
 * Per app: audience / SP entity ID = <base>/, ACS = <base>/sso/verify (no
 * trailing slash since PA-vip-sso-152), SLO = <base>/sso/sls. These are the
 * plugin defaults (build_from_env() in src/config.php). The values are also written into the state file (spEntityId,
 * spAcs, spSlo), so PA-141 can read them from there instead of repeating them.
 */
export const SITES = {
	single: { base: 'http://localhost:8190' },
	network: { base: 'http://localhost:8194' },
	'site-a': { base: 'http://localhost:8200' },
	'site-b': { base: 'http://sub.localhost:8200' },
};

const HERE = dirname( fileURLToPath( import.meta.url ) );
export const STATE_DIR = join( HERE, '..', '.state' );
export const STATE_FILE = join( STATE_DIR, 'okta.json' );
export const SP_CERT_FILE = join( STATE_DIR, 'sp.crt' );
const STATE_VERSION = 1;

class OktaError extends Error {
	constructor( status, code, message ) {
		super( message );
		this.status = status;
		this.code = code;
	}
}

// ---------------------------------------------------------------------------
// HTTP client: one origin only, token never leaves the Authorization header.
// ---------------------------------------------------------------------------

function makeClient( host, token ) {
	const origin = `https://${ host }`;
	const secrets = [ token ];

	function toUrl( pathOrUrl ) {
		const url = new URL( pathOrUrl, origin );
		if ( url.origin !== origin ) {
			throw new Error( 'refusing a request outside the configured Okta org' );
		}
		return url;
	}

	async function raw( method, pathOrUrl, { body, accept = 'application/json', tolerate = [] } = {} ) {
		const url = toUrl( pathOrUrl );
		for ( let attempt = 0; ; attempt++ ) {
			const res = await fetch( url, {
				method,
				redirect: 'error',
				signal: AbortSignal.timeout( 30000 ),
				headers: {
					Accept: accept,
					Authorization: `SSWS ${ token }`,
					...( body === undefined ? {} : { 'Content-Type': 'application/json' } ),
				},
				body: body === undefined ? undefined : JSON.stringify( body ),
			} );
			if ( res.status === 429 && attempt < 3 ) {
				const reset = Number( res.headers.get( 'x-rate-limit-reset' ) ) * 1000;
				const wait = Math.min( 60000, Math.max( 1000, reset - Date.now() + 500 || 2000 ) );
				await new Promise( ( r ) => setTimeout( r, wait ) );
				continue;
			}
			const text = await res.text();
			if ( res.ok || tolerate.includes( res.status ) ) {
				return { status: res.status, text, headers: res.headers };
			}
			let code = '';
			let summary = '';
			try {
				const j = JSON.parse( text );
				code = j.errorCode || '';
				summary = [ j.errorSummary, ...( j.errorCauses || [] ).map( ( c ) => c.errorSummary ) ].filter( Boolean ).join( '; ' );
			} catch {
				// Non-JSON error body: report the status only.
			}
			throw new OktaError( res.status, code, redact( `${ method } ${ url.pathname } -> ${ res.status } ${ code } ${ summary }`.trim(), secrets ) );
		}
	}

	const json = async ( method, path, opts ) => {
		const r = await raw( method, path, opts );
		// A tolerated error status (for example a 404 lookup) means "nothing there".
		return r.status < 400 && r.text ? JSON.parse( r.text ) : null;
	};

	async function list( path ) {
		const out = [];
		let next = path;
		while ( next ) {
			const r = await raw( 'GET', next );
			out.push( ...( r.text ? JSON.parse( r.text ) : [] ) );
			next = parseNextLink( r.headers.get( 'link' ) );
		}
		return out;
	}

	return {
		secrets,
		host,
		get: ( p, o ) => json( 'GET', p, o ),
		post: ( p, b, o ) => json( 'POST', p, { ...o, body: b === undefined ? {} : b } ),
		put: ( p, b, o ) => json( 'PUT', p, { ...o, body: b === undefined ? {} : b } ),
		del: ( p, o ) => raw( 'DELETE', p, o ),
		text: async ( p ) => ( await raw( 'GET', p, { accept: 'application/xml' } ) ).text,
		list,
	};
}

// ---------------------------------------------------------------------------
// State file
// ---------------------------------------------------------------------------

function readState() {
	if ( ! existsSync( STATE_FILE ) ) {
		return null;
	}
	try {
		return JSON.parse( readFileSync( STATE_FILE, 'utf8' ) );
	} catch {
		throw new Error( `state file ${ STATE_FILE } is not valid JSON; remove it or run teardown` );
	}
}

function writeState( state ) {
	mkdirSync( STATE_DIR, { recursive: true, mode: 0o700 } );
	const tmp = `${ STATE_FILE }.${ process.pid }.tmp`;
	writeFileSync( tmp, JSON.stringify( state, null, 2 ) + '\n', { mode: 0o600 } );
	chmodSync( tmp, 0o600 );
	renameSync( tmp, STATE_FILE );
}

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

const say = ( line ) => process.stdout.write( line + '\n' );
const warn = ( line ) => process.stderr.write( line + '\n' );
const q = ( params ) => new URLSearchParams( params ).toString();

async function findApps( c ) {
	const seen = new Map();
	for ( const extra of [ {}, { filter: 'status eq "INACTIVE"' } ] ) {
		for ( const a of await c.list( `/api/v1/apps?${ q( { q: PREFIX, limit: '200', ...extra } ) }` ) ) {
			seen.set( a.id, a );
		}
	}
	return filterE2e( [ ...seen.values() ], ( a ) => a.label );
}

const findGroups = async ( c ) =>
	filterE2e( await c.list( `/api/v1/groups?${ q( { q: PREFIX, limit: '200' } ) }` ), ( g ) => g.profile && g.profile.name );

async function findUsers( c ) {
	const seen = new Map();
	for ( const u of await c.list( `/api/v1/users?${ q( { search: `profile.login sw "${ PREFIX }"`, limit: '200' } ) }` ) ) {
		seen.set( u.id, u );
	}
	// Search is eventually consistent; look the known logins up directly too.
	for ( const role of USER_KEYS ) {
		const r = await c.get( `/api/v1/users/${ encodeURIComponent( userLogin( role ) ) }`, { tolerate: [ 404 ] } );
		if ( r && r.id ) {
			seen.set( r.id, r );
		}
	}
	return [ ...seen.values() ].filter( ( u ) => isE2eUser( u.profile && u.profile.login ) );
}

async function findPolicies( c ) {
	return filterE2e( await c.list( `/api/v1/policies?${ q( { type: 'ACCESS_POLICY' } ) }` ), ( p ) => p.name );
}

async function appMetadata( c, app, kid ) {
	const xml = await c.text( `/api/v1/apps/${ app.id }/sso/saml/metadata?${ q( kid ? { kid } : {} ) }` );
	return parseSamlMetadata( xml );
}

const signingKid = ( app ) => ( app.credentials && app.credentials.signing && app.credentials.signing.kid ) || '';

// ---------------------------------------------------------------------------
// setup
// ---------------------------------------------------------------------------

async function ensureGroups( c ) {
	const existing = await findGroups( c );
	const out = {};
	for ( const role of ROLES ) {
		const name = groupName( role );
		let g = existing.find( ( x ) => x.profile.name === name );
		if ( ! g ) {
			g = await c.post( '/api/v1/groups', { profile: { name, description: 'vip-sso e2e fixture, safe to delete' } } );
			say( `group created: ${ name } ${ g.id }` );
		} else {
			say( `group reused: ${ name } ${ g.id }` );
		}
		out[ role ] = { id: g.id, name };
	}
	return out;
}

async function ensurePolicy( c, notes ) {
	try {
		let policy = ( await findPolicies( c ) ).find( ( p ) => p.name === POLICY_NAME );
		if ( ! policy ) {
			policy = await c.post( '/api/v1/policies', { type: 'ACCESS_POLICY', name: POLICY_NAME, description: 'vip-sso e2e: password only' } );
			say( `policy created: ${ POLICY_NAME } ${ policy.id }` );
		} else {
			say( `policy reused: ${ POLICY_NAME } ${ policy.id }` );
		}
		const rules = await c.list( `/api/v1/policies/${ policy.id }/rules` );
		const rule = rules.find( ( r ) => r.name === POLICY_NAME );
		if ( rule ) {
			await c.put( `/api/v1/policies/${ policy.id }/rules/${ rule.id }`, buildPolicyRuleBody() );
		} else {
			await c.post( `/api/v1/policies/${ policy.id }/rules`, buildPolicyRuleBody() );
		}
		return { id: policy.id, name: POLICY_NAME };
	} catch ( e ) {
		if ( e instanceof OktaError && e.status !== 401 && isPolicyForbidden( e.status, e.code ) ) {
			const note = `Authentication policy not created (${ e.status } ${ e.code || 'no code' }; the org plan or token does not allow it). Fallback: the apps keep Okta's default policy, so set each vip-sso-e2e-* app to password only in the admin console, or sign in manually.`;
			warn( note );
			notes.push( note );
			return null;
		}
		throw e;
	}
}

/** The SP certificate from .state/sp.crt as bare base64, or '' when the file does not exist. */
function readSpCert() {
	return existsSync( SP_CERT_FILE ) ? parseSpCert( readFileSync( SP_CERT_FILE, 'utf8' ) ) : '';
}

/**
 * Create or update one app. Variants are tried in order; Okta answering 400
 * moves to the next one and a note says what was dropped:
 *   with sp.crt:    SLO + SP certificate (+ encryption for `single`), then
 *                   SLO + SP certificate, then neither
 *   without sp.crt: SLO, then no SLO
 * An update prints every setting it changes before it sends the PUT, so a
 * hand-made setting is never overwritten silently.
 */
async function ensureApp( c, key, existingApps, notes, spCert, acsSlash = false ) {
	const label = appLabel( key );
	const found = existingApps.find( ( a ) => a.label === label );
	const wantEncryption = Boolean( spCert ) && key === 'single';
	const variants = spCert
		? [ { slo: true, spCert, encryption: wantEncryption, what: wantEncryption ? 'SLO, SP certificate and assertion encryption' : 'SLO and the SP certificate' } ]
		: [ { slo: true, what: 'SLO' } ];
	if ( wantEncryption ) {
		variants.push( { slo: true, spCert, encryption: false, what: 'SLO and the SP certificate (no encryption)' } );
	}
	variants.push( { slo: false, what: 'no SLO' } );
	for ( let i = 0; i < variants.length; i++ ) {
		const desired = buildSamlAppBody( key, SITES[ key ].base, { ...variants[ i ], acsSlash } );
		try {
			let app;
			if ( found ) {
				const current = await c.get( `/api/v1/apps/${ found.id }` );
				const merged = mergeAppForUpdate( current, desired );
				const changes = diffSignOn( current, merged );
				say( changes.length ? `app ${ label }: settings that change` : `app ${ label }: no settings change` );
				for ( const line of changes ) {
					say( `  ${ line }` );
				}
				app = await c.put( `/api/v1/apps/${ found.id }`, merged );
				if ( current.status === 'INACTIVE' ) {
					await c.post( `/api/v1/apps/${ found.id }/lifecycle/activate`, {} );
				}
				say( `app updated: ${ label } ${ found.id }` );
			} else {
				app = await c.post( '/api/v1/apps', desired );
				say( `app created: ${ label } ${ app.id }` );
			}
			if ( i > 0 ) {
				const note = `${ label }: Okta rejected (400) ${ variants[ i - 1 ].what }; applied ${ variants[ i ].what }.${ variants[ i ].slo ? ' Keep the manual encryption path in README.md.' : ' No Okta-side logout for this app.' }`;
				warn( note );
				notes.push( note );
			}
			return app;
		} catch ( e ) {
			if ( i < variants.length - 1 && e instanceof OktaError && e.status === 400 ) {
				continue;
			}
			throw e;
		}
	}
	throw new Error( 'no app variant left to try' );
}

async function ensureUsers( c, prior, state ) {
	const out = { ...( ( prior && prior.users ) || {} ) };
	for ( const role of USER_KEYS ) {
		const login = userLogin( role );
		let user = await c.get( `/api/v1/users/${ encodeURIComponent( login ) }`, { tolerate: [ 404 ] } );
		if ( user && user.status === 'DEPROVISIONED' ) {
			await c.del( `/api/v1/users/${ user.id }` );
			user = null;
		}
		const known = prior && prior.users && prior.users[ role ] && prior.users[ role ].password;
		let password = known;
		if ( ! user ) {
			password = generatePassword( randomBytes );
			c.secrets.push( password );
			user = await c.post( '/api/v1/users?activate=true', buildUserBody( role, password ) );
			say( `user created: ${ login } ${ user.id }` );
		} else if ( ! known ) {
			password = generatePassword( randomBytes );
			c.secrets.push( password );
			await c.post( `/api/v1/users/${ user.id }`, { credentials: { password: { value: password } } } );
			say( `user reused, password reset: ${ login } ${ user.id }` );
		} else {
			c.secrets.push( known );
			say( `user reused: ${ login } ${ user.id }` );
		}
		out[ role ] = { id: user.id, login, password, groups: [] };
		// Persist right away: a password that is not on disk is lost.
		state.users = out;
		writeState( state );
	}
	return out;
}

async function ensureMemberships( c, users, groups ) {
	for ( const role of USER_KEYS ) {
		// The unassigned user belongs to no e2e group at all.
		const want = role === UNASSIGNED ? null : groups[ role ];
		const have = ( await c.list( `/api/v1/users/${ users[ role ].id }/groups` ) ).filter( ( g ) => isE2eName( g.profile && g.profile.name ) );
		for ( const g of have ) {
			if ( ! want || g.id !== want.id ) {
				await c.del( `/api/v1/groups/${ g.id }/users/${ users[ role ].id }` );
			}
		}
		if ( want ) {
			await c.put( `/api/v1/groups/${ want.id }/users/${ users[ role ].id }` );
		}
		users[ role ].groups = want ? [ want.name ] : [];
	}
}

async function cmdSetup( c, host, acsSlash = false ) {
	const prior = readState();
	const notes = [];
	const state = { version: STATE_VERSION, generatedAt: new Date().toISOString(), orgHost: host, groupAttribute: GROUP_ATTRIBUTE, apps: {}, groups: {}, users: ( prior && prior.users ) || {}, policy: null, notes };

	state.groups = await ensureGroups( c );
	state.policy = await ensurePolicy( c, notes );

	const spCert = readSpCert();
	say( spCert ? 'sp.crt found: every app gets the SP certificate with SLO; assertion encryption is requested for single' : 'no sp.crt in .state (run tests/e2e-okta/run.sh --gen-sp first for SLO on every app)' );
	const existing = await findApps( c );
	const apps = {};
	for ( const key of Object.keys( SITES ) ) {
		const written = await ensureApp( c, key, existing, notes, spCert, acsSlash );
		// Read back what Okta kept: the PUT/POST response is not the source of truth.
		const app = await c.get( `/api/v1/apps/${ written.id }` );
		const kid = signingKid( app );
		const meta = await appMetadata( c, app, kid );
		const sp = spUrls( SITES[ key ].base, { acsSlash } );
		const prev = prior && prior.apps && prior.apps[ key ];
		apps[ key ] = {
			id: app.id,
			label: appLabel( key ),
			kid,
			issuer: meta.issuer,
			ssoUrl: meta.ssoUrl,
			ssoUrlRedirect: meta.ssoUrlRedirect,
			sloUrl: meta.sloUrl,
			certs: meta.certs,
			cert: meta.certs[ 0 ] || '',
			// Rotation fields survive a re-run so a half-finished rotation is not forgotten.
			certNew: prev && prev.certNew ? prev.certNew : null,
			certOld: prev && prev.certOld ? prev.certOld : null,
			rotation: prev && prev.rotation ? prev.rotation : { phase: 'idle', originalKid: kid, newKid: '' },
			launchUrl: launchLink( app, c.host ),
			spCertificate: hasSpCert( app, spCert ),
			assertionEncryption: encryptionEnabled( app ),
			// PA-vip-sso-155: what Okta kept of the name attributes and the ACS form.
			nameAttributes: hasNameAttributes( app ),
			acsSlash: acsForm( app, SITES[ key ].base ) === 'slash',
			spBase: SITES[ key ].base,
			spEntityId: sp.entityId,
			spAcs: sp.acs,
			spSlo: sp.slo,
		};
		// A re-run re-reads the live metadata; if the live kid is the rotated one, record it.
		if ( apps[ key ].rotation.phase === 'idle' ) {
			apps[ key ].rotation.originalKid = kid;
		}
	}
	state.apps = apps;
	writeState( state );

	state.users = await ensureUsers( c, prior, state );
	await ensureMemberships( c, state.users, state.groups );

	for ( const key of Object.keys( apps ) ) {
		for ( const role of ROLES ) {
			await c.post( `/api/v1/apps/${ apps[ key ].id }/users`, { id: state.users[ role ].id, scope: 'USER' } );
		}
		say( `users assigned: ${ appLabel( key ) } (${ ROLES.length })` );
		// The unassigned user must stay assigned to nothing.
		const stray = await c.get( `/api/v1/apps/${ apps[ key ].id }/users/${ state.users[ UNASSIGNED ].id }`, { tolerate: [ 404 ] } );
		if ( stray && stray.id ) {
			await c.del( `/api/v1/apps/${ apps[ key ].id }/users/${ state.users[ UNASSIGNED ].id }`, { tolerate: [ 404 ] } );
			say( `unassigned user removed from ${ appLabel( key ) }` );
		}
		if ( state.policy ) {
			try {
				await c.put( `/api/v1/apps/${ apps[ key ].id }/policies/${ state.policy.id }` );
			} catch ( e ) {
				if ( e instanceof OktaError && e.status !== 401 && isPolicyForbidden( e.status, e.code ) ) {
					const note = `Could not assign ${ POLICY_NAME } to ${ appLabel( key ) } (${ e.status } ${ e.code || 'no code' }). Fallback: set password only in the admin console, or sign in manually.`;
					warn( note );
					notes.push( note );
					continue;
				}
				throw e;
			}
		}
	}
	if ( state.policy ) {
		say( `policy assigned: ${ POLICY_NAME } ${ state.policy.id }` );
	}

	const problems = isolationProblems( apps );
	for ( const p of problems ) {
		warn( `isolation problem: ${ p }` );
		notes.push( `isolation problem: ${ p }` );
	}
	writeState( state );
	say( `state written: ${ STATE_FILE } (mode 0600)` );
	for ( const [ key, a ] of Object.entries( apps ) ) {
		say( `  ${ key }: issuer ${ a.issuer } sso ${ a.ssoUrl } slo ${ a.sloUrl || '(none)' } certs ${ a.certs.length } spCert ${ a.spCertificate } encryption ${ a.assertionEncryption } names ${ a.nameAttributes } acs ${ a.acsSlash ? 'slash' : 'no slash' } launch ${ a.launchUrl ? 'yes' : 'NO' }` );
	}
	const noNames = Object.entries( apps ).filter( ( [ , a ] ) => ! a.nameAttributes ).map( ( [ k ] ) => k );
	if ( noNames.length ) {
		const note = `Okta did not keep the firstName/lastName attribute statements on: ${ noNames.join( ', ' ) }. The name-sync spec skips until they are set (SAML Settings, Attribute Statements: firstName = user.firstName, lastName = user.lastName), then run refresh.`;
		warn( note );
		notes.push( note );
		writeState( state );
	}
	if ( spCert && apps.single && ! apps.single.assertionEncryption ) {
		const note = 'single: Okta does not report assertion encryption on after the update (the API may not expose it). Turn it on by hand as README.md describes, then run refresh.';
		warn( note );
		notes.push( note );
		writeState( state );
	}
}

// ---------------------------------------------------------------------------
// teardown / status
// ---------------------------------------------------------------------------

const tolerant = async ( fn ) => {
	try {
		return await fn();
	} catch ( e ) {
		if ( e instanceof OktaError && e.status !== 401 && e.status !== 403 ) {
			return null;
		}
		throw e;
	}
};

async function cmdTeardown( c ) {
	for ( const a of await findApps( c ) ) {
		if ( a.status !== 'INACTIVE' ) {
			await tolerant( () => c.post( `/api/v1/apps/${ a.id }/lifecycle/deactivate`, {} ) );
		}
		await c.del( `/api/v1/apps/${ a.id }`, { tolerate: [ 404 ] } );
		say( `app deleted: ${ a.label } ${ a.id }` );
	}
	try {
		for ( const p of await findPolicies( c ) ) {
			await c.del( `/api/v1/policies/${ p.id }`, { tolerate: [ 404 ] } );
			say( `policy deleted: ${ p.name } ${ p.id }` );
		}
	} catch ( e ) {
		if ( ! ( e instanceof OktaError ) || e.status === 401 || ! isPolicyForbidden( e.status, e.code ) ) {
			throw e;
		}
		warn( `policies not listed (${ e.status } ${ e.code || 'no code' }); skipped` );
	}
	for ( const u of await findUsers( c ) ) {
		if ( u.status !== 'DEPROVISIONED' ) {
			await tolerant( () => c.post( `/api/v1/users/${ u.id }/lifecycle/deactivate?sendEmail=false`, {} ) );
		}
		await c.del( `/api/v1/users/${ u.id }`, { tolerate: [ 404 ] } );
		say( `user deleted: ${ u.profile.login } ${ u.id }` );
	}
	for ( const g of await findGroups( c ) ) {
		await c.del( `/api/v1/groups/${ g.id }`, { tolerate: [ 404 ] } );
		say( `group deleted: ${ g.profile.name } ${ g.id }` );
	}
	if ( existsSync( STATE_FILE ) ) {
		rmSync( STATE_FILE, { force: true } );
		say( 'state file removed' );
	}
}

async function cmdStatus( c, host ) {
	say( `org: ${ host }` );
	for ( const a of await findApps( c ) ) {
		say( `app    ${ a.label }  ${ a.id }  ${ a.status }` );
	}
	for ( const g of await findGroups( c ) ) {
		say( `group  ${ g.profile.name }  ${ g.id }` );
	}
	for ( const u of await findUsers( c ) ) {
		say( `user   ${ u.profile.login }  ${ u.id }  ${ u.status }` );
	}
	try {
		for ( const p of await findPolicies( c ) ) {
			say( `policy ${ p.name }  ${ p.id }  ${ p.status }` );
		}
	} catch ( e ) {
		if ( ! ( e instanceof OktaError ) || e.status === 401 || ! isPolicyForbidden( e.status, e.code ) ) {
			throw e;
		}
		say( 'policy (not available on this org)' );
	}
	if ( existsSync( STATE_FILE ) ) {
		say( `state  ${ STATE_FILE }  mode ${ ( statSync( STATE_FILE ).mode & 0o777 ).toString( 8 ) }` );
	} else {
		say( 'state  (none)' );
	}
}

// ---------------------------------------------------------------------------
// rotate
// ---------------------------------------------------------------------------

async function setKid( c, appId, kid ) {
	const current = await c.get( `/api/v1/apps/${ appId }` );
	current.credentials = { ...( current.credentials || {} ), signing: { ...( ( current.credentials || {} ).signing || {} ), kid } };
	await c.put( `/api/v1/apps/${ appId }`, current );
}

async function refreshFromMetadata( c, entry, kid ) {
	const meta = await appMetadata( c, { id: entry.id }, kid );
	entry.kid = kid;
	entry.issuer = meta.issuer;
	entry.ssoUrl = meta.ssoUrl;
	entry.ssoUrlRedirect = meta.ssoUrlRedirect;
	entry.sloUrl = meta.sloUrl;
	entry.certs = meta.certs;
	entry.cert = meta.certs[ 0 ] || '';
}

async function cmdRotate( c, key, action ) {
	const state = readState();
	if ( ! state || ! state.apps || ! state.apps[ key ] ) {
		throw new Error( `no state for app "${ key }"; run setup first (apps: ${ Object.keys( SITES ).join( ', ' ) })` );
	}
	const entry = state.apps[ key ];
	const rot = entry.rotation || { phase: 'idle', originalKid: entry.kid, newKid: '' };
	entry.rotation = rot;

	if ( action === 'generate' ) {
		if ( rot.phase !== 'idle' ) {
			throw new Error( `rotation already ${ rot.phase } for ${ key }; run restore first` );
		}
		const created = await c.post( `/api/v1/apps/${ entry.id }/credentials/keys/generate?${ q( { validityYears: '10' } ) }` );
		const cert = normalizeCert( ( created.x5c || [] )[ 0 ] );
		if ( ! created.kid || ! cert ) {
			throw new Error( 'Okta returned no kid or certificate for the generated key' );
		}
		rot.phase = 'generated';
		rot.originalKid = entry.kid;
		rot.newKid = created.kid;
		entry.certNew = cert;
		entry.certOld = null;
		writeState( state );
		say( `rotate ${ key }: generated key ${ created.kid }; new cert stored as certNew (current signing key unchanged)` );
	} else if ( action === 'activate' ) {
		if ( rot.phase !== 'generated' ) {
			throw new Error( `nothing to activate for ${ key } (phase ${ rot.phase }); run generate first` );
		}
		const oldCert = entry.cert;
		await setKid( c, entry.id, rot.newKid );
		await refreshFromMetadata( c, entry, rot.newKid );
		entry.certOld = oldCert;
		entry.certNew = entry.cert;
		rot.phase = 'activated';
		writeState( state );
		say( `rotate ${ key }: activated key ${ rot.newKid }; certOld holds the previous cert` );
	} else if ( action === 'restore' ) {
		if ( rot.phase === 'idle' ) {
			say( `rotate ${ key }: already on the original key ${ entry.kid }` );
			return;
		}
		if ( rot.phase === 'activated' ) {
			await setKid( c, entry.id, rot.originalKid );
		}
		await refreshFromMetadata( c, entry, rot.originalKid );
		entry.certNew = null;
		entry.certOld = null;
		rot.phase = 'idle';
		rot.newKid = '';
		writeState( state );
		say( `rotate ${ key }: restored original key ${ rot.originalKid }` );
	} else {
		throw new Error( 'rotate action must be generate, activate or restore' );
	}
}

// Print one app's IdP metadata, fetched WITHOUT a kid (Okta's default for the
// app), as JSON: issuer and the signing certificates it lists. Certificates are
// public data. Read-only on the Okta side; the state file is not changed.
async function cmdMetadata( c, key ) {
	const state = readState();
	if ( ! state || ! state.apps || ! state.apps[ key ] ) {
		throw new Error( `no state for app "${ key }"; run setup first` );
	}
	const meta = await appMetadata( c, { id: state.apps[ key ].id }, '' );
	say( JSON.stringify( { issuer: meta.issuer, certs: meta.certs } ) );
}

// Re-read every app's metadata into the state file. Read-only on the Okta side:
// use it after changing an app by hand (for example turning on SLO), where a
// setup run would PUT the app and overwrite those settings.
async function cmdRefresh( c ) {
	const state = readState();
	if ( ! state || ! state.apps ) {
		throw new Error( 'no state file; run setup first' );
	}
	const spCert = readSpCert();
	for ( const [ key, entry ] of Object.entries( state.apps ) ) {
		await refreshFromMetadata( c, entry, entry.kid );
		const app = await c.get( `/api/v1/apps/${ entry.id }` );
		entry.launchUrl = launchLink( app, c.host );
		entry.spCertificate = hasSpCert( app, spCert );
		entry.assertionEncryption = encryptionEnabled( app );
		entry.nameAttributes = hasNameAttributes( app );
		entry.acsSlash = acsForm( app, SITES[ key ].base ) === 'slash';
		say( `  ${ key }: issuer ${ entry.issuer } slo ${ entry.sloUrl || '(none)' } certs ${ entry.certs.length } spCert ${ entry.spCertificate } encryption ${ entry.assertionEncryption } names ${ entry.nameAttributes } acs ${ entry.acsSlash ? 'slash' : 'no slash' } launch ${ entry.launchUrl ? 'yes' : 'NO' }` );
	}
	writeState( state );
}

// Re-register one app's ACS, recipient and destination with or without the
// trailing slash. Nothing else on the app changes. The spec that uses it
// (13-acs-slash) restores the canonical form in `finally`; setup also restores it.
async function cmdAcs( c, key, form ) {
	const state = readState();
	if ( ! state || ! state.apps || ! state.apps[ key ] ) {
		throw new Error( `no state for app "${ key }"; run setup first` );
	}
	const entry = state.apps[ key ];
	const current = await c.get( `/api/v1/apps/${ entry.id }` );
	const base = SITES[ key ].base;
	const before = acsForm( current, base );
	const next = withAcs( current, base, form === 'slash' );
	const changes = diffSignOn( current, next );
	for ( const line of changes ) {
		say( `  ${ line }` );
	}
	if ( changes.length ) {
		await c.put( `/api/v1/apps/${ entry.id }`, next );
	}
	const now = acsForm( await c.get( `/api/v1/apps/${ entry.id }` ), base );
	entry.acsSlash = now === 'slash';
	entry.spAcs = spUrls( base, { acsSlash: entry.acsSlash } ).acs;
	writeState( state );
	say( `acs ${ key }: ${ before } -> ${ now }` );
	if ( now !== form ) {
		throw new Error( `Okta did not keep the ${ form } ACS form for ${ key } (it reports ${ now })` );
	}
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

const USAGE = 'usage: okta.mjs setup [--acs-slash] | teardown | status | refresh | metadata <app> | acs <single|network|site-a|site-b> slash|noslash | rotate <single|network|site-a|site-b> generate|activate|restore';

export async function main( argv, env ) {
	const [ cmd, a1, a2 ] = argv;
	if ( ! [ 'setup', 'teardown', 'status', 'refresh', 'metadata', 'rotate', 'acs' ].includes( cmd ) ) {
		throw new Error( USAGE );
	}
	if ( cmd === 'setup' && a1 !== undefined && a1 !== '--acs-slash' ) {
		throw new Error( USAGE );
	}
	if ( cmd === 'acs' && ( ! Object.keys( SITES ).includes( a1 ) || ! [ 'slash', 'noslash' ].includes( a2 ) ) ) {
		throw new Error( USAGE );
	}
	if ( cmd === 'metadata' && ! Object.keys( SITES ).includes( a1 ) ) {
		throw new Error( USAGE );
	}
	if ( cmd === 'rotate' && ( ! Object.keys( SITES ).includes( a1 ) || ! [ 'generate', 'activate', 'restore' ].includes( a2 ) ) ) {
		throw new Error( USAGE );
	}
	const token = env.OKTA_API_TOKEN;
	if ( ! token ) {
		throw new Error( 'OKTA_API_TOKEN is missing (source tests/e2e-okta/bin/env.sh)' );
	}
	const host = assertOktaHost( env.OKTA_ORG_HOST );
	const c = makeClient( host, token );
	if ( cmd === 'setup' ) {
		await cmdSetup( c, host, a1 === '--acs-slash' );
	} else if ( cmd === 'teardown' ) {
		await cmdTeardown( c );
	} else if ( cmd === 'status' ) {
		await cmdStatus( c, host );
	} else if ( cmd === 'refresh' ) {
		await cmdRefresh( c );
	} else if ( cmd === 'metadata' ) {
		await cmdMetadata( c, a1 );
	} else if ( cmd === 'acs' ) {
		await cmdAcs( c, a1, a2 );
	} else {
		await cmdRotate( c, a1, a2 );
	}
}

if ( process.argv[ 1 ] && import.meta.url === pathToFileURL( process.argv[ 1 ] ).href ) {
	main( process.argv.slice( 2 ), process.env ).catch( ( e ) => {
		if ( e instanceof OktaError && ( e.status === 401 || e.status === 403 ) ) {
			warn( `Okta: token rejected or lacks permission (${ e.status }${ e.code ? ' ' + e.code : '' }).` );
		} else {
			const secrets = [ process.env.OKTA_API_TOKEN ];
			warn( `okta.mjs: ${ redact( e && e.message ? e.message : e, secrets ) }` );
		}
		process.exit( 1 );
	} );
}
