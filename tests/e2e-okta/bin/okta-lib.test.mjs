// Offline checks for the pure helpers (PA-vip-sso-140). Run with:
//   node --test tests/e2e-okta/bin/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

import {
	PREFIX, USER_KEYS, assertOktaHost, buildSamlAppBody, diffSignOn, encryptionEnabled, filterE2e, generatePassword, hasSpCert, isE2eName, isE2eUser,
	isPolicyForbidden, isolationProblems, launchLink, mergeAppForUpdate, normalizeCert, parseNextLink, parseSamlMetadata, parseSpCert, redact, spUrls, userLogin,
	NAME_ATTRIBUTES, acsForm, hasNameAttributes, nameAttributeStatements, withAcs,
} from './okta-lib.mjs';
import { SITES } from './okta.mjs';

const require = createRequire( import.meta.url );

const META = `<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="http://www.okta.com/exkabc123">
<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data>
<ds:X509Certificate>MIIAAA
BBBB==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
<md:KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data>
<ds:X509Certificate>ENCRYPTIONONLY</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
<md:KeyDescriptor><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data>
<ds:X509Certificate>MIICCC==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://x.okta.com/app/x/exkabc123/slo/saml?a=1&amp;b=2"/>
<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://x.okta.com/app/x/exkabc123/sso/saml"/>
<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://x.okta.com/app/x/exkabc123/sso/saml"/>
</md:IDPSSODescriptor></md:EntityDescriptor>`;

test( 'host check accepts only bare okta hosts', () => {
	assert.equal( assertOktaHost( 'Dev-123456.okta.com' ), 'dev-123456.okta.com' );
	assert.equal( assertOktaHost( 'dev-123456.oktapreview.com' ), 'dev-123456.oktapreview.com' );
	assert.equal( assertOktaHost( 'dev-123456-admin.okta.com' ), 'dev-123456-admin.okta.com' );
	for ( const bad of [
		'', undefined, null, 'okta.com', 'evil.com', 'dev-1.okta.com.evil.com', 'https://dev-1.okta.com', 'dev-1.okta.com/x',
		'dev-1.okta.com:8443', 'user@dev-1.okta.com', 'dev-1.okta.com ', 'dev-1.okta.co', 'dev-1.notokta.com', 'evil.com/.okta.com', 'a.okta.com\n.evil.com',
	] ) {
		if ( bad === 'dev-1.okta.com ' ) {
			// Trailing whitespace is trimmed, so this one is accepted.
			assert.equal( assertOktaHost( bad ), 'dev-1.okta.com' );
			continue;
		}
		assert.throws( () => assertOktaHost( bad ), undefined, String( bad ) );
	}
} );

test( 'name filtering only matches this suite', () => {
	assert.ok( isE2eName( 'vip-sso-e2e-single' ) );
	assert.ok( ! isE2eName( 'my-vip-sso-e2e-single' ) );
	assert.ok( ! isE2eName( 'Okta Dashboard' ) );
	assert.ok( isE2eUser( userLogin( 'admin' ) ) );
	assert.ok( ! isE2eUser( 'vip-sso-e2e-admin@example.com' ) );
	assert.ok( ! isE2eUser( 'chris@example.test' ) );
	const apps = [ { label: 'vip-sso-e2e-single' }, { label: 'Salesforce' }, { label: undefined } ];
	assert.deepEqual( filterE2e( apps, ( a ) => a.label ), [ apps[ 0 ] ] );
} );

test( 'metadata parsing', () => {
	const m = parseSamlMetadata( META );
	assert.equal( m.issuer, 'http://www.okta.com/exkabc123' );
	assert.equal( m.ssoUrl, 'https://x.okta.com/app/x/exkabc123/sso/saml' );
	assert.equal( m.ssoUrlRedirect, 'https://x.okta.com/app/x/exkabc123/sso/saml' );
	assert.equal( m.sloUrl, 'https://x.okta.com/app/x/exkabc123/slo/saml?a=1&b=2' );
	assert.deepEqual( m.certs, [ 'MIIAAABBBB==', 'MIICCC==' ] );
	assert.throws( () => parseSamlMetadata( '<html/>' ) );
	assert.equal( parseSamlMetadata( META.replace( /<md:SingleLogoutService[^>]*>/, '' ) ).sloUrl, '' );
} );

test( 'cert normalization', () => {
	assert.equal( normalizeCert( '-----BEGIN CERTIFICATE-----\nAB\nCD\n-----END CERTIFICATE-----\n' ), 'ABCD' );
} );

test( 'SP urls follow the plugin defaults: the canonical ACS has no trailing slash', () => {
	assert.deepEqual( spUrls( 'http://localhost:8190/' ), {
		entityId: 'http://localhost:8190/',
		acs: 'http://localhost:8190/sso/verify',
		slo: 'http://localhost:8190/sso/sls',
		metadata: 'http://localhost:8190/sso/metadata/',
	} );
	assert.equal( spUrls( 'http://localhost:8190', { acsSlash: true } ).acs, 'http://localhost:8190/sso/verify/' );
	assert.equal( spUrls( 'http://localhost:8190', { acsSlash: true } ).entityId, 'http://localhost:8190/', 'only the ACS changes' );
} );

test( 'the CommonJS copy of the site map and SP urls used by the specs matches okta.mjs and okta-lib.mjs', () => {
	const sites = require( '../lib/sites.js' );
	assert.deepEqual( sites.SITES, SITES );
	for ( const { base } of Object.values( SITES ) ) {
		for ( const opts of [ {}, { acsSlash: true } ] ) {
			assert.deepEqual( sites.spUrls( base, opts ), spUrls( base, opts ) );
		}
	}
} );

test( 'app body carries the contract', () => {
	const b = buildSamlAppBody( 'single', 'http://localhost:8190' );
	const s = b.settings.signOn;
	assert.equal( b.label, 'vip-sso-e2e-single' );
	assert.equal( s.ssoAcsUrl, 'http://localhost:8190/sso/verify' );
	assert.equal( s.recipient, 'http://localhost:8190/sso/verify' );
	assert.equal( s.destination, 'http://localhost:8190/sso/verify' );
	assert.equal( s.audience, 'http://localhost:8190/' );
	assert.equal( s.subjectNameIdFormat, 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' );
	assert.equal( s.attributeStatements[ 0 ].name, 'groups' );
	assert.equal( s.attributeStatements[ 0 ].filterValue, PREFIX );
	assert.ok( s.slo );
	const slashed = buildSamlAppBody( 'single', 'http://localhost:8190', { acsSlash: true } ).settings.signOn;
	assert.deepEqual( [ slashed.ssoAcsUrl, slashed.recipient, slashed.destination ], Array( 3 ).fill( 'http://localhost:8190/sso/verify/' ), 'the slash variant moves all three together' );
	assert.equal( slashed.audience, 'http://localhost:8190/' );
	assert.equal( buildSamlAppBody( 'single', 'http://localhost:8190', { slo: false } ).settings.signOn.slo, undefined );
	const merged = mergeAppForUpdate( { label: 'old', credentials: { signing: { kid: 'k' } }, settings: { signOn: { slo: { enabled: true }, keep: 1 } } }, buildSamlAppBody( 'single', 'http://localhost:8190', { slo: false } ) );
	assert.equal( merged.credentials.signing.kid, 'k' );
	assert.equal( merged.settings.signOn.keep, 1 );
	assert.equal( merged.settings.signOn.slo, undefined );
} );

test( 'generated passwords meet the policy and differ', () => {
	let n = 1;
	const rb = ( len ) => Uint8Array.from( { length: len }, () => ( n = ( n * 1103515245 + 12345 ) & 0x7fffffff ) % 251 );
	const a = generatePassword( rb );
	const b = generatePassword( rb );
	for ( const p of [ a, b ] ) {
		assert.ok( p.length >= 16 );
		assert.match( p, /[A-Z]/ );
		assert.match( p, /[a-z]/ );
		assert.match( p, /[0-9]/ );
		assert.match( p, /[-_!#]/ );
	}
	assert.notEqual( a, b );
} );

test( 'link header paging and redaction', () => {
	assert.equal( parseNextLink( '<https://x.okta.com/api/v1/apps?after=1>; rel="self", <https://x.okta.com/api/v1/apps?after=2>; rel="next"' ), 'https://x.okta.com/api/v1/apps?after=2' );
	assert.equal( parseNextLink( '<https://x.okta.com/a>; rel="self"' ), null );
	assert.equal( parseNextLink( null ), null );
	assert.equal( redact( 'token SECRETTOKEN and pw hunter2hunter2', [ 'SECRETTOKEN', 'hunter2hunter2', '' ] ), 'token [redacted] and pw [redacted]' );
} );

test( 'isolation problems and policy fallback', () => {
	const ok = { a: { issuer: 'i1', ssoUrl: 'u1', certs: [ 'c1' ] }, b: { issuer: 'i2', ssoUrl: 'u2', certs: [ 'c2' ] } };
	assert.deepEqual( isolationProblems( ok ), [] );
	const bad = { a: { issuer: 'i', ssoUrl: 'u1', certs: [ 'c' ] }, b: { issuer: 'i', ssoUrl: 'u2', certs: [ 'c' ] } };
	assert.equal( isolationProblems( bad ).length, 2 );
	assert.ok( isPolicyForbidden( 403, 'E0000038' ) );
	assert.ok( ! isPolicyForbidden( 500, '' ) );
} );

const CERT = 'MII' + 'A'.repeat(300) + '==';
const PEM = `-----BEGIN CERTIFICATE-----\n${ CERT.slice( 0, 64 ) }\n${ CERT.slice( 64 ) }\n-----END CERTIFICATE-----\n`;

test( 'SP certificate is sent with SLO, and encryption only when asked', () => {
	assert.equal( parseSpCert( PEM ), CERT );
	assert.throws( () => parseSpCert( 'not a cert' ) );
	assert.throws( () => parseSpCert( '-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----' ) );

	const none = buildSamlAppBody( 'single', 'http://localhost:8190' ).settings.signOn;
	assert.equal( none.spCertificate, undefined, 'no sp.crt: nothing about the SP certificate' );

	const slo = buildSamlAppBody( 'network', 'http://localhost:8194', { spCert: CERT } ).settings.signOn;
	assert.deepEqual( slo.spCertificate, { x5c: [ CERT ] } );
	assert.deepEqual( slo.slo, { enabled: true, issuer: 'http://localhost:8194/', logoutUrl: 'http://localhost:8194/sso/sls' } );
	assert.equal( slo.assertionEncryption, undefined, 'encryption is not requested unless asked' );

	const enc = buildSamlAppBody( 'single', 'http://localhost:8190', { spCert: CERT, encryption: true } ).settings.signOn;
	assert.deepEqual( enc.assertionEncryption, { enabled: true, encryptionAlgorithm: 'AES256_GCM', keyTransportAlgorithm: 'RSA_OAEP', x5c: [ CERT ] } );
	assert.equal( buildSamlAppBody( 'single', 'http://localhost:8190', { spCert: CERT, slo: false } ).settings.signOn.slo, undefined );
} );

test( 'update merge keeps hand-made sub-fields and the diff names every change without printing a certificate', () => {
	const existing = {
		label: 'vip-sso-e2e-single',
		credentials: { signing: { kid: 'k' } },
		settings: { signOn: { audience: 'http://localhost:8190/', slo: { enabled: true, issuer: 'x', logoutUrl: 'http://old/sso/sls', extra: 1 }, spCertificate: { x5c: [ 'OTHERCERT' + 'B'.repeat(40) ] } } },
	};
	const desired = buildSamlAppBody( 'single', 'http://localhost:8190', { spCert: CERT, encryption: true } );
	const merged = mergeAppForUpdate( existing, desired );
	assert.equal( merged.settings.signOn.slo.extra, 1, 'a hand-made sub-field survives' );
	assert.equal( merged.settings.signOn.slo.logoutUrl, 'http://localhost:8190/sso/sls' );
	const lines = diffSignOn( existing, merged );
	assert.ok( lines.some( ( l ) => l.startsWith( 'signOn.spCertificate:' ) && l.includes( 'cert:sha256:' ) ) );
	assert.ok( lines.some( ( l ) => l.startsWith( 'signOn.assertionEncryption:' ) ) );
	assert.ok( lines.some( ( l ) => l.startsWith( 'signOn.slo:' ) ) );
	assert.ok( ! lines.join( '\n' ).includes( CERT.slice( 0, 40 ) ), 'no certificate body in the output' );
	assert.deepEqual( diffSignOn( merged, merged ), [], 'nothing to change' );
} );

test( 'launch link, encryption and SP certificate readback', () => {
	const app = { _links: { appLinks: [ { href: 'https://dev-1.okta.com/home/x/0oa1/aln1' } ] }, settings: { signOn: { assertionEncryption: { enabled: true }, spCertificate: { x5c: [ PEM ] } } } };
	assert.equal( launchLink( app, 'dev-1.okta.com' ), 'https://dev-1.okta.com/home/x/0oa1/aln1' );
	assert.equal( launchLink( app, 'other.okta.com' ), '', 'a link off the org host is dropped' );
	assert.equal( launchLink( { _links: { appLinks: [ { href: 'http://dev-1.okta.com/x' } ] } }, 'dev-1.okta.com' ), '', 'https only' );
	assert.equal( launchLink( {}, 'dev-1.okta.com' ), '' );
	assert.ok( encryptionEnabled( app ) );
	assert.ok( ! encryptionEnabled( { settings: { signOn: {} } } ) );
	assert.ok( hasSpCert( app, CERT ) );
	assert.ok( ! hasSpCert( app, '' ) );
} );

test( 'the unassigned user is a fourth user outside the role list', () => {
	assert.deepEqual( USER_KEYS, [ 'admin', 'editor', 'super', 'unassigned' ] );
	assert.equal( userLogin( 'unassigned' ), 'vip-sso-e2e-unassigned@example.test' );
	assert.ok( isE2eUser( userLogin( 'unassigned' ) ) );
} );

test( 'every app sends the first and last name as attribute statements', () => {
	assert.deepEqual( NAME_ATTRIBUTES.map( ( a ) => a.name ), [ 'firstName', 'lastName' ], 'the plugin default attribute map' );
	const body = buildSamlAppBody( 'single', 'http://localhost:8190' );
	const statements = body.settings.signOn.attributeStatements;
	assert.equal( statements[ 0 ].name, 'groups', 'the group statement stays first' );
	const byName = Object.fromEntries( statements.map( ( st ) => [ st.name, st ] ) );
	assert.deepEqual( byName.firstName.values, [ 'user.firstName' ] );
	assert.deepEqual( byName.lastName.values, [ 'user.lastName' ] );
	assert.equal( byName.firstName.type, 'EXPRESSION' );
	assert.deepEqual( nameAttributeStatements(), statements.slice( 1 ) );
	assert.ok( hasNameAttributes( body ), 'a body we send reads back as having them' );
	assert.ok( ! hasNameAttributes( { settings: { signOn: { attributeStatements: [ statements[ 0 ] ] } } } ) );
	assert.ok( ! hasNameAttributes( { settings: { signOn: { attributeStatements: [ { name: 'firstName', values: [ 'user.login' ] }, statements[ 2 ] ] } } } ), 'wrong expression' );
	assert.ok( ! hasNameAttributes( {} ) );
	// An update of an app that only had the group statement adds the two.
	const merged = mergeAppForUpdate( { label: 'x', settings: { signOn: { attributeStatements: [ statements[ 0 ] ] } } }, body );
	assert.ok( hasNameAttributes( merged ) );
	const lines = diffSignOn( { label: 'vip-sso-e2e-single', settings: { signOn: { attributeStatements: [ statements[ 0 ] ] } } }, merged );
	assert.ok( lines.some( ( l ) => l.startsWith( 'signOn.attributeStatements:' ) ), 'the update prints the attribute change' );
} );

test( 'the ACS form of an app is read and switched without touching anything else', () => {
	const base = 'http://localhost:8190';
	const noSlash = buildSamlAppBody( 'single', base );
	const slash = buildSamlAppBody( 'single', base, { acsSlash: true } );
	assert.equal( acsForm( noSlash, base ), 'noslash' );
	assert.equal( acsForm( slash, base ), 'slash' );
	assert.equal( acsForm( { settings: { signOn: { ssoAcsUrl: base + '/sso/verify/', recipient: base + '/sso/verify', destination: base + '/sso/verify' } } }, base ), 'other', 'a mixed registration is neither' );
	assert.equal( acsForm( {}, base ), 'other' );

	const existing = { ...noSlash, id: 'x', credentials: { signing: { kid: 'k' } }, settings: { signOn: { ...noSlash.settings.signOn, keep: 1 } } };
	const flipped = withAcs( existing, base, true );
	assert.equal( acsForm( flipped, base ), 'slash' );
	assert.equal( flipped.settings.signOn.keep, 1 );
	assert.equal( flipped.credentials.signing.kid, 'k' );
	assert.equal( acsForm( withAcs( flipped, base, false ), base ), 'noslash' );
	assert.equal( existing.settings.signOn.ssoAcsUrl, base + '/sso/verify', 'the input is not mutated' );
	const lines = diffSignOn( existing, flipped );
	assert.deepEqual( lines.map( ( l ) => l.split( ':' )[ 0 ] ), [ 'signOn.destination', 'signOn.recipient', 'signOn.ssoAcsUrl' ] );
	assert.deepEqual( diffSignOn( existing, withAcs( existing, base, false ) ), [], 'already in that form: nothing to change' );
} );
