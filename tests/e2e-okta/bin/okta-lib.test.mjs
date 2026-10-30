// Offline checks for the pure helpers (PA-vip-sso-140). Run with:
//   node --test tests/e2e-okta/bin/
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
	PREFIX, assertOktaHost, buildSamlAppBody, filterE2e, generatePassword, isE2eName, isE2eUser, isPolicyForbidden,
	isolationProblems, mergeAppForUpdate, normalizeCert, parseNextLink, parseSamlMetadata, redact, spUrls, userLogin,
} from './okta-lib.mjs';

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

test( 'SP urls follow the plugin defaults', () => {
	assert.deepEqual( spUrls( 'http://localhost:8190/' ), {
		entityId: 'http://localhost:8190/',
		acs: 'http://localhost:8190/sso/verify/',
		slo: 'http://localhost:8190/sso/sls',
		metadata: 'http://localhost:8190/sso/metadata/',
	} );
} );

test( 'app body carries the contract', () => {
	const b = buildSamlAppBody( 'single', 'http://localhost:8190' );
	const s = b.settings.signOn;
	assert.equal( b.label, 'vip-sso-e2e-single' );
	assert.equal( s.ssoAcsUrl, 'http://localhost:8190/sso/verify/' );
	assert.equal( s.audience, 'http://localhost:8190/' );
	assert.equal( s.subjectNameIdFormat, 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' );
	assert.equal( s.attributeStatements[ 0 ].name, 'groups' );
	assert.equal( s.attributeStatements[ 0 ].filterValue, PREFIX );
	assert.ok( s.slo );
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
