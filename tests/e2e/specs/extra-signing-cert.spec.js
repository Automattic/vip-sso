// @ts-check
const { execSync } = require( 'child_process' );
const path = require( 'path' );
const { test, expect, request: pwRequest } = require( '@playwright/test' );
const { wp, wpResult, auditEvents, resetUiConfiguredInstance } = require( './helpers' );
const {
	PASSWORD,
	createKcUser,
	deleteKcUser,
	signingCerts,
	setRotationPriority,
	descriptor,
	descriptorWithCerts,
	fingerprint,
	lastLine,
} = require( './keycloak-objects' );

/**
 * PA-vip-sso-164 (0.13.0, plan 3.4, decision D8 option P1): a signing certificate
 * that only filter-supplied IdP metadata lists (a "metadata extra") is recorded
 * alone when it is the one that signs a first bind, and never widens a set.
 *
 * Repointed by PA-vip-sso-185 for 0.15.0 (plan 3.6, PA-vip-sso-183): the signing
 * certificates of operator-supplied metadata (the settings-screen paste and
 * VIP_SAML_IDP_METADATA_XML_PATH) now join the configured set, so a paste can no
 * longer make an extra. What still makes one is metadata that code supplies
 * through the `wpsimplesaml_idp_metadata_xml` filter, which is what this spec
 * now uses: a fixture mu-plugin (written into the instance by `beforeAll`,
 * guarded by VIP_SSO_E2E, removed in `afterAll`) returns the XML held in the
 * option `e2e_filter_idp_metadata`. The control test pastes the same two keys on
 * the screen and shows no extra.
 *
 * The settings-configured instance (8095, no VIP_SAML_* constants): the IdP
 * metadata the filter supplies lists two signing keys of realm
 * `vip-e2e`, the realm's original key A first (so A is the primary certificate)
 * and the staged rotation key B second (a metadata extra). The realm is switched
 * to sign with B for the first sign-in, and back to A for the last.
 *
 *  - Preflight `idp_certificate` warns about the extra (`detail.extra_signing_certs`
 *    is 1) and does not with a single key.
 *  - A first bind signed by B records the set [B] and nothing else: red on 0.12.1,
 *    which records [A, B]. The `identity_bound` audit line says `cert_source`
 *    `metadata_extra`, a fixed label and never a fingerprint.
 *  - A second B-signed sign-in leaves the set at [B] (0.12.1 adds A back) and
 *    writes no `identity_binding_rotated` line.
 *  - With the realm signing with A again, the same account is refused
 *    `idp_cert_mismatch` (400, the uniform message, no session, the set intact):
 *    0.12.1 accepts it. This is the lockout D8 chose, made visible beforehand by
 *    the preflight warning.
 *  - Control: a first bind signed by the primary A records [A] with `cert_source`
 *    `primary`, as before.
 *
 * Read against the code at the 0.13.0 assembly: `cert_source` is one of
 * `Identity\CERT_SOURCES` (`primary`, `rotation`, `metadata_extra`) and is on
 * `identity_bound` whenever a certificate was recorded with the binding (never on
 * an operator's bind); `identity_binding_rotated` only ever says `primary` or
 * `rotation`, because a sign-in an extra verifies never changes a set. The
 * preflight detail key is `extra_signing_certs` (a count), set only when it is
 * above zero, with the check at `warn`.
 *
 * The Keycloak users are this spec's own: made through the admin API on a request
 * context the spec owns (beforeAll), removed in afterAll step by step. The realm's
 * signing key and the instance's IdP options are put back in afterAll too.
 */

const BASE = 'http://localhost:8095';
const CLI = 'cli-uiconfig';
const WEB = 'wordpress-uiconfig';
const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const METADATA_FIXTURE = '/var/www/html/wp-content/client-mu-plugins/e2e-filter-idp-metadata.php';
const METADATA_OPTION = 'e2e_filter_idp_metadata';

const USER = 'xcert-user';
const EMAIL = `${ USER }@example.test`;
const CONTROL = 'xcert-user-b';
const CONTROL_EMAIL = `${ CONTROL }@example.test`;
const UNIFORM = 'This sign-in could not be matched to an account.';
const CERT_META = '_vip_saml_name_id_cert';

test.describe.configure( { mode: 'serial' } );

/** `wp option update <name>` on the instance with the value on stdin, so XML survives. */
function setOption( name, value ) {
	execSync(
		`docker compose -f "${ COMPOSE }" exec -T ${ CLI } wp --path=/var/www/html --allow-root option update ${ name }`,
		{ input: value, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
	);
}

/** The IdP metadata as code supplies it, through the wpsimplesaml_idp_metadata_xml filter (not an operator paste). */
const setFilterMetadata = ( xml ) => setOption( METADATA_OPTION, xml );

function writeMetadataFixture() {
	const php = `<?php
// e2e fixture (extra-signing-cert.spec.js, PA-vip-sso-185): supplies IdP metadata through the filter, as a customer's code does.
if ( ! defined( 'VIP_SSO_E2E' ) || ! VIP_SSO_E2E ) {
	return;
}
add_filter( 'wpsimplesaml_idp_metadata_xml', static function ( $xml ) {
	$supplied = get_option( '${ METADATA_OPTION }' );
	return ( is_string( $supplied ) && '' !== $supplied ) ? $supplied : $xml;
}, 99 );
`;
	execSync( `docker compose -f "${ COMPOSE }" exec -T -u root ${ CLI } sh -c 'mkdir -p /var/www/html/wp-content/client-mu-plugins && cat > ${ METADATA_FIXTURE }'`, { input: php, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] } );
}

const userId = ( email ) => Number( lastLine( wp( CLI, `user get ${ email } --field=ID` ) ) );

/** The certificate fingerprints recorded for an account, one meta row each, sorted. */
function certRows( id ) {
	const out = wp( CLI, `user meta list ${ id } --keys=${ CERT_META } --format=json` );
	const rows = JSON.parse( out.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '[' ) ) || '[]' );
	return rows.map( ( r ) => r.meta_value ).sort();
}

function preflightCheck( id ) {
	const run = wpResult( CLI, 'vip-sso preflight --format=json' );
	const line = run.out.trim().split( '\n' ).filter( ( l ) => l.startsWith( '{' ) ).pop();
	expect( line, `preflight printed a JSON report:\n${ run.out }` ).toBeTruthy();
	const check = JSON.parse( line ).checks.find( ( c ) => id === c.id );
	expect( check, `preflight has a ${ id } check` ).toBeTruthy();
	return check;
}

const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );

/** The audit lines the instance writes while fn runs. */
async function eventsDuring( fn ) {
	const before = auditEvents( WEB ).length;
	await fn();
	await sleep( 1000 ); // let the log driver catch up
	return auditEvents( WEB ).slice( before );
}

const loggedIn = async ( context ) => ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );

/** SP-initiated sign-in at Keycloak that stops at the ACS POST and returns it. */
async function signInToAcs( page, username ) {
	const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 30000 } );
	await page.goto( `${ BASE }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( PASSWORD );
		await page.locator( '#kc-login' ).click();
	}
	return acs;
}

async function expectAccepted( page, username ) {
	const response = await signInToAcs( page, username );
	expect( response.status(), `${ username } is accepted` ).toBeLessThan( 400 );
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
}

test.describe( 'PA-164 (repointed by PA-185): a filter-supplied metadata extra certificate is recorded alone and never widens a set', () => {
	/** @type {import('@playwright/test').APIRequestContext} */
	let api;
	let certA = '';
	let certB = '';
	let fpA = '';
	let fpB = '';
	let twoKeys = '';
	let oneKey = '';

	test.beforeAll( async () => {
		api = await pwRequest.newContext();
		// The realm signs with its original key (A) to begin with, whatever an earlier run left.
		await setRotationPriority( api, 50 );
		const certs = await signingCerts( api );
		expect( certs.others.length, 'run.sh staged a second signing key' ).toBeGreaterThanOrEqual( 1 );
		certA = certs.active;
		certB = certs.others[ 0 ];
		fpA = fingerprint( certA );
		fpB = fingerprint( certB );
		expect( fpA ).not.toBe( fpB );

		const live = await descriptor( api );
		twoKeys = descriptorWithCerts( live, [ certA, certB ] );
		oneKey = descriptorWithCerts( live, [ certA ] );

		await createKcUser( api, USER, EMAIL, [ 'CMS-Editors' ] );
		await createKcUser( api, CONTROL, CONTROL_EMAIL, [ 'CMS-Editors' ] );
		for ( const email of [ EMAIL, CONTROL_EMAIL ] ) {
			try { wp( CLI, `user delete ${ email } --yes` ); } catch ( e ) { /* first run */ }
		}
		writeMetadataFixture();
		wp( CLI, 'option update sso_enabled link' );
	} );

	test.afterAll( async () => {
		// Each step is independent: one failure must not skip the rest.
		const steps = [
			async () => { if ( api ) { await setRotationPriority( api, 50 ); } },
			async () => { resetUiConfiguredInstance(); }, // the instance started with no IdP stored; later specs rely on that
			async () => { wp( CLI, `option delete ${ METADATA_OPTION }` ); },
			async () => { execSync( `docker compose -f "${ COMPOSE }" exec -T -u root ${ CLI } rm -f ${ METADATA_FIXTURE }`, { stdio: 'ignore' } ); },
			async () => { wp( CLI, `user delete ${ EMAIL } --yes` ); },
			async () => { wp( CLI, `user delete ${ CONTROL_EMAIL } --yes` ); },
			async () => { if ( api ) { await deleteKcUser( api, USER ); } },
			async () => { if ( api ) { await deleteKcUser( api, CONTROL ); } },
			async () => { if ( api ) { await api.dispose(); } },
		];
		for ( const step of steps ) {
			try { await step(); } catch ( e ) { /* already gone */ }
		}
	} );

	test( 'preflight: one signing key raises no extra-certificate warning, two keys the filter supplies warn with the count of extras', async () => {
		setFilterMetadata( oneKey );
		const single = preflightCheck( 'idp_certificate' );
		expect( single.status, 'a single key is fine' ).toBe( 'pass' );
		expect( Number( ( single.detail || {} ).extra_signing_certs || 0 ), 'no extras to count' ).toBe( 0 );

		setFilterMetadata( twoKeys );
		const pasted = preflightCheck( 'idp_certificate' );
		expect( pasted.status, 'an extra signing certificate in filter-supplied metadata is a warning' ).toBe( 'warn' );
		expect( pasted.detail.extra_signing_certs, 'one certificate beyond the primary' ).toBe( 1 );
		expect( JSON.stringify( pasted ), 'the extra count is a number, never a fingerprint' ).not.toContain( fpB );
	} );

	test( 'control (0.15.0): the same two keys pasted on the settings screen are operator-named, so the preflight counts no extra', async () => {
		wp( CLI, `option delete ${ METADATA_OPTION }` );
		setOption( 'sso_idp_metadata', twoKeys );

		try {
			const pasted = preflightCheck( 'idp_certificate' );
			expect( Number( ( pasted.detail || {} ).extra_signing_certs || 0 ), 'a pasted certificate joins the set, it is no extra' ).toBe( 0 );
		} finally {
			wp( CLI, 'option delete sso_idp_metadata' );
			setFilterMetadata( twoKeys );
		}
	} );

	test( 'a first bind signed by the extra key records that key alone, labeled metadata_extra', async ( { browser } ) => {
		await setRotationPriority( api, 200 );
		expect( ( await signingCerts( api ) ).active, 'the realm now signs with the metadata extra' ).toBe( certB );

		const context = await browser.newContext();
		try {
			const page = await context.newPage();
			const events = await eventsDuring( () => expectAccepted( page, USER ) );
			const id = userId( EMAIL );

			expect( certRows( id ), '0.12.1 records [A, B]; the set is the signer alone' ).toEqual( [ fpB ] );

			const bound = events.filter( ( e ) => 'identity_bound' === e.event );
			expect( bound.length, 'one identity_bound line' ).toBe( 1 );
			expect( bound[ 0 ].cert_source, 'a fixed label' ).toBe( 'metadata_extra' );
			expect( JSON.stringify( events ), 'no fingerprint in any line' ).not.toContain( fpB );
			// The address is absent from the identity_ lines only: user_provisioned and login carry user_login by
			// design, and the login is the address here (verify 0.13.0 r1 V1-02).
			const identityLines = events.filter( ( e ) => String( e.event ).startsWith( 'identity_' ) );
			expect( identityLines.length, 'there are identity_ lines to check' ).toBeGreaterThan( 0 );
			expect( JSON.stringify( identityLines ), 'no address in any identity_ line' ).not.toContain( EMAIL );
		} finally {
			await context.close();
		}
	} );

	test( 'a second sign-in signed by the extra key accepts and leaves the set at that key', async ( { browser } ) => {
		const context = await browser.newContext();
		try {
			const page = await context.newPage();
			const id = userId( EMAIL );
			const events = await eventsDuring( () => expectAccepted( page, USER ) );

			expect( certRows( id ), '0.12.1 unions the primary back in: [A, B]' ).toEqual( [ fpB ] );
			expect( events.filter( ( e ) => 'identity_binding_rotated' === e.event ), 'an unchanged set is not a rotation' ).toEqual( [] );
			expect( events.filter( ( e ) => 'identity_refused' === e.event ) ).toEqual( [] );
		} finally {
			await context.close();
		}
	} );

	test( 'with the realm signing by the primary again, that account is refused idp_cert_mismatch and its set is intact', async ( { browser } ) => {
		await setRotationPriority( api, 50 );
		expect( ( await signingCerts( api ) ).active, 'the realm signs with the primary again' ).toBe( certA );

		const context = await browser.newContext();
		try {
			const page = await context.newPage();
			const id = userId( EMAIL );
			let response;
			const events = await eventsDuring( async () => {
				response = await signInToAcs( page, USER );
			} );

			expect( response.status(), '0.12.1 accepts the primary here' ).toBe( 400 );
			await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
			expect( await loggedIn( context ), 'no session' ).toBe( false );
			const refused = events.filter( ( e ) => 'identity_refused' === e.event );
			expect( refused.length, 'exactly one identity_refused line' ).toBe( 1 );
			expect( refused[ 0 ].reason ).toBe( 'idp_cert_mismatch' );
			expect( refused[ 0 ].user_id ).toBe( id );
			expect( certRows( id ), 'a refusal writes nothing' ).toEqual( [ fpB ] );
		} finally {
			await context.close();
		}
	} );

	/**
	 * PA-vip-sso-167 (review 0.13.0 Q3, red team VAL-08): the rotation certificate does not open a set made under
	 * an extra either. 0.13.0 before the fix batch accepted it and the set became [extra, primary, rotation].
	 *
	 * The realm has two signing keys, so the configuration is rearranged for this one test: the pasted metadata
	 * lists a certificate that signs nothing first (the primary), then B and A, and VIP_SAML_IDP_CERT_NEW names A
	 * (a constant from a fixture in client-mu-plugins, removed in `finally`). A is then the rotation certificate,
	 * B is still a metadata extra, and the account's set is still [B]. The realm signs with A.
	 */
	test( 'with the realm signing by the rotation certificate, that account is refused idp_cert_mismatch too and its set is intact', async ( { browser } ) => {
		const unused = execSync(
			'openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -days 2 -subj "/CN=vip-sso-e2e-signs-nothing" 2>/dev/null',
			{ encoding: 'utf8' }
		).replace( /-----(BEGIN|END) CERTIFICATE-----/g, '' ).replace( /\s+/g, '' );
		expect( unused.length, 'a throwaway certificate that signs nothing' ).toBeGreaterThan( 100 );

		// The descriptor with three signing keys: the unused one first, then B and A.
		const both = descriptorWithCerts( await descriptor( api ), [ certB, certA ] );
		const blockA = ( both.match( /<md:KeyDescriptor\b[\s\S]*?<\/md:KeyDescriptor>/g ) || [] ).find( ( b ) => b.includes( certA ) );
		expect( blockA, 'a signing KeyDescriptor to copy' ).toBeTruthy();
		const three = both.replace( /(<md:IDPSSODescriptor\b[^>]*>)/, `$1${ blockA.replace( certA, unused ) }` );
		expect( ( three.match( /<md:KeyDescriptor\b/g ) || [] ).length ).toBe( 3 );

		const FIXTURE = '/var/www/html/wp-content/client-mu-plugins/e2e-rotation-cert.php';
		const php = `<?php\n// e2e fixture (extra-signing-cert.spec.js, PA-vip-sso-167): names the rotation certificate.\ndefine( 'VIP_SAML_IDP_CERT_NEW', '${ certA }' );\n`;
		const id = userId( EMAIL );
		const context = await browser.newContext();

		try {
			execSync( `docker compose -f "${ COMPOSE }" exec -T -u root ${ CLI } sh -c 'mkdir -p /var/www/html/wp-content/client-mu-plugins && cat > ${ FIXTURE }'`, { input: php, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] } );
			setFilterMetadata( three );
			await setRotationPriority( api, 50 );
			expect( ( await signingCerts( api ) ).active, 'the realm signs with A, now the rotation certificate' ).toBe( certA );
			expect( certRows( id ), 'the set made under the extra' ).toEqual( [ fpB ] );

			const page = await context.newPage();
			let response;
			const events = await eventsDuring( async () => {
				response = await signInToAcs( page, USER );
			} );

			expect( response.status(), 'the rotation certificate is refused for a set that holds only an extra' ).toBe( 400 );
			await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
			expect( await loggedIn( context ), 'no session' ).toBe( false );
			const refused = events.filter( ( e ) => 'identity_refused' === e.event );
			expect( refused.length, 'exactly one identity_refused line' ).toBe( 1 );
			expect( refused[ 0 ].reason ).toBe( 'idp_cert_mismatch' );
			expect( refused[ 0 ].user_id ).toBe( id );
			expect( events.filter( ( e ) => 'identity_binding_rotated' === e.event ), 'no rotation line' ).toEqual( [] );
			expect( certRows( id ), 'a refusal writes nothing: the set does not gain the primary or the rotation certificate' ).toEqual( [ fpB ] );
		} finally {
			await context.close();
			try { execSync( `docker compose -f "${ COMPOSE }" exec -T -u root ${ CLI } rm -f ${ FIXTURE }`, { stdio: 'ignore' } ); } catch ( e ) { /* already gone */ }
			// Back to the two-key metadata the tests after this one sign in under.
			setFilterMetadata( twoKeys );
		}
	} );

	test( 'control: a first bind signed by the primary records the primary, labeled primary', async ( { browser } ) => {
		// The realm still signs with A and the metadata still lists both keys.
		const context = await browser.newContext();
		try {
			const page = await context.newPage();
			const events = await eventsDuring( () => expectAccepted( page, CONTROL ) );
			const id = userId( CONTROL_EMAIL );

			expect( certRows( id ), 'the primary, and no extra' ).toEqual( [ fpA ] );
			const bound = events.filter( ( e ) => 'identity_bound' === e.event );
			expect( bound.length ).toBe( 1 );
			expect( bound[ 0 ].cert_source ).toBe( 'primary' );
		} finally {
			await context.close();
		}
	} );
} );
