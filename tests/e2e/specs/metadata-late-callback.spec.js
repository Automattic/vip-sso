// @ts-check
const path = require( 'path' );
const { execSync, spawnSync } = require( 'child_process' );
const { test, expect } = require( '@playwright/test' );
const { KC, loginViaKeycloak, setUserGroups, configureUiInstance, resetUiConfiguredInstance, wp, wpResult, sh, auditEvents } = require( './helpers' );

/**
 * PA-vip-sso-170 for PA-vip-sso-168 (0.13.1, plan 3.7, decision D7): a site
 * callback on `wpsimplesaml_idp_metadata_xml` that runs after the plugin's
 * own (priority 12 or higher) and returns text php-saml cannot read.
 *
 * On 8090 the identity provider comes from the complete VIP_SAML_IDP_*
 * settings. The late callback's broken XML is set aside, so /sso/login and
 * /sso/verify agree, a real Keycloak sign-in lands in wp-admin, and one
 * `config_value_ignored` line names `wpsimplesaml_idp_metadata_xml` (the
 * hook name, no " filter" suffix; not `sso_idp_metadata`: the unreadable text
 * is not the stored option), as does preflight's `detail.metadata_set_aside`.
 * The label is the V4-03 fix: it names the option only when the unreadable
 * text equals the stored option. An empty value from the late callback is
 * set aside the same way. A late callback that returns a document that
 * parses is never touched. On 8095, which has no VIP_SAML_IDP_* settings,
 * the same callback leaves no usable configuration and both ends refuse.
 *
 * Written, not run, by the test engineer (verify runs the suite once). The
 * fixture, the options it reads and the stored metadata are each put back in
 * an independent step.
 */

const BASE = 'http://localhost:8090';
const UI = 'http://localhost:8095';
const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const FIXTURE = '/var/www/html/wp-content/client-mu-plugins/e2e-late-metadata.php';
/** Config\METADATA_XML_FILTER_NAME: the hook name itself, in `name` and in `detail.metadata_set_aside`. */
const FILTER_LABEL = 'wpsimplesaml_idp_metadata_xml';
const LATE_BROKEN = 'late callback text, not IdP metadata and not XML';
const STORED_BROKEN = 'stored text, not IdP metadata and not XML either';

/*
 * A site's own callback, after the plugin's (the plugin is at 11): mode
 * `broken` returns text that is not XML, mode `empty` returns '', mode `valid`
 * returns the document in `e2e_late_metadata_xml`, any other value passes
 * the document through.
 */
const PHP = `<?php
// e2e fixture (metadata-late-callback.spec.js, PA-vip-sso-170): a callback
// on wpsimplesaml_idp_metadata_xml that runs after VIP SSO's (priority 12).
add_filter( 'wpsimplesaml_idp_metadata_xml', function ( $xml ) {
	$mode = get_option( 'e2e_late_metadata' );
	if ( 'broken' === $mode ) {
		return ${ JSON.stringify( LATE_BROKEN ).replace( /\$/g, '\\$' ) };
	}
	if ( 'empty' === $mode ) {
		return '';
	}
	if ( 'valid' === $mode ) {
		return (string) get_option( 'e2e_late_metadata_xml', $xml );
	}
	return $xml;
}, 12 );
`;

test.describe.configure( { mode: 'serial' } );

const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );

/** Audit events the service logs while fn runs. */
async function eventsDuring( service, fn ) {
	const before = auditEvents( service ).length;
	await fn();
	await sleep( 1000 ); // let the log driver catch up
	return auditEvents( service ).slice( before );
}

/** `wp option update <name>` on a sidecar with the value on stdin, so any text survives the shell. */
function setOption( service, name, value ) {
	execSync(
		`docker compose -f "${ COMPOSE }" exec -T ${ service } wp --path=/var/www/html --allow-root option update ${ name }`,
		{ input: value, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
	);
}

/** The `wp vip-sso preflight --format=json` report of a sidecar, from stdout alone. */
function preflightReport( service ) {
	const cmd = `docker compose -f "${ COMPOSE }" exec -T ${ service } wp --path=/var/www/html --allow-root vip-sso preflight --format=json`;
	const r = spawnSync( '/bin/sh', [ '-c', cmd ], { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] } );
	let report;
	expect( () => { report = JSON.parse( `${ r.stdout || '' }`.trim() ); }, `stdout is one JSON object:\n${ r.stdout }\n${ r.stderr }` ).not.toThrow();
	return report;
}

/** Install the fixture on a sidecar's site (its web container reads the same files). */
function installFixture( cli ) {
	const b64 = Buffer.from( PHP, 'utf8' ).toString( 'base64' );
	sh( cli, `mkdir -p $(dirname ${ FIXTURE }) && echo ${ b64 } | base64 -d > ${ FIXTURE } && chmod 644 ${ FIXTURE }` );
}

/** The names of the config_value_ignored lines about the metadata document. */
const setAsideNames = ( events ) => events
	.filter( ( e ) => 'config_value_ignored' === e.event && ( 'sso_idp_metadata' === e.name || FILTER_LABEL === e.name ) )
	.map( ( e ) => e.name );

/** Put an option back the way it was: its old text, or absent. */
function restoreOption( cli, name, before ) {
	if ( 0 === before.code ) {
		setOption( cli, name, before.out.replace( /\n$/, '' ) );
	} else {
		wpResult( cli, `option delete ${ name }` );
	}
}

test.describe( '8090: complete VIP_SAML_IDP_* settings (PA-vip-sso-168 D7)', () => {
	let storedBefore = { code: 1, out: '' };
	let descriptor = '';

	test.beforeAll( async ( { request } ) => {
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
		descriptor = await ( await request.get( `${ KC }/realms/vip-e2e/protocol/saml/descriptor` ) ).text();
		expect( descriptor ).toContain( 'EntityDescriptor' );
		storedBefore = wpResult( 'cli', 'option get sso_idp_metadata' );
		installFixture( 'cli' );
	} );

	test.afterAll( () => {
		// Each step is independent: one failure must not skip the rest.
		for ( const step of [
			() => wpResult( 'cli', 'option delete e2e_late_metadata' ),
			() => wpResult( 'cli', 'option delete e2e_late_metadata_xml' ),
			() => restoreOption( 'cli', 'sso_idp_metadata', storedBefore ),
			() => sh( 'cli', `rm -f ${ FIXTURE }` ),
		] ) {
			try { step(); } catch ( e ) { console.warn( `metadata-late-callback cleanup: ${ e.message }` ); }
		}
	} );

	test( 'control: a late callback that returns a document that parses is never touched', async ( { page } ) => {
		setOption( 'cli', 'e2e_late_metadata_xml', descriptor );
		wp( 'cli', 'option update e2e_late_metadata valid' );

		try {
			const events = await eventsDuring( 'wordpress', () => loginViaKeycloak( page, BASE, 'editor-user' ) );
			await expect( page.locator( '#wpadminbar' ), 'signed in' ).toBeVisible();
			expect( setAsideNames( events ), 'nothing is set aside' ).toEqual( [] );
			expect( events.filter( ( e ) => 'sign_in_response_refused' === e.event ), 'nothing refused' ).toEqual( [] );

			const config = preflightReport( 'cli' ).checks.filter( ( c ) => 'config' === c.id );
			expect( config, 'config check present once' ).toHaveLength( 1 );
			expect( config[ 0 ].detail && config[ 0 ].detail.metadata_set_aside, 'no document reported set aside' ).toBeUndefined();
		} finally {
			try { await page.context().clearCookies(); } catch ( e ) { /* page gone */ }
		}
	} );

	test( 'a late callback returning broken XML is set aside: the real sign-in succeeds and the line names the filter', async ( { page, request } ) => {
		wp( 'cli', 'option update e2e_late_metadata broken' );
		wpResult( 'cli', 'option delete e2e_late_metadata_xml' );

		try {
			// The login end still goes to the identity provider.
			const start = await request.get( `${ BASE }/sso/login`, { maxRedirects: 0 } );
			expect( start.status(), '/sso/login redirects' ).toBe( 302 );
			expect( start.headers().location, 'to Keycloak' ).toContain( 'localhost:8091/realms/vip-e2e/protocol/saml' );

			// The verify end: the real sign-in lands in wp-admin (loginViaKeycloak() waits for it).
			const events = await eventsDuring( 'wordpress', () => loginViaKeycloak( page, BASE, 'editor-user' ) );
			await expect( page.locator( '#wpadminbar' ), 'signed in' ).toBeVisible();
			expect( page.url(), 'not stopped at /sso/verify' ).not.toContain( '/sso/verify' );
			expect( events.filter( ( e ) => 'sign_in_response_refused' === e.event ), 'not refused as invalid_config' ).toEqual( [] );

			const named = setAsideNames( events );
			expect( named.length, 'the set-aside callback is audited' ).toBeGreaterThanOrEqual( 1 );
			expect( [ ...new Set( named ) ], 'by the filter, not by sso_idp_metadata' ).toEqual( [ FILTER_LABEL ] );
			for ( const line of events.filter( ( e ) => 'config_value_ignored' === e.event && FILTER_LABEL === e.name ) ) {
				expect( line, 'the name only' ).toEqual( { event: 'config_value_ignored', name: FILTER_LABEL } );
			}
			expect( JSON.stringify( events ), 'never the text' ).not.toContain( LATE_BROKEN );

			// Preflight says so, naming the filter.
			const config = preflightReport( 'cli' ).checks.filter( ( c ) => 'config' === c.id );
			expect( config, 'config check present once' ).toHaveLength( 1 );
			expect( config[ 0 ].status, config[ 0 ].message ).toBe( 'warn' );
			expect( config[ 0 ].message ).toContain( FILTER_LABEL );
			expect( config[ 0 ].message ).toContain( 'set aside' );
			expect( config[ 0 ].detail.metadata_set_aside ).toEqual( [ FILTER_LABEL ] );
			expect( JSON.stringify( config[ 0 ] ), 'never the text' ).not.toContain( LATE_BROKEN );
		} finally {
			try { await page.context().clearCookies(); } catch ( e ) { /* page gone */ }
		}
	} );

	test( 'a late callback returning an empty value is set aside too: the real sign-in succeeds and the line names the filter', async ( { page, request } ) => {
		wp( 'cli', 'option update e2e_late_metadata empty' );
		wpResult( 'cli', 'option delete e2e_late_metadata_xml' );

		try {
			const start = await request.get( `${ BASE }/sso/login`, { maxRedirects: 0 } );
			expect( start.status(), '/sso/login redirects' ).toBe( 302 );
			expect( start.headers().location, 'to Keycloak' ).toContain( 'localhost:8091/realms/vip-e2e/protocol/saml' );

			const events = await eventsDuring( 'wordpress', () => loginViaKeycloak( page, BASE, 'editor-user' ) );
			await expect( page.locator( '#wpadminbar' ), 'signed in' ).toBeVisible();
			expect( page.url(), 'not stopped at /sso/verify' ).not.toContain( '/sso/verify' );
			expect( events.filter( ( e ) => 'sign_in_response_refused' === e.event ), 'not refused as invalid_config' ).toEqual( [] );

			const named = setAsideNames( events );
			expect( named.length, 'the empty value is audited' ).toBeGreaterThanOrEqual( 1 );
			expect( [ ...new Set( named ) ], 'by the filter' ).toEqual( [ FILTER_LABEL ] );
			for ( const line of events.filter( ( e ) => 'config_value_ignored' === e.event && FILTER_LABEL === e.name ) ) {
				expect( line, 'the name only' ).toEqual( { event: 'config_value_ignored', name: FILTER_LABEL } );
			}

			const config = preflightReport( 'cli' ).checks.filter( ( c ) => 'config' === c.id );
			expect( config, 'config check present once' ).toHaveLength( 1 );
			expect( config[ 0 ].status, config[ 0 ].message ).toBe( 'warn' );
			expect( config[ 0 ].message ).toContain( FILTER_LABEL );
			expect( config[ 0 ].detail.metadata_set_aside ).toEqual( [ FILTER_LABEL ] );
		} finally {
			try { await page.context().clearCookies(); } catch ( e ) { /* page gone */ }
		}
	} );

	test( 'V4-03 label: the option is named when the unreadable text is the stored option, the filter when it is the callback text', async ( { page } ) => {
		try {
			// Only the stored option is unreadable.
			wp( 'cli', 'option delete e2e_late_metadata' );
			setOption( 'cli', 'sso_idp_metadata', STORED_BROKEN );
			let events = await eventsDuring( 'wordpress', () => loginViaKeycloak( page, BASE, 'editor-user' ) );
			expect( [ ...new Set( setAsideNames( events ) ) ], 'the stored option is named' ).toEqual( [ 'sso_idp_metadata' ] );
			expect( preflightReport( 'cli' ).checks.find( ( c ) => 'config' === c.id ).detail.metadata_set_aside ).toEqual( [ 'sso_idp_metadata' ] );
			await page.context().clearCookies();

			// Both: the stored text is unreadable and so is what the late callback returns instead.
			wp( 'cli', 'option update e2e_late_metadata broken' );
			events = await eventsDuring( 'wordpress', () => loginViaKeycloak( page, BASE, 'editor-user' ) );
			await expect( page.locator( '#wpadminbar' ), 'signed in' ).toBeVisible();
			expect( [ ...new Set( setAsideNames( events ) ) ].sort(), 'each unreadable text under its own name' ).toEqual( [ FILTER_LABEL, 'sso_idp_metadata' ].sort() );
			expect( JSON.stringify( events ), 'never either text' ).not.toContain( STORED_BROKEN );
			expect( JSON.stringify( events ) ).not.toContain( LATE_BROKEN );
		} finally {
			try { await page.context().clearCookies(); } catch ( e ) { /* page gone */ }
		}
	} );
} );

test.describe( '8095: no VIP_SAML_IDP_* settings, so the set-aside does not apply (PA-vip-sso-168 D7)', () => {
	test.beforeAll( async ( { request } ) => {
		resetUiConfiguredInstance();
		await configureUiInstance( request );
		installFixture( 'cli-uiconfig' );
		wp( 'cli-uiconfig', 'option update e2e_late_metadata broken' );
	} );

	test.afterAll( () => {
		for ( const step of [
			() => wpResult( 'cli-uiconfig', 'option delete e2e_late_metadata' ),
			() => sh( 'cli-uiconfig', `rm -f ${ FIXTURE }` ),
			() => resetUiConfiguredInstance(),
		] ) {
			try { step(); } catch ( e ) { console.warn( `metadata-late-callback cleanup: ${ e.message }` ); }
		}
	} );

	test( 'both ends refuse: /sso/login does not reach the identity provider and a posted response signs nobody in', async ( { request, browser } ) => {
		const start = await request.get( `${ UI }/sso/login`, { maxRedirects: 0 } );
		expect( ( start.headers().location || '' ), 'not sent to Keycloak' ).not.toContain( 'localhost:8091' );
		expect( start.status(), 'refused, not redirected to the IdP' ).toBeGreaterThanOrEqual( 400 );

		const context = await browser.newContext();
		try {
			const before = auditEvents( 'wordpress-uiconfig' ).length;
			const post = await context.request.post( `${ UI }/sso/verify`, { form: { SAMLResponse: Buffer.from( '<x/>' ).toString( 'base64' ) }, maxRedirects: 0 } );
			expect( post.status(), '/sso/verify refuses' ).toBeGreaterThanOrEqual( 400 );
			expect( ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ), 'no session' ).toBe( false );
			await sleep( 1000 );
			expect( auditEvents( 'wordpress-uiconfig' ).slice( before ).some( ( e ) => 'login' === e.event ), 'nobody signed in' ).toBe( false );
		} finally {
			await context.close();
		}
	} );
} );
