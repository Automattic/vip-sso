// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, loginLocally, kcAdminToken, setUserGroups, wpResult, sh, auditEvents } = require( './helpers' );

const BASE = 'http://localhost:8093';

/** VIP_SAML_KILL_SWITCH=true on this instance (run.sh): the "no in-band break-glass" story. */
test.describe( 'Kill switch (VIP_SAML_KILL_SWITCH)', () => {
	test( 'no SSO login link renders on wp-login.php', async ( { page } ) => {
		await page.goto( `${ BASE }/wp-login.php` );
		await expect( page.locator( '#login-via-sso' ) ).toHaveCount( 0 );
	} );

	test( 'the SSO endpoint does not redirect to the IdP - config is fully empty', async ( { page } ) => {
		// finalize() returns [] on the kill switch; instance() is then false
		// and action_login() bails instead of redirecting.
		await page.goto( `${ BASE }/sso/login/` );
		await expect( page ).not.toHaveURL( /localhost:8091/ );
	} );

	test( 'local password login still works - kill switch is a fallback, not a lockout', async ( { page } ) => {
		await loginLocally( page, BASE );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	} );

	test( 'the kill-switch admin banner renders for a logged-in administrator', async ( { page } ) => {
		await loginLocally( page, BASE );
		await expect( page.getByText( 'VIP SSO kill switch is ON.' ) ).toBeVisible();
	} );
} );

/**
 * QA-050-1: the kill switch is absolute. QA's probe showed that with the
 * kill switch on, a site's own wpsimplesaml_config filter running after VIP
 * SSO's (priority 50 here) brought SSO back: /sso/login reached the IdP, the
 * ACS signed a user in and provisioned them. This reproduces that setup
 * (a late config filter and a late wpsimplesaml_force filter, each switched
 * by an option, plus a Keycloak client for 8093) and asserts that every SSO
 * action is refused with 503 and one `kill_switch_blocked` audit line that
 * names the action only, while password login keeps working.
 */
test.describe.serial( 'Kill switch is absolute: late filters cannot bring SSO back (QA-050-1)', () => {
	const REFUSAL = 'Single sign-on is turned off on this site.';
	const FIXTURE = '/var/www/html/wp-content/client-mu-plugins/e2e-late-filters.php';
	const IDP_INITIATED = 'vip-e2e-killswitch-late';
	const PHP = `<?php
// e2e fixture (kill-switch.spec.js, QA-050-1): filters a site's own code
// might add after VIP SSO's, each switched on by an option.
add_filter( 'wpsimplesaml_config', function ( $config ) {
	if ( ! get_option( 'e2e_late_config' ) || ! empty( $config ) ) {
		return $config;
	}
	return array(
		'strict' => true,
		'sp'     => array(
			'entityId'                 => 'http://localhost:8093/',
			'assertionConsumerService' => array( 'url' => 'http://localhost:8093/sso/verify', 'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST' ),
			'NameIDFormat'             => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
		),
		'idp'    => array(
			'entityId'            => VIP_SAML_IDP_ENTITY_ID,
			'singleSignOnService' => array( 'url' => VIP_SAML_IDP_SSO_URL ),
			'x509cert'            => VIP_SAML_IDP_CERT,
		),
	);
}, 50 );
add_filter( 'wpsimplesaml_force', function ( $force ) {
	return get_option( 'e2e_late_force' ) ? true : $force;
}, 50 );
`;
	let clientUuid = null;

	const kcHeaders = async ( request ) => ( { Authorization: `Bearer ${ await kcAdminToken( request ) }`, 'Content-Type': 'application/json' } );
	const lines = ( from ) => auditEvents( 'wordpress-killswitch' ).slice( from );
	const blocked = ( events ) => events.filter( ( e ) => 'kill_switch_blocked' === e.event );

	test.beforeAll( async ( { request } ) => {
		const b64 = Buffer.from( PHP, 'utf8' ).toString( 'base64' );
		sh( 'cli-killswitch', `mkdir -p $(dirname ${ FIXTURE }) && echo ${ b64 } | base64 -d > ${ FIXTURE } && chmod 644 ${ FIXTURE }` );
		wpResult( 'cli-killswitch', 'option update e2e_late_config 1' );

		// A Keycloak client for 8093, cloned from 8090's, so the IdP really
		// issues a signed response to this site (IdP-initiated, as a portal tile would).
		const headers = await kcHeaders( request );
		const [ src ] = await ( await request.get( `${ KC }/admin/realms/vip-e2e/clients?clientId=${ encodeURIComponent( 'http://localhost:8090/' ) }`, { headers } ) ).json();
		const clone = JSON.parse( JSON.stringify( src ).split( 'localhost:8090' ).join( 'localhost:8093' ) );
		delete clone.id;
		clone.attributes = { ...( clone.attributes || {} ), saml_idp_initiated_sso_url_name: IDP_INITIATED };
		( clone.protocolMappers || [] ).forEach( ( m ) => delete m.id );
		for ( const c of await ( await request.get( `${ KC }/admin/realms/vip-e2e/clients?clientId=${ encodeURIComponent( 'http://localhost:8093/' ) }`, { headers } ) ).json() ) {
			await request.delete( `${ KC }/admin/realms/vip-e2e/clients/${ c.id }`, { headers } );
		}
		const created = await request.post( `${ KC }/admin/realms/vip-e2e/clients`, { headers, data: clone } );
		expect( created.status(), 'Keycloak client for 8093 created' ).toBe( 201 );
		clientUuid = created.headers().location.split( '/' ).pop();
	} );

	test.afterAll( async ( { request } ) => {
		wpResult( 'cli-killswitch', 'option delete e2e_late_config' );
		wpResult( 'cli-killswitch', 'option delete e2e_late_force' );
		sh( 'cli-killswitch', `rm -f ${ FIXTURE }` );
		if ( clientUuid ) {
			await request.delete( `${ KC }/admin/realms/vip-e2e/clients/${ clientUuid }`, { headers: await kcHeaders( request ) } );
		}
	} );

	test( 'the late config is live: the fixture really supplies one', () => {
		// Without the kill switch gate this config is what signed QA's user in.
		const r = wpResult( 'cli-killswitch', `eval 'echo get_option( "e2e_late_config" ) && has_filter( "wpsimplesaml_config" ) ? "late-config-on" : "off";'` );
		expect( r.out ).toContain( 'late-config-on' );
	} );

	test( '/sso/login is refused and never reaches the IdP', async ( { page } ) => {
		const from = auditEvents( 'wordpress-killswitch' ).length;
		const res = await page.goto( `${ BASE }/sso/login/` );

		expect( res.status() ).toBe( 503 );
		expect( page.url() ).not.toContain( 'localhost:8091' );
		await expect( page.locator( 'body' ) ).toContainText( REFUSAL );
		expect( blocked( lines( from ) ) ).toEqual( [ { event: 'kill_switch_blocked', action: 'login' } ] );
	} );

	test( 'a genuine signed IdP-initiated response is refused at the ACS: no session, no user', async ( { browser, request } ) => {
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
		const existed = 0 === wpResult( 'cli-killswitch', 'user get editor-user@example.test --field=ID' ).code;
		const from = auditEvents( 'wordpress-killswitch' ).length;

		const ctx = await browser.newContext();
		const page = await ctx.newPage();
		const acs = page.waitForResponse( ( x ) => x.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === x.request().method(), { timeout: 30000 } );
		await page.goto( `${ KC }/realms/vip-e2e/protocol/saml/clients/${ IDP_INITIATED }` );
		if ( await page.locator( '#username' ).count() ) {
			await page.locator( '#username' ).fill( 'editor-user' );
			await page.locator( '#password' ).fill( 'editor-pass' );
			await page.locator( '#kc-login' ).click();
		}
		const res = await acs;
		expect( res.request().postData() || '', 'the IdP posted a real SAMLResponse' ).toContain( 'SAMLResponse=' );

		expect( res.status() ).toBe( 503 );
		expect( await res.text() ).toContain( REFUSAL );
		expect( ( await ctx.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ), 'no session' ).toBe( false );
		await ctx.close();

		const events = lines( from );
		expect( blocked( events ) ).toEqual( [ { event: 'kill_switch_blocked', action: 'verify' } ] );
		expect( events.map( ( e ) => e.event ) ).not.toContain( 'login' );
		expect( events.map( ( e ) => e.event ) ).not.toContain( 'user_provisioned' );
		if ( ! existed ) {
			expect( wpResult( 'cli-killswitch', 'user get editor-user@example.test --field=ID' ).code, 'not provisioned' ).not.toBe( 0 );
		}
	} );

	test( 'single logout (both bindings), metadata, and the ?sso= form are refused the same way', async ( { request } ) => {
		const from = auditEvents( 'wordpress-killswitch' ).length;
		const soap = '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>';
		const calls = [
			[ 'sls', () => request.get( `${ BASE }/sso/sls/?SAMLRequest=x`, { maxRedirects: 0 } ) ],
			[ 'sls', () => request.post( `${ BASE }/sso/sls/`, { headers: { 'Content-Type': 'text/xml' }, data: soap, maxRedirects: 0 } ) ],
			[ 'metadata', () => request.get( `${ BASE }/sso/metadata/`, { maxRedirects: 0 } ) ],
			[ 'verify', () => request.get( `${ BASE }/?sso=verify`, { maxRedirects: 0 } ) ],
			[ 'verify', () => request.post( `${ BASE }/sso/verify/`, { form: { SAMLResponse: 'eA==' }, maxRedirects: 0 } ) ],
			[ 'other', () => request.get( `${ BASE }/sso/nope/`, { maxRedirects: 0 } ) ],
		];

		for ( const [ action, call ] of calls ) {
			const res = await call();
			expect( res.status(), action ).toBe( 503 );
			expect( await res.text(), action ).toContain( REFUSAL );
			expect( res.headers()[ 'cache-control' ] || '', `${ action }: never cached` ).toContain( 'no-store' );
		}

		const seen = blocked( lines( from ) );
		expect( seen.map( ( e ) => e.action ) ).toEqual( calls.map( ( [ a ] ) => a ) );
		for ( const e of seen ) {
			expect( Object.keys( e ).sort(), 'the action name only' ).toEqual( [ 'action', 'event' ] );
		}
	} );

	test( 'a late wpsimplesaml_force filter cannot send password login to the IdP', async ( { page } ) => {
		wpResult( 'cli-killswitch', 'option update e2e_late_force 1' );
		const from = auditEvents( 'wordpress-killswitch' ).length;
		try {
			await loginLocally( page, BASE );
			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
			expect( page.url() ).not.toContain( 'localhost:8091' );
		} finally {
			wpResult( 'cli-killswitch', 'option delete e2e_late_force' );
		}
		expect( blocked( lines( from ) ) ).toContainEqual( { event: 'kill_switch_blocked', action: 'login_redirect' } );
	} );
} );
