// @ts-check
const { test, expect } = require( '@playwright/test' );
const { setClientAttributes, setUserGroups, wpResult, auditEvents } = require( './helpers' );

const FORCED = 'http://localhost:8092'; // no SP keypair; has the X-E2E-Dashboard-Env fixture
const SIGNED = 'http://localhost:8096'; // SP keypair + encrypted assertions
const UNIFORM = 'The sign-in response could not be accepted.';
const NOT_SIGNED = 'The Assertion of the Response is not signed and the SP requires it';
const USER = 'reviewer-flow-user'; // never signs in to 8092 anywhere else
const LOGIN = `${ USER }@example.test`;

/**
 * Signed assertions are required on every site, not only on sites with an
 * SP keypair. Keycloak signs both the response and the assertion by
 * default, so these specs flip a client to sign the response only
 * (`saml.assertion.signature=false`) and restore it in `finally`, so a
 * failure here cannot leave later specs facing a response-only IdP.
 */

function dashboardEnv( value ) {
	return { 'X-E2E-Dashboard-Env': `WPVIP_SSO_WANT_ASSERTIONS_SIGNED=${ value }` };
}

/** Send the X-E2E-Dashboard-Env header on every request this page makes to base. */
async function withDashboardEnvOn( page, base, value ) {
	await page.context().route( `${ base }/**`, ( route ) => route.continue( {
		headers: { ...route.request().headers(), 'x-e2e-dashboard-env': `WPVIP_SSO_WANT_ASSERTIONS_SIGNED=${ value }` },
	} ) );
}

/**
 * Start an SP-initiated sign-in and stop when the browser lands back on the
 * site's ACS URL, whatever the site does with the response. Returns the
 * ACS response.
 */
async function signInToAcs( page, base, username ) {
	// Listen first: with a live Keycloak session the IdP posts straight back,
	// often before a listener added after the redirect would exist.
	const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ base }/sso/verify` ) && r.request().method() === 'POST', { timeout: 30000 } );
	await page.goto( `${ base }/wp-login.php` );
	const link = page.locator( '#login-via-sso' );
	if ( await link.count() ) {
		await link.click();
	}
	await page.waitForURL( /localhost:8091|\/sso\/verify|\/wp-admin\//, { timeout: 15000 } );
	if ( /localhost:8091/.test( page.url() ) && await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}
	return acs;
}

/**
 * PA-vip-sso-036: a refused sign-in shows the uniform message, never
 * php-saml's text, and the reason is php-saml's code in the audit line.
 */
async function expectUniformRefusal( page, container, before, code ) {
	await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
	await expect( page.locator( 'body' ), 'php-saml\'s text never reaches the browser' ).not.toContainText( NOT_SIGNED );
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
	const refused = auditEvents( container ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
	expect( refused.map( ( e ) => `${ e.reason }:${ e.error }` ), 'the reason is in the audit line' ).toContain( `upstream_refusal:${ code }` );
}

async function loggedIn( page ) {
	return ( await page.context().cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
}

/**
 * The WordPress account and every user meta row for a login, or the failed
 * lookup when there is no account, so a refusal can be shown to have
 * created and changed nothing.
 */
function userSnapshot( service, login ) {
	const user = wpResult( service, `user get ${ login } --format=json` );
	if ( user.code !== 0 ) {
		return { exists: false };
	}
	return { exists: true, user: user.out, meta: wpResult( service, `user meta list ${ login } --format=json` ).out };
}

test.describe( 'signed assertions by default, without an SP keypair', () => {
	// sso-login.spec.js leaves this user in CMS-Reviewers; pin a known role
	// so a rerun on a --keep stack proves the same thing as a fresh one.
	test.beforeEach( async ( { request } ) => {
		await setUserGroups( request, USER, [ 'CMS-Editors' ] );
	} );

	test( 'SP metadata advertises WantAssertionsSigned="true"; only an explicit false changes it', async ( { request } ) => {
		const metadata = async ( headers = {} ) => ( await request.get( `${ FORCED }/sso/metadata/`, { headers } ) ).text();

		expect( await metadata() ).toContain( 'WantAssertionsSigned="true"' );
		expect( await metadata( dashboardEnv( 'flase' ) ), 'a typo keeps the requirement on' ).toContain( 'WantAssertionsSigned="true"' );
		expect( await metadata( dashboardEnv( 'false' ) ), 'the Dashboard variable turns it off' ).toContain( 'WantAssertionsSigned="false"' );
	} );

	test( 'an IdP that signs both the response and the assertion signs in as before', async ( { page } ) => {
		await page.context().clearCookies();
		const acs = await signInToAcs( page, FORCED, USER );

		expect( acs.status() ).toBeLessThan( 400 );
		await page.waitForURL( /localhost:8092\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	} );

	test( 'a response-only-signed IdP is refused; WPVIP_SSO_WANT_ASSERTIONS_SIGNED=false lets it sign in', async ( { page, request } ) => {
		const previous = await setClientAttributes( request, `${ FORCED }/`, { 'saml.assertion.signature': 'false' } );

		try {
			wpResult( 'cli-forced', `user delete ${ LOGIN } --yes` );
			expect( wpResult( 'cli-forced', `user get ${ LOGIN } --field=ID` ).code, 'starts with no WordPress account' ).not.toBe( 0 );

			await page.context().clearCookies();
			const beforeRefusal = auditEvents( 'wordpress-forced' ).length;
			const refused = await signInToAcs( page, FORCED, USER );
			expect( refused.status(), 'a refused sign-in is a client error, not a 5xx' ).toBe( 400 );
			await expectUniformRefusal( page, 'wordpress-forced', beforeRefusal, 'no_signed_assertion' );
			expect( await loggedIn( page ), 'no auth cookie' ).toBe( false );
			expect( wpResult( 'cli-forced', `user get ${ LOGIN } --field=ID` ).code, 'no WordPress user created' ).not.toBe( 0 );

			// Same IdP, same browser (the Keycloak session is reused), override on.
			await withDashboardEnvOn( page, FORCED, 'false' );
			const before = auditEvents( 'wordpress-forced' ).length;
			await signInToAcs( page, FORCED, USER );
			await page.waitForURL( /localhost:8092\/wp-admin\//, { timeout: 15000 } );
			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
			expect( wpResult( 'cli-forced', `user get ${ LOGIN } --field=ID` ).code, 'signed in and provisioned' ).toBe( 0 );

			await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
			const disabled = auditEvents( 'wordpress-forced' ).slice( before ).filter( ( e ) => e.event === 'assertion_signing_disabled' );
			expect( disabled.length, 'the downgrade is audited' ).toBeGreaterThan( 0 );
			for ( const e of disabled ) {
				expect( e, 'name only, never the value' ).toEqual( { event: 'assertion_signing_disabled', name: 'VIP_SAML_WANT_ASSERTIONS_SIGNED' } );
			}
		} finally {
			await setClientAttributes( request, `${ FORCED }/`, previous );
		}
	} );

	test( 'a typo in the override does not turn the requirement off', async ( { page, request } ) => {
		const previous = await setClientAttributes( request, `${ FORCED }/`, { 'saml.assertion.signature': 'false' } );

		try {
			// An existing account, so the refusal can be shown not to update it.
			if ( wpResult( 'cli-forced', `user get ${ LOGIN } --field=ID` ).code !== 0 ) {
				wpResult( 'cli-forced', `user create ${ LOGIN } ${ LOGIN } --role=editor` );
			}
			const account = userSnapshot( 'cli-forced', LOGIN );
			expect( account.exists, 'account exists before the refused sign-in' ).toBe( true );

			await page.context().clearCookies();
			await withDashboardEnvOn( page, FORCED, 'flase' );
			const before = auditEvents( 'wordpress-forced' ).length;
			const acs = await signInToAcs( page, FORCED, USER );
			expect( acs.status(), 'a refused sign-in is a client error, not a 5xx' ).toBe( 400 );
			await expectUniformRefusal( page, 'wordpress-forced', before, 'no_signed_assertion' );
			expect( await loggedIn( page ) ).toBe( false );
			expect( userSnapshot( 'cli-forced', LOGIN ), 'no WordPress user updated' ).toEqual( account );

			await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
			const ignored = auditEvents( 'wordpress-forced' ).slice( before ).filter( ( e ) => e.event === 'config_value_ignored' );
			expect( ignored.length, 'reported' ).toBeGreaterThan( 0 );
			for ( const e of ignored ) {
				expect( e, 'name only, never the value' ).toEqual( { event: 'config_value_ignored', name: 'VIP_SAML_WANT_ASSERTIONS_SIGNED' } );
			}
		} finally {
			await setClientAttributes( request, `${ FORCED }/`, previous );
		}
	} );
} );

test( 'keypair site: an encrypted response-only-signed sign-in gets the uniform refusal, reason in the audit log', async ( { page, request } ) => {
	const previous = await setClientAttributes( request, `${ SIGNED }/`, { 'saml.assertion.signature': 'false' } );
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );

	try {
		const account = userSnapshot( 'cli-signed', 'editor-user@example.test' );
		await page.context().clearCookies();
		const before = auditEvents( 'wordpress-signed' ).length;
		const acs = await signInToAcs( page, SIGNED, 'editor-user' );

		expect( acs.status() ).toBe( 400 );
		await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
		await expect( page.locator( 'body' ), 'php-saml\'s reason is masked' ).not.toContainText( NOT_SIGNED );
		expect( await loggedIn( page ) ).toBe( false );
		expect( userSnapshot( 'cli-signed', 'editor-user@example.test' ), 'no WordPress user created or updated' ).toEqual( account );

		await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) );
		const refused = auditEvents( 'wordpress-signed' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refused.length ).toBeGreaterThan( 0 );
		// Since PA-007 `error` is php-saml's fixed code, never its text.
		expect( refused.map( ( e ) => e.error || '' ) ).toContain( 'no_signed_assertion' );
		expect( JSON.stringify( refused ), 'no php-saml text in the audit line' ).not.toContain( NOT_SIGNED );
	} finally {
		await setClientAttributes( request, `${ SIGNED }/`, previous );
	}
} );
