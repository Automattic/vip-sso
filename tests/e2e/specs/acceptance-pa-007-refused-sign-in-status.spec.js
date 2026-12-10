// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, setClientAttributes, setUserGroups, wpResult, auditEvents, resetUiConfiguredInstance, withDashboardEnv, STRICT_SIGNATURE } = require( './helpers' );

/**
 * PA-vip-sso-007 acceptance (PresAux QA): a refused sign-in at the ACS URL
 * answers HTTP 400, not core's default 500. Explicit statuses (403 replay)
 * are unchanged; a wp_die() outside the verify action keeps 500. Since
 * PA-vip-sso-036 (I-11) php-saml's text is masked with the uniform message on
 * unencrypted responses too; the specs that asserted it now assert the
 * uniform message and php-saml's code in the audit line.
 *
 * Written from the ticket's Expected Output, not the implementation. It
 * lives in its own file so it cannot collide with the developer's edits to
 * assertion-signing-default.spec.js and malformed-response.spec.js (the
 * ticket's "no new spec file" applies to the dev's deliverable); SecUnit may
 * fold it in at merge. Traceability: vault
 * Projects/vip-sso/reports/qa-plan-followups.md.
 *
 * 0.15.0 (PA-vip-sso-177): the default signature mode accepts a response-only
 * signature, so the cases here that used it to make a refusal now choose the
 * strict mode (`WPVIP_SSO_WANT_ASSERTIONS_SIGNED=true`, per request through the
 * Dashboard-env fixture). What they assert, the 400 and its audit code, is
 * unchanged.
 *
 * Instances: 8090 default (no SP keypair), 8092 forced (no SP keypair),
 * 8095 UI-config (nothing configured after reset), 8096 SP keypair +
 * encrypted assertions.
 */

const BASE = 'http://localhost:8090';
const FORCED = 'http://localhost:8092';
const SIGNED = 'http://localhost:8096';
const UICONFIG = 'http://localhost:8095';
const NOT_SIGNED = 'The Assertion of the Response is not signed and the SP requires it';
const NO_RESPONSE = 'Invalid request, did not receive a SAMLResponse to parse.';
const UNIFORM = 'The sign-in response could not be accepted.';
const USER = 'reviewer-flow-user';
const LOGIN = `${ USER }@example.test`;

/** The human-readable reason from a wp_die() page. */
function wpDieMessage( body ) {
	const m = body.match( /<div class="wp-die-message">([\s\S]*?)<\/div>/ );
	return m ? m[ 1 ].replace( /<[^>]+>/g, '' ).trim() : '';
}

/** PA-vip-sso-036: php-saml's code for the refusals since `before`, by `reason:error`. */
async function refusalCodes( service, before ) {
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
	return auditEvents( service ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' ).map( ( e ) => `${ e.reason }:${ e.error }` );
}

async function loggedIn( context ) {
	return ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
}

/** Every WordPress user row and meta for a login, or { exists: false }. */
function userSnapshot( service, login ) {
	const user = wpResult( service, `user get ${ login } --format=json` );
	if ( user.code !== 0 ) {
		return { exists: false };
	}
	return { exists: true, user: user.out, meta: wpResult( service, `user meta list ${ login } --format=json` ).out };
}

/**
 * SP-initiated sign-in that stops at the ACS POST; returns the ACS response.
 * Same shape as signInToAcs() in assertion-signing-default.spec.js.
 */
async function signInToAcs( page, base, username ) {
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

/** A genuine signed response captured from a real login on 8090 (same as malformed-response.spec.js). */
async function captureRealSamlResponse( page, username ) {
	const requests = [];
	page.on( 'request', ( req ) => {
		if ( req.url().includes( '/sso/verify' ) && req.method() === 'POST' ) {
			requests.push( req );
		}
	} );
	await loginViaKeycloak( page, BASE, username );
	expect( requests.length, 'a /sso/verify POST was observed' ).toBeGreaterThan( 0 );
	const last = requests[ requests.length - 1 ];
	const params = new URLSearchParams( last.postData() );
	return { url: last.url(), samlResponse: params.get( 'SAMLResponse' ), relayState: params.get( 'RelayState' ) };
}

/** Flip one character in the SignatureValue (malformed-response.spec.js "tampered signature"). */
function tamperSignature( samlResponseB64 ) {
	const xml = Buffer.from( samlResponseB64, 'base64' ).toString( 'utf8' );
	const tampered = xml.replace(
		/(<(?:[a-zA-Z]+:)?SignatureValue[^>]*>\s*)([A-Za-z0-9+/=]{20})/,
		( match, tag, sigStart ) => tag + ( sigStart[ 0 ] === 'A' ? 'B' : 'A' ) + sigStart.slice( 1 )
	);
	expect( tampered, 'a SignatureValue was found to tamper' ).not.toBe( xml );
	return Buffer.from( tampered, 'utf8' ).toString( 'base64' );
}

test.describe( 'PA-007 refused sign-ins answer 400', () => {
	test( 'EO1: response-only signing in the strict mode on the forced keypair-less site is 400 with the uniform message, no cookie, no user', async ( { page, request } ) => {
		await setUserGroups( request, USER, [ 'CMS-Editors' ] );
		const previous = await setClientAttributes( request, `${ FORCED }/`, { 'saml.assertion.signature': 'false' } );

		try {
			await withDashboardEnv( page, FORCED, STRICT_SIGNATURE );
			wpResult( 'cli-forced', `user delete ${ LOGIN } --yes` );
			expect( userSnapshot( 'cli-forced', LOGIN ).exists, 'starts with no WordPress account' ).toBe( false );

			await page.context().clearCookies();
			const before = auditEvents( 'wordpress-forced' ).length;
			const acs = await signInToAcs( page, FORCED, USER );

			expect( acs.status(), 'ACS answers 400, not 500' ).toBe( 400 );
			await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
			await expect( page.locator( 'body' ), 'PA-vip-sso-036: no php-saml text' ).not.toContainText( NOT_SIGNED );
			expect( await refusalCodes( 'wordpress-forced', before ), 'the reason is in the audit line' ).toContain( 'upstream_refusal:no_signed_assertion' );
			expect( await loggedIn( page.context() ), 'no login cookie' ).toBe( false );
			expect( userSnapshot( 'cli-forced', LOGIN ).exists, 'no WordPress user created' ).toBe( false );
		} finally {
			await setClientAttributes( request, `${ FORCED }/`, previous );
		}
	} );

	test( 'EO1: an existing account is not updated by the 400 refusal (strict mode)', async ( { page, request } ) => {
		await setUserGroups( request, USER, [ 'CMS-Editors' ] );
		const previous = await setClientAttributes( request, `${ FORCED }/`, { 'saml.assertion.signature': 'false' } );

		try {
			if ( wpResult( 'cli-forced', `user get ${ LOGIN } --field=ID` ).code !== 0 ) {
				wpResult( 'cli-forced', `user create ${ LOGIN } ${ LOGIN } --role=editor` );
			}
			const before = userSnapshot( 'cli-forced', LOGIN );
			expect( before.exists ).toBe( true );

			await page.context().clearCookies();
			await withDashboardEnv( page, FORCED, STRICT_SIGNATURE );
			const acs = await signInToAcs( page, FORCED, USER );

			expect( acs.status() ).toBe( 400 );
			expect( userSnapshot( 'cli-forced', LOGIN ), 'no WordPress user updated' ).toEqual( before );
		} finally {
			await setClientAttributes( request, `${ FORCED }/`, previous );
		}
	} );

	test( 'EO7: the JSON die handler also answers 400 for the response-only refusal (strict mode)', async ( { page, request } ) => {
		await setUserGroups( request, USER, [ 'CMS-Editors' ] );
		const previous = await setClientAttributes( request, `${ FORCED }/`, { 'saml.assertion.signature': 'false' } );

		try {
			await page.context().clearCookies();
			const before = auditEvents( 'wordpress-forced' ).length;
			// Only the ACS POST asks for JSON, so the rest of the flow is a normal browser. One route sets
			// both the strict mode and the JSON Accept header: a later route does not chain to
			// withDashboardEnv()'s.
			await page.context().route( `${ FORCED }/**`, ( route ) => {
				const headers = { ...route.request().headers(), 'x-e2e-dashboard-env': Object.entries( STRICT_SIGNATURE ).map( ( [ k, v ] ) => `${ k }=${ v }` ).join( ';' ) };
				if ( route.request().url().startsWith( `${ FORCED }/sso/verify` ) ) {
					headers.accept = 'application/json';
				}
				return route.continue( { headers } );
			} );
			const acs = await signInToAcs( page, FORCED, USER );

			expect( acs.status(), 'JSON handler: 400' ).toBe( 400 );
			expect( acs.headers()[ 'content-type' ] || '', 'the JSON handler answered, not the HTML one' ).toMatch( /json/i );
			const body = await acs.text();
			expect( body, 'PA-vip-sso-036: the uniform message in the JSON body' ).toContain( UNIFORM );
			expect( body, 'no php-saml text in the JSON body' ).not.toContain( NOT_SIGNED );
			expect( await refusalCodes( 'wordpress-forced', before ), 'the reason is in the audit line' ).toContain( 'upstream_refusal:no_signed_assertion' );
			expect( await loggedIn( page.context() ) ).toBe( false );
		} finally {
			await page.context().unrouteAll( { behavior: 'ignoreErrors' } );
			await setClientAttributes( request, `${ FORCED }/`, previous );
		}
	} );

	test( 'EO2: garbage SAMLResponse on 8090 is 400 with a wp_die page and no fatal', async ( { request } ) => {
		const response = await request.post( `${ BASE }/sso/verify/`, {
			form: { SAMLResponse: Buffer.from( 'this is not a saml response' ).toString( 'base64' ) },
		} );
		const body = await response.text();

		expect( response.status() ).toBe( 400 );
		expect( body ).toContain( 'wp-die-message' );
		expect( body ).not.toContain( 'Fatal error' );
	} );

	test( 'EO2 edge: empty, unicode, and very large garbage are all 400, never 500', async ( { request } ) => {
		const cases = {
			empty: '',
			unicode: Buffer.from( 'café ‮ 中文 😀' ).toString( 'base64' ),
			huge: Buffer.from( 'x'.repeat( 512 * 1024 ) ).toString( 'base64' ),
			notBase64: '%%%not base64%%%',
		};
		for ( const [ name, value ] of Object.entries( cases ) ) {
			const response = await request.post( `${ BASE }/sso/verify/`, { form: { SAMLResponse: value } } );
			const body = await response.text();
			expect( response.status(), `${ name }: 400` ).toBe( 400 );
			expect( body, `${ name }: no fatal` ).not.toContain( 'Fatal error' );
		}
	} );

	test( 'EO3: a tampered signature at the exact ACS URL is 400; the audit line names the signature', async ( { page, browser } ) => {
		const { url, samlResponse, relayState } = await captureRealSamlResponse( page, 'editor-user' );
		const attacker = await browser.newContext();

		try {
			const before = auditEvents( 'wordpress' ).length;
			const response = await attacker.request.post( url, { form: { SAMLResponse: tamperSignature( samlResponse ), RelayState: relayState || '' } } );
			const body = await response.text();

			expect( response.status() ).toBe( 400 );
			expect( wpDieMessage( body ), 'PA-vip-sso-036: the uniform message' ).toContain( UNIFORM );
			expect( wpDieMessage( body ), 'no php-saml text' ).not.toMatch( /signature/i );
			expect( ( await refusalCodes( 'wordpress', before ) ).join( ' ' ), 'php-saml\'s code names the signature' ).toMatch( /upstream_refusal:\w*signature/ );
			expect( await loggedIn( attacker ) ).toBe( false );
		} finally {
			await attacker.close();
		}
	} );

	test( 'EO4: no SAMLResponse field is 400 with upstream text', async ( { request } ) => {
		const response = await request.post( `${ BASE }/sso/verify/`, { form: { RelayState: '' } } );
		const body = await response.text();

		expect( response.status() ).toBe( 400 );
		expect( wpDieMessage( body ) ).toContain( NO_RESPONSE );
	} );

	test( 'EO5: a consumed response replayed to the exact ACS URL stays 403 "already been used"', async ( { page, browser } ) => {
		const { url, samlResponse, relayState } = await captureRealSamlResponse( page, 'editor-user' );
		const fresh = await browser.newContext();

		try {
			const response = await fresh.request.post( url, { form: { SAMLResponse: samlResponse, RelayState: relayState || '' } } );
			const body = await response.text();

			expect( response.status(), 'replay keeps its explicit 403' ).toBe( 403 );
			expect( wpDieMessage( body ) ).toContain( 'already been used' );
			expect( await loggedIn( fresh ) ).toBe( false );
		} finally {
			await fresh.close();
		}
	} );

	test( 'EO6: keypair site, encrypted response-only signing in the strict mode: 400 and the uniform message, reason audited', async ( { page, request } ) => {
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
		const previous = await setClientAttributes( request, `${ SIGNED }/`, { 'saml.assertion.signature': 'false' } );

		try {
			await withDashboardEnv( page, SIGNED, STRICT_SIGNATURE );
			await page.context().clearCookies();
			const before = auditEvents( 'wordpress-signed' ).length;
			const acs = await signInToAcs( page, SIGNED, 'editor-user' );

			expect( acs.status() ).toBe( 400 );
			await expect( page.locator( '.wp-die-message' ) ).toContainText( UNIFORM );
			await expect( page.locator( 'body' ) ).not.toContainText( NOT_SIGNED );

			await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) );
			const refused = auditEvents( 'wordpress-signed' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
			expect( refused.length ).toBeGreaterThan( 0 );
		} finally {
			await setClientAttributes( request, `${ SIGNED }/`, previous );
		}
	} );

	/**
	 * EO8 (PA-vip-sso-198): upstream's endpoint() dies with "Invalid SSO
	 * settings" and no status before any action runs, which core answers with
	 * 500. With no configuration at all VIP SSO now refuses the request first,
	 * with 400 and one fixed text, for a POST and for a plain GET to /sso/verify,
	 * /sso/sls and /sso/login. The UI-config instance has no IdP after a reset.
	 */
	test( 'EO8: with no IdP configured, /sso/verify, /sso/sls and /sso/login answer 400, never 500', async ( { request } ) => {
		resetUiConfiguredInstance();

		const post = await request.post( `${ UICONFIG }/sso/verify/`, {
			form: { SAMLResponse: Buffer.from( 'x' ).toString( 'base64' ) },
		} );
		expect( wpDieMessage( await post.text() ) ).toContain( 'Single sign-on is not configured.' );
		expect( post.status() ).toBe( 400 );

		for ( const action of [ 'verify', 'sls', 'login' ] ) {
			const get = await request.get( `${ UICONFIG }/sso/${ action }/`, { maxRedirects: 0 } );
			expect( get.status(), `GET /sso/${ action }/` ).toBe( 400 );
			expect( wpDieMessage( await get.text() ) ).toContain( 'Single sign-on is not configured.' );
		}
	} );
} );
