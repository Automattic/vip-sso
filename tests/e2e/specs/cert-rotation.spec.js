// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, kcAdminToken, loginViaKeycloak, setUserGroups, auditEvents, wp } = require( './helpers' );

const STAGED = 'http://localhost:8090'; // has VIP_SAML_IDP_CERT_NEW = the staged key's cert
const UNSTAGED = 'http://localhost:8092'; // active cert only

/**
 * Live IdP signing-certificate rotation. run.sh stages a second realm key
 * ("e2e-rotation", priority 50, so the original priority-100 key stays
 * active) and wires its cert into the default instance as
 * VIP_SAML_IDP_CERT_NEW. This spec promotes the staged key to active at
 * Keycloak, proves the pre-staged instance keeps accepting logins while an
 * instance without the new cert rejects the same IdP, then rolls the IdP back
 * to the original key (the site's primary cert must still sign in), then
 * restores the realm and forgets the account's recorded certificate set.
 * Restoration runs in `finally` so a failure cannot leave every later spec
 * facing a rotated IdP or a moved binding.
 */
async function providers( request, headers ) {
	const comps = await ( await request.get( `${ KC }/admin/realms/vip-e2e/components?type=org.keycloak.keys.KeyProvider`, { headers } ) ).json();
	return comps.find( ( c ) => c.name === 'e2e-rotation' );
}

async function setPriority( request, headers, component, priority ) {
	component.config.priority = [ String( priority ) ];
	const r = await request.put( `${ KC }/admin/realms/vip-e2e/components/${ component.id }`, { headers, data: component } );
	expect( r.ok(), `set priority ${ priority } on ${ component.name }` ).toBe( true );
}

async function activeKid( request, headers ) {
	return ( await ( await request.get( `${ KC }/admin/realms/vip-e2e/keys`, { headers } ) ).json() ).active.RS256;
}

test( 'rotating the IdP key to a pre-staged cert keeps logins working; an unstaged instance rejects it', async ( { page, browser, request } ) => {
	const headers = { Authorization: `Bearer ${ await kcAdminToken( request ) }` };
	const rotation = await providers( request, headers );
	expect( rotation, 'run.sh staged the e2e-rotation key' ).toBeTruthy();
	const originalKid = await activeKid( request, headers );
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );

	try {
		await setPriority( request, headers, rotation, 200 );
		const rotatedKid = await activeKid( request, headers );
		expect( rotatedKid, 'Keycloak now signs with the staged key' ).not.toBe( originalKid );

		await page.context().clearCookies();
		await loginViaKeycloak( page, STAGED, 'editor-user' );
		await expect( page.locator( '#wpadminbar' ), 'instance with IDP_CERT_NEW accepts the rotated signature' ).toBeVisible();

		const ctx = await browser.newContext();
		const other = await ctx.newPage();
		const before = auditEvents( 'wordpress-forced' ).length;
		await other.goto( `${ UNSTAGED }/wp-login.php` );
		await other.waitForURL( /localhost:8091/, { timeout: 15000 } );
		if ( await other.locator( '#username' ).count() ) {
			await other.locator( '#username' ).fill( 'editor-user' );
			await other.locator( '#password' ).fill( 'editor-pass' );
			await other.locator( '#kc-login' ).click();
		}
		await other.waitForURL( /localhost:8092\/sso\/verify/, { timeout: 15000 } );
		// PA-vip-sso-036: the browser sees the uniform message; php-saml's
		// code in the audit line says it was the signature.
		await expect( other.locator( '.wp-die-message' ), 'instance without the new cert rejects the rotated signature' ).toContainText( 'The sign-in response could not be accepted.' );
		await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
		const refused = auditEvents( 'wordpress-forced' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refused.map( ( e ) => `${ e.reason }:${ e.error }` ).join( ' ' ), 'refused for the signature' ).toMatch( /upstream_refusal:\w*signature/ );
		expect( ( await ctx.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ) ).toBe( false );
		await ctx.close();

		// Rollback (verify r1 F-03): the IdP goes back to the original key. The binding took the staged cert
		// at the sign-in above, and the site still configures the original one as VIP_SAML_IDP_CERT, so it
		// signs in again. The recorded set holds both certificates.
		await setPriority( request, headers, rotation, 50 );
		expect( await activeKid( request, headers ), 'Keycloak signs with the original key again' ).toBe( originalKid );
		await page.context().clearCookies();
		const refusedBefore = auditEvents( 'wordpress' ).filter( ( e ) => e.reason === 'idp_cert_mismatch' ).length;
		await loginViaKeycloak( page, STAGED, 'editor-user' );
		await expect( page.locator( '#wpadminbar' ), 'rolled back to the site\'s primary cert: accepted' ).toBeVisible();
		await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
		expect( auditEvents( 'wordpress' ).filter( ( e ) => e.reason === 'idp_cert_mismatch' ).length, 'no idp_cert_mismatch after the rollback' ).toBe( refusedBefore );
	} finally {
		await setPriority( request, headers, rotation, 50 );
		// Leave no moved state for later specs: forget the recorded certificate set of the user this spec signed in.
		try {
			const id = wp( 'cli', 'user get editor-user --field=ID' ).trim().split( '\n' ).pop();
			if ( /^\d+$/.test( id ) ) {
				wp( 'cli', `user meta delete ${ id } _vip_saml_name_id_cert` );
			}
		} catch ( e ) { /* no such user, or nothing recorded */ }
	}

	expect( await activeKid( request, headers ), 'realm restored for later specs' ).toBe( originalKid );
} );
