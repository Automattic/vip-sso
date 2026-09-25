// @ts-check
const { test, expect } = require( '@playwright/test' );

const FORCED = 'http://localhost:8092'; // VIP_SAML_FORCE=true as a constant

/**
 * VIP Dashboard environment variables, through the real mu-plugins'
 * vip_get_env_var(). VIP reserves the VIP_ prefix, so the VIP_SAML_*
 * settings are also read under WPVIP_SSO_* names; the platform exposes a
 * Dashboard variable NAME as the constant VIP_ENV_VAR_NAME, which the
 * e2e-dashboard-env fixture defines from a request header here.
 */
function withDashboardEnv( vars ) {
	return { 'X-E2E-Dashboard-Env': Object.entries( vars ).map( ( [ k, v ] ) => `${ k }=${ v }` ).join( ';' ) };
}

test( 'no Dashboard variable: forced SSO sends wp-login.php to the IdP', async ( { request } ) => {
	const res = await request.get( `${ FORCED }/wp-login.php`, { maxRedirects: 0 } );

	expect( res.status() ).toBe( 302 );
	expect( res.headers().location ).toContain( 'localhost:8091' );
} );

test( 'WPVIP_SSO_KILL_SWITCH=true from the Dashboard turns SSO off without a deploy', async ( { request } ) => {
	const res = await request.get( `${ FORCED }/wp-login.php`, {
		maxRedirects: 0,
		headers: withDashboardEnv( { WPVIP_SSO_KILL_SWITCH: 'true' } ),
	} );

	expect( res.status(), 'no redirect to the IdP' ).toBe( 200 );
	expect( await res.text(), 'the WordPress login form is back' ).toContain( 'id="user_login"' );
} );

test( 'a constant outranks the Dashboard variable: WPVIP_SSO_FORCE=false does not lift a VIP_SAML_FORCE constant', async ( { request } ) => {
	const res = await request.get( `${ FORCED }/wp-login.php`, {
		maxRedirects: 0,
		headers: withDashboardEnv( { WPVIP_SSO_FORCE: 'false' } ),
	} );

	expect( res.status() ).toBe( 302 );
	expect( res.headers().location ).toContain( 'localhost:8091' );
} );
