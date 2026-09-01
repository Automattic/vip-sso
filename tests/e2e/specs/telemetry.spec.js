// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, wp, sh } = require( './helpers' );

const BASE = 'http://localhost:8090';
const LOG = '/var/www/html/wp-content/telemetry-e2e.log';
const USER = 'telemetry-user';
const LOGIN = 'telemetry-user@example.test';

/**
 * src/telemetry.php no-ops unless Automattic\VIP\Telemetry\Telemetry exists,
 * which it never did in any test until fixtures/mu-telemetry-stub.php. This
 * asserts the two events actually fire with the documented, PII-free
 * property set - the same claim integration.json and the CVE playbook make.
 */
test( 'a first SSO login records user_provisioned and login, both PII-free', async ( { page } ) => {
	try { wp( 'cli', `user delete ${ LOGIN } --yes` ); } catch ( e ) { /* first run */ }
	sh( 'cli', `rm -f ${ LOG }` );

	await loginViaKeycloak( page, BASE, USER );

	const events = sh( 'cli', `cat ${ LOG }` ).trim().split( '\n' ).map( ( l ) => JSON.parse( l ) );
	const names = events.map( ( e ) => e.event );
	expect( names ).toContain( 'vip_simple_saml_user_provisioned' );
	expect( names ).toContain( 'vip_simple_saml_login' );

	const login = events.find( ( e ) => e.event === 'vip_simple_saml_login' );
	expect( login.properties ).toEqual( { plugin_version: '0.1.0', forced_sso: false, kill_switch: false } );
	const provisioned = events.find( ( e ) => e.event === 'vip_simple_saml_user_provisioned' );
	expect( provisioned.properties ).toEqual( { plugin_version: '0.1.0', is_multisite: false } );

	const raw = sh( 'cli', `cat ${ LOG }` );
	expect( raw, 'no email, username, or SAML attribute leaks into telemetry' ).not.toContain( 'example.test' );
	expect( raw ).not.toContain( 'CMS-Editors' );
} );
