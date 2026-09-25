// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, wp, sh } = require( './helpers' );

// The version the plugin reports is its VERSION constant; read it rather than
// hard-code it (a hard-coded '0.1.0' here hid that the constant was stale).
const PLUGIN_VERSION = require( 'fs' ).readFileSync( require( 'path' ).join( __dirname, '../../../vip-sso.php' ), 'utf8' ).match( /^const VERSION\s*=\s*'([^']+)'/m )[ 1 ];

const BASE = 'http://localhost:8090';
const LOG = '/var/www/html/wp-content/telemetry-e2e.log';
const USER = 'telemetry-user';
const LOGIN = 'telemetry-user@example.test';

/**
 * The real VIP Telemetry library (vip-go-mu-plugins-built) end to end: the
 * plugin's record_event() calls go through the platform's Tracks event
 * validation and batch client, and the HTTP request to Tracks is captured
 * at pre_http_request by fixtures/client-mu-telemetry-capture.php. Tracks
 * rejects events with no user identity, which is why record_as_user()
 * exists: both events fire before the sign-on request has a current user.
 */
test( 'a first SSO login sends user_provisioned and login to Tracks, valid and PII-free', async ( { page } ) => {
	try { wp( 'cli', `user delete ${ LOGIN } --yes` ); } catch ( e ) { /* first run */ }
	sh( 'cli', `rm -f ${ LOG }` );

	await loginViaKeycloak( page, BASE, USER );

	const raw = sh( 'cli', `cat ${ LOG }` );
	const requests = raw.trim().split( '\n' ).map( ( l ) => JSON.parse( l ) );
	const tracks = requests.filter( ( r ) => r.url.includes( 'tracks/record' ) );
	expect( tracks.length, 'at least one Tracks batch was sent' ).toBeGreaterThan( 0 );

	const events = tracks.flatMap( ( r ) => r.body.events || [] );
	const names = events.map( ( e ) => e._en );
	expect( names ).toContain( 'vip_simple_saml_user_provisioned' );
	expect( names ).toContain( 'vip_simple_saml_login' );

	// Tracks encodes every property as a string on the wire, so booleans
	// arrive as 'true'/'false'.
	const login = events.find( ( e ) => e._en === 'vip_simple_saml_login' );
	expect( login ).toMatchObject( { plugin_version: PLUGIN_VERSION, forced_sso: 'false', kill_switch: 'false' } );
	expect( login._ut, 'the platform derived a user identity type' ).toBeTruthy();
	expect( login._ui, 'and an anonymized user id' ).toBeTruthy();

	const provisioned = events.find( ( e ) => e._en === 'vip_simple_saml_user_provisioned' );
	expect( provisioned ).toMatchObject( { plugin_version: PLUGIN_VERSION, multisite: 'false' } );

	expect( raw, 'no email, username, or SAML attribute leaks into telemetry' ).not.toContain( 'example.test' );
	expect( raw ).not.toContain( USER );
	expect( raw ).not.toContain( 'CMS-Editors' );
} );
