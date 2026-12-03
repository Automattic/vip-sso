// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, setUserGroups, wp } = require( './helpers' );

const BASE = 'http://localhost:8098';
const CLI = 'cli-config';

/** WPVIP\SSO\env() for one name, as the running plugin resolves it. */
function env( name ) {
	return JSON.parse( wp( CLI, `eval 'echo wp_json_encode( WPVIP\\SSO\\env( "${ name }" ) );'` ).trim().split( '\n' ).pop() );
}

/**
 * VIP_SSO_CONFIG, the single delivered config array (the Integrations
 * Center's shape), on a real instance. run.sh gives this instance both the
 * array and individual VIP_SAML_* constants that disagree with it: the array
 * must win key by key, and every key it does not carry (or carries empty)
 * must fall through to the constant. The Keycloak client sends a username
 * NameID and the attributes as mail/givenName/surname, so the account's
 * email and name can only be right if the array's attribute_map applied.
 */
test.describe( 'VIP_SSO_CONFIG on a real instance', () => {
	test( 'the array beats the individual constants, and a partial array falls through key by key', () => {
		// Carried by the array: the array wins.
		expect( env( 'VIP_SAML_DEFAULT_ROLE' ) ).toBe( 'contributor' );
		expect( env( 'VIP_SAML_ROLE_MAP' ) ).toEqual( { 'CMS-Editors': 'author' } );

		// Not carried: the constant applies.
		expect( env( 'VIP_SAML_IDP_ENTITY_ID' ) ).toBe( 'http://localhost:8091/realms/vip-e2e' );

		// Carried but empty: "not delivered", so the constant applies too.
		expect( env( 'VIP_SAML_NAMEID_FORMAT' ) ).toBe( 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified' );

		const status = wp( CLI, 'vip-sso status' );
		expect( status ).toMatch( /config_valid\s+yes/ );
		expect( status, "the array's one-row map, not the constant's two" ).toMatch( /role_map_entries\s+1/ );
	} );

	test( "a real login: the array's role map and attribute map apply, not the constants'", async ( { page, request } ) => {
		const email = 'cfg-mapped-user@example.test';
		await setUserGroups( request, 'cfg-mapped-user', [ 'CMS-Editors' ] );
		try { wp( CLI, `user delete ${ email } --yes` ); } catch ( e ) { /* first run */ }

		await loginViaKeycloak( page, BASE, 'cfg-mapped-user' );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();

		// The email comes from the array's mapped "mail" attribute. The array names no login attribute, so the
		// login follows that email attribute (G4, PA-vip-sso-182, plan 3.4; new installs assumed), not the
		// username NameID upstream used through 0.14.0.
		const user = JSON.parse( wp( CLI, `user get ${ email } --format=json --fields=user_login,user_email,roles` ) );
		expect( user.user_login, 'G4: the login follows the email attribute' ).toBe( email );
		expect( user.user_email ).toBe( email );
		expect( user.roles, 'VIP_SSO_CONFIG role_map (author), not VIP_SAML_ROLE_MAP (editor)' ).toBe( 'author' );

		// givenName/surname via the array; the constant's first_name ->
		// "not-sent" would have left the name blank.
		expect( wp( CLI, `user meta get ${ email } first_name` ).trim() ).toBe( 'Cora' );
		expect( wp( CLI, `user meta get ${ email } last_name` ).trim() ).toBe( 'Figg' );
	} );

	test( "an unmapped user lands on the array's default role, not the constant's", async ( { page, request } ) => {
		const email = 'cfg-unmapped-user@example.test';
		await setUserGroups( request, 'cfg-unmapped-user', [] );
		try { wp( CLI, `user delete ${ email } --yes` ); } catch ( e ) { /* first run */ }

		await loginViaKeycloak( page, BASE, 'cfg-unmapped-user' );
		expect( wp( CLI, `user get ${ email } --field=roles` ).trim() ).toBe( 'contributor' );
		expect( wp( CLI, `user get ${ email } --field=user_login` ).trim(), 'G4: the login follows the email attribute' ).toBe( email );
	} );
} );
