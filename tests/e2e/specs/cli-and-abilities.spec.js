// @ts-check
const { test, expect } = require( '@playwright/test' );
const { wp, resetUiConfiguredInstance } = require( './helpers' );

/**
 * `wp vip-saml status` and the Abilities API ability - the two diagnostic
 * surfaces DESIGN.md advertises. Both were only reasoned about before this
 * file; running them for real found that the CLI fataled on a WP_Error
 * config and the ability was registered on the wrong hook name (never
 * registered in core at all).
 */
test.describe( 'Diagnostics: WP-CLI and Abilities API', () => {
	test( 'wp vip-saml status reports a valid, active configuration on the default instance', () => {
		// WP_CLI's table formatter emits tab-separated key/value pairs when
		// stdout is not a TTY (it is not, under docker compose exec -T).
		const out = wp( 'cli', 'vip-saml status' );
		expect( out ).toMatch( /kill_switch\s+off/ );
		expect( out ).toMatch( /config_present\s+yes/ );
		expect( out ).toMatch( /config_valid\s+yes/ );
		expect( out ).toMatch( /idp_entity_id\s+http:\/\/localhost:8091\/realms\/vip-e2e/ );
		expect( out ).toMatch( /role_map_entries\s+3/ );
		expect( out ).toContain( 'SAML configuration is structurally valid' );
	} );

	test( 'wp vip-saml status reports the kill switch and does not fatal on an empty config', () => {
		const out = wp( 'cli-killswitch', 'vip-saml status' );
		expect( out ).toMatch( /kill_switch\s+ON/ );
		expect( out ).toMatch( /config_present\s+no/ );
		expect( out ).toContain( 'Kill switch is on' );
	} );

	test( 'wp vip-saml status does not fatal when upstream returns a WP_Error (no metadata, no env)', () => {
		// The uiconfig instance has nothing configured until
		// ui-configured-idp.spec.js pastes metadata; force that state here so
		// this holds on a re-run against a stack that spec already configured.
		// Upstream's builder returns WP_Error and the old CLI indexed it as an
		// array.
		resetUiConfiguredInstance();
		const out = wp( 'cli-uiconfig', 'vip-saml status' );
		expect( out ).toMatch( /config_present\s+no/ );
		expect( out ).not.toContain( 'Fatal error' );
	} );

	test( 'the vip-simple-saml/status ability is registered in core and executes', () => {
		// execute() runs the ability's own permission callback (manage_options);
		// wp-cli has no current user, so act as the seeded admin (ID 1) -
		// anonymous rejection is asserted separately over REST below.
		const out = wp( 'cli', `eval 'wp_set_current_user(1); $a = wp_get_ability("vip-simple-saml/status"); echo $a ? wp_json_encode($a->execute([])) : "NOT REGISTERED";'` );
		expect( out ).not.toContain( 'NOT REGISTERED' );
		const status = JSON.parse( out.trim().split( '\n' ).pop() );
		expect( status.configured ).toBe( true );
		expect( status.valid ).toBe( true );
		expect( status.forced ).toBe( false );
		expect( status.kill_switch ).toBe( false );
		expect( status.idp_entity_id ).toBe( 'http://localhost:8091/realms/vip-e2e' );
		expect( status ).not.toHaveProperty( 'x509cert' );
	} );

	test( 'the ability is not readable anonymously over REST', async ( { request } ) => {
		const response = await request.get( 'http://localhost:8090/wp-json/wp-abilities/v1/abilities/vip-simple-saml/status' );
		expect( [ 401, 403 ] ).toContain( response.status() );
	} );
} );
