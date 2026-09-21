// @ts-check
const { test, expect } = require( '@playwright/test' );
const { wp } = require( './helpers' );

const CLI = 'cli-multisite';
const SUB = 'http://sub.localhost:8094/';
const NETWORK_IDP = 'http://localhost:8091/realms/vip-e2e';

/**
 * R10 (test plan): object-level authorization on the vip-sso/status ability -
 * the finding class that dominated the SecOps review of vip-workflows.
 *
 * On a network-mode multisite the SSO config the ability reports
 * (idp_entity_id, forced state, SP/ACS endpoints, Dashboard snapshot) is a
 * NETWORK-tier setting. It used to be gated only on manage_options, which a
 * subsite administrator holds on their own site, so a subsite-only admin
 * could read network config they cannot manage. The fix gates the ability on
 * manage_network_options when network mode is active (src/abilities.php).
 *
 * This proves both directions: a subsite-only admin is refused, and a network
 * (super) admin still gets the config.
 */

/**
 * Run the status ability as a user provisioned with the given membership.
 * Returns the parsed JSON the eval prints. `super` grants network super admin;
 * otherwise the user is administrator on the SUBSITE only.
 */
function runAbilityAs( email, login, { superAdmin } ) {
	const grant = superAdmin ? 'if(!is_super_admin($uid)){grant_super_admin($uid);}' : 'if(is_super_admin($uid)){revoke_super_admin($uid);}';
	const php = [
		`$e="${ email }";`,
		'$u=get_user_by("email",$e);',
		`if(!$u){$uid=wp_insert_user(array("user_login"=>"${ login }","user_email"=>$e,"user_pass"=>wp_generate_password()));$u=get_user_by("id",$uid);}`,
		'$uid=$u->ID;',
		'add_user_to_blog(get_current_blog_id(),$uid,"administrator");',
		grant,
		'wp_set_current_user($uid);',
		'$r=wp_get_ability("vip-sso/status")->execute(array());',
		'echo "JSON:".wp_json_encode(array(',
		'"blog"=>get_current_blog_id(),',
		'"manage_options"=>current_user_can("manage_options"),',
		'"manage_network_options"=>current_user_can("manage_network_options"),',
		'"is_super_admin"=>is_super_admin($uid),',
		'"is_wp_error"=>is_wp_error($r),',
		'"idp_entity_id"=>is_wp_error($r)?null:($r["idp_entity_id"]??null)',
		'));',
	].join( ' ' );

	const out = wp( CLI, `--url=${ SUB } eval '${ php }'` );
	const line = out.split( '\n' ).find( ( l ) => l.startsWith( 'JSON:' ) );
	expect( line, `eval printed a JSON line (got: ${ out })` ).toBeTruthy();
	return JSON.parse( line.slice( 'JSON:'.length ) );
}

test.describe( 'Status ability object-level authorization (multisite)', () => {
	test( 'a subsite-only admin is refused the network-tier SSO config', () => {
		const r = runAbilityAs( 'idor-subsite-admin@example.test', 'idor-subsite-admin', { superAdmin: false } );

		expect( r.blog, 'ran in the subsite context, not the main site' ).not.toBe( 1 );
		expect( r.manage_options, 'is an administrator on the subsite' ).toBe( true );
		expect( r.manage_network_options, 'is NOT a network administrator' ).toBe( false );
		expect( r.is_super_admin, 'is NOT a super admin' ).toBe( false );

		// The fix: the ability refuses a merely-subsite admin, and no network
		// config comes back.
		expect( r.is_wp_error, 'permission_callback denies a subsite-only admin' ).toBe( true );
		expect( r.idp_entity_id, 'no network IdP config is returned' ).toBeNull();
	} );

	test( 'a network super admin still gets the config', () => {
		const r = runAbilityAs( 'idor-net-admin@example.test', 'idor-net-admin', { superAdmin: true } );

		expect( r.is_super_admin ).toBe( true );
		expect( r.manage_network_options, 'a super admin has the network capability' ).toBe( true );
		expect( r.is_wp_error, 'a network admin is allowed' ).toBe( false );
		expect( r.idp_entity_id ).toBe( NETWORK_IDP );
	} );

	test( 'anonymous REST access to the ability is still refused', async ( { request } ) => {
		const res = await request.get(
			`${ SUB }wp-json/wp-abilities/v1/abilities/vip-sso/status`
		);
		expect( [ 401, 403 ] ).toContain( res.status() );
	} );
} );
