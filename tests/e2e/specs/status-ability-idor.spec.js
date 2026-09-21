// @ts-check
const { test, expect } = require( '@playwright/test' );
const { wp } = require( './helpers' );

const CLI = 'cli-multisite';
const SUB = 'http://sub.localhost:8094/';
const NETWORK_IDP = 'http://localhost:8091/realms/vip-e2e';

/**
 * R10 (test plan): object-level authorization on the vip-sso/status ability -
 * the finding CLASS that dominated the SecOps review of vip-workflows (a
 * coarse `edit_posts`/`manage_options` gate on data that belongs to a
 * narrower scope).
 *
 * The ability's permission_callback is current_user_can('manage_options').
 * On multisite in network mode, the SSO configuration it reports
 * (idp_entity_id, forced state, SP/ACS endpoints) is a NETWORK-tier setting.
 * A subsite administrator holds manage_options on their own subsite but is
 * not a network administrator and cannot change any of that config - yet the
 * ability lets them read it. This spec proves that access: a subsite-only
 * admin executes the ability and gets the network IdP identity back.
 *
 * Disposition is SecOps's call: either the network fields get gated on
 * manage_network_options (in which case this spec flips to expect a WP_Error
 * / empty network fields), or it is accepted as non-secret metadata already
 * public in /sso/metadata and documented as such. Today it is neither
 * decided nor tested - this makes the behaviour explicit.
 *
 * Runs on the 8094 network install (multisite.spec.js established it). No
 * Dashboard sync is configured there, so the leaked value is the
 * env/network-configured IdP itself, not a Dashboard snapshot.
 */

/**
 * Provision a user who is administrator on the SUBSITE only - not a super
 * admin, not a network admin - then execute the status ability as them in
 * the subsite context. Returns the parsed JSON the eval prints.
 */
function runAbilityAsSubsiteAdmin() {
	const php = [
		'$e="idor-subsite-admin@example.test";',
		'$u=get_user_by("email",$e);',
		'if(!$u){$uid=wp_insert_user(array("user_login"=>"idor-subsite-admin","user_email"=>$e,"user_pass"=>wp_generate_password()));$u=get_user_by("id",$uid);}',
		'$uid=$u->ID;',
		'add_user_to_blog(get_current_blog_id(),$uid,"administrator");',
		'if(is_super_admin($uid)){revoke_super_admin($uid);}',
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
	test( 'a subsite-only admin can read network-tier SSO config through the ability', () => {
		const r = runAbilityAsSubsiteAdmin();

		// Precondition: this really is a subsite-only admin, not a network one.
		expect( r.blog, 'ran in the subsite context, not the main site' ).not.toBe( 1 );
		expect( r.manage_options, 'is an administrator on the subsite' ).toBe( true );
		expect( r.manage_network_options, 'is NOT a network administrator' ).toBe( false );
		expect( r.is_super_admin, 'is NOT a super admin' ).toBe( false );

		// The finding: the ability executed (permission gate passed) and
		// handed a merely-subsite admin the network IdP identity.
		expect( r.is_wp_error, 'permission_callback let a subsite admin execute it' ).toBe( false );
		expect( r.idp_entity_id, 'network-tier IdP config is readable by a subsite admin' ).toBe( NETWORK_IDP );
	} );

	test( 'anonymous REST access to the ability is still refused', async ( { request } ) => {
		const res = await request.get(
			`${ SUB }wp-json/wp-abilities/v1/abilities/vip-sso/status`
		);
		expect( [ 401, 403 ] ).toContain( res.status() );
	} );
} );
