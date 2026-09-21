// @ts-check
const { test, expect } = require( '@playwright/test' );
const { wp } = require( './helpers' );

// The UI-config instance: VIP_SAML_ROLE_MAP is NOT set here, so the role map
// is editable and sanitize_settings() actually runs on posted rows (on 8090
// it is env-locked and the sanitizer refuses posted rows outright).
const CLI = 'cli-uiconfig';
const URL = 'http://localhost:8095/';

/**
 * R5 (test plan): privilege escalation through the settings screen. The
 * escalation defense is sanitize_settings() (src/admin.php), which validates
 * every submitted role against get_editable_roles_safe() - a list that never
 * contains the `superadmin` pseudo-role. This drives that function directly
 * against REAL WordPress role data (via wp eval on the live instance, the way
 * settings-ui.spec.js covers the rest of admin.php that unit tests can't),
 * feeding it values the <select> can never emit: a group mapped to
 * superadmin, and default_role=superadmin, alongside a legitimate row.
 *
 * admin.php is excluded from unit coverage, so this is the authoritative test
 * of the control. It asserts the dangerous values are dropped and the
 * legitimate one survives - i.e. the sanitizer drops the escalation
 * specifically, not the whole request.
 */
test( 'sanitize_settings drops superadmin from the role map and default role, keeps valid roles', () => {
	const php = [
		'$in=array(',
		'"role_attribute"=>"groups",',
		'"role_map_groups"=>array("Good","Evil"),',
		'"role_map_roles"=>array("editor","superadmin"),',
		'"default_role"=>"superadmin"',
		');',
		'echo "RESULT:".wp_json_encode( WPVIP\\SSO\\Admin\\sanitize_settings( $in ) );',
	].join( ' ' );

	const out = wp( CLI, `--url=${ URL } eval '${ php }'` );
	const line = out.split( '\n' ).find( ( l ) => l.startsWith( 'RESULT:' ) );
	expect( line, `eval printed a RESULT line (got: ${ out })` ).toBeTruthy();
	const clean = JSON.parse( line.slice( 'RESULT:'.length ) );

	expect( clean.role_map.Evil, 'the group mapped to superadmin was dropped' ).toBeUndefined();
	expect( Object.values( clean.role_map ), 'no group maps to superadmin' ).not.toContain( 'superadmin' );
	expect( clean.role_map.Good, 'a legitimate role in the same input still persists' ).toBe( 'editor' );
	expect( clean.default_role, 'default_role cannot be set to superadmin' ).not.toBe( 'superadmin' );
	expect( clean.default_role, 'an invalid default_role falls back to empty' ).toBe( '' );
} );
