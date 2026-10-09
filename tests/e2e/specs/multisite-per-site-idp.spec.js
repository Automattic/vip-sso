// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginLocally, wp, wpResult, auditEvents } = require( './helpers' );

const SUB = 'http://sub.localhost:8094';
const SITE = `--url=${ SUB }/`;
const CLI = 'cli-multisite';
const WEB = 'wordpress-multisite';
const SCREEN = `${ SUB }/wp-admin/options-general.php`;
const OPTION = 'sso_idp_metadata';
const BASE_OPTION = 'sso_sp_base';
const ORIGINAL_BASE = `${ SUB }/`;
const PLANTED_BASE = 'http://localhost:8094/';
const SETTINGS_OPTION = 'vip_simple_saml_settings';
const ATTR_EMAIL = `input[name="${ SETTINGS_OPTION }[attr_email]"]`;
const ORIGINAL = '<md:EntityDescriptor entityID="https://idp-a.example.test/"/>';
const PLANTED = '<md:EntityDescriptor entityID="https://idp-b.example.test/"/>';
const ERROR_NOTICE = '#setting-error-vip_sso_idp_trust_refused';
const MESSAGE = 'Only a network administrator can change the identity provider for this site.';
// Multisite usernames: lowercase letters and digits only.
const SUB_ADMIN = 'idptrustsubadmin';
const SUB_ADMIN_PASS = 'idp-trust-sub-admin-pass-047';

/**
 * PA-vip-sso-047 (red-team 0.8.0 V-01). With VIP_SAML_NETWORK_MODE=false, each
 * network site shows the SSO settings on its own Settings > General screen,
 * where `manage_options` is enough to save. Users and the sign-in cookie are
 * network-wide, so which identity provider a site trusts is a network
 * administrator's decision: a sub-site administrator's change is refused and
 * the controls render read-only; a network administrator's change stands.
 *
 * The subsite is switched to per-site mode for this spec only, through the
 * e2e env-override fixture (an option on that site the fixture puts into the
 * process environment), and back at the end. The main site stays in network
 * mode throughout.
 */
test.describe.configure( { mode: 'serial' } );

async function eventsDuring( fn ) {
	const before = auditEvents( WEB ).length;
	await fn();
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
	return auditEvents( WEB ).slice( before );
}

function storedBase() {
	return wp( CLI, `${ SITE } option get ${ BASE_OPTION }` ).trim();
}

function storedMetadata() {
	return wp( CLI, `${ SITE } option get ${ OPTION }` ).trim();
}

test.describe( 'Per-site mode: identity provider trust is network-admin only', () => {
	let siteId = 0;
	let subAdminId = 0;
	let blogname = '';

	test.beforeAll( () => {
		wp( CLI, `${ SITE } option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_NETWORK_MODE: 'false' } ) }' --format=json` );
		siteId = Number( wp( CLI, 'site list --field=blog_id --domain=sub.localhost:8094' ).trim() );
		expect( siteId, 'the subsite was found' ).toBeGreaterThan( 1 );
		blogname = wp( CLI, `${ SITE } option get blogname` ).trim();

		const existing = wpResult( CLI, `user get ${ SUB_ADMIN } --field=ID` );
		if ( 0 === existing.code ) {
			wp( CLI, `user delete ${ SUB_ADMIN } --network --yes` );
		}
		wp( CLI, `${ SITE } user create ${ SUB_ADMIN } ${ SUB_ADMIN }@example.test --role=administrator --user_pass=${ SUB_ADMIN_PASS }` );
		subAdminId = Number( wp( CLI, `user get ${ SUB_ADMIN } --field=ID` ).trim() );

		// Operator path: WP-CLI sets the site's identity provider.
		wp( CLI, `${ SITE } option update ${ OPTION } '${ ORIGINAL }'` );
		wp( CLI, `${ SITE } option update ${ BASE_OPTION } '${ ORIGINAL_BASE }'` );
		expect( storedMetadata() ).toBe( ORIGINAL );
		expect( storedBase() ).toBe( ORIGINAL_BASE );
	} );

	test.afterAll( () => {
		try { wp( CLI, `${ SITE } option delete e2e_env_overrides` ); } catch ( e ) { /* already absent */ }
		try { wp( CLI, `${ SITE } option delete ${ OPTION }` ); } catch ( e ) { /* already absent */ }
		try { wp( CLI, `${ SITE } option delete ${ BASE_OPTION }` ); } catch ( e ) { /* already absent */ }
		try { wp( CLI, `${ SITE } option update blogname '${ blogname.replace( /'/g, '' ) }'` ); } catch ( e ) { /* best effort */ }
		try { wp( CLI, `user delete ${ SUB_ADMIN } --network --yes` ); } catch ( e ) { /* already absent */ }
	} );

	test( 'a sub-site administrator sees the metadata read-only, with the note tied to it', async ( { page } ) => {
		await loginLocally( page, SUB, SUB_ADMIN, SUB_ADMIN_PASS );
		await page.goto( SCREEN );

		const box = page.locator( '#sso_idp_metadata' );
		await expect( box ).toHaveAttribute( 'readonly', '' );
		const describedBy = ( await box.getAttribute( 'aria-describedby' ) ) || '';
		const noteId = describedBy.split( /\s+/ ).find( ( id ) => id.startsWith( 'vip-sso-idp-trust-note-' ) );
		expect( noteId, 'aria-describedby names the note' ).toBeTruthy();
		await expect( page.locator( `#${ noteId }` ) ).toContainText( MESSAGE );
		await expect( box ).toHaveAccessibleDescription( new RegExp( MESSAGE.replace( /\./g, '\\.' ) ) );

		const base = page.locator( '#sso_sp_base' );
		await expect( base, 'the SSO Base URL is part of the trust relationship' ).toHaveAttribute( 'readonly', '' );
		await expect( base ).toHaveAccessibleDescription( new RegExp( MESSAGE.replace( /\./g, '\\.' ) ) );

		const attr = page.locator( ATTR_EMAIL );
		await expect( attr, 'the email attribute decides which account a sign-in matches' ).toHaveAttribute( 'readonly', '' );
		await expect( attr ).toHaveAccessibleDescription( new RegExp( MESSAGE.replace( /\./g, '\\.' ) ) );
	} );

	test( 'a sub-site administrator\'s change is refused and audited; the rest of the save stands', async ( { page } ) => {
		await loginLocally( page, SUB, SUB_ADMIN, SUB_ADMIN_PASS );
		await page.goto( SCREEN );

		// Past the read-only control, as a crafted request would be.
		await page.locator( '#sso_idp_metadata' ).evaluate( ( el, value ) => {
			el.removeAttribute( 'readonly' );
			/** @type {HTMLTextAreaElement} */ ( el ).value = value;
		}, PLANTED );
		await page.locator( '#sso_sp_base' ).evaluate( ( el, value ) => {
			el.removeAttribute( 'readonly' );
			/** @type {HTMLInputElement} */ ( el ).value = value;
		}, PLANTED_BASE );
		const attrBefore = await page.locator( ATTR_EMAIL ).inputValue();
		await page.locator( ATTR_EMAIL ).evaluate( ( el ) => {
			el.removeAttribute( 'readonly' );
			/** @type {HTMLInputElement} */ ( el ).value = 'nickname';
		} );
		await page.locator( '#blogname' ).fill( 'e2e subsite (047)' );

		const events = await eventsDuring( async () => {
			await page.locator( '#submit' ).click();
			await page.waitForLoadState( 'load' );
		} );

		await expect( page.locator( ERROR_NOTICE ) ).toContainText( MESSAGE );
		expect( storedMetadata(), 'the stored metadata is unchanged' ).toBe( ORIGINAL );
		expect( storedBase(), 'the stored SSO Base URL is unchanged' ).toBe( ORIGINAL_BASE );
		expect( wp( CLI, `${ SITE } option get blogname` ).trim(), 'a non-trust field in the same save is stored' ).toBe( 'e2e subsite (047)' );
		await page.goto( SCREEN );
		await expect( page.locator( ATTR_EMAIL ), 'the stored email attribute is unchanged' ).toHaveValue( attrBefore );

		const refused = events.filter( ( e ) => 'idp_trust_change_refused' === e.event );
		const byOption = ( a, b ) => a.option.localeCompare( b.option );
		expect( [ ...refused ].sort( byOption ), 'one line per option' ).toEqual( [
			{ event: 'idp_trust_change_refused', site_id: siteId, user_id: subAdminId, option: BASE_OPTION, fields: BASE_OPTION },
			{ event: 'idp_trust_change_refused', site_id: siteId, user_id: subAdminId, option: OPTION, fields: OPTION },
			{ event: 'idp_trust_change_refused', site_id: siteId, user_id: subAdminId, option: SETTINGS_OPTION, fields: 'attr_email' },
		].sort( byOption ) );
		expect( JSON.stringify( events ), 'no values in the audit trail' ).not.toContain( 'idp-b.example.test' );
	} );

	test( 'saving the screen unchanged is no change: no error, no audit line', async ( { page } ) => {
		await loginLocally( page, SUB, SUB_ADMIN, SUB_ADMIN_PASS );
		await page.goto( SCREEN );

		const events = await eventsDuring( async () => {
			await page.locator( '#submit' ).click();
			await page.waitForLoadState( 'load' );
		} );

		await expect( page.locator( ERROR_NOTICE ), 'no refusal error' ).toHaveCount( 0 );
		await expect( page.locator( '[id^="vip-sso-idp-trust-note-"]' ).first(), 'the field notes still render' ).toBeVisible();
		expect( storedMetadata() ).toBe( ORIGINAL );
		expect( events.filter( ( e ) => String( e.event ).startsWith( 'idp_trust_' ) ) ).toEqual( [] );
	} );

	test( 'a network administrator\'s change is stored and audited', async ( { page } ) => {
		await loginLocally( page, SUB );
		await page.goto( SCREEN );

		const box = page.locator( '#sso_idp_metadata' );
		await expect( box ).not.toHaveAttribute( 'readonly', /.*/ );
		await box.fill( PLANTED );

		const events = await eventsDuring( async () => {
			await page.locator( '#submit' ).click();
			await page.waitForLoadState( 'load' );
		} );

		await expect( page.locator( ERROR_NOTICE ) ).toHaveCount( 0 );
		await expect( page.locator( '[id^="vip-sso-idp-trust-note-"]' ), 'no read-only notes for a network admin' ).toHaveCount( 0 );
		expect( storedMetadata() ).toBe( PLANTED );
		expect( events.filter( ( e ) => 'idp_trust_changed' === e.event ).map( ( e ) => [ e.site_id, e.option ] ) ).toEqual( [ [ siteId, OPTION ] ] );
	} );
} );
