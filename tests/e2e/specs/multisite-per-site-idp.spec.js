// @ts-check
const path = require( 'path' );
const { execSync } = require( 'child_process' );
const { test, expect } = require( '@playwright/test' );
const { loginLocally, wp, wpResult, auditEvents } = require( './helpers' );

const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );

const SUB = 'http://sub.localhost:8094';
const SITE = `--url=${ SUB }/`;
const CLI = 'cli-multisite';
const WEB = 'wordpress-multisite';
const SCREEN = `${ SUB }/wp-admin/options-general.php`;
const OPTION = 'sso_idp_metadata';
const BASE_OPTION = 'sso_sp_base';
// Upstream's default for a site that never stored sso_sp_base: home_url( '/' ).
const DEFAULT_BASE = `${ SUB }/`;
const CHANGED_BASE = `${ SUB }/sso-base/`;
const SETTINGS_OPTION = 'vip_simple_saml_settings';
const ATTR_EMAIL = `input[name="${ SETTINGS_OPTION }[attr_email]"]`;
const ORIGINAL = '<md:EntityDescriptor entityID="https://idp-a.example.test/"/>';
const PLANTED = '<md:EntityDescriptor entityID="https://idp-b.example.test/"/>';
const ERROR_NOTICE = '#setting-error-vip_sso_idp_trust_refused';
const MESSAGE = 'Only a network administrator can change the identity provider for this site.';
// The note on the Email attribute control, and the settings error when it is the refused field (PA-vip-sso-067).
// The email and name attributes render in one settings field, so its note names both
// (the name attributes are trust fields since red-team 0.12.1 PR-01).
const MATCH_MESSAGE = 'Only a network administrator can change the identity provider, account-matching or name attribute settings for this site.';
const ATTR_FIRST_NAME = `input[name="${ SETTINGS_OPTION }[attr_first_name]"]`;
const ATTR_LAST_NAME = `input[name="${ SETTINGS_OPTION }[attr_last_name]"]`;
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
 * The SSO Base URL (`sso_sp_base`) is gated the same way (PA-vip-sso-058),
 * against its effective value: from the never-stored state upstream renders
 * home_url( '/' ) and the browser posts it back with every save, which is no
 * change and writes nothing (verify 0.8.0 r3 V-01). The never-stored cases
 * come first.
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

/** The option's stored value as JSON, or null when it is absent. */
function snapshot( option ) {
	const r = wpResult( CLI, `${ SITE } option get ${ option } --format=json` );
	return 0 === r.code ? r.out.trim() : null;
}

/** Put an option back as snapshot() found it (value through stdin, so quotes survive). */
function restore( option, json ) {
	if ( null === json ) {
		wpResult( CLI, `${ SITE } option delete ${ option }` );
		return;
	}
	execSync(
		`docker compose -f "${ COMPOSE }" exec -T ${ CLI } wp --path=/var/www/html --allow-root ${ SITE } option update ${ option } --format=json`,
		{ input: json, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
	);
}

async function submit( page ) {
	await page.locator( '#submit' ).click();
	await page.waitForLoadState( 'load' );
}

test.describe( 'Per-site mode: identity provider trust is network-admin only', () => {
	let siteId = 0;
	let subAdminId = 0;
	let blogname = '';
	let previousMetadata = null;
	let previousBase = null;

	test.beforeAll( () => {
		previousMetadata = snapshot( OPTION );
		previousBase = snapshot( BASE_OPTION );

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
		expect( storedMetadata() ).toBe( ORIGINAL );
	} );

	test.afterAll( () => {
		try { wp( CLI, `${ SITE } option delete e2e_env_overrides` ); } catch ( e ) { /* already absent */ }
		// Put back what the site had before this spec (verify 0.8.0 r3 V-03), not a blank slate.
		try { restore( OPTION, previousMetadata ); } catch ( e ) { /* best effort */ }
		try { restore( BASE_OPTION, previousBase ); } catch ( e ) { /* best effort */ }
		try { wp( CLI, `${ SITE } option update blogname '${ blogname.replace( /'/g, '' ) }'` ); } catch ( e ) { /* best effort */ }
		try { wp( CLI, `user delete ${ SUB_ADMIN } --network --yes` ); } catch ( e ) { /* already absent */ }
	} );

	test( 'a never-stored SSO Base URL survives a title-only save by a sub-site administrator (verify 0.8.0 r3 V-01)', async ( { page, request } ) => {
		wpResult( CLI, `${ SITE } option delete ${ BASE_OPTION }` );
		expect( snapshot( BASE_OPTION ), 'sso_sp_base starts absent' ).toBeNull();

		await loginLocally( page, SUB, SUB_ADMIN, SUB_ADMIN_PASS );
		await page.goto( SCREEN );
		await expect( page.locator( '#sso_sp_base' ), 'upstream renders its default' ).toHaveValue( DEFAULT_BASE );
		await page.locator( '#blogname' ).fill( 'e2e subsite (V-01)' );

		const events = await eventsDuring( () => submit( page ) );

		await expect( page.locator( ERROR_NOTICE ), 'an unchanged SSO Base URL is not refused' ).toHaveCount( 0 );
		const stored = snapshot( BASE_OPTION );
		expect( [ null, JSON.stringify( DEFAULT_BASE ) ], 'absent or the default, never an empty value' ).toContain( stored );
		expect( wp( CLI, `${ SITE } option get blogname` ).trim() ).toBe( 'e2e subsite (V-01)' );
		expect( events.filter( ( e ) => String( e.event ).startsWith( 'idp_trust_' ) ), 'no trust audit line' ).toEqual( [] );

		await page.goto( SCREEN );
		await expect( page.locator( '#submit' ), 'Settings > General renders to the end' ).toBeVisible();
		await expect( page.locator( '#sso_sp_base' ) ).toHaveValue( DEFAULT_BASE );

		const metadata = await request.get( `${ SUB }/sso/metadata/` );
		expect( metadata.status(), '/sso/metadata answers' ).toBe( 200 );
		const login = await request.get( `${ SUB }/sso/login/`, { maxRedirects: 0 } );
		expect( login.status(), '/sso/login does not fail' ).toBeLessThan( 500 );
	} );

	test( 'a sub-site administrator\'s different SSO Base URL on a never-stored site is refused, nothing is stored, endpoints stay up', async ( { page, request } ) => {
		wpResult( CLI, `${ SITE } option delete ${ BASE_OPTION }` );
		expect( snapshot( BASE_OPTION ), 'sso_sp_base starts absent' ).toBeNull();

		await loginLocally( page, SUB, SUB_ADMIN, SUB_ADMIN_PASS );
		await page.goto( SCREEN );
		await page.locator( '#sso_sp_base' ).evaluate( ( el, value ) => {
			el.removeAttribute( 'readonly' );
			/** @type {HTMLInputElement} */ ( el ).value = value;
		}, CHANGED_BASE );

		const events = await eventsDuring( () => submit( page ) );

		await expect( page.locator( ERROR_NOTICE ) ).toContainText( MESSAGE );
		expect( snapshot( BASE_OPTION ), 'still absent, never an empty value' ).toBeNull();
		const refused = events.filter( ( e ) => 'idp_trust_change_refused' === e.event );
		expect( refused.map( ( e ) => [ e.option, e.fields ] ) ).toEqual( [ [ BASE_OPTION, BASE_OPTION ] ] );
		expect( JSON.stringify( events ), 'no values in the audit trail' ).not.toContain( 'sso-base' );

		await page.goto( SCREEN );
		await expect( page.locator( '#submit' ), 'Settings > General renders to the end' ).toBeVisible();
		await expect( page.locator( '#sso_sp_base' ) ).toHaveValue( DEFAULT_BASE );
		expect( ( await request.get( `${ SUB }/sso/metadata/` ) ).status(), '/sso/metadata answers' ).toBe( 200 );
		expect( ( await request.get( `${ SUB }/sso/login/`, { maxRedirects: 0 } ) ).status(), '/sso/login does not fail' ).toBeLessThan( 500 );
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
		await expect( base, 'the SSO Base URL is read-only too (PA-vip-sso-058)' ).toHaveAttribute( 'readonly', '' );
		await expect( base, 'it shows the effective value' ).toHaveValue( /^http.+\/$/ );
		await expect( base ).toHaveAccessibleDescription( new RegExp( MESSAGE.replace( /\./g, '\\.' ) ) );
		expect( ( await base.getAttribute( 'aria-describedby' ) ) || '', 'the note is tied to the field' ).toContain( 'vip-sso-idp-trust-note-' );

		const attr = page.locator( ATTR_EMAIL );
		await expect( attr, 'the email attribute decides which account a sign-in matches' ).toHaveAttribute( 'readonly', '' );
		await expect( attr ).toHaveAccessibleDescription( new RegExp( MATCH_MESSAGE.replace( /\./g, '\\.' ) ) );

		// PR-01: the name attributes are copied into network-wide profiles at every sign-in.
		for ( const selector of [ ATTR_FIRST_NAME, ATTR_LAST_NAME ] ) {
			const name = page.locator( selector );
			await expect( name, 'a name attribute is read-only for a sub-site administrator' ).toHaveAttribute( 'readonly', '' );
			await expect( name ).toHaveAccessibleDescription( new RegExp( MATCH_MESSAGE.replace( /\./g, '\\.' ) ) );
		}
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
		}, CHANGED_BASE );
		const attrBefore = await page.locator( ATTR_EMAIL ).inputValue();
		await page.locator( ATTR_EMAIL ).evaluate( ( el ) => {
			el.removeAttribute( 'readonly' );
			/** @type {HTMLInputElement} */ ( el ).value = 'nickname';
		} );
		const firstNameBefore = await page.locator( ATTR_FIRST_NAME ).inputValue();
		await page.locator( ATTR_FIRST_NAME ).evaluate( ( el ) => {
			el.removeAttribute( 'readonly' );
			/** @type {HTMLInputElement} */ ( el ).value = 'department';
		} );
		await page.locator( '#blogname' ).fill( 'e2e subsite (047)' );

		const events = await eventsDuring( async () => {
			await page.locator( '#submit' ).click();
			await page.waitForLoadState( 'load' );
		} );

		// One settings error per request: the first option refused names itself.
		await expect( page.locator( ERROR_NOTICE ) ).toContainText( /Only a network administrator can change the identity provider(, account-matching or name attribute settings| or account-matching settings| or name attribute settings)? for this site\./ );
		expect( storedMetadata(), 'the stored metadata is unchanged' ).toBe( ORIGINAL );
		expect( snapshot( BASE_OPTION ), 'the SSO Base URL is not changed' ).not.toBe( JSON.stringify( CHANGED_BASE ) );
		expect( wp( CLI, `${ SITE } option get blogname` ).trim(), 'a non-trust field in the same save is stored' ).toBe( 'e2e subsite (047)' );
		await page.goto( SCREEN );
		await expect( page.locator( ATTR_EMAIL ), 'the stored email attribute is unchanged' ).toHaveValue( attrBefore );
		await expect( page.locator( ATTR_FIRST_NAME ), 'the stored first name attribute is unchanged (PR-01)' ).toHaveValue( firstNameBefore );

		const refused = events.filter( ( e ) => 'idp_trust_change_refused' === e.event );
		const byOption = ( a, b ) => a.option.localeCompare( b.option );
		expect( [ ...refused ].sort( byOption ), 'one line per option' ).toEqual( [
			{ event: 'idp_trust_change_refused', site_id: siteId, user_id: subAdminId, option: BASE_OPTION, fields: BASE_OPTION },
			{ event: 'idp_trust_change_refused', site_id: siteId, user_id: subAdminId, option: OPTION, fields: OPTION },
			{ event: 'idp_trust_change_refused', site_id: siteId, user_id: subAdminId, option: SETTINGS_OPTION, fields: 'attr_email,attr_first_name' },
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

	test( 'a network administrator\'s change is stored and audited', async ( { page, request } ) => {
		await loginLocally( page, SUB );
		await page.goto( SCREEN );

		const box = page.locator( '#sso_idp_metadata' );
		// The IdP is pinned on this network, so the textarea is readonly for
		// everyone, a network admin included (PA-vip-sso-076); the SSO Base URL
		// is the one the network admin can edit. The save is the thing under
		// test, so post the metadata as a crafted request would.
		await expect( box, 'pinned IdP: metadata textarea is readonly' ).toHaveAttribute( 'readonly', '' );
		await expect( page.locator( '#sso_sp_base' ), 'the SSO Base URL is editable for a network admin' ).not.toHaveAttribute( 'readonly', /.*/ );
		await box.evaluate( ( el, value ) => {
			el.removeAttribute( 'readonly' );
			/** @type {HTMLTextAreaElement} */ ( el ).value = value;
		}, PLANTED );
		await page.locator( '#sso_sp_base' ).evaluate( ( el, value ) => {
			el.removeAttribute( 'readonly' );
			/** @type {HTMLInputElement} */ ( el ).value = value;
		}, CHANGED_BASE );

		const events = await eventsDuring( async () => {
			await page.locator( '#submit' ).click();
			await page.waitForLoadState( 'load' );
		} );

		await expect( page.locator( ERROR_NOTICE ) ).toHaveCount( 0 );
		await expect( page.locator( '[id^="vip-sso-idp-trust-note-"]' ), 'no read-only notes for a network admin' ).toHaveCount( 0 );
		expect( storedMetadata() ).toBe( PLANTED );
		expect( storedBase(), 'the network admin\'s SSO Base URL is stored' ).toBe( CHANGED_BASE );
		expect( events.filter( ( e ) => 'idp_trust_changed' === e.event ).map( ( e ) => [ e.site_id, e.option ] ).sort( ( a, b ) => a[ 1 ].localeCompare( b[ 1 ] ) ) )
			.toEqual( [ [ siteId, OPTION ], [ siteId, BASE_OPTION ] ] );
		expect( ( await request.get( `${ SUB }/sso/metadata/` ) ).status(), 'endpoints follow the new base' ).toBe( 200 );
	} );
} );
