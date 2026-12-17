// @ts-check
const { test, expect } = require( '@playwright/test' );
const AxeBuilder = require( '@axe-core/playwright' ).default;
const { loginLocally, wp, wpResult } = require( './helpers' );

/**
 * WCAG 2.2 AA for the UI this plugin renders or controls: the settings
 * sections (single site and Network Settings, locked and editable), the
 * wp-login.php SSO button, the plugin's error pages, and the cross-site
 * delegation page. axe runs with the WCAG 2.0 to 2.2 A/AA tags and must find
 * nothing that belongs to this plugin. Beyond axe, the checks axe cannot make:
 * accessible names equal to the visible labels (axe accepts a placeholder),
 * focus after Remove, and save errors instead of a bare "Settings saved.".
 *
 * Audit: WCAG-2.2-AA-Audit-VIP-SSO-2026-09-23 (findings F1-F10).
 */

const TAGS = [ 'wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa' ];
const OPTION_NAME = 'vip_simple_saml_settings';

// Documented false positives from the audit: markup this plugin does not
// render and cannot change. Matched by rule and node, never by rule alone,
// so the same rule on plugin markup still fails.
const NOT_OURS = [
	// WordPress core admin bar (<ul role="menu"> with non-menuitem children).
	{ id: 'aria-required-children', target: '#wp-admin-bar-root-default' },
	// VIP mu-plugins "A8C Debug" badge on wp-login.php, local/non-prod only.
	{ id: 'color-contrast', html: 'a8c-debug' },
];

function isNotOurs( violation, node ) {
	return NOT_OURS.some( ( rule ) => rule.id === violation.id
		&& ( ! rule.target || node.target.join( ' ' ) === rule.target )
		&& ( ! rule.html || node.html.includes( rule.html ) ) );
}

// Query Monitor's admin bar item (VIP mu-plugins, not this plugin). It recolors
// itself when the request was slow or logged a warning, so its contrast result
// depends on the runner's load: excluded from the scan, not filtered by rule.
const EXCLUDE = [ '#wp-admin-bar-query-monitor' ];

async function expectNoViolations( page, label ) {
	let builder = new AxeBuilder( { page } ).withTags( TAGS );
	for ( const selector of EXCLUDE ) {
		builder = builder.exclude( selector );
	}
	const results = await builder.analyze();
	const ours = results.violations
		.map( ( v ) => ( { id: v.id, nodes: v.nodes.filter( ( n ) => ! isNotOurs( v, n ) ).map( ( n ) => n.target.join( ' ' ) ) } ) )
		.filter( ( v ) => v.nodes.length );
	expect( ours, `${ label }: axe WCAG 2.2 AA violations` ).toEqual( [] );
}

test.describe( 'axe: no WCAG 2.2 AA violations from plugin UI', () => {
	const settingsScreens = [
		[ 'Settings > General, env-locked role map', 'http://localhost:8090', '/wp-admin/options-general.php' ],
		[ 'Settings > General, editable role map', 'http://localhost:8095', '/wp-admin/options-general.php' ],
		[ 'Settings > General, kill switch banner', 'http://localhost:8093', '/wp-admin/options-general.php' ],
		[ 'Settings > General, env-delivered role map (8097)', 'http://localhost:8097', '/wp-admin/options-general.php' ],
		[ 'Settings > General, VIP_SSO_CONFIG', 'http://localhost:8098', '/wp-admin/options-general.php' ],
		[ 'Network Admin > Settings', 'http://localhost:8094', '/wp-admin/network/settings.php' ],
	];

	for ( const [ label, base, path ] of settingsScreens ) {
		test( label, async ( { page } ) => {
			await loginLocally( page, base );
			await page.goto( `${ base }${ path }` );
			await expect( page.getByRole( 'heading', { name: 'VIP SSO', exact: true } ) ).toBeVisible();
			await expectNoViolations( page, label );
		} );
	}

	test( 'wp-login.php with the SSO button, and with the kill switch on', async ( { page } ) => {
		await page.goto( 'http://localhost:8090/wp-login.php' );
		await expect( page.locator( '#login-via-sso' ) ).toBeVisible();
		await expectNoViolations( page, 'wp-login.php' );

		await page.goto( 'http://localhost:8093/wp-login.php' );
		await expectNoViolations( page, 'wp-login.php, kill switch' );
	} );

	test( 'the plugin error pages', async ( { page } ) => {
		const pages = {
			'SLS with no message (400)': 'http://localhost:8090/sso/sls/',
			'SLS unsigned request (400)': 'http://localhost:8090/sso/sls/?SAMLRequest=abc',
			'SLS unsigned response (400)': 'http://localhost:8090/sso/sls/?SAMLResponse=abc',
			'kill switch refusal (503)': 'http://localhost:8093/sso/login/',
			'upstream no SAMLResponse (400)': 'http://localhost:8090/sso/verify/',
		};
		for ( const [ label, url ] of Object.entries( pages ) ) {
			const response = await page.goto( url );
			expect( response.status(), label ).toBeGreaterThanOrEqual( 400 );
			await expectNoViolations( page, label );
		}
	} );

	// Verify 0.14.0 r4 (V3-02): the 409 "Sign-in not started" page with VIP_SAML_REJECT_UNSOLICITED on
	// (8092, the env override). As WordPress's session-expired modal shows it (a same-origin frame of a
	// forced wp-login.php?interim-login=1): the frame's document, and the link, which targets the top
	// window and, from the keyboard, opens the start there (Keycloak), not in the frame. A cross-site
	// frame never renders it (core sends X-Frame-Options SAMEORIGIN and frame-ancestors 'self' on
	// wp-login.php), so both wordings are also checked as top-level documents.
	test( 'the sign-in-not-started page (409), framed and at top level', async ( { browser } ) => {
		test.setTimeout( 90000 );
		const FORCED = 'http://localhost:8092';
		const LOGIN = `${ FORCED }/wp-login.php?interim-login=1&wp_lang=en_US`;
		const SAME = 'Sign-in has to open in the full browser window. Start it from here instead.';
		const CROSS = 'This sign-in was not started from this site. Start it from here instead.';
		const setReject = ( on ) => {
			if ( on ) {
				wp( 'cli-forced', `option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_REJECT_UNSOLICITED: 'true' } ) }' --format=json` );
			} else {
				try { wp( 'cli-forced', 'option delete e2e_env_overrides' ); } catch ( e ) { /* already absent */ }
			}
		};

		setReject( true );
		try {
			const ctx = await browser.newContext();
			const page = await ctx.newPage();
			const framed = page.waitForResponse( ( r ) => r.url().startsWith( `${ FORCED }/wp-login.php` ) );
			await page.route( `${ FORCED }/verify-a11y-frame-host/`, ( r ) => r.fulfill( {
				status: 200,
				contentType: 'text/html',
				body: `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Frame host</title></head><body><main><iframe title="Sign in" src="${ LOGIN }" width="600" height="500"></iframe></main></body></html>`,
			} ) );
			await page.goto( `${ FORCED }/verify-a11y-frame-host/` );
			expect( ( await framed ).status(), 'the framed start is refused' ).toBe( 409 );
			const frame = page.frameLocator( 'iframe' );
			await expect( frame.getByText( SAME ) ).toBeVisible();
			const link = frame.getByRole( 'link', { name: 'Start signing in', exact: true } );
			await expect( link ).toHaveAttribute( 'target', '_top' );
			await expectNoViolations( page, '409 page in a same-origin frame' );
			await link.focus();
			await expect( link ).toBeFocused();
			await page.keyboard.press( 'Enter' );
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
			expect( page.frames(), 'the frame is gone: the start opened in the top window' ).toHaveLength( 1 );
			await ctx.close();

			// Both wordings as top-level documents: title, language, axe.
			for ( const [ site, text ] of [ [ 'same-origin', SAME ], [ 'cross-site', CROSS ] ] ) {
				const c = await browser.newContext();
				const p = await c.newPage();
				const refused = await p.request.get( LOGIN, { headers: { 'Sec-Fetch-Site': site, 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'iframe' }, maxRedirects: 0 } );
				expect( refused.status(), `${ site }: the refused start` ).toBe( 409 );
				const body = await refused.text();
				await p.route( `${ FORCED }/verify-a11y-409/`, ( r ) => r.fulfill( { status: 409, contentType: 'text/html', body } ) );
				await p.goto( `${ FORCED }/verify-a11y-409/` );
				await expect( p ).toHaveTitle( /Sign-in not started/ );
				expect( await p.evaluate( () => document.documentElement.lang ), `${ site }: a language` ).toBeTruthy();
				await expect( p.getByText( text ) ).toBeVisible();
				await expect( p.getByRole( 'link', { name: 'Start signing in', exact: true } ) ).toHaveAttribute( 'target', '_top' );
				await expectNoViolations( p, `409 page, ${ site }, top level` );
				await c.close();
			}
		} finally {
			setReject( false );
		}
	} );

	test( 'the replayed-response error page (403)', async ( { browser } ) => {
		const first = await browser.newContext();
		const page = await first.newPage();
		let captured = null;
		page.on( 'request', ( r ) => {
			if ( r.method() === 'POST' && r.url().includes( '/sso/verify' ) ) {
				captured = { url: r.url(), body: r.postData() };
			}
		} );
		await page.goto( 'http://localhost:8090/wp-login.php' );
		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( /localhost:8091/ );
		if ( await page.locator( '#username' ).count() ) {
			await page.locator( '#username' ).fill( 'editor-user' );
			await page.locator( '#password' ).fill( 'editor-pass' );
			await page.locator( '#kc-login' ).click();
		}
		await page.waitForURL( /\/wp-admin\//, { timeout: 20000 } );
		await first.close();
		expect( captured, 'captured the IdP POST' ).toBeTruthy();

		const second = await browser.newContext();
		const replay = await second.newPage();
		await replay.goto( 'http://localhost:8090/wp-login.php' );
		const responsePromise = replay.waitForResponse( ( r ) => r.url().includes( '/sso/verify' ) && r.request().method() === 'POST' );
		await replay.evaluate( ( { url, body } ) => {
			const form = document.createElement( 'form' );
			form.method = 'post';
			form.action = url;
			for ( const [ k, v ] of new URLSearchParams( body ) ) {
				const input = document.createElement( 'input' );
				input.type = 'hidden';
				input.name = k;
				input.value = v;
				form.appendChild( input );
			}
			document.body.appendChild( form );
			form.submit();
		}, captured );
		expect( ( await responsePromise ).status() ).toBe( 403 );
		await replay.waitForURL( /\/sso\/verify/ );
		await expect( replay.getByText( 'This sign-in response has already been used.' ) ).toBeVisible();
		await expectNoViolations( replay, 'replay 403' );
		await second.close();
	} );

	test( 'the cross-site delegation page is a titled document with a language and a no-script Continue', async ( { browser } ) => {
		const ctx = await browser.newContext();
		const page = await ctx.newPage();
		// Hold the page: block upstream's auto-submit script.
		await page.route( /csr\.js/, ( r ) => r.abort() );
		await page.goto( 'http://sub.localhost:8094/wp-login.php' );
		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( /localhost:8091/ );
		if ( await page.locator( '#username' ).count() ) {
			await page.locator( '#username' ).fill( 'editor-user' );
			await page.locator( '#password' ).fill( 'editor-pass' );
			await page.locator( '#kc-login' ).click();
		}
		await page.waitForURL( 'http://localhost:8094/sso/verify**' );
		await expect( page.locator( '#sso_form' ) ).toBeAttached();

		await expect( page ).toHaveTitle( 'Continuing sign-in' );
		expect( await page.evaluate( () => document.documentElement.lang ) ).toBe( 'en-US' );
		await expect( page.getByText( 'Continuing sign-in to the site you started from.' ) ).toBeVisible();
		expect( await page.content(), 'a submit button for when the script does not run' ).toMatch( /<noscript>.*<button type="submit">Continue<\/button>.*<\/noscript>/s );
		await expectNoViolations( page, 'delegation page' );

		// What the no-script Continue button does: submit the form. Lands signed in.
		await page.locator( '#sso_form' ).evaluate( ( form ) => form.submit() );
		await page.waitForURL( /sub\.localhost:8094\/wp-admin\//, { timeout: 20000 } );
		await ctx.close();
	} );
} );

test.describe( 'names equal visible labels (axe accepts placeholders)', () => {
	test( 'every VIP SSO and SSO Configuration control is named by its visible label', async ( { page } ) => {
		await loginLocally( page, 'http://localhost:8095' );
		await page.goto( 'http://localhost:8095/wp-admin/options-general.php' );

		// F2, F3: real <label for>, so not the placeholder "groups" / URL.
		await expect( page.getByRole( 'textbox', { name: 'Group attribute', exact: true } ) ).toHaveAttribute( 'name', `${ OPTION_NAME }[role_attribute]` );
		await expect( page.getByRole( 'combobox', { name: 'Default role', exact: true } ) ).toHaveAttribute( 'name', `${ OPTION_NAME }[default_role]` );
		await expect( page.getByRole( 'textbox', { name: 'Identity provider single logout URL', exact: true } ) ).toHaveAttribute( 'name', `${ OPTION_NAME }[idp_slo_url]` );
		await expect( page.getByRole( 'textbox', { name: 'Email attribute', exact: true } ) ).toBeVisible();
		// Helper text is read with the control.
		await expect( page.getByRole( 'combobox', { name: 'Default role', exact: true } ) ).toHaveAccessibleDescription( /Role given to SSO users/ );

		// F4: upstream's fields, labelled from here.
		for ( const [ role, name, id ] of [
			[ 'combobox', 'SSO Status', 'sso_enabled' ],
			[ 'textbox', 'SSO Base URL', 'sso_sp_base' ],
			[ 'textbox', 'SSO IdP Metadata', 'sso_idp_metadata' ],
			[ 'combobox', 'SSO Role Management', 'sso_role_management' ],
			[ 'textbox', 'SSO delegation whitelisted hosts', 'sso_whitelisted_hosts' ],
			[ 'checkbox', 'SSO Debug via Cookies', 'sso_debug' ],
		] ) {
			await expect( page.getByRole( role, { name, exact: true } ), name ).toHaveAttribute( 'id', id );
		}

		// VIP SSO ignores the debug-cookie option, and says so
		// in visible text that is also the control's description.
		const debug = page.getByRole( 'checkbox', { name: 'SSO Debug via Cookies', exact: true } );
		await expect( debug ).toBeDisabled();
		await expect( debug ).toHaveAccessibleDescription( /VIP SSO ignores this option/ );
		await expect( page.locator( '#sso_debug-description' ) ).toBeVisible();

		// F1, F9: row controls named per row; the actions column is named.
		const table = page.locator( '#vip-sso-role-map' );
		await expect( table.getByRole( 'textbox', { name: 'IdP group, row 1', exact: true } ) ).toBeVisible();
		await expect( table.getByRole( 'combobox', { name: 'WordPress role, row 1', exact: true } ) ).toBeVisible();
		await expect( table.getByRole( 'columnheader', { name: 'Actions' } ) ).toBeAttached();
	} );

	test( 'locked (disabled) role-map rows are named too, with Remove named per mapping', async ( { page } ) => {
		await loginLocally( page, 'http://localhost:8090' );
		await page.goto( 'http://localhost:8090/wp-admin/options-general.php' );
		const table = page.locator( '#vip-sso-role-map' );
		await expect( table.getByRole( 'textbox', { name: 'IdP group, row 1', exact: true } ) ).toHaveValue( 'CMS-Editors' );
		await expect( table.getByRole( 'combobox', { name: 'WordPress role, row 1', exact: true } ) ).toBeDisabled();
		await expect( table.getByRole( 'button', { name: 'Remove mapping for CMS-Editors', exact: true } ) ).toBeDisabled();
	} );
} );

test.describe( 'role map keyboard and focus (F7, F8)', () => {
	test( 'Add focuses the new row; Remove hands focus to the next row, the previous row, then Add mapping', async ( { page } ) => {
		await loginLocally( page, 'http://localhost:8095' );
		await page.goto( 'http://localhost:8095/wp-admin/options-general.php' );
		const table = page.locator( '#vip-sso-role-map' );
		const add = page.locator( '#vip-sso-add-row' );
		const start = await table.locator( 'tbody tr' ).count();

		await add.click();
		await expect( table.getByRole( 'textbox', { name: `IdP group, row ${ start + 1 }`, exact: true } ) ).toBeFocused();
		await page.keyboard.type( 'Group-A' );
		await expect( table.getByRole( 'button', { name: 'Remove mapping for Group-A', exact: true } ) ).toBeVisible();

		await add.click();
		await page.keyboard.type( 'Group-B' );

		// Remove Group-A: the row below (Group-B) takes its place and its number.
		await table.getByRole( 'button', { name: 'Remove mapping for Group-A', exact: true } ).focus();
		await page.keyboard.press( 'Enter' );
		const groupB = table.getByRole( 'textbox', { name: `IdP group, row ${ start + 1 }`, exact: true } );
		await expect( groupB ).toHaveValue( 'Group-B' );
		await expect( groupB ).toBeFocused();

		// Remove the last row: focus goes to the row above.
		await table.getByRole( 'button', { name: 'Remove mapping for Group-B', exact: true } ).click();
		await expect( table.locator( 'tbody tr' ) ).toHaveCount( start );
		await expect( table.locator( 'tbody tr' ).last().locator( '.vip-sso-role-map-group' ) ).toBeFocused();

		// Remove every row: focus lands on Add mapping, which brings a row back.
		while ( await table.locator( 'tbody tr' ).count() ) {
			await table.locator( '.vip-sso-remove-row' ).first().click();
		}
		await expect( add ).toBeFocused();
		await page.keyboard.press( 'Enter' );
		await expect( table.getByRole( 'textbox', { name: 'IdP group, row 1', exact: true } ) ).toBeFocused();
		await expect( table.getByRole( 'combobox', { name: 'WordPress role, row 1', exact: true } ) ).toHaveValue( '' );
	} );

	test( 'Remove is a core secondary button (axe checks its contrast above) with a 24px+ target', async ( { page } ) => {
		await loginLocally( page, 'http://localhost:8095' );
		await page.goto( 'http://localhost:8095/wp-admin/options-general.php' );
		const remove = page.locator( '#vip-sso-role-map .vip-sso-remove-row' ).first();
		await expect( remove ).toHaveClass( /\bbutton\b/ );
		await expect( remove ).not.toHaveClass( /button-link-delete/ );
		const box = await remove.boundingBox();
		expect( box.height, 'target size' ).toBeGreaterThanOrEqual( 24 );
	} );
} );

test.describe( 'save errors instead of a bare "Settings saved." (F5, F6)', () => {
	const BASE = 'http://localhost:8095';
	const CLI = 'cli-uiconfig';
	let original = { map: null, metadata: null };

	test.beforeAll( () => {
		const map = wpResult( CLI, `option get ${ OPTION_NAME } --format=json` );
		const metadata = wpResult( CLI, 'option get sso_idp_metadata' );
		original = {
			map: map.code === 0 ? map.out.trim().split( '\n' ).pop() : null,
			metadata: metadata.code === 0 ? metadata.out.replace( /\n$/, '' ) : null,
		};
	} );

	test.afterAll( () => {
		if ( original.map ) {
			wp( CLI, `option update ${ OPTION_NAME } '${ original.map }' --format=json` );
		} else {
			wpResult( CLI, `option delete ${ OPTION_NAME }` );
		}
		if ( null === original.metadata ) {
			wpResult( CLI, 'option delete sso_idp_metadata' );
		}
	} );

	test( 'a row with a role that cannot be assigned is named in an error, and the rest saves', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		const table = page.locator( '#vip-sso-role-map' );
		const rows = table.locator( 'tbody tr' );
		const n = await rows.count();

		// A crafted POST: the audit's superadmin row, next to a good one.
		await table.locator( '.vip-sso-role-map-group' ).nth( n - 1 ).fill( 'A11y-Good' );
		await table.locator( '.vip-sso-role-map-role' ).nth( n - 1 ).selectOption( 'editor' );
		await page.locator( '#vip-sso-add-row' ).click();
		await page.keyboard.type( 'Sneaky-Group' );
		await table.locator( '.vip-sso-role-map-role' ).last().evaluate( ( select ) => {
			select.add( new Option( 'Super Admin', 'superadmin', true, true ) );
		} );
		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );

		const error = page.locator( '.notice-error', { hasText: 'Sneaky-Group' } );
		await expect( error ).toBeVisible();
		await expect( error ).toContainText( '"superadmin" is not a role you can assign' );
		await expect( page.locator( '#setting-error-settings_updated' ) ).toHaveCount( 0 );
		await expect( table.locator( '.vip-sso-role-map-group[value="A11y-Good"]' ) ).toHaveCount( 1 );
		await expect( table.locator( '.vip-sso-role-map-group[value="Sneaky-Group"]' ) ).toHaveCount( 0 );
	} );

	test( 'IdP metadata that single sign-on cannot use is an error at the save', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		const box = page.getByRole( 'textbox', { name: 'SSO IdP Metadata', exact: true } );
		const before = await box.inputValue();
		try {
			await box.fill( '<not-metadata/>' );
			await page.locator( '#submit' ).click();
			await page.waitForURL( /options-general\.php/ );
			await expect( page.locator( '#setting-error-vip_sso_idp_metadata_invalid' ) ).toContainText( 'SSO IdP Metadata was saved, but single sign-on cannot use it' );
			await expect( page.locator( '#setting-error-settings_updated' ) ).toHaveCount( 0 );
		} finally {
			await page.goto( `${ BASE }/wp-admin/options-general.php` );
			await box.fill( before );
			await page.locator( '#submit' ).click();
			await page.waitForURL( /options-general\.php/ );
		}
	} );

	test( 'on Network Settings the metadata error shows on the next screen', async ( { page } ) => {
		const NET = 'http://localhost:8094';
		const before = wpResult( 'cli-multisite', 'site option get sso_idp_metadata' );
		// The network's IdP comes from VIP_SAML_IDP_*; a pasted document would
		// take over, so only run where there is none to put back.
		test.skip( before.code === 0 && '' !== before.out.trim(), 'network already has pasted IdP metadata' );
		await loginLocally( page, NET );
		await page.goto( `${ NET }/wp-admin/network/settings.php` );
		try {
			// The network's IdP is pinned by code, so the textarea is readonly.
			//The server still validates a posted value, so
			// post one the way a crafted request would.
			const metadata = page.getByRole( 'textbox', { name: 'SSO IdP Metadata', exact: true } );
			await expect( metadata, 'readonly under a pinned IdP' ).toHaveAttribute( 'readonly', '' );
			await metadata.evaluate( ( el ) => {
				el.removeAttribute( 'readonly' );
				/** @type {HTMLTextAreaElement} */ ( el ).value = 'garbage';
			} );
			await page.locator( '#submit' ).click();
			await page.waitForURL( /network\/settings\.php/ );
			await expect( page.locator( '#setting-error-vip_sso_idp_metadata_invalid' ) ).toContainText( 'It is not well-formed XML.' );

			// Shown once, not on every screen after.
			await page.goto( `${ NET }/wp-admin/network/settings.php` );
			await expect( page.locator( '#setting-error-vip_sso_idp_metadata_invalid' ) ).toHaveCount( 0 );
		} finally {
			wpResult( 'cli-multisite', 'site option delete sso_idp_metadata' );
		}
	} );
} );
