#!/usr/bin/env node
/**
 * Annotated screenshots for docs/guides/. Deterministic: every capture is a
 * scripted Playwright visit at a fixed viewport, with the annotation overlay
 * (3px #9A6014 outline plus a numbered badge matching the step number in the
 * text) injected into the page before the screenshot.
 *
 * Defaults target the e2e stack (`bash tests/e2e/run.sh --no-tests`). Point
 * the DOCS_* variables at a "My Org" test app to re-shoot there; see
 * docs/guides/images/README.md.
 */
'use strict';

const fs = require( 'fs' );
const path = require( 'path' );
const zlib = require( 'zlib' );
const { execSync, execFileSync } = require( 'child_process' );

function loadPlaywright() {
	const candidates = [ path.join( __dirname, 'node_modules' ), path.join( __dirname, '..', 'e2e', 'node_modules' ) ];
	for ( const dir of candidates ) {
		try {
			return require( require.resolve( '@playwright/test', { paths: [ dir ] } ) );
		} catch ( e ) { /* try the next one */ }
	}
	throw new Error( 'Playwright not found. Run `npm install` in tests/e2e first.' );
}
const { chromium } = loadPlaywright();

const env = ( name, fallback ) => ( process.env[ name ] !== undefined && process.env[ name ] !== '' ? process.env[ name ] : fallback );

const CFG = {
	// A site with SSO optional ("Display log-in link") and no settings pinned in code.
	base: env( 'DOCS_BASE_URL', 'http://localhost:8095' ),
	// A site with settings pinned in code (locked fields, Environment overrides list).
	overrides: env( 'DOCS_OVERRIDES_URL', 'http://localhost:8090' ),
	// A site with forced SSO.
	forced: env( 'DOCS_FORCED_URL', 'http://localhost:8092' ),
	// A site with the kill switch on.
	killswitch: env( 'DOCS_KILLSWITCH_URL', 'http://localhost:8093' ),
	// The main site of a multisite network in network mode.
	network: env( 'DOCS_NETWORK_URL', 'http://localhost:8094' ),
	// A site with VIP Dashboard sync on and at least one successful sync.
	dashboard: env( 'DOCS_DASHBOARD_URL', 'http://localhost:8097' ),
	// Local WordPress administrator (or Super Admin on the network).
	user: env( 'DOCS_USER', 'e2e-admin' ),
	pass: env( 'DOCS_PASS', 'e2e-admin-pass' ),
	// Identity provider account used for the sign-in captures.
	idpUser: env( 'DOCS_IDP_USER', 'docs-user' ),
	idpPass: env( 'DOCS_IDP_PASS', 'docs-user-pass' ),
	// Identity provider sign-in form selectors (Keycloak defaults).
	idpHost: env( 'DOCS_IDP_HOST', 'localhost:8091' ),
	idpUserField: env( 'DOCS_IDP_USER_FIELD', '#username' ),
	idpPassField: env( 'DOCS_IDP_PASS_FIELD', '#password' ),
	idpSubmit: env( 'DOCS_IDP_SUBMIT', '#kc-login' ),
	idpForm: env( 'DOCS_IDP_FORM', '#kc-form-login' ),
	out: path.resolve( env( 'DOCS_OUT_DIR', path.join( __dirname, '..', '..', 'docs', 'guides', 'images' ) ) ),
	only: env( 'DOCS_ONLY', '' ).split( ',' ).map( ( s ) => s.trim() ).filter( Boolean ),
};
// Seeding through docker compose and the Keycloak admin API only makes sense
// against the e2e stack. Defaults on when the base URL is the e2e one.
CFG.e2e = env( 'DOCS_E2E_SETUP', CFG.base === 'http://localhost:8095' ? '1' : '0' ) === '1';

const GOLD = '#9A6014';
const OPTION = 'vip_simple_saml_settings';
const COMPOSE = path.join( __dirname, '..', 'e2e', 'docker-compose.yml' );
const KC = 'http://localhost:8091';

/* ------------------------------------------------------------------ */
/* e2e stack seeding                                                    */
/* ------------------------------------------------------------------ */

function wp( service, args, input ) {
	return execSync(
		`docker compose -f "${ COMPOSE }" exec -T ${ service } wp --path=/var/www/html --allow-root ${ args } 2>&1`,
		{ encoding: 'utf8', input, stdio: [ input ? 'pipe' : 'ignore', 'pipe', 'pipe' ] }
	);
}
function wpQuiet( service, args ) {
	try { return wp( service, args ); } catch ( e ) { return ''; }
}

async function kc( request, method, url, data ) {
	const tokenRes = await request.post( `${ KC }/realms/master/protocol/openid-connect/token`, {
		form: { grant_type: 'password', client_id: 'admin-cli', username: 'admin', password: 'admin' },
	} );
	const token = ( await tokenRes.json() ).access_token;
	return request.fetch( `${ KC }/admin/realms/vip-e2e${ url }`, {
		method,
		headers: { Authorization: `Bearer ${ token }`, 'Content-Type': 'application/json' },
		data,
	} );
}

/** Fictional identity provider users for the captures. */
const DOCS_USERS = [
	{ username: 'docs-user', firstName: 'Alex', lastName: 'Rivera', email: 'alex.rivera@example.test', groups: [ 'CMS-Editors' ] },
	{ username: 'docs-conflict-user', firstName: 'Casey', lastName: 'Nguyen', email: 'casey.nguyen@example.test', groups: [] },
];

async function ensureKeycloakUser( request, u ) {
	let [ existing ] = await ( await kc( request, 'GET', `/users?username=${ u.username }&exact=true` ) ).json();
	if ( ! existing ) {
		const r = await kc( request, 'POST', '/users', {
			username: u.username, firstName: u.firstName, lastName: u.lastName, email: u.email,
			emailVerified: true, enabled: true,
			credentials: [ { type: 'password', value: 'docs-user-pass', temporary: false } ],
		} );
		if ( ! r.ok() ) {
			throw new Error( `creating Keycloak user ${ u.username }: ${ r.status() } ${ await r.text() }` );
		}
		[ existing ] = await ( await kc( request, 'GET', `/users?username=${ u.username }&exact=true` ) ).json();
	}
	const groups = await ( await kc( request, 'GET', '/groups' ) ).json();
	for ( const g of groups ) {
		const url = `/users/${ existing.id }/groups/${ g.id }`;
		await kc( request, u.groups.includes( g.name ) ? 'PUT' : 'DELETE', url );
	}
	// Users created through the admin API get the realm's default roles, which
	// the realm's "role list" scope sends as one Role attribute per role; the
	// imported test users have none. Match them, or php-saml refuses the
	// response for a duplicated attribute name.
	const realmRoles = await ( await kc( request, 'GET', `/users/${ existing.id }/role-mappings/realm` ) ).json();
	if ( realmRoles.length ) {
		await kc( request, 'DELETE', `/users/${ existing.id }/role-mappings/realm`, realmRoles );
	}
	// End any IdP session left from a previous run so the sign-in form shows.
	await kc( request, 'POST', `/users/${ existing.id }/logout` );
}

async function seedE2e( request ) {
	console.log( '--- seeding the e2e stack ---' );
	for ( const u of DOCS_USERS ) {
		await ensureKeycloakUser( request, u );
	}

	// The 8095 client sends only email and groups; add the first and last
	// name attributes a real identity provider sends, so first sign-in fills them.
	const [ client ] = await ( await kc( request, 'GET', `/clients?clientId=${ encodeURIComponent( 'http://localhost:8095/' ) }` ) ).json();
	const mappers = await ( await kc( request, 'GET', `/clients/${ client.id }/protocol-mappers/models` ) ).json();
	for ( const attr of [ 'firstName', 'lastName' ] ) {
		if ( ! mappers.some( ( m ) => m.name === attr ) ) {
			await kc( request, 'POST', `/clients/${ client.id }/protocol-mappers/models`, {
				name: attr, protocol: 'saml', protocolMapper: 'saml-user-property-mapper',
				config: { 'attribute.name': attr, 'user.attribute': attr, 'friendly.name': attr },
			} );
		}
	}

	// 8095: IdP from pasted metadata, "Display log-in link", VIP SSO section
	// at its defaults, fresh accounts for the first sign-in capture.
	const descriptor = await ( await request.get( `${ KC }/realms/vip-e2e/protocol/saml/descriptor` ) ).text();
	wp( 'cli-uiconfig', 'option update sso_idp_metadata', descriptor );
	wp( 'cli-uiconfig', 'option update sso_enabled link' );
	wpQuiet( 'cli-uiconfig', `option delete ${ OPTION }` );
	wpQuiet( 'cli-uiconfig', 'option delete sso_role_management' );
	for ( const u of DOCS_USERS ) {
		wpQuiet( 'cli-uiconfig', `user delete ${ u.email } --yes` );
	}
	// An existing account holding the conflict user's username under another
	// email address: the "username already exists" error on first sign-in.
	wpQuiet( 'cli-uiconfig', 'user delete casey.nguyen@example.test --yes' );
	wpQuiet( 'cli-uiconfig', 'user create casey.nguyen@example.test casey.previous@example.test --role=author --first_name=Casey --last_name=Nguyen' );

	// 8097: one good sync against the Dashboard mock.
	await request.get( 'http://localhost:8099/__control/mode?set=ok' );
	wp( 'cli-dashboard', 'vip-sso sync' );

	for ( const svc of [ 'cli', 'cli-forced', 'cli-killswitch', 'cli-uiconfig', 'cli-dashboard' ] ) {
		wpQuiet( svc, 'option update show_avatars 0' );
	}
	wpQuiet( 'cli-multisite', 'option update show_avatars 0' );
}

/* ------------------------------------------------------------------ */
/* page helpers                                                          */
/* ------------------------------------------------------------------ */

async function newPage( browser ) {
	const context = await browser.newContext( {
		viewport: { width: 1280, height: 800 },
		deviceScaleFactor: 2,
		locale: 'en-US',
		timezoneId: 'UTC',
		reducedMotion: 'reduce',
	} );
	const page = await context.newPage();
	return { context, page };
}

async function loginLocally( page, base ) {
	await page.goto( `${ base }/wp-login.php` );
	await page.locator( '#user_login' ).fill( CFG.user );
	await page.locator( '#user_pass' ).fill( CFG.pass );
	await page.locator( '#wp-submit' ).click();
	await page.waitForURL( /\/wp-admin\//, { timeout: 20000 } );
}

async function fillIdp( page, username = CFG.idpUser, password = CFG.idpPass ) {
	await page.locator( CFG.idpUserField ).fill( username );
	await page.locator( CFG.idpPassField ).fill( password );
	await page.locator( CFG.idpSubmit ).click();
}

/** Page styling common to every capture: no avatars, no caret, no transitions. */
async function stabilise( page ) {
	await page.addStyleTag( { content: `
		*, *::before, *::after { transition: none !important; animation: none !important; caret-color: transparent !important; }
		#wpadminbar img.avatar, #wpadminbar .avatar { display: none !important; }
		#wp-admin-bar-my-account.with-avatar > .ab-empty-item img, #wp-admin-bar-my-account.with-avatar > a img { display: none !important; }
		#wp-admin-bar-query-monitor, #query-monitor-main, #qm, .qm-calling-component, .update-nag, #update-nag { display: none !important; }
	` } );
	await page.evaluate( () => document.activeElement && document.activeElement.blur && document.activeElement.blur() );
}

/** A `tr` of a WordPress settings table, by its `th` label. */
function row( page, label ) {
	return page.locator( 'tr', { has: page.locator( 'th', { hasText: new RegExp( `^\\s*${ label.replace( /[.*+?^${}()|[\]\\]/g, '\\$&' ) }\\s*$` ) } ) } ).first();
}

async function box( locator ) {
	await locator.first().waitFor( { state: 'visible', timeout: 15000 } );
	const b = await locator.first().boundingBox();
	const scroll = await locator.first().page().evaluate( () => ( { x: window.scrollX, y: window.scrollY } ) );
	return { x: b.x + scroll.x, y: b.y + scroll.y, width: b.width, height: b.height };
}

/**
 * Inject the overlay. marks: [{ target: Locator, n?: number, pad?: number }]
 * redact: [{ target: Locator, label }] draws a solid box with a label.
 * strip: optional text shown in a bar above the page (browser address).
 */
async function annotate( page, { marks = [], redact = [] } = {} ) {
	const items = [];
	for ( const r of redact ) {
		items.push( { kind: 'redact', label: r.label, ...( await box( r.target ) ) } );
	}
	for ( const m of marks ) {
		items.push( { kind: 'mark', n: m.n, pad: m.pad ?? 4, ...( await box( m.target ) ) } );
	}
	await page.evaluate( ( { items, gold } ) => {
		const layer = document.createElement( 'div' );
		layer.id = 'docs-annotations';
		layer.setAttribute( 'aria-hidden', 'true' );
		layer.style.cssText = 'position:absolute;left:0;top:0;width:0;height:0;z-index:2147483647;pointer-events:none;';
		for ( const it of items ) {
			if ( it.kind === 'redact' ) {
				const d = document.createElement( 'div' );
				d.style.cssText = `position:absolute;left:${ it.x }px;top:${ it.y }px;width:${ it.width }px;height:${ it.height }px;background:#3c434a;color:#fff;font:600 13px/1.4 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:flex;align-items:center;justify-content:center;border-radius:2px;`;
				d.textContent = it.label;
				layer.appendChild( d );
				continue;
			}
			const p = it.pad;
			const o = document.createElement( 'div' );
			// Gold outline with a white halo so it also reads on dark backgrounds.
			o.style.cssText = `position:absolute;left:${ it.x - p - 3 }px;top:${ it.y - p - 3 }px;width:${ it.width + 2 * p }px;height:${ it.height + 2 * p }px;border:3px solid ${ gold };border-radius:4px;box-shadow:0 0 0 2px #fff;`;
			layer.appendChild( o );
			if ( it.n !== undefined ) {
				const b = document.createElement( 'div' );
				b.textContent = String( it.n );
				const size = 26;
				b.style.cssText = `position:absolute;left:${ Math.max( 2, it.x - p - 3 - size / 2 ) }px;top:${ Math.max( 2, it.y - p - 3 - size / 2 ) }px;width:${ size }px;height:${ size }px;border-radius:50%;background:${ gold };color:#fff;border:2px solid #fff;box-sizing:border-box;font:700 14px/22px -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;text-align:center;box-shadow:0 1px 2px rgba(0,0,0,.35);`;
				layer.appendChild( b );
			}
		}
		document.documentElement.appendChild( layer );
	}, { items, gold: GOLD } );
}

/** Show the browser address above the page, for redirect captures. */
async function addressStrip( page ) {
	const u = new URL( page.url() );
	const shown = `${ u.protocol }//${ u.host }${ u.pathname }${ u.search ? '?…' : '' }`;
	await page.evaluate( ( shown ) => {
		const bar = document.createElement( 'div' );
		bar.id = 'docs-address';
		bar.setAttribute( 'aria-hidden', 'true' );
		bar.style.cssText = 'position:relative;z-index:2147483646;display:block;box-sizing:border-box;margin:8px 8px 0;padding:8px 16px;background:#f0f0f1;border-bottom:1px solid #c3c4c7;color:#1d2327;font:13px/1.4 ui-monospace,Menlo,Consolas,monospace;text-align:left;';
		bar.textContent = `Browser address: ${ shown }`;
		document.body.insertBefore( bar, document.body.firstChild );
	}, shown );
}

/** Screenshot the union of the given locators (document coordinates) plus padding. */
async function shoot( page, file, regions, pad = 16 ) {
	let clip;
	if ( regions && regions.length ) {
		const boxes = [];
		for ( const r of regions ) {
			boxes.push( await box( r ) );
		}
		const x1 = Math.min( ...boxes.map( ( b ) => b.x ) ) - pad;
		const y1 = Math.min( ...boxes.map( ( b ) => b.y ) ) - pad;
		const x2 = Math.max( ...boxes.map( ( b ) => b.x + b.width ) ) + pad;
		const y2 = Math.max( ...boxes.map( ( b ) => b.y + b.height ) ) + pad;
		const dims = await page.evaluate( () => ( { w: document.documentElement.scrollWidth, h: document.documentElement.scrollHeight } ) );
		clip = { x: Math.max( 0, Math.floor( x1 ) ), y: Math.max( 0, Math.floor( y1 ) ) };
		clip.width = Math.min( dims.w, Math.ceil( x2 ) ) - clip.x;
		clip.height = Math.min( dims.h, Math.ceil( y2 ) ) - clip.y;
	}
	const target = path.join( CFG.out, file );
	await page.screenshot( { path: target, fullPage: true, clip, animations: 'disabled', caret: 'hide' } );
	written.push( target );
	console.log( `  wrote ${ file }` );
}

/** The 1280x800 viewport, for full-page identity provider captures. */
async function shootViewport( page, file ) {
	const target = path.join( CFG.out, file );
	await page.screenshot( { path: target, clip: { x: 0, y: 0, width: 1280, height: 800 }, animations: 'disabled', caret: 'hide' } );
	written.push( target );
	console.log( `  wrote ${ file }` );
}

/** Render the real response to a form POST in the browser (error pages). */
async function browserPost( page, url, fields ) {
	await page.goto( 'about:blank' );
	await page.setContent( `<form id="f" method="post" action="${ url }">${ Object.entries( fields ).map( ( [ k, v ] ) => `<input type="hidden" name="${ k }">` ).join( '' ) }</form>` );
	await page.evaluate( ( fields ) => {
		for ( const [ k, v ] of Object.entries( fields ) ) {
			document.querySelector( `input[name="${ k }"]` ).value = v;
		}
	}, fields );
	await Promise.all( [ page.waitForNavigation(), page.evaluate( () => document.getElementById( 'f' ).submit() ) ] );
}

/** Sign in through the IdP from the login screen, capturing the POST to the ACS URL. */
async function ssoLoginCapturing( page, base, username ) {
	const posts = [];
	page.on( 'request', ( req ) => {
		if ( req.url().includes( '/sso/verify' ) && req.method() === 'POST' ) {
			posts.push( req );
		}
	} );
	await page.goto( `${ base }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( ( u ) => u.host === CFG.idpHost, { timeout: 15000 } );
	await fillIdp( page, username );
	await page.waitForURL( /\/wp-admin\//, { timeout: 20000 } );
	const last = posts[ posts.length - 1 ];
	if ( ! last ) {
		throw new Error( 'no POST to the ACS URL observed' );
	}
	const params = new URLSearchParams( last.postData() );
	return { url: last.url(), SAMLResponse: params.get( 'SAMLResponse' ), RelayState: params.get( 'RelayState' ) || '' };
}

const errorBox = ( page ) => [ page.locator( 'body#error-page' ) ];
const wpDie = ( page ) => page.locator( '.wp-die-message' );

/* ------------------------------------------------------------------ */
/* the captures                                                          */
/* ------------------------------------------------------------------ */

const written = [];
const SHOTS = [];
const shot = ( id, opts, fn ) => SHOTS.push( { id, ...opts, fn } );

// ---- sign-in-with-sso.md -------------------------------------------------

shot( 'sign-in-with-sso-1-login-button', { base: 'base' }, async ( { page } ) => {
	await page.goto( `${ CFG.base }/wp-login.php` );
	await stabilise( page );
	await annotate( page, { marks: [ { target: page.locator( '#login-via-sso' ), n: 2 } ] } );
	await shoot( page, 'sign-in-with-sso-1-login-button.png', [ page.locator( '#login h1' ), page.locator( '#loginform' ) ], 32 );
} );

shot( 'sign-in-with-sso-2-idp-sign-in', { base: 'base' }, async ( { page } ) => {
	await page.goto( `${ CFG.base }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( ( u ) => u.host === CFG.idpHost );
	await stabilise( page );
	await annotate( page, { marks: [ { target: page.locator( CFG.idpForm ), n: 3, pad: 10 } ] } );
	await shootViewport( page, 'sign-in-with-sso-2-idp-sign-in.png' );
} );

shot( 'sign-in-with-sso-3-forced-redirect', { base: 'forced' }, async ( { page } ) => {
	await page.goto( `${ CFG.forced }/wp-admin/` );
	await page.waitForURL( ( u ) => u.host === CFG.idpHost );
	await stabilise( page );
	await addressStrip( page );
	await annotate( page, { marks: [ { target: page.locator( CFG.idpForm ), n: 2, pad: 10 } ] } );
	await shootViewport( page, 'sign-in-with-sso-3-forced-redirect.png' );
} );

shot( 'sign-in-with-sso-4-first-sign-in', { base: 'base' }, async ( { page } ) => {
	// Fresh account (seedE2e deleted it), so this is a real first sign-in.
	await page.goto( `${ CFG.base }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( ( u ) => u.host === CFG.idpHost );
	await fillIdp( page );
	await page.waitForURL( /\/wp-admin\//, { timeout: 20000 } );
	await page.goto( `${ CFG.base }/wp-admin/profile.php` );
	await stabilise( page );
	await annotate( page, { marks: [
		{ target: page.locator( 'tr.user-first-name-wrap td input' ) },
		{ target: page.locator( 'tr.user-last-name-wrap td input' ) },
		{ target: page.locator( 'tr.user-email-wrap td input' ) },
	] } );
	await shoot( page, 'sign-in-with-sso-4-first-sign-in.png', [ page.locator( 'h2', { hasText: /^Name$/ } ), page.locator( 'tr.user-email-wrap' ) ], 16 );
} );

shot( 'sign-in-with-sso-5-sign-out', { base: 'base' }, async ( { page } ) => {
	await page.goto( `${ CFG.base }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( ( u ) => u.host === CFG.idpHost );
	await fillIdp( page );
	await page.waitForURL( /\/wp-admin\//, { timeout: 20000 } );
	await stabilise( page );
	await page.evaluate( () => document.getElementById( 'wp-admin-bar-my-account' ).classList.add( 'hover' ) );
	await annotate( page, { marks: [
		{ target: page.locator( '#wp-admin-bar-my-account > .ab-item' ), n: 1, pad: 1 },
		{ target: page.locator( '#wp-admin-bar-logout' ), n: 2, pad: 1 },
	] } );
	const sub = page.locator( '#wp-admin-bar-my-account .ab-sub-wrapper' );
	const b = await box( sub );
	await page.screenshot( {
		path: path.join( CFG.out, 'sign-in-with-sso-5-sign-out.png' ),
		clip: { x: 1280 - 560, y: 0, width: 560, height: Math.ceil( b.y + b.height + 40 ) },
		animations: 'disabled', caret: 'hide',
	} );
	written.push( path.join( CFG.out, 'sign-in-with-sso-5-sign-out.png' ) );
	console.log( '  wrote sign-in-with-sso-5-sign-out.png' );
} );

// ---- troubleshoot-sign-in.md ----------------------------------------------

shot( 'troubleshoot-sign-in-1-response-already-used', { base: 'base' }, async ( { page, browser } ) => {
	const captured = await ssoLoginCapturing( page, CFG.base, CFG.idpUser );
	const second = await newPage( browser );
	await browserPost( second.page, captured.url, { SAMLResponse: captured.SAMLResponse, RelayState: captured.RelayState } );
	await stabilise( second.page );
	await annotate( second.page, { marks: [ { target: wpDie( second.page ) } ] } );
	await shoot( second.page, 'troubleshoot-sign-in-1-response-already-used.png', errorBox( second.page ) );
	await second.context.close();
} );

shot( 'troubleshoot-sign-in-2-invalid-sso-settings', { base: 'killswitch' }, async ( { page } ) => {
	await page.goto( `${ CFG.killswitch }/sso/login/` );
	await stabilise( page );
	await annotate( page, { marks: [ { target: wpDie( page ) } ] } );
	await shoot( page, 'troubleshoot-sign-in-2-invalid-sso-settings.png', errorBox( page ) );
} );

shot( 'troubleshoot-sign-in-3-could-not-parse', { base: 'base' }, async ( { page, browser } ) => {
	const captured = await ssoLoginCapturing( page, CFG.base, CFG.idpUser );
	// Flip one character of the signature: the response the site gets after
	// an identity provider changes its signing certificate looks the same.
	const xml = Buffer.from( captured.SAMLResponse, 'base64' ).toString( 'utf8' );
	const tampered = xml.replace( /(<(?:[a-zA-Z]+:)?SignatureValue[^>]*>\s*)([A-Za-z0-9+/=])/, ( m, tag, c ) => tag + ( c === 'A' ? 'B' : 'A' ) );
	const second = await newPage( browser );
	await browserPost( second.page, captured.url, { SAMLResponse: Buffer.from( tampered ).toString( 'base64' ), RelayState: captured.RelayState } );
	await stabilise( second.page );
	await annotate( second.page, { marks: [ { target: wpDie( second.page ) } ] } );
	await shoot( second.page, 'troubleshoot-sign-in-3-could-not-parse.png', errorBox( second.page ) );
	await second.context.close();
} );

shot( 'troubleshoot-sign-in-4-no-samlresponse', { base: 'base' }, async ( { page } ) => {
	await page.goto( `${ CFG.base }/sso/verify` );
	await stabilise( page );
	await annotate( page, { marks: [ { target: wpDie( page ) } ] } );
	await shoot( page, 'troubleshoot-sign-in-4-no-samlresponse.png', errorBox( page ) );
} );

shot( 'troubleshoot-sign-in-5-username-exists', { base: 'base', e2eOnly: true }, async ( { page } ) => {
	await page.goto( `${ CFG.base }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( ( u ) => u.host === CFG.idpHost );
	await fillIdp( page, 'docs-conflict-user' );
	await page.waitForURL( ( u ) => u.host !== CFG.idpHost );
	await page.waitForLoadState( 'load' );
	await stabilise( page );
	await annotate( page, { marks: [ { target: wpDie( page ) } ] } );
	await shoot( page, 'troubleshoot-sign-in-5-username-exists.png', errorBox( page ) );
} );

shot( 'troubleshoot-sign-in-6-not-whitelisted', { base: 'network' }, async ( { page } ) => {
	await browserPost( page, `${ CFG.network }/sso/verify?redirect_to=${ encodeURIComponent( 'https://example.com/wp-admin/' ) }`, { SAMLResponse: 'ZHVtbXk=', RelayState: '' } );
	await stabilise( page );
	await annotate( page, { marks: [ { target: wpDie( page ) } ] } );
	await shoot( page, 'troubleshoot-sign-in-6-not-whitelisted.png', errorBox( page ) );
} );

shot( 'troubleshoot-sign-in-7-logout-must-be-signed', { base: 'overrides' }, async ( { page } ) => {
	const idp = 'http://localhost:8091/realms/vip-e2e';
	const xml = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_docs1" Version="2.0" IssueInstant="${ new Date().toISOString() }" Destination="${ CFG.overrides }/sso/sls"><saml:Issuer>${ idp }</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alex.rivera@example.test</saml:NameID></samlp:LogoutRequest>`;
	const encoded = zlib.deflateRawSync( Buffer.from( xml ) ).toString( 'base64' );
	await page.goto( `${ CFG.overrides }/sso/sls?SAMLRequest=${ encodeURIComponent( encoded ) }` );
	await stabilise( page );
	await annotate( page, { marks: [ { target: wpDie( page ) } ] } );
	await shoot( page, 'troubleshoot-sign-in-7-logout-must-be-signed.png', errorBox( page ) );
} );

// ---- configure-identity-provider.md -------------------------------------

async function settingsPage( page, base, url = '/wp-admin/options-general.php' ) {
	await loginLocally( page, base );
	await page.goto( `${ base }${ url }` );
	await stabilise( page );
}
const ssoConfigHeading = ( page ) => page.locator( 'h2', { hasText: /^SSO Configuration$/ } );
const vipSsoHeading = ( page ) => page.locator( 'h2', { hasText: /^VIP SSO$/ } );
const metadataRedaction = ( page ) => ( { target: row( page, 'SSO IdP Metadata' ).locator( 'textarea' ), label: 'Identity provider metadata XML (redacted in this example)' } );

shot( 'configure-identity-provider-1-sso-configuration', { base: 'base' }, async ( { page } ) => {
	await settingsPage( page, CFG.base );
	await annotate( page, {
		redact: [ metadataRedaction( page ) ],
		marks: [
			{ target: row( page, 'SSO IdP Metadata' ).locator( 'td' ), n: 2 },
			{ target: row( page, 'SSO Status' ).locator( 'td select, td fieldset' ).first(), n: 3 },
			{ target: row( page, 'SSO Config validation' ).locator( 'td' ) },
		],
	} );
	await shoot( page, 'configure-identity-provider-1-sso-configuration.png', [ ssoConfigHeading( page ), row( page, 'SSO Config validation' ) ], 12 );
} );

shot( 'configure-identity-provider-2-test-sign-in', { base: 'base' }, async ( { page } ) => {
	await page.goto( `${ CFG.base }/wp-login.php` );
	await stabilise( page );
	await annotate( page, { marks: [ { target: page.locator( '#login-via-sso' ), n: 3 } ] } );
	await shoot( page, 'configure-identity-provider-2-test-sign-in.png', [ page.locator( '#login h1' ), page.locator( '#loginform' ) ], 32 );
} );

// ---- settings.md ---------------------------------------------------------

shot( 'settings-1-access-menu', { base: 'base' }, async ( { page } ) => {
	await settingsPage( page, CFG.base );
	await annotate( page, { marks: [
		{ target: page.locator( '#menu-settings > a' ), n: 1, pad: 1 },
		{ target: page.locator( '#menu-settings .wp-submenu a[href="options-general.php"]' ), n: 2, pad: 1 },
	] } );
	await shoot( page, 'settings-1-access-menu.png', [ page.locator( '#wpadminbar' ), page.locator( '#menu-settings' ), page.locator( '.wrap h1' ) ], 16 );
} );

shot( 'settings-2-sso-sections', { base: 'base' }, async ( { page } ) => {
	await settingsPage( page, CFG.base );
	await annotate( page, {
		redact: [ metadataRedaction( page ) ],
		marks: [
			{ target: ssoConfigHeading( page ), n: 3 },
			{ target: vipSsoHeading( page ), n: 3 },
		],
	} );
	await shoot( page, 'settings-2-sso-sections.png', [ vipSsoHeading( page ), row( page, 'SSO Config validation' ) ], 32 );
} );

shot( 'settings-3-environment-overrides', { base: 'overrides' }, async ( { page } ) => {
	await settingsPage( page, CFG.overrides );
	const locked = row( page, 'Role mapping' ).locator( 'p.description', { hasText: 'Locked' } );
	await annotate( page, { marks: [
		{ target: locked },
		{ target: row( page, 'Single logout URL' ).locator( 'p.description', { hasText: 'Locked' } ) },
		{ target: row( page, 'Environment overrides' ).locator( 'td' ) },
	] } );
	await shoot( page, 'settings-3-environment-overrides.png', [ row( page, 'Role mapping' ), row( page, 'Environment overrides' ) ], 16 );
} );

shot( 'settings-4-login-screen-slo', { base: 'base' }, async ( { page } ) => {
	await settingsPage( page, CFG.base );
	await annotate( page, { marks: [
		{ target: row( page, 'Login screen' ).locator( 'td' ) },
		{ target: row( page, 'Single logout URL' ).locator( 'td' ) },
	] } );
	await shoot( page, 'settings-4-login-screen-slo.png', [ row( page, 'Login screen' ), row( page, 'Single logout URL' ) ], 16 );
} );

// ---- role-mapping.md -------------------------------------------------------

shot( 'role-mapping-1-role-mapping', { base: 'base' }, async ( { page } ) => {
	await settingsPage( page, CFG.base );
	// Filled in the browser only; nothing is saved.
	const table = page.locator( '#vip-sso-role-map' );
	await row( page, 'Group attribute' ).locator( 'input' ).fill( 'groups' );
	const groups = table.locator( `input[name="${ OPTION }[role_map_groups][]"]` );
	const roles = table.locator( `select[name="${ OPTION }[role_map_roles][]"]` );
	await groups.nth( 0 ).fill( 'CMS-Editors' );
	await roles.nth( 0 ).selectOption( 'editor' );
	await page.locator( '#vip-sso-add-row' ).click();
	await groups.nth( 1 ).fill( 'CMS-Admins' );
	await roles.nth( 1 ).selectOption( 'administrator' );
	await page.locator( `select[name="${ OPTION }[default_role]"]` ).selectOption( 'subscriber' );
	await stabilise( page );
	await annotate( page, { marks: [
		{ target: row( page, 'Group attribute' ).locator( 'input' ), n: 2 },
		{ target: table.locator( 'tbody tr' ).first(), n: 3 },
		{ target: page.locator( '#vip-sso-add-row' ), n: 4 },
		{ target: page.locator( `select[name="${ OPTION }[default_role]"]` ), n: 5 },
	] } );
	await shoot( page, 'role-mapping-1-role-mapping.png', [ vipSsoHeading( page ), row( page, 'Default role' ) ], 24 );
} );

shot( 'role-mapping-2-sso-role-management', { base: 'base' }, async ( { page } ) => {
	await settingsPage( page, CFG.base );
	await annotate( page, { marks: [ { target: row( page, 'SSO Role Management' ).locator( 'td' ) } ] } );
	await shoot( page, 'role-mapping-2-sso-role-management.png', [ row( page, 'SSO Role Management' ) ], 16 );
} );

shot( 'role-mapping-3-profile-attributes', { base: 'base' }, async ( { page } ) => {
	await settingsPage( page, CFG.base );
	await annotate( page, { marks: [ { target: row( page, 'Profile attributes' ).locator( 'td' ) } ] } );
	await shoot( page, 'role-mapping-3-profile-attributes.png', [ row( page, 'Profile attributes' ) ], 16 );
} );

// ---- force-sso.md ----------------------------------------------------------

shot( 'force-sso-1-sso-status', { base: 'base' }, async ( { page } ) => {
	await settingsPage( page, CFG.base );
	// Selected in the browser only; nothing is saved.
	const status = row( page, 'SSO Status' ).locator( 'select' );
	await status.selectOption( { label: 'Force Redirect' } );
	await stabilise( page );
	await annotate( page, { marks: [ { target: status, n: 2 } ] } );
	await shoot( page, 'force-sso-1-sso-status.png', [ ssoConfigHeading( page ), row( page, 'SSO Status' ) ], 24 );
} );

shot( 'force-sso-2-redirect', { base: 'forced' }, async ( { page } ) => {
	await page.goto( `${ CFG.forced }/wp-admin/` );
	await page.waitForURL( ( u ) => u.host === CFG.idpHost );
	await stabilise( page );
	await addressStrip( page );
	await annotate( page, { marks: [ { target: page.locator( '#docs-address' ), pad: 0 } ] } );
	await shootViewport( page, 'force-sso-2-redirect.png' );
} );

// ---- kill-switch.md --------------------------------------------------------

shot( 'kill-switch-1-banner', { base: 'killswitch' }, async ( { page } ) => {
	await loginLocally( page, CFG.killswitch );
	await stabilise( page );
	const notice = page.locator( '.notice-error', { hasText: 'VIP SSO kill switch is ON.' } );
	await annotate( page, { marks: [ { target: notice } ] } );
	await shoot( page, 'kill-switch-1-banner.png', [ page.locator( '#wpadminbar' ), notice ], 12 );
} );

shot( 'kill-switch-2-login-form', { base: 'killswitch' }, async ( { page } ) => {
	await page.goto( `${ CFG.killswitch }/wp-login.php` );
	await stabilise( page );
	await annotate( page, { marks: [ { target: page.locator( '#loginform' ) } ] } );
	await shoot( page, 'kill-switch-2-login-form.png', [ page.locator( '#login h1' ), page.locator( '#loginform' ) ], 32 );
} );

// ---- multisite.md ----------------------------------------------------------

shot( 'multisite-1-network-settings-menu', { base: 'network' }, async ( { page } ) => {
	await settingsPage( page, CFG.network, '/wp-admin/network/settings.php' );
	await annotate( page, { marks: [ { target: page.locator( '#menu-settings > a' ), n: 1, pad: 1 } ] } );
	await shoot( page, 'multisite-1-network-settings-menu.png', [ page.locator( '#wpadminbar' ), page.locator( '#menu-settings' ), page.locator( '.wrap h1' ) ], 16 );
} );

shot( 'multisite-2-delegation-hosts', { base: 'network' }, async ( { page } ) => {
	await settingsPage( page, CFG.network, '/wp-admin/network/settings.php' );
	await annotate( page, { marks: [ { target: row( page, 'SSO delegation whitelisted hosts' ).locator( 'td' ), n: 2 } ] } );
	await shoot( page, 'multisite-2-delegation-hosts.png', [ ssoConfigHeading( page ), row( page, 'SSO delegation whitelisted hosts' ) ], 24 );
} );

shot( 'multisite-3-multisite-access', { base: 'network' }, async ( { page } ) => {
	await settingsPage( page, CFG.network, '/wp-admin/network/settings.php' );
	await annotate( page, { marks: [ { target: row( page, 'Multisite access' ).locator( 'td label' ).first(), n: 2 } ] } );
	await shoot( page, 'multisite-3-multisite-access.png', [ row( page, 'Multisite access' ) ], 24 );
} );

// ---- vip-dashboard-sync.md -------------------------------------------------

shot( 'vip-dashboard-sync-1-dashboard-row', { base: 'dashboard' }, async ( { page } ) => {
	await settingsPage( page, CFG.dashboard );
	await annotate( page, { marks: [ { target: row( page, 'VIP Dashboard' ).locator( 'td' ) } ] } );
	await shoot( page, 'vip-dashboard-sync-1-dashboard-row.png', [ row( page, 'VIP Dashboard' ) ], 16 );
} );

/* ------------------------------------------------------------------ */

function optimise() {
	const have = ( bin ) => { try { execFileSync( 'which', [ bin ], { stdio: 'ignore' } ); return true; } catch ( e ) { return false; } };
	if ( have( 'pngquant' ) ) {
		for ( const f of written ) {
			execFileSync( 'pngquant', [ '--force', '--skip-if-larger', '--quality=70-95', '--ext', '.png', f ], { stdio: 'ignore' } );
		}
	}
	if ( have( 'oxipng' ) ) {
		execFileSync( 'oxipng', [ '-o', '3', '--strip', 'safe', ...written ], { stdio: 'ignore' } );
	}
}

( async () => {
	fs.mkdirSync( CFG.out, { recursive: true } );
	const browser = await chromium.launch();
	if ( CFG.e2e ) {
		const ctx = await browser.newContext();
		await seedE2e( ctx.request );
		await ctx.close();
	}
	let failed = 0;
	for ( const s of SHOTS ) {
		if ( CFG.only.length && ! CFG.only.some( ( o ) => s.id.startsWith( o ) ) ) {
			continue;
		}
		if ( CFG[ s.base ] === 'skip' || ( s.e2eOnly && ! CFG.e2e ) ) {
			console.log( `- ${ s.id }: skipped` );
			continue;
		}
		console.log( `- ${ s.id }` );
		const { context, page } = await newPage( browser );
		try {
			await s.fn( { page, browser } );
		} catch ( e ) {
			failed++;
			console.error( `  FAILED ${ s.id }: ${ e.message.split( '\n' )[ 0 ] }` );
		}
		await context.close();
	}
	await browser.close();
	optimise();
	console.log( `${ written.length } screenshots written to ${ CFG.out }${ failed ? `, ${ failed } failed` : '' }` );
	process.exit( failed ? 1 : 0 );
} )();
