// @ts-check
const crypto = require( 'crypto' );
const { test, expect, request: pwRequest } = require( '@playwright/test' );
const AxeBuilder = require( '@axe-core/playwright' ).default;
const { KC, kcAdminToken, loginViaKeycloak, loginLocally, setUserGroups, wp, wpResult } = require( './helpers' );

/**
 * PA-vip-sso-154: on the default instance (8090: SSO configured, binding
 * strict by default) an existing administrator that no operator has bound
 * cannot sign in with SSO, and the settings screen now says so. The notice is
 * a count, the two bind commands and a plain-text reference to the roll-out
 * guide (the plugin has no published docs URL, so there is no link). It never
 * names an account, passes axe at WCAG 2.2 AA, shows only on Settings >
 * General, and is gone once every administrator is bound.
 *
 * The Keycloak user is this spec's own: created through the admin API in
 * beforeAll and deleted in afterAll, on a request context the spec owns.
 *
 * Written, not run, by the developer (tests run once at verify).
 *
 * The count is compared with `wp vip-sso bindings --status=unbound
 * --format=count`, which reads the same accounts the notice does, so the spec
 * does not depend on how many other administrators the instance already has.
 * To reach zero it binds those others to throwaway NameIDs and unbinds them
 * again afterwards.
 *
 * verify 0.12.1 r3 V3-03: the notice shows a count it caches for 5 minutes
 * (a transient) and forgets whenever a binding is written, removed or
 * approved. EO4 and EO5 change bindings between two loads of the screen and
 * so also prove the invalidation: the second load must show the new count
 * at once. The spec drops the cache itself only where it changes something
 * that is not a binding (creating and deleting its administrator).
 */

const BASE = 'http://localhost:8090';
const SERVICE = 'cli';
const USER = 'notice-admin-user';
const EMAIL = `${ USER }@example.test`;
const SETTINGS = `${ BASE }/wp-admin/options-general.php`;
const TAGS = [ 'wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa' ];

// Markup this plugin does not render (see accessibility.spec.js).
const NOT_OURS = [
	{ id: 'aria-required-children', target: '#wp-admin-bar-root-default' },
	{ id: 'color-contrast', html: 'a8c-debug' },
];

const isNotOurs = ( violation, node ) => NOT_OURS.some( ( rule ) => rule.id === violation.id
	&& ( ! rule.target || node.target.join( ' ' ) === rule.target )
	&& ( ! rule.html || node.html.includes( rule.html ) ) );

/** The last line of a wp-cli run that prints one value. */
const lastLine = ( out ) => out.trim().split( '\n' ).pop().trim();

/** How many administrator-level accounts the CLI says are unbound (the notice's source). */
const unboundCount = () => Number( lastLine( wp( SERVICE, 'vip-sso bindings --status=unbound --format=count' ) ) );

/** The IDs of those accounts. */
const unboundIds = () => lastLine( wp( SERVICE, 'vip-sso bindings --status=unbound --format=ids' ) ).split( /\s+/ ).filter( Boolean );

/** Drop the notice's cached count (a transient on this single site), as its 5 minute lifetime would. */
const forgetNoticeCount = () => { wpResult( SERVICE, 'transient delete vip_sso_unbound_admins' ); };

/** The notice on Settings > General. */
const notice = ( page ) => page.locator( '#vip-sso-unbound-admins' );

/** The number in the notice's first sentence. */
async function noticeCount( page ) {
	const text = await notice( page ).locator( 'p' ).first().innerText();
	const match = text.match( /(\d[\d,]*) administrator-level accounts?(?: across this network)? cannot sign in with SSO until an operator binds (?:it|them)\./ );
	expect( match, `the sentence names a count: "${ text }"` ).not.toBeNull();
	return Number( /** @type {RegExpMatchArray} */ ( match )[ 1 ].replace( /,/g, '' ) );
}

const kcUsers = `${ KC }/admin/realms/vip-e2e/users`;
const kcHeaders = async ( request ) => ( { Authorization: `Bearer ${ await kcAdminToken( request ) }`, 'Content-Type': 'application/json' } );

/** Delete the Keycloak user if the realm has it (a run that died before its afterAll leaves one). */
async function deleteKeycloakUser( request ) {
	const headers = await kcHeaders( request );
	const found = await ( await request.get( `${ kcUsers }?username=${ USER }&exact=true`, { headers } ) ).json();
	for ( const user of found ) {
		const r = await request.delete( `${ kcUsers }/${ user.id }`, { headers } );
		expect( r.ok(), `delete Keycloak user ${ USER }` ).toBe( true );
	}
}

/** Create the Keycloak user, with names (Keycloak requires them) and the fixture password loginViaKeycloak() uses. */
async function createKeycloakUser( request ) {
	await deleteKeycloakUser( request );
	const headers = await kcHeaders( request );
	const r = await request.post( kcUsers, {
		headers,
		data: {
			username: USER,
			email: EMAIL,
			firstName: 'Nora',
			lastName: 'Tice',
			enabled: true,
			emailVerified: true,
			credentials: [ { type: 'password', value: 'editor-pass', temporary: false } ],
		},
	} );
	expect( r.status(), `Keycloak created ${ USER }` ).toBe( 201 );
	// An API-created user gets the realm's default-roles composite, which the role-list mapper sends as
	// several `Role` attributes; php-saml strict mode refuses the duplicate name. Drop it, as the fixture users have none.
	const [ user ] = await ( await request.get( `${ kcUsers }?username=${ USER }&exact=true`, { headers } ) ).json();
	const defaults = await ( await request.get( `${ KC }/admin/realms/vip-e2e/roles/default-roles-vip-e2e`, { headers } ) ).json();
	await request.delete( `${ kcUsers }/${ user.id }/role-mappings/realm`, { headers, data: [ defaults ] } );
	await setUserGroups( request, USER, [ 'CMS-Admins' ] );
}

test.describe.configure( { mode: 'serial' } );

test.describe( 'PA-154 unbound administrator notice on the settings screen', () => {
	/** @type {string} */
	let id;
	/** @type {string[]} */
	let others = [];
	/** @type {string[]} */
	const boundByThisSpec = [];

	/** @type {import('@playwright/test').APIRequestContext} */
	let api;

	test.beforeAll( async () => {
		api = await pwRequest.newContext();
		await createKeycloakUser( api );
		try { wp( SERVICE, `user delete ${ EMAIL } --yes` ); } catch ( e ) { /* first run */ }
		const password = crypto.randomBytes( 18 ).toString( 'hex' );
		id = lastLine( wp( SERVICE, `user create ${ USER } ${ EMAIL } --role=administrator --user_pass=${ password } --porcelain` ) );
		expect( Number( id ), 'the local administrator was created' ).toBeGreaterThan( 0 );
		// verify 0.12.1 r3 V3-03: the notice caches its count for 5 minutes and forgets it when a binding
		// changes, not when an account is created. An earlier spec that opened Settings > General on this
		// instance may have left a count from before this administrator existed, so start from none.
		forgetNoticeCount();
		others = unboundIds().filter( ( other ) => other !== id );
	} );

	test.afterAll( async () => {
		// Each step is independent: one failure must not skip the rest.
		const steps = [
			...boundByThisSpec.map( ( other ) => async () => { wp( SERVICE, `vip-sso unbind ${ other } --yes` ); } ),
			async () => { wp( SERVICE, `user delete ${ EMAIL } --yes` ); },
			async () => { forgetNoticeCount(); }, // the deleted administrator must not stay in a cached count for the next spec
			async () => { if ( api ) { await deleteKeycloakUser( api ); } },
			async () => { if ( api ) { await api.dispose(); } },
		];
		for ( const step of steps ) {
			try { await step(); } catch ( e ) { /* already gone */ }
		}
	} );

	test( 'EO1: an unbound administrator shows a warning notice with the count, both commands and the plain-text guide reference, and no account', async ( { page } ) => {
		expect( lastLine( wp( SERVICE, 'vip-sso status' ).split( '\n' ).filter( ( l ) => /identity_binding/.test( l ) ).join( '\n' ) ), 'strict is the default' ).toMatch( /strict/ );
		expect( unboundIds(), 'the new administrator is unbound' ).toContain( id );

		await loginLocally( page, BASE );
		await page.goto( SETTINGS );
		await expect( page.getByRole( 'heading', { name: 'VIP SSO', exact: true } ) ).toBeVisible();

		const region = page.getByRole( 'region', { name: /administrator-level accounts?(?: across this network)? cannot sign in with SSO/ } );
		await expect( region, 'the notice is a named region' ).toBeVisible();
		await expect( region ).toHaveClass( /\bnotice-warning\b/ );
		await expect( region.locator( 'strong' ).first(), 'the severity is text, not color alone' ).toHaveText( 'Warning:' );
		expect( await noticeCount( page ), 'the count is the CLI count' ).toBe( unboundCount() );

		await expect( region.locator( 'code' ).nth( 0 ) ).toHaveText( 'wp vip-sso bind <user> --next-sign-in' );
		await expect( region.locator( 'code' ).nth( 1 ) ).toHaveText( 'wp vip-sso bind <user> --name-id=<value>' );

		await expect( region.getByRole( 'link' ), 'the guide is named, not linked' ).toHaveCount( 0 );
		await expect( region ).toContainText( 'Read "Bind existing administrators before enabling SSO" in the VIP SSO roll-out guide (docs/guides/roll-out.md).' );

		const text = await region.innerText();
		for ( const secret of [ USER, EMAIL, 'e2e-admin', `ID ${ id }`, `user ${ id }` ] ) {
			expect( text, `the notice never names an account (${ secret })` ).not.toContain( secret );
		}
	} );

	test( 'EO2: axe finds no WCAG 2.2 AA violation on the screen with the notice', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( SETTINGS );
		await expect( notice( page ) ).toBeVisible();

		const results = await new AxeBuilder( { page } ).withTags( TAGS ).analyze();
		const ours = results.violations
			.map( ( v ) => ( { id: v.id, nodes: v.nodes.filter( ( n ) => ! isNotOurs( v, n ) ).map( ( n ) => n.target.join( ' ' ) ) } ) )
			.filter( ( v ) => v.nodes.length );
		expect( ours, 'axe WCAG 2.2 AA violations with the notice shown' ).toEqual( [] );
	} );

	test( 'EO3: it shows on Settings > General only', async ( { page } ) => {
		await loginLocally( page, BASE );

		for ( const path of [ '/wp-admin/index.php', '/wp-admin/users.php', '/wp-admin/plugins.php' ] ) {
			await page.goto( `${ BASE }${ path }` );
			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
			await expect( notice( page ), `not on ${ path }` ).toHaveCount( 0 );
		}
	} );

	test( 'EO4: after bind --next-sign-in and the real sign-in the count drops by one', async ( { page, browser } ) => {
		await loginLocally( page, BASE );
		await page.goto( SETTINGS );
		const before = await noticeCount( page );

		const approve = wpResult( SERVICE, `vip-sso bind ${ id } --next-sign-in` );
		expect( approve.code, approve.out ).toBe( 0 );

		// The approval alone already lets the account in, so the count drops now; the sign-in then binds it.
		const person = await browser.newContext();
		const personPage = await person.newPage();
		await loginViaKeycloak( personPage, BASE, USER );
		await expect( personPage.locator( '#adminmenu' ), 'signed in as an administrator' ).toContainText( 'Plugins' );
		await person.close();

		expect( unboundIds(), 'the account is no longer unbound' ).not.toContain( id );

		await page.goto( SETTINGS );
		if ( others.length ) {
			expect( await noticeCount( page ), 'one fewer' ).toBe( before - 1 );
			expect( await noticeCount( page ), 'and the CLI agrees' ).toBe( unboundCount() );
		}
	} );

	test( 'EO5: the notice is gone once no administrator is unbound', async ( { page } ) => {
		for ( const other of unboundIds() ) {
			const bind = wpResult( SERVICE, `vip-sso bind ${ other } --name-id=e2e-154-${ other }@example.test` );
			expect( bind.code, bind.out ).toBe( 0 );
			boundByThisSpec.push( other );
		}
		expect( unboundCount(), 'nothing is unbound' ).toBe( 0 );

		await loginLocally( page, BASE );
		await page.goto( SETTINGS );
		await expect( page.getByRole( 'heading', { name: 'VIP SSO', exact: true } ) ).toBeVisible();
		await expect( notice( page ), 'no notice at zero' ).toHaveCount( 0 );
	} );
} );
