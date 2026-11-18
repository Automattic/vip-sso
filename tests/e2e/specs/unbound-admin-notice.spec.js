// @ts-check
const crypto = require( 'crypto' );
const { test, expect, request: pwRequest } = require( '@playwright/test' );
const AxeBuilder = require( '@axe-core/playwright' ).default;
const { KC, kcAdminToken, loginViaKeycloak, loginLocally, setUserGroups, wp, wpResult } = require( './helpers' );

/**
 * PA-vip-sso-154, reworked for 0.14.0 (PA-vip-sso-175 for PA-vip-sso-172 and 173, plan 3.1 and 3.2): on the
 * default instance (8090: SSO configured, binding strict by default) an existing administrator that no
 * operator has bound cannot sign in with SSO, and the settings screen says so. The notice is a count, the
 * two bind commands and a plain-text reference to the roll-out guide (the plugin has no published docs URL,
 * so there is no link). It never names an account, passes axe at WCAG 2.2 AA, shows only on Settings >
 * General, and is gone once every administrator is bound.
 *
 * 0.14.0: the screen no longer counts. It reads the census snapshot (`vip_sso_census`) that a cron job
 * (`vip_sso_census`) writes, and a change that can alter the count (a binding written or removed, an
 * administrator-level role or capability given or taken, a Super Admin, a deleted account) rewrites the
 * generation token (`vip_sso_census_generation`) and books one job. So:
 *  - with no snapshot the notice says it is counting and points at `wp vip-sso preflight`;
 *  - with a snapshot it shows the count, which equals the CLI's live count;
 *  - after a change the old count stays with "Updating." until the job has run, and the count is then right;
 *  - a subscriber creation or a change between two non-administrator roles rewrites nothing and books
 *    nothing, a promotion rewrites the token once and books one job;
 *  - a direct `manage_options` grant (no administrator role) is counted, a look-alike string value is not;
 *  - rendering the notice issues no census statement at all (no Store\role_holders() statement, no user
 *    table query), which is read through SAVEQUERIES around the notice callback.
 * The job is run by the spec (`Census\run_job()` through `wp eval`, until the snapshot is complete and
 * current), not left to WP-Cron, so the steps do not wait on a clock; the spec removes the booked event
 * where a step needs "the job has not run yet" to stay true.
 *
 * The Keycloak user is this spec's own: created through the admin API in
 * beforeAll and deleted in afterAll, on a request context the spec owns.
 *
 * Written, not run, by the test engineer (tests run once at verify).
 *
 * The count is compared with `wp vip-sso bindings --status=unbound
 * --format=count`, which counts live and reads the same accounts the notice
 * does, so the spec does not depend on how many other administrators the
 * instance already has. To reach zero it binds those others to throwaway
 * NameIDs and unbinds them again afterwards.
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

/** The census snapshot (the option the job writes), or null when there is none. Read through wpResult(): a missing option exits 1. */
function snapshot() {
	const r = wpResult( SERVICE, 'option get vip_sso_census --format=json' );
	if ( 0 !== r.code ) {
		return null;
	}
	const line = r.out.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '{' ) );
	return line ? JSON.parse( line ) : null;
}

/** The generation token (a random string rewritten by every change that can alter the count), or '' when absent. */
function generation() {
	const r = wpResult( SERVICE, 'option get vip_sso_census_generation' );
	return 0 === r.code ? lastLine( r.out ) : '';
}

/** How many `vip_sso_census` events are booked. */
function bookedJobs() {
	const r = wpResult( SERVICE, 'cron event list --fields=hook --format=json' );
	const line = r.out.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '[' ) );
	return ( line ? JSON.parse( line ) : [] ).filter( ( event ) => 'vip_sso_census' === event.hook ).length;
}

/** Take the booked job away, so a step that needs "the job has not run" cannot be overtaken by WP-Cron. */
const unbookJob = () => { wpResult( SERVICE, 'cron event delete vip_sso_census' ); };

/** No snapshot, no progress, no token, no booked job: the state of a site that never counted. */
function resetCensus() {
	for ( const option of [ 'vip_sso_census', 'vip_sso_census_progress', 'vip_sso_census_generation' ] ) {
		wpResult( SERVICE, `option delete ${ option }` );
	}
	unbookJob();
}

/**
 * Run the census job until the snapshot is complete and current (plan 3.1: each run is at most 20 s and books
 * itself again with a cursor, so a big network needs several; this stack needs one). Returns the runs it took.
 */
function runCensus() {
	for ( let run = 1; run <= 12; run += 1 ) {
		wp( SERVICE, 'eval \'\\WPVIP\\SSO\\Census\\run_job();\'' );
		const found = snapshot();
		if ( found && true === found.complete && found.generation === generation() ) {
			unbookJob();
			return run;
		}
	}
	throw new Error( 'the census job did not produce a complete, current snapshot in 12 runs' );
}

/** The census snapshot is current and complete, then no job is booked: "the job has not run yet" can be made true by a change. */
function quiesce() {
	runCensus();
	unbookJob();
}

/** The notice on Settings > General. */
const notice = ( page ) => page.locator( '#vip-sso-unbound-admins' );

/** The number in the notice's first sentence. */
async function noticeCount( page ) {
	const text = await notice( page ).locator( 'p' ).first().innerText();
	const match = text.match( /(\d[\d,]*) administrator-level accounts?(?: across this network)? cannot sign in with SSO until an operator binds (?:it|them)\./ );
	expect( match, `the sentence names a count: "${ text }"` ).not.toBeNull();
	return Number( /** @type {RegExpMatchArray} */ ( match )[ 1 ].replace( /,/g, '' ) );
}

/** The text of the whole notice. */
const noticeText = ( page ) => notice( page ).innerText();

/**
 * Render the notice callback in one WP-CLI process, as an administrator on Settings > General, and report the
 * statements it issued: how many are a census read (`FORCE INDEX (meta_key)` is Store\role_holders()) and how
 * many name a user table. WP-CLI has no current screen, so the screen classes are loaded and the screen set.
 */
function renderNotice() {
	const php = [
		'define( "SAVEQUERIES", true );',
		'require_once ABSPATH . "wp-admin/includes/class-wp-screen.php"; require_once ABSPATH . "wp-admin/includes/screen.php";',
		'wp_set_current_user( 1 ); set_current_screen( "options-general" );',
		'global $wpdb; $n = count( (array) $wpdb->queries );',
		'ob_start(); \\WPVIP\\SSO\\Admin\\unbound_admins_notice(); $html = ob_get_clean();',
		'$sql = array_map( function ( $q ) { return is_array( $q ) ? (string) $q[0] : (string) $q; }, array_slice( (array) $wpdb->queries, $n ) );',
		'echo "JSON:" . wp_json_encode( array(',
		'"html" => $html,',
		'"statements" => count( $sql ),',
		'"role_holders" => count( array_filter( $sql, function ( $s ) { return false !== strpos( $s, "FORCE INDEX (meta_key)" ); } ) ),',
		'"user_table" => count( array_filter( $sql, function ( $s ) { return (bool) preg_match( "/\\b(usermeta|users)\\b/", $s ); } ) ),',
		') );',
	].join( ' ' );
	const out = wp( SERVICE, `eval '${ php }'` );
	const line = out.split( '\n' ).find( ( l ) => l.startsWith( 'JSON:' ) );
	expect( line, `the render probe printed its result (got: ${ out })` ).toBeTruthy();
	return JSON.parse( /** @type {string} */ ( line ).slice( 'JSON:'.length ) );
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

test.describe( 'PA-154 unbound administrator notice on the settings screen, from the census snapshot (0.14.0)', () => {
	/** @type {string} */
	let id;
	/** @type {string[]} */
	let others = [];
	/** @type {string[]} */
	const boundByThisSpec = [];
	/** Accounts the invalidation cases create, removed in afterAll. */
	const made = [];

	/** @type {import('@playwright/test').APIRequestContext} */
	let api;

	const makeUser = ( login, role ) => {
		const out = lastLine( wp( SERVICE, `user create ${ login } ${ login }@example.test --role=${ role } --user_pass=${ crypto.randomBytes( 18 ).toString( 'hex' ) } --porcelain` ) );
		made.push( login );
		return out;
	};

	test.beforeAll( async () => {
		api = await pwRequest.newContext();
		await createKeycloakUser( api );
		try { wp( SERVICE, `user delete ${ EMAIL } --yes` ); } catch ( e ) { /* first run */ }
		const password = crypto.randomBytes( 18).toString( 'hex' );
		id = lastLine( wp( SERVICE, `user create ${ USER } ${ EMAIL } --role=administrator --user_pass=${ password } --porcelain` ) );
		expect( Number( id ), 'the local administrator was created' ).toBeGreaterThan( 0 );
		// A site that never counted: no snapshot, no token, no booked job (an earlier spec on this instance may have left them).
		resetCensus();
		others = unboundIds().filter( ( other ) => other !== id );
	} );

	test.afterAll( async () => {
		// Each step is independent: one failure must not skip the rest.
		const steps = [
			...boundByThisSpec.map( ( other ) => async () => { wp( SERVICE, `vip-sso unbind ${ other } --yes` ); } ),
			...made.map( ( login ) => async () => { wp( SERVICE, `user delete ${ login }@example.test --yes` ); } ),
			async () => { wp( SERVICE, `user delete ${ EMAIL } --yes` ); },
			async () => { resetCensus(); }, // the deleted accounts must not stay in a snapshot for the next spec
			async () => { if ( api ) { await deleteKeycloakUser( api ); } },
			async () => { if ( api ) { await api.dispose(); } },
		];
		for ( const step of steps ) {
			try { await step(); } catch ( e ) { /* already gone */ }
		}
	} );

	test( 'EO1: with no snapshot the notice says it is counting and names `wp vip-sso preflight`, and shows no count', async ( { page } ) => {
		expect( snapshot(), 'no snapshot yet' ).toBeNull();
		await loginLocally( page, BASE );
		await page.goto( SETTINGS );
		await expect( page.getByRole( 'heading', { name: 'VIP SSO', exact: true } ) ).toBeVisible();

		await expect( notice( page ) ).toBeVisible();
		await expect( notice( page ), 'plan 3.2 wording' ).toContainText( 'VIP SSO is counting administrator-level accounts that are not bound.' );
		await expect( notice( page ).locator( 'code' ).filter( { hasText: 'wp vip-sso preflight' } ) ).toHaveCount( 1 );
		expect( await noticeText( page ), 'no count before there is a snapshot' ).not.toMatch( /cannot sign in with SSO until an operator binds/ );
		expect( snapshot(), 'a page load does not count' ).toBeNull();
	} );

	test( 'EO2: after the job an unbound administrator shows a warning notice with the count, both commands and the plain-text guide reference, and no account', async ( { page } ) => {
		expect( lastLine( wp( SERVICE, 'vip-sso status' ).split( '\n' ).filter( ( l ) => /identity_binding/.test( l ) ).join( '\n' ) ), 'strict is the default' ).toMatch( /strict/ );
		expect( unboundIds(), 'the new administrator is unbound' ).toContain( id );
		runCensus();
		const found = snapshot();
		expect( found.unbound, 'the snapshot is the live count' ).toBe( unboundCount() );
		expect( JSON.stringify( found ), 'no account in the snapshot' ).not.toContain( USER );

		await loginLocally( page, BASE );
		await page.goto( SETTINGS );
		await expect( page.getByRole( 'heading', { name: 'VIP SSO', exact: true } ) ).toBeVisible();

		const region = page.getByRole( 'region', { name: /administrator-level accounts?(?: across this network)? cannot sign in with SSO/ } );
		await expect( region, 'the notice is a named region' ).toBeVisible();
		await expect( region ).toHaveClass( /\bnotice-warning\b/ );
		await expect( region.locator( 'strong' ).first(), 'the severity is text, not color alone' ).toHaveText( 'Warning:' );
		expect( await noticeCount( page ), 'the count is the CLI count' ).toBe( unboundCount() );
		expect( await noticeText( page ), 'a current snapshot is not "updating"' ).not.toMatch( /Updating/ );

		await expect( region.locator( 'code' ).nth( 0 ) ).toHaveText( 'wp vip-sso bind <user> --next-sign-in' );
		await expect( region.locator( 'code' ).nth( 1 ) ).toHaveText( 'wp vip-sso bind <user> --name-id=<value>' );

		await expect( region.getByRole( 'link' ), 'the guide is named, not linked' ).toHaveCount( 0 );
		await expect( region ).toContainText( 'Read "Bind existing administrators before enabling SSO" in the VIP SSO roll-out guide (docs/guides/roll-out.md).' );

		const text = await region.innerText();
		for ( const secret of [ USER, EMAIL, 'e2e-admin', `ID ${ id }`, `user ${ id }` ] ) {
			expect( text, `the notice never names an account (${ secret })` ).not.toContain( secret );
		}
	} );

	test( 'EO3: axe finds no WCAG 2.2 AA violation on the screen with the notice', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( SETTINGS );
		await expect( notice( page ) ).toBeVisible();

		const results = await new AxeBuilder( { page } ).withTags( TAGS ).analyze();
		const ours = results.violations
			.map( ( v ) => ( { id: v.id, nodes: v.nodes.filter( ( n ) => ! isNotOurs( v, n ) ).map( ( n ) => n.target.join( ' ' ) ) } ) )
			.filter( ( v ) => v.nodes.length );
		expect( ours, 'axe WCAG 2.2 AA violations with the notice shown' ).toEqual( [] );
	} );

	test( 'EO4: it shows on Settings > General only', async ( { page } ) => {
		await loginLocally( page, BASE );

		for ( const path of [ '/wp-admin/index.php', '/wp-admin/users.php', '/wp-admin/plugins.php' ] ) {
			await page.goto( `${ BASE }${ path }` );
			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
			await expect( notice( page ), `not on ${ path }` ).toHaveCount( 0 );
		}
	} );

	test( 'EO5: rendering the notice issues no census statement and no user table query', () => {
		quiesce();
		const r = renderNotice();

		expect( r.html, 'the probe rendered the notice' ).toContain( 'vip-sso-unbound-admins' );
		expect( r.role_holders, 'no Store\\role_holders() statement on a page load' ).toBe( 0 );
		expect( r.user_table, 'no query on a user table' ).toBe( 0 );
	} );

	test( 'EO6: after bind --next-sign-in and the real sign-in the count is the old one with "Updating." until the job runs, then one fewer', async ( { page, browser } ) => {
		quiesce();
		await loginLocally( page, BASE );
		await page.goto( SETTINGS );
		const before = await noticeCount( page );
		const token = generation();

		const approve = wpResult( SERVICE, `vip-sso bind ${ id } --next-sign-in` );
		expect( approve.code, approve.out ).toBe( 0 );
		expect( generation(), 'a binding write rewrites the token' ).not.toBe( token );
		expect( bookedJobs(), 'and books one job' ).toBe( 1 );

		await page.goto( SETTINGS );
		expect( await noticeCount( page ), 'the old count stays until the job has run' ).toBe( before );
		await expect( notice( page ), 'and says so' ).toContainText( 'Updating' );

		// The approval alone already lets the account in; the sign-in then binds it.
		const person = await browser.newContext();
		const personPage = await person.newPage();
		await loginViaKeycloak( personPage, BASE, USER );
		await expect( personPage.locator( '#adminmenu' ), 'signed in as an administrator' ).toContainText( 'Plugins' );
		await person.close();

		expect( unboundIds(), 'the account is no longer unbound' ).not.toContain( id );

		runCensus();
		await page.goto( SETTINGS );
		if ( others.length ) {
			expect( await noticeCount( page ), 'one fewer' ).toBe( before - 1 );
			expect( await noticeCount( page ), 'and the CLI agrees' ).toBe( unboundCount() );
			expect( await noticeText( page ), 'no longer updating' ).not.toMatch( /Updating/ );
		}
	} );

	test( 'EO7: the notice is gone once no administrator is unbound and the job has run', async ( { page } ) => {
		for ( const other of unboundIds() ) {
			const bind = wpResult( SERVICE, `vip-sso bind ${ other } --name-id=e2e-154-${ other }@example.test` );
			expect( bind.code, bind.out ).toBe( 0 );
			boundByThisSpec.push( other );
		}
		expect( unboundCount(), 'nothing is unbound' ).toBe( 0 );
		runCensus();
		expect( snapshot().unbound ).toBe( 0 );

		await loginLocally( page, BASE );
		await page.goto( SETTINGS );
		await expect( page.getByRole( 'heading', { name: 'VIP SSO', exact: true } ) ).toBeVisible();
		await expect( notice( page ), 'no notice at zero' ).toHaveCount( 0 );
	} );

	test( 'EO8: a subscriber creation or a change between two non-administrator roles rewrites nothing; a promotion rewrites the token once and books one job', () => {
		quiesce();
		const token = generation();

		const a = makeUser( 'census-sub-a', 'subscriber' );
		makeUser( 'census-sub-b', 'subscriber' );
		makeUser( 'census-sub-c', 'subscriber' );
		wp( SERVICE, `user set-role ${ a } editor` );
		expect( generation(), 'three subscribers and an editor change leave the token alone' ).toBe( token );
		expect( bookedJobs(), 'and book nothing' ).toBe( 0 );

		wp( SERVICE, `user set-role ${ a } administrator` );
		const promoted = generation();
		expect( promoted, 'a promotion rewrites the token' ).not.toBe( token );
		expect( bookedJobs(), 'and books one job' ).toBe( 1 );

		wp( SERVICE, `user set-role ${ a } editor` );
		expect( generation(), 'a demotion rewrites it again (an administrator-level role on one side)' ).not.toBe( promoted );
		expect( bookedJobs(), 'still one job: a burst books once' ).toBe( 1 );
		runCensus();
		expect( snapshot().unbound, 'the snapshot is the live count after the job' ).toBe( unboundCount() );
	} );

	test( 'EO9: a direct manage_options grant is counted; a look-alike string value is not', () => {
		const direct = makeUser( 'census-direct', 'subscriber' );
		const lookalike = makeUser( 'census-lookalike', 'subscriber' );
		// A capabilities value whose serialized text contains `"administrator";b:1;` inside a string, with no administrator role in the array.
		wp( SERVICE, `eval '$id = ${ lookalike }; update_user_meta( $id, $GLOBALS["wpdb"]->get_blog_prefix() . "capabilities", array( "note" => "\\"administrator\\";b:1;" ) );'` );
		wp( SERVICE, `user add-cap ${ direct } manage_options` );
		runCensus();

		expect( unboundIds(), 'the direct grant is counted live' ).toContain( direct );
		expect( unboundIds(), 'the look-alike is not' ).not.toContain( lookalike );
		expect( snapshot().unbound, 'the snapshot agrees with the live count' ).toBe( unboundCount() );
	} );
} );
