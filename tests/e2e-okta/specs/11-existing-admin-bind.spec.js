// @ts-check
const crypto = require( 'crypto' );
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { wp, wpResult, lastLine, auditEvents, eventsSince, deleteWpUser } = require( '../lib/stack' );
const { loginViaOkta, signInToAcs, expectRefusedAt } = require( '../lib/okta-login' );
const { inFreshContext, loginLocally, axeBuilder } = require( '../lib/session' );

const BASE = 'http://localhost:8190';
const CLI = 'cli-single';
const WEB = 'wordpress-single';
// The single instance takes encrypted assertions, and on an encrypted response
// only the uniform refusal is shown (Security\disclosable_sign_in_refusals());
// the identity reason is in the audit line.
const UNIFORM = 'The sign-in response could not be accepted.';
const BINDING_META = '_vip_saml_name_id_hash';
const LOCAL_LOGIN = 'okta-bind-admin';
const TAGS = [ 'wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa' ];

const loaded = loadState();
const S = loaded.state;
const why = skipReason( loaded, { apps: [ 'single' ], users: [ 'admin' ] } );

/**
 * An existing local administrator whose email is an Okta test user's address
 * (PA-vip-sso-026 strict binding, PA-vip-sso-154 notice). Modeled on
 * identity-binding.spec.js in tests/e2e. The single site (8190) runs the
 * default binding mode, strict.
 *
 * ASSUMPTIONS about code that lands in parallel (not committed when this was
 * written): the settings screen (Settings > General) shows, for a user who can
 * manage the settings, a `.notice.notice-warning` whose text reads "<N>
 * administrator-level account(s) ..." (count only), names `wp vip-sso bind
 * <user> --next-sign-in` and `--name-id=<value>` in <code> elements, and names
 * the roll-out guide as plain text (no link). N comes from the preflight
 * identity_binding check, so the spec compares the notice to
 * `wp vip-sso preflight`'s unbound_count rather than to a fixed number.
 *
 * The instance's own local administrator (e2e-admin) is unbound too and would
 * keep the notice up. The spec binds it to a NameID nobody asserts first, so
 * the notice can go away, and unbinds it again at the end.
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Okta: an existing local administrator is bound by an operator', () => {
	test.skip( Boolean( why ), why );

	const email = S ? S.users.admin.login : '';
	/** @type {number} */
	let id;
	/** @type {string} */
	let eAdminId;
	/** @type {number} */
	let unboundBefore;

	const bindingOf = ( uid ) => {
		const r = wpResult( CLI, `user meta get ${ uid } ${ BINDING_META }` );
		return 0 === r.code ? lastLine( r.out ) : '';
	};

	/**
	 * Since 0.14.0 the notice reads the census snapshot (plan 3.1), so the spec runs the census job until the
	 * snapshot is complete before it reads the screen. Each run is at most 20 s; this stack needs one.
	 */
	function runCensus() {
		for ( let run = 1; run <= 12; run += 1 ) {
			wp( CLI, 'eval \'\\WPVIP\\SSO\\Census\\run_job();\'' );
			const done = lastLine( wp( CLI, 'eval \'$s = \\WPVIP\\SSO\\Census\\snapshot(); echo ( $s && ! empty( $s["complete"] ) && ! \\WPVIP\\SSO\\Census\\is_stale( $s ) ) ? "yes" : "no";\'' ) );
			if ( 'yes' === done ) {
				return;
			}
		}
		throw new Error( 'the census job did not produce a complete, current snapshot in 12 runs' );
	}

	/** unbound_count of the identity_binding preflight check: the notice's own source. */
	function unboundCount() {
		const run = wpResult( CLI, 'vip-sso preflight --format=json' );
		const line = run.out.trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '{' ) );
		expect( line, `preflight printed a JSON report:\n${ run.out }` ).toBeTruthy();
		const check = JSON.parse( /** @type {string} */ ( line ) ).checks.find( ( c ) => 'identity_binding' === c.id );
		expect( check, 'the identity_binding check is in the report' ).toBeTruthy();
		return Number( check.detail.unbound_count );
	}

	/** The warning notice about unbound administrators on the settings screen, as a locator. */
	const notice = ( page ) => page.locator( '.notice-warning' ).filter( { hasText: /administrator-level account/i } );

	/** Open the settings screen as the local administrator; the notice's number, or 0 when there is no notice. */
	async function noticeCount( page ) {
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		await expect( page.getByRole( 'heading', { name: 'VIP SSO', exact: true } ) ).toBeVisible();
		if ( 0 === await notice( page ).count() ) {
			return 0;
		}
		const text = await notice( page ).first().innerText();
		const match = text.match( /(\d+)\s+administrator-level account/i );
		expect( match, `the notice states a count:\n${ text }` ).toBeTruthy();
		return Number( /** @type {RegExpMatchArray} */ ( match )[ 1 ] );
	}

	test.beforeAll( () => {
		deleteWpUser( CLI, email, false );
		wpResult( CLI, `user delete ${ LOCAL_LOGIN } --yes` );
		eAdminId = lastLine( wp( CLI, 'user get e2e-admin --field=ID' ) );
		wpResult( CLI, `vip-sso unbind ${ eAdminId } --yes` );
		const baseline = wpResult( CLI, `vip-sso bind ${ eAdminId } --name-id=local-e2e-admin-never-asserted` );
		expect( baseline.code, `bound the install's own administrator out of the way:\n${ baseline.out }` ).toBe( 0 );
		const password = crypto.randomBytes( 18 ).toString( 'hex' );
		id = Number( lastLine( wp( CLI, `user create ${ LOCAL_LOGIN } ${ email } --role=administrator --user_pass=${ password } --porcelain` ) ) );
		expect( id, 'the local administrator was created' ).toBeGreaterThan( 0 );
		expect( bindingOf( id ), 'a new local account starts unbound' ).toBe( '' );
	} );

	test.afterAll( () => {
		deleteWpUser( CLI, email, false );
		wpResult( CLI, `user delete ${ LOCAL_LOGIN } --yes` );
		if ( eAdminId ) {
			wpResult( CLI, `vip-sso unbind ${ eAdminId } --yes` );
		}
	} );

	test( 'the first SSO sign-in is refused as unbound_privileged: 400, the uniform message, no session, nothing written', async ( { browser } ) => {
		const before = auditEvents( WEB ).length;
		await inFreshContext( browser, async ( page ) => {
			const response = await signInToAcs( page, BASE, S.users.admin );
			await expectRefusedAt( page, response, UNIFORM );
		} );

		const events = ( await eventsSince( WEB, before ) ).filter( ( e ) => e.user_id === id );
		const refused = events.filter( ( e ) => 'identity_refused' === e.event );
		expect( refused, 'one identity_refused line' ).toHaveLength( 1 );
		expect( refused[ 0 ] ).toMatchObject( { reason: 'unbound_privileged', user_id: id, mode: 'strict' } );
		expect( events.some( ( e ) => 'identity_bound' === e.event ), 'no binding was logged' ).toBe( false );
		expect( JSON.stringify( events ), 'the address is never logged' ).not.toContain( email );
		expect( bindingOf( id ), 'no binding written' ).toBe( '' );
		expect( lastLine( wp( CLI, `user get ${ id } --field=roles` ) ), 'the account is still the local administrator' ).toBe( 'administrator' );
	} );

	test( 'before the bind the settings screen warns about the unbound accounts, with counts and commands only, and passes axe', async ( { browser } ) => {
		unboundBefore = unboundCount();
		expect( unboundBefore, 'preflight counts the account under test' ).toBeGreaterThanOrEqual( 1 );
		runCensus();

		await inFreshContext( browser, async ( page ) => {
			await loginLocally( page, BASE );
			expect( await noticeCount( page ), 'the notice count is the preflight identity_binding count' ).toBe( unboundBefore );

			const box = notice( page ).first();
			await expect( box, 'the notice is visible' ).toBeVisible();
			await expect( box ).toContainText( 'wp vip-sso bind' );
			await expect( box ).toContainText( '--next-sign-in' );
			await expect( box ).toContainText( '--name-id' );
			await expect( box.locator( 'a[href]' ), 'the guide is named, not linked' ).toHaveCount( 0 );
			await expect( box ).toContainText( 'Read "Bind existing administrators before enabling SSO" in the VIP SSO roll-out guide (docs/guides/roll-out.md).' );

			const text = await box.innerText();
			for ( const secret of [ LOCAL_LOGIN, email, 'e2e-admin', S.users.admin.login ] ) {
				expect( text, 'no account name or address in the notice' ).not.toContain( secret );
			}

			await box.evaluate( ( el ) => el.setAttribute( 'data-e2e-notice', '1' ) );
			const results = await new ( axeBuilder() )( { page } ).include( '[data-e2e-notice]' ).withTags( TAGS ).analyze();
			expect( results.violations.map( ( v ) => ( { id: v.id, nodes: v.nodes.map( ( n ) => n.target.join( ' ' ) ) } ) ), 'axe WCAG 2.2 AA violations in the notice' ).toEqual( [] );
		} );
	} );

	test( 'after wp vip-sso bind --next-sign-in the same sign-in succeeds and binds the account', async ( { browser } ) => {
		const approve = wpResult( CLI, `vip-sso bind ${ id } --next-sign-in` );
		expect( approve.code, approve.out ).toBe( 0 );
		expect( approve.out ).toContain( `Approved the next sign-in for user ${ id }` );
		expect( approve.out, 'the command never prints the address' ).not.toContain( email );

		const before = auditEvents( WEB ).length;
		await inFreshContext( browser, async ( page ) => {
			await loginViaOkta( page, BASE, S.users.admin );
			await expect( page.locator( '#adminmenu' ), 'signed in as an administrator' ).toContainText( 'Plugins' );
		} );

		const events = ( await eventsSince( WEB, before ) ).filter( ( e ) => e.user_id === id );
		expect( events.some( ( e ) => 'identity_refused' === e.event ), 'no refusal' ).toBe( false );
		expect( events.filter( ( e ) => 'identity_bound' === e.event ), 'the approval bound the account' ).toEqual( [ expect.objectContaining( { user_id: id, source: 'approved' } ) ] );
		expect( bindingOf( id ), 'the binding is a SHA-256 hash, not the NameID' ).toMatch( /^[0-9a-f]{64}$/ );
		expect( lastLine( wp( CLI, `user get ${ id } --field=roles` ) ) ).toBe( 'administrator' );
	} );

	test( 'after the bind the notice counts one account fewer, and is gone when that was the last', async ( { browser } ) => {
		const unboundAfter = unboundCount();
		expect( unboundAfter, 'preflight: one account fewer' ).toBe( unboundBefore - 1 );
		runCensus();

		await inFreshContext( browser, async ( page ) => {
			await loginLocally( page, BASE );
			expect( await noticeCount( page ), 'the notice follows the preflight count' ).toBe( unboundAfter );
			if ( 0 === unboundAfter ) {
				await expect( notice( page ), 'no administrator-level account is unbound: the notice is gone' ).toHaveCount( 0 );
			} else {
				test.info().annotations.push( { type: 'other-unbound-accounts', description: String( unboundAfter ) } );
			}
		} );
	} );
} );
