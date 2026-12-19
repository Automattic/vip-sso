// @ts-check
const { test, expect } = require( '@playwright/test' );
const { wp, wpResult } = require( './helpers' );
const {
	BASE, CLI, REALM_A, REALM_B, ENTITY_A, ENTITY_B, B_DOMAIN, A_DOMAIN, IDP_META, NAMES, HAS,
	ensureClient, removeClient, createKcUser, removeKcUser, entryB, setIdps, clearIdps,
	userId, userMeta, removeWpUser, sessionCount, eventsDuring, startUrl, signIn, signInToAcs, expectRefused,
} = require( './multi-idp' );

/**
 * 0.18.0 (plan 6.1 and 10.2; PA-vip-sso-219): one IdP cannot take over another IdP's accounts.
 * wordpress-multiidp (8107): A (realm vip-e2e) is the primary, B (realm vip-e2e-b) is `brand-b`. Both
 * realms hold a user with the same address (the "shared test email"), made here through the admin API.
 *
 * Controls, in the order the plan lists them:
 *  - domain authority: B asserting an address in A's domain is refused `idp_domain` while B lists only
 *    its own domain, for an account bound through A and for an unbound pre-created one;
 *  - binding scope: once B lists the domain (the domain moves to B), A is refused `idp_domain` and B
 *    asserting the address of an account bound through A is refused `identity_mismatch` (`mismatch` idp),
 *    uniform 400, no session, no email in any line;
 *  - the operator move: `wp vip-sso bind <user> --next-sign-in --idp=brand-b` lets B, and only B,
 *    finish the binding.
 *
 * Refused outcomes are asserted per path: the status, no auth cookie, the account's binding and session
 * count unchanged, the audit line's reason, and no address in any audit line.
 */

const A_USER = 'mi-a-owner';
const SHARED_EMAIL = `mi-shared@${ A_DOMAIN }`; // asserted by A and, as another realm-B user, by B
const B_SAME = 'mi-b-same'; // realm B, SHARED_EMAIL
const PRE_USER = 'mi-b-pre'; // realm B, the address of a pre-created, never-bound account
const PRE_EMAIL = `mi-pre@${ A_DOMAIN }`;

test.describe.configure( { mode: 'serial' } );
test.skip( ! HAS.registry || ! HAS.pipeline || ! HAS.domain, 'the registry (PA-213), pipeline (PA-214) or identity (PA-215) work is not in src/ yet' );

/** An audit line of one event, expected exactly once among the lines a refused sign-in wrote. */
function one( events, event ) {
	const lines = events.filter( ( e ) => event === e.event );
	expect( lines.length, `exactly one ${ event } line` ).toBe( 1 );
	return lines[ 0 ];
}

test.describe( 'Multi-IdP: no IdP takes over another IdP\'s accounts', () => {
	let idA = 0;
	let sessionsA = 0;

	test.beforeAll( async ( { request } ) => {
		await ensureClient( request, REALM_A, BASE );
		await ensureClient( request, REALM_B, BASE );
		await createKcUser( request, REALM_A, A_USER, SHARED_EMAIL );
		await createKcUser( request, REALM_B, B_SAME, SHARED_EMAIL );
		await createKcUser( request, REALM_B, PRE_USER, PRE_EMAIL );
		for ( const email of [ SHARED_EMAIL, PRE_EMAIL ] ) {
			removeWpUser( email );
		}
		// B owns brandb.test only: example.test stays with the primary's `*`.
		setIdps( [ await entryB( request ) ] );
	} );

	test.afterAll( async ( { request } ) => {
		clearIdps();
		for ( const email of [ SHARED_EMAIL, PRE_EMAIL ] ) {
			removeWpUser( email );
		}
		await removeKcUser( request, REALM_A, A_USER );
		await removeKcUser( request, REALM_B, B_SAME );
		await removeKcUser( request, REALM_B, PRE_USER );
		await removeClient( request, REALM_A, BASE );
		await removeClient( request, REALM_B, BASE );
	} );

	test( 'control: A signs in and the account is bound to A', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			await signIn( await ctx.newPage(), startUrl( 'primary' ), A_USER );
			idA = userId( SHARED_EMAIL );
			expect( idA, 'the account exists' ).toBeGreaterThan( 0 );
			expect( userMeta( idA, IDP_META ) ).toBe( ENTITY_A );
			sessionsA = sessionCount( idA );
			expect( sessionsA ).toBeGreaterThanOrEqual( 1 );
		} finally {
			await ctx.close();
		}
	} );

	test( 'B asserting the address of an A-bound account, in a domain B does not list, is refused idp_domain', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			let response;
			const events = await eventsDuring( async () => {
				response = await signInToAcs( page, startUrl( 'brand-b' ), B_SAME );
				await expectRefused( page, response );
			} );

			const refused = one( events, NAMES.identityRefused );
			expect( refused.reason ).toBe( NAMES.idpDomain );
			expect( refused.idp, 'the line names the verifying IdP' ).toBe( 'brand-b' );
			expect( JSON.stringify( events ), 'no audit line carries the address' ).not.toContain( SHARED_EMAIL );
			expect( userMeta( idA, IDP_META ), 'the binding still names A' ).toBe( ENTITY_A );
			expect( userId( SHARED_EMAIL ), 'still one account for the address' ).toBe( idA );
			expect( sessionCount( idA ), 'no session was added to the account' ).toBe( sessionsA );
		} finally {
			await ctx.close();
		}
	} );

	test( 'an unbound pre-created account in A\'s domain cannot be taken by B', async ( { browser } ) => {
		wp( CLI, `user create ${ PRE_EMAIL } ${ PRE_EMAIL } --role=subscriber --user_pass=${ Math.random().toString( 36 ).slice( 2 ) }Aa1!` );
		const pre = userId( PRE_EMAIL );
		expect( pre, 'the pre-created account exists' ).toBeGreaterThan( 0 );
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			const events = await eventsDuring( async () => {
				await expectRefused( page, await signInToAcs( page, startUrl( 'brand-b' ), PRE_USER ) );
			} );

			expect( one( events, NAMES.identityRefused ).reason ).toBe( NAMES.idpDomain );
			expect( userMeta( pre, IDP_META ), 'the account was not bound by the refused sign-in' ).toBe( '' );
			expect( sessionCount( pre ), 'no session' ).toBe( 0 );
			expect( JSON.stringify( events ) ).not.toContain( PRE_EMAIL );
		} finally {
			await ctx.close();
		}
	} );

	test( 'when the domain moves to B, A is refused idp_domain and B is refused identity_mismatch on the A-bound account', async ( { browser, request } ) => {
		setIdps( [ await entryB( request, { email_domains: [ B_DOMAIN, A_DOMAIN ] } ) ] );

		const ctxA = await browser.newContext();
		const ctxB = await browser.newContext();
		try {
			const pageA = await ctxA.newPage();
			const eventsA = await eventsDuring( async () => {
				await expectRefused( pageA, await signInToAcs( pageA, startUrl( 'primary' ), A_USER ) );
			} );
			expect( one( eventsA, NAMES.identityRefused ).reason, 'A no longer speaks for a domain B lists' ).toBe( NAMES.idpDomain );

			const pageB = await ctxB.newPage();
			const eventsB = await eventsDuring( async () => {
				await expectRefused( pageB, await signInToAcs( pageB, startUrl( 'brand-b' ), B_SAME ) );
			} );
			const refused = one( eventsB, NAMES.identityRefused );
			expect( refused.reason ).toBe( NAMES.mismatch );
			expect( refused.mismatch ).toBe( 'idp' );
			expect( JSON.stringify( [ ...eventsA, ...eventsB ] ), 'no audit line carries the address' ).not.toContain( SHARED_EMAIL );
			expect( userMeta( idA, IDP_META ), 'the binding still names A' ).toBe( ENTITY_A );
			expect( userId( SHARED_EMAIL ), 'still one account' ).toBe( idA );
			expect( sessionCount( idA ), 'neither refusal added a session' ).toBe( sessionsA );
		} finally {
			await ctxA.close();
			await ctxB.close();
		}
	} );

	test( 'bind names its IdP by key: an unknown key is refused with the list of keys', async () => {
		test.skip( ! HAS.bindIdp, 'the CLI bind --idp (PA-215) is not in src/ yet' );
		const r = wpResult( CLI, `vip-sso bind ${ idA } --next-sign-in --idp=no-such-idp` );

		expect( r.code, 'a non-zero exit' ).not.toBe( 0 );
		expect( r.out ).toContain( 'Invalid --idp. Use one of: primary, brand-b.' );
		expect( userMeta( idA, '_vip_saml_bind_next_idp' ), 'no approval was written' ).toBe( '' );
	} );

	test( 'bind --next-sign-in --idp=brand-b moves the account, and B completes it', async ( { browser } ) => {
		test.skip( ! HAS.bindIdp, 'the CLI bind --idp (PA-215) is not in src/ yet' );
		const out = wp( CLI, `vip-sso bind ${ idA } --replace --next-sign-in --idp=brand-b` );
		expect( out, 'the command says it approved the next sign-in' ).toMatch( /next|approv/i );
		expect( userMeta( idA, '_vip_saml_bind_next_idp' ), 'the approval names B by entity ID' ).toBe( ENTITY_B );

		const ctx = await browser.newContext();
		try {
			await signIn( await ctx.newPage(), startUrl( 'brand-b' ), B_SAME );
			expect( userMeta( idA, IDP_META ), 'the account is bound to B now' ).toBe( ENTITY_B );
			expect( userMeta( idA, '_vip_saml_bind_next_idp' ), 'the approval was consumed' ).toBe( '' );
			expect( userId( SHARED_EMAIL ), 'the same account, not a new one' ).toBe( idA );
		} finally {
			await ctx.close();
		}
	} );
} );
