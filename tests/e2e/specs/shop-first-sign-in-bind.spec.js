// @ts-check
const crypto = require( 'crypto' );
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, setUserGroups, wp, wpResult, auditEvents, fillLoginForm } = require( './helpers' );

/**
 * PA-vip-sso-234: an employee's first SSO sign-in binds an account that SSO did not create
 * (for example one a stranger registered with the employee's address), and ends what that
 * account already had.
 *
 * The scenario, on the shop instance (8108: WooCommerce with "My account" registration and
 * account creation at checkout on, the customer choosing the password so they are signed in
 * at once; one role mapping, CMS-Editors to editor; binding mode at its default):
 *
 *   a. A stranger registers an account with the employee's address and stays signed in.
 *      Their cookie reaches nothing in wp-admin (the control). The stranger holds a saved
 *      billing address (My account, or the order at checkout).
 *   b. In a separate browser context the employee signs in with "SSO Login" through
 *      Keycloak, for the first time. The plugin binds the account ("first_login") and gives
 *      it the mapped role, Editor. The credential reset runs once: one
 *      identity_credentials_reset audit line, and the takeover mark (user meta
 *      _vip_sso_takeover) is set.
 *   c. The stranger's context no longer reaches wp-admin: it is sent to the login screen.
 *      The stranger's password fails at wp-login.php, the account's application password is
 *      gone, and the stranger's old WooCommerce session cookie cannot read the account's
 *      saved billing data (Store API cart, My account).
 *   d. The employee's own SSO session reaches /wp-admin/edit.php as an Editor.
 *
 * EO1 is the My account route and EO2 the same through checkout account creation. EO3 is the
 * other half of the contract: a bound account signing in again has nothing reset (no second
 * reset line, no second bind line; its other SSO session, its password and its application
 * passwords stay).
 *
 * Application passwords are minted with the WP-CLI sidecar, as the stranger could have done
 * from their profile; the spec reads them back the same way and through the REST API.
 *
 * No test makes an outbound request: the instance blocks external HTTP except localhost
 * (woocommerce-instance.sh), and the only hosts are the shop (8108) and Keycloak (8091).
 * The spec never prints a password or an address: passwords are generated per run, and
 * assertion messages name accounts by ID.
 */

const BASE = 'http://localhost:8108';
const CLI = 'cli-shop';
const WEB = 'wordpress-shop';
const BINDING_META = '_vip_saml_name_id_hash';
const TAKEOVER_META = '_vip_sso_takeover';
/** The billing address the stranger saves (My account) or enters (checkout); the Q9 assertions look for it. */
const BILLING_ADDRESS = '1 Test Street';
const BILLING_LAST_NAME = 'Stranger';

const MY_ACCOUNT_USER = 'shop-employee';
const CHECKOUT_USER = 'shop-checkout-employee';
const REBIND_USER = 'shop-rebind-user';
const emailOf = ( username ) => `${ username }@example.test`;

/** A password the strength meter accepts, different on every run. */
const randomPassword = () => `Aa1!${ crypto.randomBytes( 14 ).toString( 'hex' ) }`;

/** The last line of a WP-CLI command's output (warnings and notices come first). */
const wpLast = ( args ) => wp( CLI, args ).trim().split( '\n' ).pop() || '';

const idOf = ( email ) => Number( wpLast( `user get ${ email } --field=ID` ) );
const rolesOf = ( id ) => wpLast( `user get ${ id } --field=roles` );
const loginOf = ( id ) => wpLast( `user get ${ id } --field=user_login` );
const hashOf = ( id ) => wpLast( `user get ${ id } --field=user_pass` );
const appPasswordCount = ( id ) => Number( wpLast( `user application-password list ${ id } --format=count` ) );
const bindingOf = ( id ) => wpResult( CLI, `user meta get ${ id } ${ BINDING_META }` );
const takeoverOf = ( id ) => wpResult( CLI, `user meta get ${ id } ${ TAKEOVER_META }` );

/** Mint an application password for an account; returns the plaintext (never printed). */
const mintAppPassword = ( id, name ) => wpLast( `user application-password create ${ id } ${ name } --porcelain` );

/** The sessions an account has, as WP-CLI lists them. */
function sessionsOf( id ) {
	const out = wp( CLI, `user session list ${ id } --format=json` ).trim().split( '\n' ).reverse().find( ( l ) => l.startsWith( '[' ) );
	return JSON.parse( out || '[]' );
}

function deleteAccount( email ) {
	try { wp( CLI, `user delete ${ email } --yes` ); } catch ( e ) { /* none */ }
}

const hasAuthCookie = async ( context ) => ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );

/** REST call as an account through an application password; no cookies involved. */
async function restAs( request, login, appPassword ) {
	const basic = 'Basic ' + Buffer.from( `${ login }:${ appPassword }` ).toString( 'base64' );
	return request.get( `${ BASE }/wp-json/wp/v2/users/me`, { headers: { Authorization: basic }, failOnStatusCode: false } );
}

/** The audit lines the web container writes about one account while fn runs. */
async function eventsFor( id, fn ) {
	const before = auditEvents( WEB ).length;
	await fn();
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
	return auditEvents( WEB ).slice( before ).filter( ( e ) => e.user_id === id );
}

/**
 * Wait for WooCommerce's password strength meter to accept the password. The meter is drawn on
 * `change` (the field's blur) and is inserted above the submit button, so a click made before it
 * has settled can land on a button that has moved. Blur first, then wait for the meter.
 */
async function waitForStrongPassword( page, field ) {
	await page.locator( field ).blur();
	await expect( page.locator( '.woocommerce-password-strength.strong' ), 'the strength meter accepts the password' ).toBeVisible( { timeout: 15000 } );
}

/** The stranger's route 1: the My account registration form (the customer sets the password). */
async function registerAtMyAccount( page, email, password ) {
	await page.goto( `${ BASE }/my-account/` );
	await page.locator( '#reg_email' ).fill( email );
	await page.locator( '#reg_password' ).fill( password );
	await waitForStrongPassword( page, '#reg_password' );
	const submit = page.locator( 'button[name="register"]' );
	await expect( submit ).toBeEnabled();
	// Playwright waits for the button to stop moving before it clicks; the meter is already drawn.
	await submit.click();
	await expect( page.locator( '.woocommerce-MyAccount-navigation' ), 'registered and signed in at once' ).toBeVisible( { timeout: 30000 } );
}

/** The stranger saves a billing address on My account (Q9: data the account holds that the employee did not put there). */
async function saveBillingAtMyAccount( page ) {
	await page.goto( `${ BASE }/my-account/edit-address/billing/` );
	await page.locator( '#billing_first_name' ).fill( 'Sam' );
	await page.locator( '#billing_last_name' ).fill( BILLING_LAST_NAME );
	await page.locator( '#billing_address_1' ).fill( BILLING_ADDRESS );
	await page.locator( '#billing_city' ).fill( 'London' );
	await page.locator( '#billing_postcode' ).fill( 'SW1A 1AA' );
	await page.locator( '#billing_phone' ).fill( '07700900123' );
	await page.locator( 'button[name="save_address"]' ).click();
	// A classic notice or a block notice, depending on the theme and WooCommerce version. The proof that it was saved is the Store API control in reporterScenario() (the stranger's cookie reads address_1).
	await expect( page.locator( '.woocommerce-message, .wc-block-components-notice-banner.is-success' ).filter( { hasText: 'Address changed successfully.' } ), 'the billing address was saved' ).toBeVisible( { timeout: 30000 } );
}

/** The billing_address object the Store API cart returns to a browser context (cookies only, no Cart-Token). */
async function storeApiBilling( context ) {
	const response = await context.request.get( `${ BASE }/wp-json/wc/store/v1/cart`, { failOnStatusCode: false } );
	expect( response.status(), 'the Store API cart answers' ).toBe( 200 );
	const body = await response.json();
	return body.billing_address || {};
}

/** The stranger's route 2: an order with "Create an account" ticked (classic checkout, a virtual product, check payments). */
async function registerAtCheckout( page, email, password ) {
	const productId = wpLast( 'post list --post_type=product --name=e2e-widget --field=ID' );
	expect( Number( productId ), 'the e2e product exists (woocommerce-instance.sh)' ).toBeGreaterThan( 0 );
	await page.goto( `${ BASE }/?add-to-cart=${ productId }` );
	await page.goto( `${ BASE }/checkout/` );
	await page.locator( '#billing_first_name' ).fill( 'Sam' );
	await page.locator( '#billing_last_name' ).fill( BILLING_LAST_NAME );
	await page.locator( '#billing_address_1' ).fill( BILLING_ADDRESS );
	await page.locator( '#billing_city' ).fill( 'London' );
	await page.locator( '#billing_postcode' ).fill( 'SW1A 1AA' );
	await page.locator( '#billing_phone' ).fill( '07700900123' );
	await page.locator( '#billing_email' ).fill( email );
	await page.locator( '#createaccount' ).check();
	await page.locator( '#account_password' ).fill( password );
	await waitForStrongPassword( page, '#account_password' );
	await page.locator( '#payment_method_cheque' ).check();
	await expect( page.locator( '#place_order' ) ).toBeEnabled();
	// Checkout re-renders its totals after the fields change; wait for the update to finish so the click lands.
	await expect( page.locator( '.blockUI' ), 'the checkout is not mid-update' ).toHaveCount( 0, { timeout: 15000 } );
	await page.locator( '#place_order' ).click();
	await page.waitForURL( /order-received/, { timeout: 60000 } );
}

/**
 * A request for wp-admin's post list. Returns whether the post list rendered, and the
 * final URL, so a caller can tell "refused as a customer" from "sent to log in".
 */
async function openPostList( page ) {
	const response = await page.goto( `${ BASE }/wp-admin/edit.php` );
	return {
		list: await page.locator( '#the-list' ).count() > 0,
		url: page.url(),
		status: response ? response.status() : 0,
	};
}

test.describe( 'PA-vip-sso-234: the first SSO sign-in of an account made outside SSO', () => {
	/** @type {import('@playwright/test').BrowserContext[]} */
	let contexts = [];

	/** A browser context that is closed after the test. */
	async function newContext( browser ) {
		const context = await browser.newContext();
		contexts.push( context );
		return context;
	}

	// On a WordPress core older than WooCommerce requires (the CI floor leg), the shop
	// instance is left without WooCommerce and records why; the spec skips with that reason.
	const unsupported = wpResult( CLI, 'option get vip_sso_e2e_shop_unsupported' );
	test.skip( unsupported.code === 0, unsupported.out.trim() );

	test.beforeAll( async ( { request } ) => {
		const active = wpResult( CLI, 'plugin is-active woocommerce' );
		expect( active.code, 'WooCommerce is active on the shop instance' ).toBe( 0 );
		expect( wpLast( 'option get woocommerce_enable_myaccount_registration' ), 'My account registration is on' ).toBe( 'yes' );
		expect( wpLast( 'option get woocommerce_enable_signup_and_login_from_checkout' ), 'account creation at checkout is on' ).toBe( 'yes' );
		expect( wpLast( 'option get woocommerce_registration_generate_password' ), 'the customer sets the password' ).toBe( 'no' );
		for ( const username of [ MY_ACCOUNT_USER, CHECKOUT_USER, REBIND_USER ] ) {
			await setUserGroups( request, username, [ 'CMS-Editors' ] );
			deleteAccount( emailOf( username ) );
		}
	} );

	test.afterAll( () => {
		for ( const username of [ MY_ACCOUNT_USER, CHECKOUT_USER, REBIND_USER ] ) {
			deleteAccount( emailOf( username ) );
		}
	} );

	test.afterEach( async () => {
		for ( const context of contexts ) {
			await context.close().catch( () => {} );
		}
		contexts = [];
	} );

	/**
	 * Steps a to d, shared by the two creation routes. `register( page, email, password )`
	 * is what the stranger does in step a.
	 */
	async function reporterScenario( { browser, request }, username, register, saveBilling ) {
		test.setTimeout( 180000 );
		const email = emailOf( username );
		const strangerPassword = randomPassword();

		// a. The stranger takes the employee's address, and stays signed in.
		const strangerContext = await newContext( browser );
		const stranger = await strangerContext.newPage();
		await register( stranger, email, strangerPassword );
		expect( await hasAuthCookie( strangerContext ), 'the stranger is signed in' ).toBe( true );

		const id = idOf( email );
		expect( id, 'the stranger made an account with the address' ).toBeGreaterThan( 0 );
		expect( rolesOf( id ), 'a customer, nothing more' ).toBe( 'customer' );
		expect( bindingOf( id ).code, 'the account is not bound to an identity' ).not.toBe( 0 );
		expect( takeoverOf( id ).code, 'and carries no takeover mark yet' ).not.toBe( 0 );

		// Q9: the stranger holds saved billing data. The Store API shows it to the stranger's own cookie (the control).
		if ( saveBilling ) {
			await saveBilling( stranger );
		}
		expect( ( await storeApiBilling( strangerContext ) ).address_1, 'control: the stranger\'s cookie reads the saved billing address' ).toBe( BILLING_ADDRESS );

		// The stranger also holds an application password (the account's own, minted as the stranger could).
		const login = loginOf( id );
		const appPassword = mintAppPassword( id, 'stranger-key' );
		expect( appPasswordCount( id ), 'the stranger has an application password' ).toBe( 1 );
		expect( ( await restAs( request, login, appPassword ) ).status(), 'and it authenticates' ).toBe( 200 );

		// Control: the stranger's cookie is good, and reaches nothing in wp-admin.
		const before = await openPostList( stranger );
		expect( before.list, 'control: a customer sees no post list' ).toBe( false );
		expect( before.url, 'control: the stranger is signed in, so not sent to the login screen' ).not.toMatch( /wp-login\.php/ );

		// b. The employee signs in with "SSO Login", for the first time.
		const employeeContext = await newContext( browser );
		const employee = await employeeContext.newPage();
		const events = await eventsFor( id, async () => {
			await loginViaKeycloak( employee, BASE, username );
		} );
		expect( idOf( email ), 'the sign-in used the stranger\'s account, no second one' ).toBe( id );
		const bound = events.filter( ( e ) => 'identity_bound' === e.event );
		expect( bound, 'the bind this ticket is about: one identity_bound line, source first_login' ).toHaveLength( 1 );
		expect( bound[ 0 ].source ).toBe( 'first_login' );
		expect( bindingOf( id ).code, 'the account is now bound' ).toBe( 0 );
		expect( rolesOf( id ), 'and has the mapped role' ).toBe( 'editor' );
		const resets = events.filter( ( e ) => 'identity_credentials_reset' === e.event );
		expect( resets, 'one identity_credentials_reset line for the account' ).toHaveLength( 1 );
		expect( resets[ 0 ].source, 'from the first-login bind' ).toBe( 'first_login' );
		expect( resets[ 0 ].steps, 'the line names the steps that ran' ).toBeTruthy();
		expect( events.filter( ( e ) => 'identity_credentials_reset_failed' === e.event ), 'no failed reset' ).toEqual( [] );
		expect( takeoverOf( id ).code, 'the takeover mark is set' ).toBe( 0 );

		// c. The stranger's cookie no longer reaches wp-admin: it goes to the login screen.
		const after = await openPostList( stranger );
		expect( after.list, 'the stranger\'s old session does not show the post list' ).toBe( false );
		expect( after.url, 'the stranger is sent to the login screen' ).toMatch( /wp-login\.php/ );
		await stranger.goto( `${ BASE }/my-account/` );
		await expect( stranger.locator( '.woocommerce-MyAccount-navigation' ), 'the stranger is signed out of My account too' ).toHaveCount( 0 );
		await expect( stranger.locator( '#username' ), 'My account shows the sign-in form' ).toBeVisible();

		// Q9: the stranger's old browser context (its WordPress and WooCommerce session cookies) reads none of the account's billing data.
		const billing = await storeApiBilling( strangerContext );
		expect( billing.address_1 || '', 'the Store API cart shows the stranger no billing address' ).toBe( '' );
		expect( billing.last_name || '', 'nor a billing name' ).toBe( '' );
		expect( billing.phone || '', 'nor a phone number' ).toBe( '' );
		expect( JSON.stringify( billing ), 'and nothing of what the stranger saved' ).not.toContain( BILLING_ADDRESS );
		await stranger.goto( `${ BASE }/my-account/edit-address/billing/` );
		await expect( stranger.locator( '#billing_address_1' ), 'the billing address form is not served to the stranger' ).toHaveCount( 0 );

		// c. The stranger's password fails at wp-login.php (a fresh context, so no cookie helps).
		const retryContext = await newContext( browser );
		const retry = await retryContext.newPage();
		await retry.goto( `${ BASE }/wp-login.php` );
		await fillLoginForm( retry, login, strangerPassword );
		await retry.locator( '#wp-submit' ).click();
		await retry.waitForLoadState( 'load' );
		await expect( retry.locator( '#login_error' ), 'the stranger\'s password is refused' ).toBeVisible();
		expect( retry.url(), 'and stays on the login screen' ).toMatch( /wp-login\.php/ );
		expect( await hasAuthCookie( retryContext ), 'no cookie for the old password' ).toBe( false );

		// c. The account has no application passwords, and the old one authenticates nothing.
		expect( appPasswordCount( id ), 'the application passwords are gone' ).toBe( 0 );
		expect( ( await restAs( request, login, appPassword ) ).status(), 'the old application password is refused' ).toBe( 401 );

		// d. The employee's own SSO session works, as an Editor.
		const own = await openPostList( employee );
		expect( own.url, 'the employee stays on the post list' ).toMatch( /\/wp-admin\/edit\.php/ );
		expect( own.list, 'and sees it: the SSO session issued by this sign-in survives' ).toBe( true );
		await expect( employee.locator( 'body.wp-admin' ) ).toBeVisible();
	}

	test( 'EO1: a stranger who registered the employee\'s address at My account is signed out by the employee\'s first SSO sign-in', async ( { browser, request } ) => {
		await reporterScenario( { browser, request }, MY_ACCOUNT_USER, registerAtMyAccount, saveBillingAtMyAccount );
	} );

	test( 'EO2: the same through account creation at checkout', async ( { browser, request } ) => {
		await reporterScenario( { browser, request }, CHECKOUT_USER, registerAtCheckout );
	} );

	test( 'EO3: a bound account signing in again keeps its other SSO session, its password and its application passwords', async ( { browser, request } ) => {
		test.setTimeout( 180000 );
		const email = emailOf( REBIND_USER );
		const localPassword = randomPassword();

		// An account that exists before SSO does, with a password. Its first sign-in binds it (and resets it, as test 1 shows).
		const id = Number( wpLast( `user create ${ REBIND_USER } ${ email } --role=subscriber --user_pass=${ localPassword } --porcelain` ) );
		expect( id, 'the account was created' ).toBeGreaterThan( 0 );

		const first = await ( await newContext( browser ) ).newPage();
		const firstEvents = await eventsFor( id, async () => {
			await loginViaKeycloak( first, BASE, REBIND_USER );
		} );
		expect( bindingOf( id ).code, 'the first sign-in bound the account' ).toBe( 0 );
		expect( firstEvents.filter( ( e ) => 'identity_credentials_reset' === e.event ), 'the first sign-in reset the account once' ).toHaveLength( 1 );
		expect( takeoverOf( id ).code, 'and set the takeover mark' ).toBe( 0 );
		const takeoverBefore = wpLast( `user meta get ${ id } ${ TAKEOVER_META }` );
		expect( ( await openPostList( first ) ).list, 'the first SSO session works' ).toBe( true );

		// What the bound account holds from here on: a credential, a password hash, and the first session.
		const login = loginOf( id );
		const appPassword = mintAppPassword( id, 'after-bind-key' );
		const passwordHash = hashOf( id );
		const bindingBefore = wpLast( `user meta get ${ id } ${ BINDING_META }` );
		const sessionsBefore = sessionsOf( id ).length;
		expect( sessionsBefore, 'the first SSO session is the account\'s only one' ).toBe( 1 );
		expect( ( await restAs( request, login, appPassword ) ).status(), 'the new application password authenticates' ).toBe( 200 );

		// The same identity signs in again, in another browser.
		const second = await ( await newContext( browser ) ).newPage();
		const events = await eventsFor( id, async () => {
			await loginViaKeycloak( second, BASE, REBIND_USER );
		} );
		expect( events.filter( ( e ) => 'identity_bound' === e.event ), 'a bound account is not bound again' ).toEqual( [] );
		expect( events.filter( ( e ) => 'identity_credentials_reset' === e.event ), 'and not reset again: no second reset line' ).toEqual( [] );
		expect( events.filter( ( e ) => 'identity_credentials_reset_failed' === e.event ), 'no failed reset' ).toEqual( [] );
		expect( wpLast( `user meta get ${ id } ${ TAKEOVER_META }` ), 'the takeover mark is the one it was' ).toBe( takeoverBefore );

		// Nothing was reset.
		const stillThere = await openPostList( first );
		expect( stillThere.url, 'the first SSO session stays signed in' ).toMatch( /\/wp-admin\/edit\.php/ );
		expect( stillThere.list, 'and still shows the post list' ).toBe( true );
		expect( ( await openPostList( second ) ).list, 'the second SSO session works' ).toBe( true );
		expect( sessionsOf( id ).length, 'both sessions are on the account' ).toBeGreaterThanOrEqual( sessionsBefore + 1 );
		expect( hashOf( id ), 'the password was not replaced' ).toBe( passwordHash );
		expect( appPasswordCount( id ), 'the application password was not deleted' ).toBe( 1 );
		expect( ( await restAs( request, login, appPassword ) ).status(), 'and still authenticates' ).toBe( 200 );
		expect( wpLast( `user meta get ${ id } ${ BINDING_META }` ), 'the binding is the one it was' ).toBe( bindingBefore );
	} );
} );
