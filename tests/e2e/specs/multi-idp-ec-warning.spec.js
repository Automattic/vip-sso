// @ts-check
const { test, expect } = require( '@playwright/test' );
const AxeBuilder = require( '@axe-core/playwright' ).default;
const { loginLocally } = require( './helpers' );
const { BASE, HAS, clearIdps } = require( './multi-idp' );

/**
 * 0.18.3 (PA-vip-sso-232, verify 0.18.2 r1 info): the elliptic curve certificate warning on the identity
 * providers screen. It is kept for the administrator who saved and shows once; a reload, or the same
 * address typed by hand, shows nothing. axe WCAG 2.2 AA runs on the screen while the warning is shown
 * (the same tags and exclusions as multi-idp-admin.spec.js).
 */

const PAGE = `${ BASE }/wp-admin/options-general.php?page=vip-sso-idps`;
const TAGS = [ 'wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa' ];
const EXCLUDE = [ '#wp-admin-bar-query-monitor', '#wp-admin-bar-root-default' ];
const WARNING = /cannot verify ECDSA signatures/;

// A public, self-signed EC P-256 test certificate (CN ec-test.example.test, no private key kept).
const EC_CERT = 'MIIBdDCCARqgAwIBAgIUFWUAN+/eEF68fl6CCjpggmytCMIwCgYIKoZIzj0EAwIwHzEdMBsGA1UEAwwUZWMtdGVzdC5leGFtcGxlLnRlc3QwIBcNMjYxMjE5MTk0MDM3WhgPMjEyNjExMjUxOTQwMzdaMB8xHTAbBgNVBAMMFGVjLXRlc3QuZXhhbXBsZS50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5d3/E73JYUBYi92OADPrUEr+sPiPohxesyjpXHKvOVWe1+cnk85ApuNacXfYe9OGFTKgDV9zSdh2ZJsSIcLIB6MyMDAwHQYDVR0OBBYEFNUfp7eo8RtZzDw6E9FZbv45uETFMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAL9Z5V5GFrpmhPxil9h6ej4dbJnYtuIcdHFazYRXgczrAiAJHFUsaekKRAsW4ux7t5QQQ1HJNvfQ/DH2cFtnnH5/sA==';

async function expectNoViolations( page, label ) {
	let builder = new AxeBuilder( { page } ).withTags( TAGS );
	for ( const selector of EXCLUDE ) {
		builder = builder.exclude( selector );
	}
	const results = await builder.analyze();
	const violations = results.violations
		.map( ( v ) => ( { id: v.id, nodes: v.nodes.filter( ( n ) => ! n.html.includes( 'a8c-debug' ) ).map( ( n ) => n.target.join( ' ' ) ) } ) )
		.filter( ( v ) => v.nodes.length > 0 );
	expect( violations, `${ label }: axe WCAG 2.2 AA violations` ).toEqual( [] );
}

test.describe.configure( { mode: 'serial' } );
test.skip( ! HAS.admin, 'the admin page is not in src/ yet' );

test.describe( 'Multi-IdP: the elliptic curve certificate warning', () => {
	test.beforeAll( () => clearIdps() );
	test.afterAll( () => clearIdps() );

	test( 'the address alone shows no warning', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( `${ PAGE }&vip_sso_idp_result=saved&vip_sso_idp_warn=ec` );
		await expect( page.getByRole( 'heading', { name: 'Add an identity provider' } ) ).toBeVisible();
		await expect( page.locator( 'body' ) ).not.toContainText( WARNING );
	} );

	test( 'a save with an EC certificate shows the warning once, accessibly, and a reload does not', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( PAGE );
		await page.locator( '#vip_sso_idp_label' ).fill( 'EC test' );
		await page.locator( '#vip_sso_idp_key' ).fill( 'ec-test' );
		await page.locator( '#vip_sso_idp_entity_id' ).fill( 'https://idp-ec.example.test/entity' );
		await page.locator( '#vip_sso_idp_sso_url' ).fill( 'https://idp-ec.example.test/sso' );
		await page.locator( '#vip_sso_idp_cert' ).fill( EC_CERT );
		await page.locator( '#vip_sso_idp_domains' ).fill( 'ec.example.test' );
		await page.getByRole( 'button', { name: 'Add identity provider' } ).click();
		await page.waitForURL( /vip_sso_idp_result=saved/, { timeout: 15000 } );

		expect( page.url(), 'the address carries no warning' ).not.toContain( 'vip_sso_idp_warn' );
		const warning = page.locator( '.notice-warning' ).filter( { hasText: WARNING } );
		await expect( warning, 'the warning shows after the save' ).toBeVisible();
		await expect( warning ).toHaveAttribute( 'role', 'status' );
		await expectNoViolations( page, 'identity providers screen, EC warning shown' );

		await page.reload();
		await expect( page.getByRole( 'heading', { name: 'Add an identity provider' } ) ).toBeVisible();
		await expect( page.locator( 'body' ), 'a reload shows it no more' ).not.toContainText( WARNING );
	} );
} );
