// @ts-check
const { test, expect } = require( '../lib/pw' );
const { loadState, skipReason } = require( '../lib/state' );
const { SITES, spUrls } = require( '../lib/sites' );
const { parseSpMetadata, spCertBody } = require( '../lib/sp-metadata' );
const { configurePersite, resetPersite } = require( '../lib/persite' );
const { inFreshContext } = require( '../lib/session' );

const loaded = loadState();
const S = loaded.state;
const trimSlash = ( u ) => String( u ).replace( /\/+$/, '' );

/**
 * PA-vip-sso-152: with no IdP configured, /sso/metadata/ serves the SP
 * EntityDescriptor so the IdP admin can import it first. The per-site
 * instance (8200) is brought up with no IdP constants and no stored metadata,
 * the state this spec needs; it is reset first and last. The URLs are the ones
 * the Okta apps are registered with (SITES in bin/okta.mjs; lib/sites.js).
 *
 * The check needs no Okta request. It runs inside the Okta suite because it
 * uses the instance and the SP keypair this stack owns.
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Okta: SP metadata before the IdP is configured', () => {
	test.beforeAll( () => resetPersite() );
	test.afterAll( () => resetPersite() );

	for ( const key of [ 'site-a', 'site-b' ] ) {
		test( `${ key }: /sso/metadata/ answers before any IdP is saved, with the entity ID and ACS the Okta app is registered with`, async ( { browser } ) => {
			const { base } = SITES[ key ];
			const want = spUrls( base );
			await inFreshContext( browser, async ( page ) => {
				const response = await page.goto( `${ base }/sso/metadata/` );
				expect( response, 'the browser got a response' ).toBeTruthy();
				const res = /** @type {import('@playwright/test').Response} */ ( response );
				expect( res.status(), 'no IdP configured: metadata is still served' ).toBe( 200 );
				expect( res.headers()[ 'content-type' ], 'as XML' ).toMatch( /text\/xml/i );

				const meta = parseSpMetadata( await res.text() );
				expect( meta.hasSpDescriptor, 'an SP descriptor' ).toBe( true );
				expect( meta.hasIdpDescriptor, 'and no IdP data' ).toBe( false );
				expect( meta.entityId, 'entity ID' ).toBe( want.entityId );
				expect( meta.acs, 'the ACS is the canonical URL without a trailing slash' ).toEqual( [ want.acs ] );
				expect( meta.sls.map( trimSlash ), 'the single logout URL' ).toEqual( [ trimSlash( want.slo ) ] );
				const spCert = spCertBody();
				if ( spCert ) {
					expect( meta.certs, 'the SP certificate the instance was given' ).toContain( spCert );
				}
			} );
		} );
	}

	test( 'sign-in is still not available without an IdP: /sso/login/ does not send the browser anywhere', async ( { browser } ) => {
		await inFreshContext( browser, async ( page ) => {
			const response = await page.goto( `${ SITES[ 'site-a' ].base }/sso/login/` );
			const host = new URL( page.url() ).hostname;
			expect( /okta(preview)?\.com$/i.test( host ), 'no redirect to an IdP' ).toBe( false );
			test.info().annotations.push( { type: 'login-without-idp-status', description: String( response ? response.status() : 'none' ) } );
			expect( await page.content(), 'the answer is not the SP metadata' ).not.toContain( 'EntityDescriptor' );
		} );
	} );

	test( 'once an IdP is configured the metadata names the same entity ID and ACS', async ( { browser } ) => {
		const why = skipReason( loaded, { apps: [ 'site-a', 'site-b' ] } );
		test.skip( Boolean( why ), why );
		configurePersite( S );
		for ( const key of [ 'site-a', 'site-b' ] ) {
			const want = spUrls( SITES[ key ].base );
			await inFreshContext( browser, async ( page ) => {
				const res = /** @type {import('@playwright/test').Response} */ ( await page.goto( `${ SITES[ key ].base }/sso/metadata/` ) );
				expect( res.status() ).toBe( 200 );
				const meta = parseSpMetadata( await res.text() );
				expect( meta.entityId, `${ key } entity ID` ).toBe( want.entityId );
				expect( meta.acs, `${ key } ACS` ).toEqual( [ want.acs ] );
			} );
		}
	} );
} );
