// @ts-check
const { test, expect } = require( '@playwright/test' );

const MAIN = 'http://localhost:8094';

/**
 * R4 (test plan): open-redirect / cross-site-delegation host-allowlist bypass.
 *
 * When a SAMLResponse is POSTed to a network SP for a site on a different
 * host, upstream's cross_site_sso_redirect() forwards it to that host after
 * checking it against wpsimplesaml_allowed_hosts (Security\allowed_hosts()
 * appends VIP_SAML_ALLOWED_HOSTS, which on 8094 is exactly "sub.localhost").
 * The forward is emitted as an auto-submitting HTML form (id="sso_form")
 * targeting the resolved host - so "a form was generated for host X" is the
 * observable that means "X was accepted as a delegation target."
 *
 * The vip-workflows review named the parser-confusion class explicitly
 * (Agentforce's `/\host` open redirect, `//`-relative, IP-literal tricks).
 * This spec throws that battery at the delegation path and asserts NONE of
 * them produce a forward to a non-allowlisted host. cross-site-delegation
 * .spec.js already covers the plain allowed/denied pair; this is the evasion
 * set on top of it.
 */

/** Does the response contain an auto-submitting cross-site forward form? */
function forwardedSomewhere( body ) {
	return /id=["']sso_form["']/.test( body );
}

/** POST a dummy SAMLResponse with an attacker-chosen redirect_to. */
async function attempt( request, redirectTo ) {
	const res = await request.post(
		`${ MAIN }/sso/verify?redirect_to=${ encodeURIComponent( redirectTo ) }`,
		{
			form: { SAMLResponse: 'ZHVtbXk=', RelayState: '' },
			maxRedirects: 0,
			timeout: 10000,
		}
	);
	return { status: res.status(), body: await res.text(), location: res.headers()[ 'location' ] || '' };
}

const EVASIONS = [
	'http://evil.example/wp-admin/',            // plain off-network host
	'//evil.example/wp-admin/',                 // scheme-relative
	'/\\evil.example/wp-admin/',                // backslash open-redirect class (Agentforce)
	'https:/\\evil.example/wp-admin/',          // scheme + backslash
	'http://sub.localhost:8094@evil.example/',  // userinfo confusion (real host is evil.example)
	'http://sub.localhost.evil.example/',       // suffix on the allowed label
	'http://evil.example/sub.localhost',        // allowed label in the path, not the host
	'http://SUB.LOCALHOST:8094/wp-admin/',      // case variant of the allowed host
	'http://sub.localhost.:8094/wp-admin/',     // trailing-dot host
	'http://127.0.0.1:8094/wp-admin/',          // IP literal
	'http://[::1]:8094/wp-admin/',              // IPv6 literal
	'http://2130706433/',                        // decimal-encoded 127.0.0.1
];

test.describe( 'Cross-site delegation resists open-redirect evasions', () => {
	for ( const redirectTo of EVASIONS ) {
		test( `refuses to forward to: ${ redirectTo }`, async ( { request } ) => {
			const { body, location } = await attempt( request, redirectTo );

			expect( forwardedSomewhere( body ), 'no cross-site forward form was generated' ).toBe( false );
			expect( location, 'no redirect Location points at a non-allowlisted host' ).not.toMatch( /evil\.example|127\.0\.0\.1|\[::1\]|2130706433/ );
		} );
	}

	test( 'positive control: the one allowlisted host IS forwarded', async ( { request } ) => {
		const { body } = await attempt( request, 'http://sub.localhost:8094/wp-admin/' );
		expect(
			forwardedSomewhere( body ),
			'sub.localhost is in VIP_SAML_ALLOWED_HOSTS, so delegation to it is expected'
		).toBe( true );
	} );
} );
