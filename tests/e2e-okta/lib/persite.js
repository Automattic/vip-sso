// @ts-check
// The per-site instance (8200): each site's IdP is its own Okta app, stored as
// pasted metadata built from the state file (no request to Okta).
const { setOption, wp, wpResult } = require( './stack' );
const { buildIdpMetadata } = require( './metadata' );
const { redirectSsoUrl } = require( './state' );

const SITE_A = 'http://localhost:8200';
const SITE_B = 'http://sub.localhost:8200';
const SITE_B_FLAG = `--url=${ SITE_B }/`;
const CLI = 'cli-persite';
const WEB = 'wordpress-persite';

/** An app's state entry as the fields buildIdpMetadata() takes. */
function idpOf( app, overrides = {} ) {
	return { issuer: app.issuer, ssoUrl: app.ssoUrl, ssoUrlRedirect: redirectSsoUrl( app ), sloUrl: app.sloUrl || '', certs: [ app.cert || app.certs[ 0 ] ], ...overrides };
}

function setSite( siteFlag, idp ) {
	setOption( CLI, siteFlag, 'sso_idp_metadata', buildIdpMetadata( idp ) );
	wp( CLI, `${ siteFlag } option update sso_enabled link` );
}

/** Site A trusts app site-a, site B trusts app site-b. Idempotent. */
function configurePersite( state ) {
	setSite( '', idpOf( state.apps[ 'site-a' ] ) );
	setSite( SITE_B_FLAG, idpOf( state.apps[ 'site-b' ] ) );
}

/** Back to unconfigured, the way the instance is first brought up. */
function resetPersite() {
	for ( const flag of [ '', SITE_B_FLAG ] ) {
		wpResult( CLI, `${ flag } option delete sso_idp_metadata` );
		wpResult( CLI, `${ flag } option delete sso_enabled` );
	}
}

module.exports = { SITE_A, SITE_B, SITE_B_FLAG, CLI, WEB, idpOf, setSite, configurePersite, resetPersite };
