// @ts-check
// Reads the PA-vip-sso-140 state file (tests/e2e-okta/.state/okta.json). Passwords
// stay inside the returned object; nothing here prints one.
const fs = require( 'fs' );
const path = require( 'path' );

const STATE_PATH = process.env.OKTA_E2E_STATE || path.join( __dirname, '..', '.state', 'okta.json' );
const GROUP_KEYS = [ 'admin', 'editor', 'super' ];

/** @return {{ state: any, error: string }} */
function loadState() {
	try {
		return { state: JSON.parse( fs.readFileSync( STATE_PATH, 'utf8' ) ), error: '' };
	} catch ( e ) {
		return { state: null, error: `no usable Okta state file (run tests/e2e-okta/bin/okta.mjs setup): ${ e.code || 'unreadable' }` };
	}
}

/** The active signing cert of an app (bare base64). */
function activeCert( app ) {
	return String( app.cert || ( app.certs && app.certs[ 0 ] ) || '' );
}

/** The redirect-binding SSO URL when the state has one (Okta serves both bindings at one URL). */
function redirectSsoUrl( app ) {
	return String( app.ssoUrlRedirect || app.ssoUrl || '' );
}

/** Full Okta group name for a role key (admin, editor, super). */
function groupName( state, key ) {
	const g = state && state.groups && state.groups[ key ];
	return String( ( g && g.name ) || `vip-sso-e2e-${ key === 'super' ? 'super' : key + 's' }` );
}

/**
 * A reason to skip, or '' when the state, the environment and the optional
 * extras satisfy the spec.
 *
 * @param {{ state: any, error: string }} loaded
 * @param {{ apps?: string[], users?: string[], token?: boolean }} wants
 */
function skipReason( loaded, wants = {} ) {
	if ( ! process.env.OKTA_ORG_HOST ) {
		return 'OKTA_ORG_HOST is not set (source tests/e2e-okta/bin/env.sh)';
	}
	if ( ! loaded.state ) {
		return loaded.error;
	}
	for ( const key of wants.apps || [] ) {
		const app = loaded.state.apps && loaded.state.apps[ key ];
		if ( ! app || ! app.issuer || ! app.ssoUrl || ! activeCert( app ) ) {
			return `the state file has no complete app "${ key }" (issuer, ssoUrl, cert)`;
		}
	}
	for ( const role of wants.users || [] ) {
		const user = loaded.state.users && loaded.state.users[ role ];
		if ( ! user || ! user.login || ! user.password ) {
			return `the state file has no test user "${ role }" with a login and password`;
		}
	}
	if ( wants.token && ! process.env.OKTA_API_TOKEN ) {
		return 'OKTA_API_TOKEN is not set; this case changes Okta objects (source tests/e2e-okta/bin/env.sh)';
	}
	return '';
}

module.exports = { STATE_PATH, GROUP_KEYS, loadState, activeCert, redirectSsoUrl, groupName, skipReason };
