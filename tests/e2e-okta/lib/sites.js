// @ts-check
// The SP URLs each Okta app is registered with (PA-vip-sso-155). A CommonJS copy
// of SITES in bin/okta.mjs and spUrls() in bin/okta-lib.mjs, because the specs
// are CommonJS; bin/okta-lib.test.mjs fails when the two drift apart.
const SITES = {
	single: { base: 'http://localhost:8190' },
	network: { base: 'http://localhost:8194' },
	'site-a': { base: 'http://localhost:8200' },
	'site-b': { base: 'http://sub.localhost:8200' },
};

/**
 * @param {string} base e.g. http://localhost:8190
 * @param {{ acsSlash?: boolean }} [opts] acsSlash true: the ACS ends in a slash.
 */
function spUrls( base, opts = {} ) {
	const b = base.replace( /\/+$/, '' );
	return { entityId: `${ b }/`, acs: `${ b }/sso/verify${ opts.acsSlash ? '/' : '' }`, slo: `${ b }/sso/sls`, metadata: `${ b }/sso/metadata/` };
}

module.exports = { SITES, spUrls };
