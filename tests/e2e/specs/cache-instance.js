// @ts-check
const path = require( 'path' );
const { execSync } = require( 'child_process' );
const { expect } = require( '@playwright/test' );
const { KC, wp, wpResult } = require( './helpers' );
const { REALM, kc, siteClient } = require( './keycloak-objects' );

/**
 * The cache instance (PA-vip-sso-175): `wordpress-cache` and `cli-cache` on port 8103, a subdirectory
 * multisite in per-site mode with a persistent object cache (memcached through VIP's drop-in) and
 * VIP_SAML_REJECT_UNSOLICITED on. See tests/e2e/cache-instance.sh. Not a spec file.
 *
 * What it gives the specs that need it (sign-in-start-cap-and-audit-lines, sign-in-cookie-binding):
 * the instance's addresses, the two sites' identity providers and Keycloak clients set up from the live
 * realm and put back, and the helpers for the start budgets and the ceiling, which count in the object
 * cache. The start rows, the ceiling pre-fill and the cache check are the ones the 0.13.1 spec had for
 * 8090; they live here now because two specs use them.
 */

const BASE = 'http://localhost:8103';
const SECOND = `${ BASE }/second`;
const CLI = 'cli-cache';
const WEB = 'wordpress-cache';
const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );

/** The binding cookie (`__Host-`, Path=/, no Domain): one per browser and host, shared by both sites. */
const COOKIE = '__Host-vip_sso_sign_in';

/**
 * The option rows a /sso/login start writes (src/sign-in-binding.php: SIGN_IN_REQUEST_PREFIX and SIGN_IN_INDEX_PREFIX
 * share this stem). They are transient-named rows (`_transient_vip_sso_authn_...`, `_transient_timeout_...`), which
 * `wp option list` shows only with --transients, and the search needs the leading wildcard (verify 0.13.1 r1 V1-02:
 * without both every count was 0 and every "no row" assertion vacuous).
 */
const START_ROWS = '*vip_sso_authn_*';
const START_ROW_NAME = /^_transient_(timeout_)?vip_sso_authn_/;

/** The budgets and their window (SIGN_IN_STARTS_PER_CLIENT, SIGN_IN_STARTS_PER_WINDOW, SIGN_IN_STARTS_WINDOW). */
const PER_CLIENT = 120;
const CAP = 6000;
const WINDOW = 60;

/** The signed cookie's form, past the ceiling: `v1.<payload>.<mac>`, base64url, under 300 bytes (plan 3.3). */
const TOKEN_FORM = /^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
/** The row path's nonce: 64 hex digits (held_binding_nonce()). */
const NONCE_FORM = /^[0-9a-f]{64}$/;

/**
 * WP-CLI 2.12's `option list --transients --search` returns every `_site_transient_*` row whatever the search, so
 * neither the raw list nor `--format=count` is a count of start rows (verify 0.13.1 r2 V2-01): the names are
 * filtered here. An empty list prints nothing, so it is read through wpResult().
 */
function startRowNames( cli = CLI ) {
	const r = wpResult( cli, `option list --transients --search='${ START_ROWS }' --field=option_name` );
	expect( r.code, r.out ).toBe( 0 );
	return r.out.split( '\n' ).map( ( l ) => l.trim() ).filter( ( l ) => START_ROW_NAME.test( l ) );
}

/** How many sign-in start rows the main site's options table holds (the rows of a network land on the main site). */
const startRows = ( cli = CLI ) => startRowNames( cli ).length;

/** Remove every start row and the rate counters and hourly flags a spec left behind. */
function clearStartState( cli = CLI ) {
	for ( const name of startRowNames( cli ) ) {
		wpResult( cli, `option delete ${ name }` );
	}
	wpResult( cli, 'cache flush' );
}

/** Whether the sidecar's WordPress has a persistent object cache (the limits count in it). */
function hasPersistentCache( cli = CLI ) {
	const r = wpResult( cli, 'eval \'echo "EXT:" . ( wp_using_ext_object_cache() ? "yes" : "no" );\'' );
	return r.out.split( '\n' ).some( ( l ) => 'EXT:yes' === l.trim() );
}

/**
 * Put the options table's count of row-writing starts at the ceiling, in this window and the next (a test that
 * crosses the minute), as src/sign-in-binding.php sign_in_rate_key( 'ceiling' ) keys it in its global group.
 * Spending 6,000 real starts inside one 60 s window is not something this stack can do reliably; the count is
 * what the ceiling reads. It does not touch the per-client counts.
 */
function spendCeiling( cli = CLI ) {
	const php = [
		'wp_cache_add_global_groups( array( \\WPVIP\\SSO\\Security\\SIGN_IN_RATE_GROUP ) );',
		'$w = (int) floor( time() / \\WPVIP\\SSO\\Security\\SIGN_IN_STARTS_WINDOW );',
		'$t = is_multisite() ? "network " . get_main_site_id() : "site";',
		'foreach ( array( 0, 1 ) as $o ) {',
		'wp_cache_set( hash( "sha256", "starts|" . $t . "|ceiling|" . ( $w + $o ) ), \\WPVIP\\SSO\\Security\\SIGN_IN_STARTS_PER_WINDOW, \\WPVIP\\SSO\\Security\\SIGN_IN_RATE_GROUP, 2 * \\WPVIP\\SSO\\Security\\SIGN_IN_STARTS_WINDOW );',
		'}',
		'echo "CAP:" . \\WPVIP\\SSO\\Security\\SIGN_IN_STARTS_PER_CLIENT . ":" . \\WPVIP\\SSO\\Security\\SIGN_IN_STARTS_PER_WINDOW . ":" . \\WPVIP\\SSO\\Security\\SIGN_IN_STARTS_WINDOW;',
	].join( ' ' );
	const r = wpResult( cli, `eval '${ php }'` );
	expect( r.out, 'the budgets and window are the ones this spec knows' ).toContain( `CAP:${ PER_CLIENT }:${ CAP }:${ WINDOW }` );
}

/** `wp option update` on one site of the instance with the value on stdin, so XML and quotes survive. */
function setSiteOption( url, name, value ) {
	return execSync(
		`docker compose -f "${ COMPOSE }" exec -T ${ CLI } wp --path=/var/www/html --allow-root --url=${ url }/ option update ${ name }`,
		{ input: value, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] }
	);
}

/** The sign-in answer rows (kind 4) of the replay table, counted in test code: the plugin reaches the database only through src/store.php (R13). */
function answerRows( cli = CLI ) {
	const php = [
		'global $wpdb;',
		'$replay = $wpdb->base_prefix . "vip_sso_replay";',
		'echo "ROWS:" . (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$replay} WHERE kind = %d", 4 ) );',
	].join( ' ' );
	const out = wp( cli, `eval '${ php }'` );
	const line = out.split( '\n' ).find( ( l ) => l.startsWith( 'ROWS:' ) );
	expect( line, `eval printed a row count (got: ${ out })` ).toBeTruthy();
	return Number( /** @type {string} */ ( line ).slice( 'ROWS:'.length ) );
}

/** The SAMLRequest a /sso/login redirect carries. */
const samlRequestOf = ( url ) => new URL( url ).searchParams.get( 'SAMLRequest' ) || '';

/**
 * Put the instance's sites in the state the specs start from: each trusts its own realm's live descriptor
 * (site A realm vip-e2e, site B realm vip-e2e-b), site A shows the login link, and the Keycloak client site A's
 * sign-in needs is made from its own SP metadata. Site B needs no client: no spec signs in on it, a Response is
 * only posted to its ACS. Returns what `restoreCacheSites()` needs.
 *
 * @param {import('@playwright/test').APIRequestContext} request
 */
async function configureCacheSites( request ) {
	const sites = [ { url: BASE, realm: 'vip-e2e' }, { url: SECOND, realm: 'vip-e2e-b' } ];
	/** @type {{ previous: Record<string, Record<string, string|null>>, clientId: string }} */
	const state = { previous: {}, clientId: '' };

	for ( const site of sites ) {
		state.previous[ site.url ] = {};
		for ( const name of [ 'sso_idp_metadata', 'sso_enabled' ] ) {
			const had = wpResult( CLI, `--url=${ site.url }/ option get ${ name }` );
			state.previous[ site.url ][ name ] = 0 === had.code ? had.out : null;
		}
		const descriptor = await ( await request.get( `${ KC }/realms/${ site.realm }/protocol/saml/descriptor` ) ).text();
		expect( descriptor, `${ site.realm } descriptor` ).toContain( 'EntityDescriptor' );
		setSiteOption( site.url, 'sso_idp_metadata', descriptor );
	}
	wp( CLI, `--url=${ BASE }/ option update sso_enabled link` );

	// The client for site A: its entity ID and ACS URL as its own SP metadata names them.
	const sp = await request.get( `${ BASE }/sso/metadata/` );
	expect( sp.ok(), 'site A serves SP metadata once its IdP is stored' ).toBe( true );
	const xml = await sp.text();
	const entity = xml.match( /entityID="([^"]+)"/ );
	const acs = xml.match( /<md:AssertionConsumerService[^>]*Location="([^"]+)"/ );
	expect( entity && acs, 'SP metadata carries an entityID and an ACS URL' ).toBeTruthy();
	const client = siteClient( BASE );
	client.clientId = /** @type {RegExpMatchArray} */ ( entity )[ 1 ];
	client.attributes.saml_assertion_consumer_url_post = /** @type {RegExpMatchArray} */ ( acs )[ 1 ];
	state.clientId = client.clientId;
	for ( const found of await ( await kc( request, 'GET', `/clients?clientId=${ encodeURIComponent( client.clientId ) }` ) ).json() ) {
		await kc( request, 'DELETE', `/clients/${ found.id }` );
	}
	const created = await kc( request, 'POST', '/clients', client );
	expect( created.ok(), `create the Keycloak client for ${ client.clientId } in realm ${ REALM }` ).toBe( true );

	return state;
}

/** Undo configureCacheSites(): each step on its own, so one failure does not skip the rest. */
async function restoreCacheSites( request, state ) {
	if ( ! state ) {
		return;
	}
	const steps = [];
	for ( const [ url, options ] of Object.entries( state.previous ) ) {
		for ( const [ name, value ] of Object.entries( /** @type {Record<string, string|null>} */ ( options ) ) ) {
			steps.push( async () => ( null === value ? wpResult( CLI, `--url=${ url }/ option delete ${ name }` ) : setSiteOption( url, name, value ) ) );
		}
	}
	if ( state.clientId ) {
		steps.push( async () => {
			for ( const found of await ( await kc( request, 'GET', `/clients?clientId=${ encodeURIComponent( state.clientId ) }` ) ).json() ) {
				await kc( request, 'DELETE', `/clients/${ found.id }` );
			}
		} );
	}
	for ( const step of steps ) {
		try { await step(); } catch ( e ) { console.warn( `cache instance cleanup: ${ e.message }` ); }
	}
}

module.exports = {
	BASE, SECOND, CLI, WEB, COOKIE, TOKEN_FORM, NONCE_FORM, START_ROWS, START_ROW_NAME, PER_CLIENT, CAP, WINDOW,
	startRowNames, startRows, clearStartState, hasPersistentCache, spendCeiling, setSiteOption, answerRows, samlRequestOf,
	configureCacheSites, restoreCacheSites,
};
