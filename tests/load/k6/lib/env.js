// Shared settings and helpers for the VIP SSO k6 scenarios.
import { SharedArray } from 'k6/data';
import encoding from 'k6/encoding';

export const BASE = __ENV.BASE || 'http://127.0.0.1:8580';
export const SITE = __ENV.SITE || 'single';
export const HOST = SITE === 'multi' ? 'sso-multi.test' : 'sso-single.test';
export const TAG = __ENV.TAG || 'untagged';
// Absolute paths from bin/run.sh: k6 resolves a relative open() differently
// at module top level and inside a SharedArray callback.
export const POOLS = __ENV.POOLS;
export const SEED_OUT = __ENV.SEED_OUT;

// SP identity recorded by bin/install.sh. Requests go to 127.0.0.1 with the
// site's Host header, so only the path of each URL is used here.
const sp = JSON.parse( open( `${ POOLS }/sp-${ SITE }.json` ) );
const pathOf = ( url ) => url.replace( /^https?:\/\/[^/]+/, '' ) || '/';
export const ACS_PATH = pathOf( sp.acs );
export const SLS_PATH = pathOf( sp.sls );

export function headers( extra = {} ) {
	return Object.assign( { Host: HOST, 'X-Load-Tag': TAG }, extra );
}

/** One minted message per line (bin/mint.sh), shared across VUs. */
export function pool( name ) {
	return new SharedArray( name, () => open( `${ POOLS }/${ name }` ).split( '\n' ).filter( Boolean ) );
}

export function decode( b64 ) {
	return encoding.b64decode( b64, 'std', 's' );
}

/** Set-Cookie carries a WordPress logged-in cookie. */
export function signedIn( res ) {
	const setCookie = [].concat( res.headers[ 'Set-Cookie' ] || [] ).join( '\n' );
	return /wordpress_logged_in_[0-9a-f]+=[^;]{10,}/.test( setCookie );
}
