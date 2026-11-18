// VIP SSO load scenarios. One entry point; SCENARIO picks the workload and
// bin/run.sh drives the checkpoint ramp by calling this once per checkpoint.
//
//   SCENARIO=login   POOL=s1.txt RATE=20 DURATION=120s   sign-in storm (S1, S2, S3, S8)
//   SCENARIO=race    POOL=race.txt COPIES=8               same response posted by COPIES VUs at once (S5)
//   SCENARIO=bindrace POOL=bind-B.txt GROUP=4 RACE_GROUPS=100 SHAPE=B   one batch of GROUP responses per group at once (S10)
//   SCENARIO=bindrace ... SHAPE=C                         shape C (PA-vip-sso-165): GROUP identical sign-ins of one operator-bound account at once
//   SCENARIO=stall   POOL=bind-D.txt STALL_GROUPS=20 STALL_WAVE=5   shape D (PA-vip-sso-165): a stalled first sign-in, a second one 33 s later
//   SCENARIO=logout  POOL=s4.txt RATE=5 DURATION=60s      SOAP back-channel logout (S4)
//   SCENARIO=browse  COOKIES=cookies-single.json RATE=50  signed-in browsing (S7)
//   SCENARIO=support POOL=s1.txt RATE=20                   S1 storm + proxied VIP Support / ordinary password logins (S8)
//   SCENARIO=soak    POOL=... COOKIES=... RATE=.. BROWSE_RATE=.. DURATION=45m (S9)
//   SCENARIO=flood   RATE=150 CLIENTS=100 DURATION=50s      cookie-less /sso/login starts from CLIENTS client keys (S11, PA-vip-sso-175)
//
// Every request carries X-Load-Tag=$TAG so the server-side probe lines join
// to these latencies (bin/analyze.py).
import http from 'k6/http';
import { check, fail } from 'k6';
import exec from 'k6/execution';
import { Counter, Trend } from 'k6/metrics';
import { ACS_PATH, BASE, SEED_OUT, SLS_PATH, TAG, decode, headers, pool, signedIn } from './lib/env.js';

const SCENARIO = __ENV.SCENARIO || 'login';
const RATE = Number( __ENV.RATE || 10 );
const DURATION = __ENV.DURATION || '60s';
const MAX_VUS = Number( __ENV.MAX_VUS || 400 );

const signInMs = new Trend( 'sso_signin_ms', true );
const logoutMs = new Trend( 'sso_logout_ms', true );
const browseMs = new Trend( 'sso_browse_ms', true );
const refused = new Counter( 'sso_refused' );
const raceAccepted = new Counter( 'sso_race_accepted' );
const raceDoubles = new Counter( 'sso_race_double_accept' );
const supportMs = new Trend( 'sso_support_login_ms', true );
// S10: per group of responses posted at once (PA-vip-sso-127, V1-10).
const bindAccepted = new Counter( 'sso_bind_accepted' );
const bindGroupsNotOne = new Counter( 'sso_bind_groups_not_one' );
const bindDouble = new Counter( 'sso_bind_double_accept' );
const bindRefused400 = new Counter( 'sso_bind_refused_400' );
const bindRefusedOther = new Counter( 'sso_bind_refused_other' );
const BIND_GROUP = Number( __ENV.GROUP || 4 );
// S11 (PA-vip-sso-175, 0.14.0): a flood of starts from many client keys. Each iteration is a browser with no cookie.
const floodStatus302 = new Counter( 'sso_flood_302' );
const floodStatus429 = new Counter( 'sso_flood_429' );
const floodStatusOther = new Counter( 'sso_flood_other' );
const floodNonce = new Counter( 'sso_flood_nonce_cookie' );
const floodToken = new Counter( 'sso_flood_token_cookie' );
const floodNoCookie = new Counter( 'sso_flood_no_cookie' );
const floodMs = new Trend( 'sso_flood_ms', true );
const FLOOD_CLIENTS = Math.max( 1, Number( __ENV.CLIENTS || 100 ) );
// S10 shape C (PA-vip-sso-165): groups where not one of the simultaneous sign-ins of an operator-bound account was accepted.
const refreshNoneAccepted = new Counter( 'sso_refresh_groups_none_accepted' );
// S10 shape D (PA-vip-sso-165): the stalled first sign-in of a group and the takeover that arrives while it sleeps.
const stallFirstAccepted = new Counter( 'sso_stall_first_accepted' );
const stallFirstRefused400 = new Counter( 'sso_stall_first_refused_400' );
const stallFirstOther = new Counter( 'sso_stall_first_other' );
const stallSecondAccepted = new Counter( 'sso_stall_second_accepted' );
const stallSecondOther = new Counter( 'sso_stall_second_other' );
const STALL_GROUPS = Number( __ENV.STALL_GROUPS || 20 );
const STALL_WAVE = Math.max( 1, Number( __ENV.STALL_WAVE || 5 ) ); // groups stalled at once: each holds one PHP-FPM worker for STALL_SECONDS
const STALL_SECONDS = Number( __ENV.STALL_SECONDS || 36 ); // how long the first request sleeps inside its binding insert (the lock lives 30 s); it must still sleep when the takeover binds
// When the takeover is sent, seconds after its wave starts. The lock lives 30 s on a whole-second clock and is reaped only when
// `expires_at < now`, and the first wave after the PHP container starts takes its locks up to a second late: 31 s arrived while
// the lock was still live in 2 of 5 cells (verify 0.13.0 r2 V2-04). 33 s leaves 2 s of margin.
const STALL_SECOND_AT = Number( __ENV.STALL_SECOND_AT || 33 );
const STALL_GAP = Number( __ENV.STALL_GAP || 40 ); // seconds between wave starts

const messages = [ 'login', 'race', 'bindrace', 'stall', 'logout', 'soak', 'support' ].includes( SCENARIO ) ? pool( __ENV.POOL ) : null;
const cookies = [ 'browse', 'soak' ].includes( SCENARIO ) ? JSON.parse( open( `${ SEED_OUT }/${ __ENV.COOKIES }` ) ) : null;

function arrival( exec, rate, extra = {} ) {
	return Object.assign( {
		executor: 'constant-arrival-rate',
		exec,
		rate,
		timeUnit: '1s',
		duration: DURATION,
		preAllocatedVUs: Math.min( MAX_VUS, Math.max( 10, rate * 2 ) ),
		maxVUs: MAX_VUS,
		gracefulStop: '60s',
	}, extra );
}

/**
 * Shape D: waves of STALL_WAVE groups. In a wave, every group's first sign-in starts at once and the fixture
 * (stack/client-mu-plugins/load-stall.php) holds it inside its binding insert for STALL_SECONDS; STALL_SECOND_AT
 * seconds in, every group's second sign-in (another NameID for the same account) arrives. Group g of wave w is
 * iteration i of both scenarios of that wave: g = w * STALL_WAVE + i, and its messages are 2g (first), 2g + 1 (second).
 */
function stallScenarios() {
	const out = {};
	const waves = Math.ceil( STALL_GROUPS / STALL_WAVE );
	for ( let w = 0; w < waves; w++ ) {
		const size = Math.min( STALL_WAVE, STALL_GROUPS - w * STALL_WAVE );
		const common = { executor: 'shared-iterations', vus: size, iterations: size, maxDuration: '5m', env: { WAVE: String( w ) } };
		out[ `stall_first_${ w }` ] = Object.assign( {}, common, { exec: 'stallFirst', startTime: `${ w * STALL_GAP }s` } );
		out[ `stall_second_${ w }` ] = Object.assign( {}, common, { exec: 'stallSecond', startTime: `${ w * STALL_GAP + STALL_SECOND_AT }s` } );
	}
	return out;
}

const scenarios = {
	// ITERATIONS: send exactly that many (a whole pool, once) instead of a
	// timed arrival rate. Used for replays and the per-sign-in S3 steps.
	login: __ENV.ITERATIONS
		? { login: { executor: 'shared-iterations', exec: 'signIn', vus: Math.max( 1, RATE ), iterations: Number( __ENV.ITERATIONS ), maxDuration: '10m' } }
		: { login: arrival( 'signIn', RATE ) },
	logout: { logout: arrival( 'logout', RATE ) },
	browse: { browse: arrival( 'browse', RATE ) },
	support: {
		login: arrival( 'signIn', RATE ),
		support: arrival( 'supportLogin', 2 ),
	},
	soak: {
		login: arrival( 'signIn', RATE ),
		browse: arrival( 'browse', Number( __ENV.BROWSE_RATE || 20 ) ),
	},
	bindrace: {
		bindrace: {
			executor: 'shared-iterations',
			exec: 'bindrace',
			vus: 1,
			iterations: Number( __ENV.RACE_GROUPS || 100 ),
			maxDuration: '10m',
		},
	},
	stall: stallScenarios(),
	flood: { flood: arrival( 'flood', RATE ) },
	race: {
		race: {
			executor: 'shared-iterations',
			exec: 'race',
			vus: 1,
			iterations: Number( __ENV.RACES || 50 ),
			maxDuration: '10m',
		},
	},
};

export const options = {
	scenarios: scenarios[ SCENARIO ],
	discardResponseBodies: false,
	batchPerHost: Math.max( Number( __ENV.COPIES || 8 ), BIND_GROUP ),
	noCookiesReset: false,
	summaryTrendStats: [ 'avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max', 'count' ],
	tags: { tag: TAG },
};

export function setup() {
	if ( messages && messages.length === 0 ) {
		fail( `pool ${ __ENV.POOL } is empty` );
	}
}

// Each iteration consumes the next unused message: a message is single-use,
// like the browser POST it stands in for.
function nextMessage() {
	const i = exec.scenario.iterationInTest;
	if ( i >= messages.length ) {
		fail( `pool ${ __ENV.POOL } exhausted at ${ i }; mint more` );
	}
	return messages[ i ];
}

export function signIn() {
	const res = http.post( `${ BASE }${ ACS_PATH }`, { SAMLResponse: nextMessage() }, {
		headers: headers(),
		redirects: 0,
		tags: { ep: 'acs' },
	} );
	signInMs.add( res.timings.duration );
	const ok = check( res, {
		'sign-in 302': ( r ) => r.status === 302,
		'sign-in sets logged-in cookie': signedIn,
	} );
	if ( ! ok ) {
		refused.add( 1 );
	}
}

export function race() {
	// COPIES identical posts of message k, sent in parallel by http.batch:
	// the SP must accept exactly one (H3, replay store under concurrency).
	const k = exec.scenario.iterationInTest;
	const copies = Number( __ENV.COPIES || 8 );
	const req = {
		method: 'POST',
		url: `${ BASE }${ ACS_PATH }`,
		body: { SAMLResponse: messages[ k ] },
		params: { headers: headers(), redirects: 0, tags: { ep: 'acs-race' } },
	};
	const accepted = http.batch( Array( copies ).fill( req ) ).filter( ( r ) => r.status === 302 && signedIn( r ) ).length;
	raceAccepted.add( accepted );
	if ( accepted > 1 ) {
		raceDoubles.add( 1 );
	}
	check( accepted, { 'race: exactly one copy accepted': ( n ) => n === 1 } );
}

export function bindrace() {
	// One group: GROUP responses that each try to bind an account to a NameID, posted in parallel.
	// Shape B: one NameID, several accounts: exactly one account may win it, the others are refused 400.
	// Shape A: one account, several NameIDs: at most one NameID may stay bound. None or several accepted is the
	// pre-existing usermeta add-unique race (also on 0.10.0): counted and reported, not checked (PA-vip-sso-132).
	const g = exec.scenario.iterationInTest;
	const reqs = [];
	for ( let i = 0; i < BIND_GROUP; i++ ) {
		const message = messages[ g * BIND_GROUP + i ];
		if ( ! message ) {
			fail( `pool ${ __ENV.POOL } has no response ${ g * BIND_GROUP + i }; mint it from the pairs file of this seed` );
		}
		reqs.push( {
			method: 'POST',
			url: `${ BASE }${ ACS_PATH }`,
			body: { SAMLResponse: message },
			params: { headers: headers(), redirects: 0, tags: { ep: 'acs-bindrace' } },
		} );
	}
	const res = http.batch( reqs );
	const accepted = res.filter( ( r ) => r.status === 302 && signedIn( r ) ).length;
	const refused400 = res.filter( ( r ) => r.status === 400 ).length;
	bindAccepted.add( accepted );
	bindRefused400.add( refused400 );
	bindRefusedOther.add( res.length - accepted - refused400 );
	if ( accepted !== 1 ) {
		bindGroupsNotOne.add( 1 );
	}
	if ( accepted > 1 ) {
		bindDouble.add( 1 );
	}
	check( res, { 'bindrace: no server error': ( rs ) => rs.every( ( r ) => r.status < 500 ) } );
	if ( ( __ENV.SHAPE || 'B' ) === 'B' ) {
		check( accepted, { 'bindrace: exactly one response accepted per group': ( n ) => n === 1 } );
		check( refused400, { 'bindrace: every loser refused 400': ( n ) => n === BIND_GROUP - 1 } );
	}
	if ( __ENV.SHAPE === 'C' ) {
		// Shape C: the same operator-bound account signs in BIND_GROUP times at once. At least one may win; every other
		// answer is a 400 (bin/run.sh then requires each of those to be a binding_busy refusal in the audit log).
		if ( accepted < 1 ) {
			refreshNoneAccepted.add( 1 );
		}
		check( accepted, { 'refresh: at least one sign-in accepted per group': ( n ) => n >= 1 } );
		check( refused400, { 'refresh: every other answer is a 400': ( n ) => n === BIND_GROUP - accepted } );
	}
}

function stallPost( index, extraHeaders ) {
	const message = messages[ index ];
	if ( ! message ) {
		fail( `pool ${ __ENV.POOL } has no response ${ index }; mint it from the pairs file of this seed` );
	}
	return http.post( `${ BASE }${ ACS_PATH }`, { SAMLResponse: message }, {
		headers: headers( extraHeaders ),
		redirects: 0,
		timeout: '90s',
		tags: { ep: 'acs-stall' },
	} );
}

const stallGroup = () => Number( __ENV.WAVE || 0 ) * STALL_WAVE + exec.scenario.iterationInTest;

export function stallFirst() {
	// Sleeps inside its binding insert for STALL_SECONDS (the header is honored only by the load stack's fixture, and only for a race account).
	const res = stallPost( stallGroup() * 2, { 'X-Load-Stall': String( STALL_SECONDS ) } );
	if ( res.status === 302 && signedIn( res ) ) {
		stallFirstAccepted.add( 1 );
	} else if ( res.status === 400 ) {
		stallFirstRefused400.add( 1 );
	} else {
		stallFirstOther.add( 1 );
	}
	check( res, { 'stalled holder: no server error': ( r ) => r.status < 500 } );
}

export function stallSecond() {
	// The takeover: another NameID for the same account, sent after the first one's lock has expired.
	const res = stallPost( stallGroup() * 2 + 1, {} );
	if ( res.status === 302 && signedIn( res ) ) {
		stallSecondAccepted.add( 1 );
	} else {
		stallSecondOther.add( 1 );
	}
	check( res, { 'takeover: accepted': ( r ) => r.status === 302 && signedIn( r ) } );
}

export function logout() {
	const res = http.post( `${ BASE }${ SLS_PATH }`, decode( nextMessage() ), {
		headers: headers( { 'Content-Type': 'text/xml; charset=utf-8', SOAPAction: '' } ),
		redirects: 0,
		tags: { ep: 'sls-soap' },
	} );
	logoutMs.add( res.timings.duration );
	check( res, {
		'logout 200': ( r ) => r.status === 200,
		'logout Success': ( r ) => /StatusCode[^>]+Success/.test( r.body || '' ),
	} );
}

export function supportLogin() {
	// Proxied password logins under forced SSO: the VIP Support account gets
	// in, an ordinary admin with the right password does not (S8).
	const support = exec.scenario.iterationInTest % 2 === 0;
	const res = http.post( `${ BASE }/wp-login.php`, {
		log: support ? 'vip_perf_support' : 'perf-admin',
		pwd: support ? 'perf-support-pass' : 'perf-admin-pass',
		'wp-submit': 'Log In',
	}, {
		headers: headers( { 'X-Load-A8C-Proxied': '1' } ),
		redirects: 0,
		tags: { ep: support ? 'support-login' : 'support-refused' },
	} );
	supportMs.add( res.timings.duration, { ep: support ? 'support-login' : 'support-refused' } );
	if ( support ) {
		check( res, { 'support: VIP Support signs in': signedIn } );
	} else {
		check( res, { 'support: ordinary account refused': ( r ) => ! signedIn( r ) && /only available to VIP Support/.test( r.body || '' ) } );
	}
}

/**
 * One cookie-less start of a sign-in. The client key is the iteration number modulo CLIENTS, sent as X-Load-Client; the
 * load-only client mu-plugin (stack/client-mu-plugins/load-client.php, LOAD_CLIENT_HEADER=1) turns it into REMOTE_ADDR, so
 * the plugin's per-client budget sees CLIENTS addresses, not one. A fresh cookie jar each time: a cookie would make the
 * next start a reuse, which writes nothing and is not what the flood is about.
 */
export function flood() {
	const client = ( exec.scenario.iterationInTest % FLOOD_CLIENTS ) + 1;
	const res = http.get( `${ BASE }/sso/login/`, {
		headers: headers( { 'X-Load-Client': String( client ) } ),
		redirects: 0,
		jar: new http.CookieJar(),
		tags: { ep: 'start' },
	} );
	floodMs.add( res.timings.duration );
	const setCookie = [].concat( res.headers[ 'Set-Cookie' ] || [] ).join( '\n' );
	const value = ( setCookie.match( /__Host-vip_sso_sign_in=([^;\s]*)/ ) || [] )[ 1 ] || '';
	if ( res.status === 302 ) {
		floodStatus302.add( 1 );
		if ( /^v1\./.test( value ) ) {
			floodToken.add( 1 );
		} else if ( /^[0-9a-f]{64}$/.test( value ) ) {
			floodNonce.add( 1 );
		} else {
			floodNoCookie.add( 1 );
		}
	} else if ( res.status === 429 ) {
		floodStatus429.add( 1 );
	} else {
		floodStatusOther.add( 1 );
	}
}

export function browse() {
	const c = cookies[ exec.scenario.iterationInTest % cookies.length ];
	// Alternate a wp-admin screen and the front page: the admin screen runs
	// the platform's 2FA check, which consults the SAML session flag (H6).
	const path = exec.scenario.iterationInTest % 2 ? '/' : '/wp-admin/profile.php';
	const res = http.get( `${ BASE }${ path }`, {
		headers: headers( { Cookie: c.cookie } ),
		redirects: 0,
		tags: { ep: path === '/' ? 'front' : 'admin' },
	} );
	browseMs.add( res.timings.duration, { ep: path === '/' ? 'front' : 'admin' } );
	check( res, { 'browse 200': ( r ) => r.status === 200 } );
}

export function handleSummary( data ) {
	const out = __ENV.SUMMARY || 'k6-summary.json';
	return { [ out ]: JSON.stringify( data, null, 1 ) };
}
