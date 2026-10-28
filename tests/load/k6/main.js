// VIP SSO load scenarios. One entry point; SCENARIO picks the workload and
// bin/run.sh drives the checkpoint ramp by calling this once per checkpoint.
//
//   SCENARIO=login   POOL=s1.txt RATE=20 DURATION=120s   sign-in storm (S1, S2, S3, S6, S8)
//   SCENARIO=race    POOL=race.txt COPIES=8               same response posted by COPIES VUs at once (S5)
//   SCENARIO=bindrace POOL=bind-B.txt GROUP=4 RACE_GROUPS=100 SHAPE=B   one batch of GROUP responses per group at once (S10)
//   SCENARIO=logout  POOL=s4.txt RATE=5 DURATION=60s      SOAP back-channel logout (S4)
//   SCENARIO=browse  COOKIES=cookies-single.json RATE=50  signed-in browsing (S7)
//   SCENARIO=support POOL=s1.txt RATE=20                   S1 storm + proxied VIP Support / ordinary password logins (S8)
//   SCENARIO=soak    POOL=... COOKIES=... RATE=.. BROWSE_RATE=.. DURATION=45m (S9)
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

const messages = [ 'login', 'race', 'bindrace', 'logout', 'soak', 'support' ].includes( SCENARIO ) ? pool( __ENV.POOL ) : null;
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
