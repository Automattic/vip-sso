// @ts-check
// Group membership changes for the role re-sync cases. PA-140's okta.mjs does
// not move users between groups. Only https://$OKTA_ORG_HOST is ever called, with
// OKTA_API_TOKEN from the environment; neither the token nor a response body
// is logged or put in an error.
//
//   GET    /api/v1/users/{login}                  resolve a user id (when the state has none)
//   PUT    /api/v1/groups/{gid}/users/{uid}       add a member
//   DELETE /api/v1/groups/{gid}/users/{uid}       remove a member
const { sleep } = require( './stack' );
const { GROUP_KEYS } = require( './state' );

const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:okta|oktapreview)\.com$/;

async function call( method, apiPath ) {
	const host = String( process.env.OKTA_ORG_HOST || '' ).toLowerCase();
	const token = process.env.OKTA_API_TOKEN || '';
	if ( ! HOST_RE.test( host ) || ! token ) {
		throw new Error( 'OKTA_ORG_HOST (an okta.com or oktapreview.com host) and OKTA_API_TOKEN are required' );
	}
	const response = await fetch( `https://${ host }${ apiPath }`, {
		method,
		headers: { Authorization: `SSWS ${ token }`, Accept: 'application/json' },
	} );
	if ( 401 === response.status || 403 === response.status ) {
		throw new Error( 'Okta: token rejected or lacks permission' );
	}
	if ( ! response.ok ) {
		throw new Error( `Okta API ${ method } ${ apiPath.replace( /\/users\/[^/]+$/, '/users/<id>' ) } answered ${ response.status }` );
	}
	return 204 === response.status ? null : response.json();
}

async function userId( state, role ) {
	const user = state.users[ role ];
	if ( user.id ) {
		return user.id;
	}
	return ( await call( 'GET', `/api/v1/users/${ encodeURIComponent( user.login ) }` ) ).id;
}

/**
 * Make the user a member of exactly the named e2e groups (keys admin, editor,
 * super) and of none of the other e2e groups. Idempotent.
 *
 * @param {any} state
 * @param {string} role   Test user key.
 * @param {string[]} keep Group keys to be a member of.
 */
async function setUserGroups( state, role, keep ) {
	const uid = await userId( state, role );
	for ( const key of GROUP_KEYS ) {
		const group = state.groups && state.groups[ key ];
		if ( ! group || ! group.id ) {
			throw new Error( `the state file has no group id for "${ key }"` );
		}
		await call( keep.includes( key ) ? 'PUT' : 'DELETE', `/api/v1/groups/${ group.id }/users/${ uid }` );
	}
	await sleep( 1500 ); // let the group change reach the next assertion
}

module.exports = { setUserGroups };
