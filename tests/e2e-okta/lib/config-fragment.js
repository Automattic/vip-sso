// @ts-check
// Prints PHP `define()` lines for run.sh, from the PA-140 state file. Values are
// IdP public data (issuer, URLs, signing certificate) and the group names.
//   node config-fragment.js idp <single|network>
//   node config-fragment.js rolemap <single|network|persite>
//   node config-fragment.js sp
const fs = require( 'fs' );
const path = require( 'path' );
const { loadState, activeCert, redirectSsoUrl, groupName } = require( './state' );

const php = ( s ) => `'${ String( s ).replace( /\\/g, '\\\\' ).replace( /'/g, "\\'" ) }'`;
const bare = ( pem ) => String( pem ).replace( /-----[^-]+-----/g, '' ).replace( /\s+/g, '' );

const [ , , cmd, arg ] = process.argv;
const { state, error } = loadState();
if ( ! state ) {
	console.error( error );
	process.exit( 1 );
}

const lines = [];
if ( 'idp' === cmd ) {
	const app = state.apps && state.apps[ arg ];
	if ( ! app ) {
		console.error( `no app "${ arg }" in the state file` );
		process.exit( 1 );
	}
	lines.push( `define( 'VIP_SAML_IDP_ENTITY_ID', ${ php( app.issuer ) } );` );
	lines.push( `define( 'VIP_SAML_IDP_SSO_URL', ${ php( redirectSsoUrl( app ) ) } );` );
	lines.push( `define( 'VIP_SAML_IDP_CERT', ${ php( bare( activeCert( app ) ) ) } );` );
	if ( app.sloUrl ) {
		lines.push( `define( 'VIP_SAML_IDP_SLO_URL', ${ php( app.sloUrl ) } );` );
	}
} else if ( 'rolemap' === cmd ) {
	const map = { [ groupName( state, 'editor' ) ]: 'editor', [ groupName( state, 'admin' ) ]: 'administrator' };
	if ( 'network' === arg ) {
		map[ groupName( state, 'super' ) ] = { network: [ 'superadmin' ] };
	}
	lines.push( `define( 'VIP_SAML_ROLE_MAP', ${ php( JSON.stringify( map ) ) } );` );
	lines.push( "define( 'VIP_SAML_MANAGE_ROLES', true );" );
} else if ( 'sp' === cmd ) {
	const dir = path.dirname( require( './state' ).STATE_PATH );
	lines.push( `define( 'VIP_SAML_SP_CERT', ${ php( bare( fs.readFileSync( path.join( dir, 'sp.crt' ), 'utf8' ) ) ) } );` );
	lines.push( `define( 'VIP_SAML_SP_KEY', ${ php( bare( fs.readFileSync( path.join( dir, 'sp.key' ), 'utf8' ) ) ) } );` );
} else {
	console.error( 'usage: config-fragment.js idp <app> | rolemap <single|network|persite> | sp' );
	process.exit( 2 );
}
console.log( lines.join( '\n' ) );
