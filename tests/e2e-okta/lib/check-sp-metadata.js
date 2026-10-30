// @ts-check
// Fails when a local instance's SP metadata disagrees with what PA-140 told Okta
// (entity ID and ACS). Local requests only.
//   node check-sp-metadata.js <app> <base-url>
const { loadState } = require( './state' );

( async () => {
	const [ , , key, base ] = process.argv;
	const { state, error } = loadState();
	if ( ! state || ! state.apps || ! state.apps[ key ] ) {
		console.error( error || `no app "${ key }" in the state file` );
		process.exit( 1 );
	}
	const host = new URL( base ).hostname;
	if ( 'localhost' !== host && ! host.endsWith( '.localhost' ) ) {
		console.error( 'check-sp-metadata only talks to localhost' );
		process.exit( 1 );
	}
	const xml = await ( await fetch( `${ base }/sso/metadata/` ) ).text();
	const entity = ( xml.match( /entityID="([^"]+)"/ ) || [] )[ 1 ];
	const acs = ( xml.match( /AssertionConsumerService[^>]*Location="([^"]+)"/ ) || [] )[ 1 ];
	const app = state.apps[ key ];
	const same = ( a, b ) => String( a || '' ).replace( /\/+$/, '' ) === String( b || '' ).replace( /\/+$/, '' );
	const problems = [];
	if ( app.spEntityId && ! same( entity, app.spEntityId ) ) {
		problems.push( `entity ID ${ entity } (state ${ app.spEntityId })` );
	}
	if ( app.spAcs && ! same( acs, app.spAcs ) ) {
		problems.push( `ACS ${ acs } (state ${ app.spAcs })` );
	}
	if ( problems.length ) {
		console.error( `SP metadata of ${ key } disagrees with the Okta app: ${ problems.join( '; ' ) }` );
		process.exit( 1 );
	}
	console.log( `SP metadata OK for ${ key }: ${ entity }` );
} )().catch( ( e ) => {
	console.error( `check-sp-metadata failed: ${ e.message }` );
	process.exit( 1 );
} );
