// @ts-check
// Reads the SP metadata a site serves at /sso/metadata/ (PA-vip-sso-155).
// Regex based, namespace-prefix tolerant, no XML library, like bin/okta-lib.mjs.
const fs = require( 'fs' );
const path = require( 'path' );
const { STATE_PATH } = require( './state' );

const tags = ( xml, name ) => [ ...xml.matchAll( new RegExp( `<(?:[\\w.-]+:)?${ name }\\b[^>]*>`, 'g' ) ) ].map( ( m ) => m[ 0 ] );
const attr = ( tag, name ) => ( tag.match( new RegExp( `\\b${ name }\\s*=\\s*"([^"]*)"` ) ) || [] )[ 1 ] || '';

/**
 * @param {string} xml Body of /sso/metadata/.
 * @return {{ entityId: string, acs: string[], sls: string[], hasSpDescriptor: boolean, hasIdpDescriptor: boolean, certs: string[] }}
 */
function parseSpMetadata( xml ) {
	const entity = tags( xml, 'EntityDescriptor' )[ 0 ] || '';
	const certs = [ ...xml.matchAll( /<(?:[\w.-]+:)?X509Certificate>([\s\S]*?)<\/(?:[\w.-]+:)?X509Certificate>/g ) ].map( ( m ) => m[ 1 ].replace( /\s+/g, '' ) );
	return {
		entityId: attr( entity, 'entityID' ),
		acs: tags( xml, 'AssertionConsumerService' ).map( ( t ) => attr( t, 'Location' ) ),
		sls: tags( xml, 'SingleLogoutService' ).map( ( t ) => attr( t, 'Location' ) ),
		hasSpDescriptor: tags( xml, 'SPSSODescriptor' ).length > 0,
		hasIdpDescriptor: tags( xml, 'IDPSSODescriptor' ).length > 0,
		certs,
	};
}

/** The SP certificate run.sh hands every instance (bare base64), or '' when .state/sp.crt does not exist. */
function spCertBody() {
	const file = path.join( path.dirname( STATE_PATH ), 'sp.crt' );
	return fs.existsSync( file ) ? fs.readFileSync( file, 'utf8' ).replace( /-----[^-]+-----/g, '' ).replace( /\s+/g, '' ) : '';
}

module.exports = { parseSpMetadata, spCertBody };
