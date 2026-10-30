// @ts-check
// WP-CLI, audit-log and option helpers bound to this suite's compose project.
// tests/e2e/specs/helpers.js hard-codes the Keycloak compose file, so these are
// the same helpers pointed at `e2e-okta`.
const path = require( 'path' );
const { execSync } = require( 'child_process' );

const PROJECT = 'e2e-okta';
const COMPOSE = path.join( __dirname, '..', 'docker-compose.yml' );
const DC = `docker compose -p ${ PROJECT } -f "${ COMPOSE }"`;

const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );

/** Run wp-cli in a cli sidecar; stdout and stderr merged. */
function wp( service, args ) {
	return execSync( `${ DC } exec -T ${ service } wp --path=/var/www/html --allow-root ${ args } 2>&1`, { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ] } );
}

/** Like wp(), for commands that may fail. */
function wpResult( service, args ) {
	try {
		return { code: 0, out: wp( service, args ) };
	} catch ( e ) {
		return { code: e.status, out: `${ e.stdout || '' }${ e.stderr || '' }` };
	}
}

function lastLine( out ) {
	return out.trim().split( '\n' ).pop().trim();
}

/** `wp option update <name>` with the value on stdin, so XML and quotes survive. */
function setOption( service, siteFlag, name, value, extra = '' ) {
	execSync( `${ DC } exec -T ${ service } wp --path=/var/www/html --allow-root ${ siteFlag } option update ${ name } ${ extra }`, { input: value, encoding: 'utf8', stdio: [ 'pipe', 'pipe', 'pipe' ] } );
}

/** Per-request VIP_SAML_* overrides (fixture client-mu-env-override.php). */
function setEnvOverrides( service, obj ) {
	setOption( service, '', 'e2e_env_overrides', JSON.stringify( obj ), '--format=json' );
}

function clearEnvOverrides( service ) {
	wpResult( service, 'option delete e2e_env_overrides' );
}

/** The plugin's structured audit lines a web container has logged, in order. */
function auditEvents( service ) {
	const raw = execSync( `${ DC } logs --no-color --no-log-prefix ${ service } 2>&1`, { encoding: 'utf8', stdio: [ 'ignore', 'pipe', 'pipe' ], maxBuffer: 64 * 1024 * 1024 } );
	const events = [];
	for ( const match of raw.matchAll( /vip-sso audit (\{.*?\})(?:, referer: .*)?$/gm ) ) {
		events.push( JSON.parse( match[ 1 ] ) );
	}
	return events;
}

/** Audit lines logged after `before` (a length taken earlier), once the log driver has caught up. */
async function eventsSince( service, before ) {
	await sleep( 1500 );
	return auditEvents( service ).slice( before );
}

function deleteWpUser( service, email, network ) {
	wpResult( service, `user delete ${ email } ${ network ? '--network ' : '' }--yes` );
}

module.exports = { PROJECT, COMPOSE, sleep, wp, wpResult, lastLine, setOption, setEnvOverrides, clearEnvOverrides, auditEvents, eventsSince, deleteWpUser };
