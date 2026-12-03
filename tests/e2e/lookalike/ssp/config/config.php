<?php
/**
 * SimpleSAMLphp configuration for the look-alike IdP (PA-vip-sso-186).
 *
 * Minimal on purpose: only what a hosted IdP with a static user list needs. The
 * admin module is off, nothing is stored, errors go to the container log. The salt
 * is a fixed test value: the IdP only ever runs inside the e2e stack.
 */
$config = array(
	'baseurlpath'           => 'simplesaml/',
	'application'           => array( 'baseURL' => '' ),
	'certdir'               => 'cert/',
	'loggingdir'            => 'log/',
	'datadir'               => 'data/',
	'tempdir'               => '/tmp/simplesaml',

	'technicalcontact_name'  => 'e2e look-alike IdP',
	'technicalcontact_email' => 'lookalike@example.test',
	'secretsalt'             => 'e2e-lookalike-fixed-test-salt-not-a-secret',
	'auth.adminpassword'     => '',
	'admin.protectindexpage' => true,
	'admin.protectmetadata'  => false,

	'timezone'              => 'UTC',
	'logging.level'         => 5,
	'logging.handler'       => 'errorlog',
	'logging.processname'   => 'lookalike-idp',
	'showerrors'            => true,
	'errorreporting'        => true,
	'debug'                 => array( 'saml' => false, 'backtraces' => true, 'validatexml' => false ),

	'store.type'            => 'phpsession',
	'session.cookie.name'   => 'LookalikeSession',
	'session.cookie.secure' => false,
	'session.duration'      => 3600,
	'session.phpsession.cookiename' => 'LookalikePHPSession',

	'language.available'    => array( 'en' ),
	'language.default'      => 'en',
	'theme.use'             => 'default',

	'enable.saml20-idp'     => true,
	'enable.shib13-idp'     => false,

	'metadata.sources'      => array( array( 'type' => 'flatfile' ) ),

	'module.enable'         => array(
		'core'        => true,
		'saml'        => true,
		'exampleauth' => true,
		'admin'       => false,
	),

	// No filter adds attributes behind the user list's back (no TargetedID, no
	// attribute limit): each IdP releases exactly what its user record holds.
	'authproc.idp'          => array(),
);
