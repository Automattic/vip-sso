<?php
/**
 * Upstream contract check.
 *
 * The VIP layer talks to wp-simple-saml exclusively through the hooks and
 * entry points listed here. This script scans the vendored upstream source
 * and fails (exit 1) if any of them disappear, so a version bump of
 * humanmade/wp-simple-saml turns into a red CI run instead of a broken
 * login flow in production.
 *
 * Run: php bin/check-upstream-contract.php [path-to-upstream]
 */

$upstream = $argv[1] ?? dirname( __DIR__ ) . '/vendor/humanmade/wp-simple-saml';

if ( ! is_dir( $upstream ) ) {
	fwrite( STDERR, "Upstream not found at {$upstream}. Run composer install first.\n" );
	exit( 2 );
}

// Hooks the VIP layer attaches to (filters and actions).
$required_hooks = [
	'wpsimplesaml_config',
	'wpsimplesaml_force',
	'wpsimplesaml_log_in_link',
	'wpsimplesaml_allowed_hosts',
	'wpsimplesaml_attribute_mapping',
	'wpsimplesaml_manage_roles',
	'wpsimplesaml_map_role',
	'wpsimplesaml_add_users_to_site',
	'wpsimplesaml_user_created',
	'wpsimplesaml_idp_metadata_xml_path',
	'wpsimplesaml_idp_metadata_xml',
	'wpsimplesaml_idp_metadata',
	'wpsimplesaml_network_activated',
	'wpsimplesaml_match_user',
	'wpsimplesaml_cross_sso_form_inputs',
];

// Structural expectations: endpoint registration and bootstrap entry.
$required_strings = [
	"add_rewrite_endpoint( 'sso'"     => 'sso rewrite endpoint registration',
	'function instance('              => 'HumanMade\\SimpleSaml\\instance() factory',
	'function bootstrap('             => 'HumanMade\\SimpleSaml\\bootstrap() entry',
	'wpsimplesaml_action_'            => 'dynamic sso action dispatch',
	// src/namespace.php removes this callback from wpsimplesaml_user_created;
	// if upstream renames it, the remove_action() silently no-ops and two role
	// implementations run again.
	'function map_user_roles('        => 'HumanMade\\SimpleSaml\\map_user_roles() (removed and replaced by the VIP layer)',
	// src/support.php unhooks this for proxied VIP Support logins; a rename
	// would silently lock support out of forced-SSO sites again.
	"add_action( 'wp_authenticate', __NAMESPACE__ . '\\\\authenticate_with_sso' )" => 'HumanMade\\SimpleSaml\\authenticate_with_sso() on wp_authenticate/10 (Support\\allow_vip_support_login() unhooks it; Security\\start_bound_sign_in_from_forced_login() and SpSigningKey\\sign_upstream_forced_start() run at 9 only while it is hooked)',
	// src/sign-in-binding.php starts bound sign-ins at priority 9 and stands
	// down when upstream's login callback is unhooked; a rename would make
	// has_action() report it gone and quietly disable the binding's start.
	"add_action( 'wpsimplesaml_action_login', __NAMESPACE__ . '\\\\action_login' )" => 'HumanMade\\SimpleSaml\\action_login() on wpsimplesaml_action_login/10 (Security\\start_bound_sign_in_from_login_action() and SpSigningKey\\sign_upstream_login_start() run at 9 only while it is hooked)',
	// Why php-saml's rejectUnsolicitedResponsesWithInResponseTo stays off:
	// upstream passes no request ID, so the flag would refuse every
	// SP-initiated sign-in. Revisit if upstream starts passing one.
	'$saml->processResponse();'        => 'process_response() calls processResponse() with no request ID (src/sign-in-binding.php keeps rejectUnsolicitedResponsesWithInResponseTo off)',
	"do_action( 'wpsimplesaml_action_' . \$action )" => 'dynamic endpoint dispatch (Security\\action_sls() hooks wpsimplesaml_action_sls)',
	"'url' => \$sp_base_url . 'sls'"   => 'SP metadata advertises /sso/sls (the endpoint action_sls() serves)',
	// Admin\label_upstream_fields() sets label_for on these registered
	// fields, keyed by section and field id, and relies on each control's
	// id matching its field id. A rename leaves the controls unlabelled.
	"'sso_settings',"                  => "upstream settings section id 'sso_settings' (Admin\\label_upstream_fields())",
	'name="sso_enabled" id="sso_enabled"'                     => 'SSO Status select id (Admin\\label_upstream_fields())',
	'name="sso_sp_base" id="sso_sp_base"'                     => 'SSO Base URL input id (Admin\\label_upstream_fields())',
	'name="sso_idp_metadata" id="sso_idp_metadata"'           => 'IdP Metadata textarea id (Admin\\label_upstream_fields())',
	'name="sso_role_management" id="sso_role_management"'     => 'SSO Role Management select id (Admin\\label_upstream_fields())',
	'name="sso_whitelisted_hosts" id="sso_whitelisted_hosts"' => 'delegation hosts input id (Admin\\label_upstream_fields())',
	"add_settings_field( 'sso_debug'"                         => "SSO Debug via Cookies field id 'sso_debug' (Admin\\label_upstream_fields() swaps its renderer for a disabled one)",
	// Admin\check_idp_metadata() hooks the option's pre_update filters.
	"register_setting( \$settings_section, 'sso_idp_metadata' )" => "IdP metadata stored in option 'sso_idp_metadata' (Admin\\check_idp_metadata())",
	"update_site_option( 'sso_idp_metadata'"                  => "network IdP metadata saved with update_site_option (Admin\\check_idp_metadata())",
	// src/delegation.php wraps upstream's cross-site forwarding page: it
	// repeats cross_site_sso()'s test through these two helpers, runs just
	// before it on the verify/login actions, and finds its form by id.
	'function get_redirection_url('    => 'HumanMade\\SimpleSaml\\get_redirection_url() (Delegation\\is_forwarding())',
	'function get_blog_id('            => 'HumanMade\\SimpleSaml\\get_blog_id() (Delegation\\is_forwarding())',
	"add_action( 'wpsimplesaml_action_verify', __NAMESPACE__ . '\\\\cross_site_sso' )" => 'cross_site_sso() on wpsimplesaml_action_verify at priority 10 (Delegation\\start_document() runs at 9)',
	'id="sso_form"'                   => 'forwarding form id sso_form (Delegation\\wrap_document())',
	// Preflight\custom_sso_base() reads the SSO Base URL from the option
	// upstream stores it in (a network option in network mode, the way
	// Admin\get_sso_settings() reads it), and Preflight\check_sp_endpoints()
	// expects the UI builder to put the ACS URL at that base plus sso/verify.
	"array_map( 'get_site_option', array_keys( \$options )" => 'network-wide SSO settings, including sso_sp_base, are network options (Preflight\\custom_sso_base(), Security\\upstream_option())',
	"array_map( 'get_option', array_keys( \$options )" => 'single-site SSO settings, including sso_sp_base, are site options (Preflight\\custom_sso_base(), Security\\upstream_option())',
	"register_setting( \$settings_section, 'sso_sp_base'" => "SSO Base URL stored in option 'sso_sp_base' (Preflight\\custom_sso_base())",
	// Security\force_sso() computes forced SSO from the saved SSO Status as
	// well as the value upstream's filter_forced_sso() hands it (upstream
	// turns that off for proxied requests and the sso_debug cookie), so it
	// depends on the option name, on 'force' being the Force Redirect value,
	// and on sso_debug being the cookie option that the settings screen and
	// preflight report as ignored.
	"register_setting( \$settings_section, 'sso_enabled'" => "SSO Status stored in option 'sso_enabled' (Security\\saved_sso_status())",
	"update_site_option( 'sso_enabled'"                     => "network SSO Status saved with update_site_option (Security\\saved_sso_status())",
	"'force' => esc_html__( 'Force Redirect'"               => "'force' is the Force Redirect value of SSO Status (Security\\force_sso())",
	"register_setting( \$settings_section, 'sso_debug'"     => "SSO Debug via Cookies stored in option 'sso_debug' (Security\\sso_debug_enabled())",
	"update_site_option( 'sso_debug'"                       => "network SSO Debug via Cookies saved with update_site_option (Security\\sso_debug_enabled())",
	"'url' => \$sp_base_url . 'verify'" => 'UI builder ACS URL is the SSO Base URL plus sso/verify (Preflight\\check_sp_endpoints())',
	// src/sp-metadata.php serves SP-only metadata one priority ahead of
	// upstream's endpoint(), and builds the same sp block upstream's UI
	// builder does, so the document matches the config once an IdP is saved.
	"add_action( 'template_redirect', __NAMESPACE__ . '\\\\endpoint', 9 )" => 'endpoint() on template_redirect/9 (Config\\serve_sp_metadata_without_idp() runs at 8)',
	"'entityId'                 => \$sp_home_url," => 'UI builder SP entity ID is the SSO Base URL (Config\\sp_only_config())',
	// Config\idp_metadata_xml() is hooked one priority later than upstream's
	// paste-box callback (Config\IDP_METADATA_XML_PRIORITY, 11), so it sees
	// the stored document and can replace one the parser cannot read. The
	// needle ends at the closing parenthesis: no priority argument, so the
	// default, 10. A priority added here, or a rename, fails the check
	// (verify 0.12.1 r3 V3-02).
	"add_filter( 'wpsimplesaml_idp_metadata_xml', __NAMESPACE__ . '\\\\get_config_from_db' );" => 'Admin\\get_config_from_db() on wpsimplesaml_idp_metadata_xml at the default priority, 10 (Config\\idp_metadata_xml() runs at 11, after it; Config\\apply_filters_with_direct_paste_box() swaps it in place)',
];

$source = '';

// Skip upstream's own nested vendor dir (php-saml etc.), but only that one;
// the upstream package itself legitimately lives under OUR vendor/.
$upstream_vendor = rtrim( $upstream, '/' ) . '/vendor/';

$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $upstream ) );

foreach ( $iterator as $file ) {
	if ( $file->isFile()
		&& 'php' === $file->getExtension()
		&& 0 !== strpos( $file->getPathname(), $upstream_vendor )
	) {
		$source .= file_get_contents( $file->getPathname() );
	}
}

if ( '' === $source ) {
	fwrite( STDERR, "No upstream PHP source found under {$upstream}.\n" );
	exit( 2 );
}

$missing = [];

foreach ( $required_hooks as $hook ) {
	if ( false === strpos( $source, "'" . $hook . "'" ) && false === strpos( $source, '"' . $hook . '"' ) ) {
		$missing[] = "hook: {$hook}";
	}
}

foreach ( $required_strings as $needle => $label ) {
	if ( false === strpos( $source, $needle ) ) {
		$missing[] = "structure: {$label}";
	}
}

// Users\reapply_roles_on_login() (src/users.php) depends on
// wpsimplesaml_match_user dispatching on every authentication, before the
// new-user-creation branch, so existing users reach it. Approximated by
// requiring the two dispatch sites (apply_filters / do_action, not the
// add_action() registration) to keep their order, scoped to the one file
// that owns both so directory iteration order cannot affect the result.
// Whitespace-tolerant; a missing dispatch site is a failure, not a pass.
$flow_file = rtrim( $upstream, '/' ) . '/inc/namespace.php';
$flow      = is_file( $flow_file ) ? (string) file_get_contents( $flow_file ) : '';

$match_user_call   = preg_match( '/apply_filters\s*\(\s*[\'"]wpsimplesaml_match_user[\'"]/', $flow, $m1, PREG_OFFSET_CAPTURE ) ? $m1[0][1] : false;
$user_created_call = preg_match( '/do_action\s*\(\s*[\'"]wpsimplesaml_user_created[\'"]/', $flow, $m2, PREG_OFFSET_CAPTURE ) ? $m2[0][1] : false;

if ( false === $match_user_call || false === $user_created_call ) {
	$missing[] = 'order: could not locate both dispatch sites (apply_filters wpsimplesaml_match_user / do_action wpsimplesaml_user_created) in inc/namespace.php - the ordering the VIP layer depends on can no longer be verified';
} elseif ( $match_user_call > $user_created_call ) {
	$missing[] = 'order: wpsimplesaml_match_user now dispatches after wpsimplesaml_user_created - Users\\reapply_roles_on_login() (src/users.php) assumes it fires first, unconditionally, for every login';
}

// Security\require_assertion_binding() (src/audience-binding.php) and
// Security\reject_replayed_assertion() read the Response php-saml has just
// validated, through the instance, from wpsimplesaml_match_user: the filter
// must be dispatched after processResponse(), never before.
$process_call = preg_match( '/\$saml->processResponse\s*\(/', $flow, $m3, PREG_OFFSET_CAPTURE ) ? $m3[0][1] : false;

if ( false === $process_call || false === $match_user_call ) {
	$missing[] = 'order: could not locate both $saml->processResponse() and apply_filters wpsimplesaml_match_user in inc/namespace.php - the ordering the VIP layer depends on can no longer be verified';
} elseif ( $process_call > $match_user_call ) {
	$missing[] = 'order: wpsimplesaml_match_user now dispatches before processResponse() - Security\\require_assertion_binding() and Security\\reject_replayed_assertion() read the validated response there';
}

// SpSigningKey\sign_upstream_login_start() and sign_upstream_forced_start()
// (src/sp-signing-key.php, 0.15.1) sign the AuthnRequest upstream builds in
// Auth::login(), just ahead of action_login() and authenticate_with_sso(). A
// third call to login() in upstream would send an unsigned request while the
// SP metadata says AuthnRequestsSigned="true", so upstream must call it
// exactly twice, once inside each of those two functions, on instance().
$login_calls = preg_match_all( '/->login\s*\(/', $source );
$login_sites = [ 'action_login', 'authenticate_with_sso' ];

if ( 2 !== $login_calls ) {
	$missing[] = "login: upstream calls ->login( {$login_calls} times, not 2 - SpSigningKey signs only the starts in action_login() and authenticate_with_sso(); hook every new call site before the managed signing key so no AuthnRequest goes out unsigned";
}

foreach ( $login_sites as $login_site ) {
	if ( ! preg_match( '/function\s+' . $login_site . '\s*\(\)\s*\{(?:(?!\nfunction\s).)*?instance\(\)->login\s*\(/s', $flow ) ) {
		$missing[] = "login: {$login_site}() in inc/namespace.php no longer calls instance()->login( - SpSigningKey signs the request on the instance it is about to call";
	}
}

// src/upstream-cli.php removes `wp simple-saml response` (its decode
// subcommand loads pasted XML with a bare loadXML()) by hooking WP-CLI's
// add_command events for exactly that name. If upstream moves the command
// file or renames the registration, the hook matches nothing and the command
// comes back unnoticed, so both are checked by path and by exact call.
$response_file = rtrim( $upstream, '/' ) . '/inc/class-response-command.php';
$plugin_file   = rtrim( $upstream, '/' ) . '/plugin.php';
$plugin        = is_file( $plugin_file ) ? (string) file_get_contents( $plugin_file ) : '';

if ( ! is_file( $response_file ) ) {
	$missing[] = "cli: {$response_file} is missing - src/upstream-cli.php removes `wp simple-saml response` by name; find where upstream moved that command and update the removal";
}

if ( ! preg_match( '/WP_CLI::add_command\(\s*\'simple-saml response\',\s*\'HumanMade\\\\\\\\SimpleSaml\\\\\\\\Response_Command\'\s*\)/', $plugin ) ) {
	$missing[] = "cli: {$plugin_file} no longer calls WP_CLI::add_command( 'simple-saml response', 'HumanMade\\\\SimpleSaml\\\\Response_Command' ) - src/upstream-cli.php hooks before_/after_add_command:simple-saml response and would no longer remove it";
}

// php-saml members the VIP layer uses: every `$auth->method()` in src/ on the
// Auth instance upstream builds, and what src/ calls or reads
// on Settings, LogoutRequest, LogoutResponse, and the static Utils and
// IdPMetadataParser. php-saml is upstream's dependency, not ours: a bump of
// wp-simple-saml can move it to a release that renames one, and a call to a
// member that is gone is a fatal error in the middle of a sign-in or a logout.
// Each is pinned by its declaration in the class file.
// tests/UpstreamContractPhpSamlTest.php fails when src/ uses a member of these
// classes that is not listed here.
$required_php_saml_methods = [
	'src/Saml2/Auth.php' => [
		// The message php-saml just validated, relied on:
		// without it the checks would read nothing and refuse (or, for
		// logout, skip) every message.
		'public function getLastResponseXML('           => 'OneLogin\\Saml2\\Auth::getLastResponseXML() (the validated Response the Recipient, replay, identity and logout checks read)',
		'public function getLastRequestXML('            => 'OneLogin\\Saml2\\Auth::getLastRequestXML() (the LogoutRequest the logout handlers read, src/security.php)',
		'public function getLastRequestID('             => 'OneLogin\\Saml2\\Auth::getLastRequestID() (the AuthnRequest ID a bound sign-in remembers, src/sign-in-binding.php, and the LogoutRequest ID a logout records, src/security.php)',
		'public function getLastAssertionId('           => 'OneLogin\\Saml2\\Auth::getLastAssertionId() (the assertion ID replay protection claims, Security\\reject_replayed_assertion())',
		'public function getLastAssertionNotOnOrAfter(' => 'OneLogin\\Saml2\\Auth::getLastAssertionNotOnOrAfter() (how long a replay claim is kept, Security\\assertion_valid_until())',
		'public function getLastErrorException('        => 'OneLogin\\Saml2\\Auth::getLastErrorException() (the fixed refusal code the sign-in and logout audit lines name, src/security.php)',
		'public function getErrors('                    => 'OneLogin\\Saml2\\Auth::getErrors() (whether php-saml accepted a logout message, src/security.php)',
		'public function getSettings('                  => 'OneLogin\\Saml2\\Auth::getSettings() (the SP and IdP data the audience, signature and logout checks read)',
		'public function getNameId('                    => 'OneLogin\\Saml2\\Auth::getNameId() (the NameID the identity binding and the session index read)',
		'public function getAttributes('                => 'OneLogin\\Saml2\\Auth::getAttributes() (the validated attributes the binding subject and the attribute-name aliases read, Identity\\asserted_attributes())',
		'public function getNameIdFormat('              => 'OneLogin\\Saml2\\Auth::getNameIdFormat() (transient NameIDs are never bound, src/identity.php)',
		'public function getSessionIndex('              => 'OneLogin\\Saml2\\Auth::getSessionIndex() (the IdP session a single logout names, src/security.php)',
		'public function getSLOurl('                    => 'OneLogin\\Saml2\\Auth::getSLOurl() (whether the IdP has a logout service, src/security.php)',
		'public function login('                        => 'OneLogin\\Saml2\\Auth::login() (the bound sign-in start, src/sign-in-binding.php)',
		// Sending a browser's outstanding AuthnRequest again builds the redirect the way login() does.
		'public function getSSOurl('                    => 'OneLogin\\Saml2\\Auth::getSSOurl() (where an outstanding AuthnRequest is sent again, Security\\reusable_sign_in_url())',
		'public function buildRequestSignature('        => 'OneLogin\\Saml2\\Auth::buildRequestSignature() (the signature of an AuthnRequest sent again on a site that signs its requests, Security\\reusable_sign_in_url())',
		'public function redirectTo('                   => 'OneLogin\\Saml2\\Auth::redirectTo() (the redirect URL of an AuthnRequest sent again, Security\\reusable_sign_in_url())',
		'public function logout('                       => 'OneLogin\\Saml2\\Auth::logout() (SP-initiated single logout, src/security.php)',
		'public function processSLO('                   => 'OneLogin\\Saml2\\Auth::processSLO() (front-channel logout messages at /sso/sls, src/security.php)',
		'public function buildResponseSignature('       => 'OneLogin\\Saml2\\Auth::buildResponseSignature() (the signed LogoutResponse, src/security.php)',
	],
	'src/Saml2/Settings.php' => [
		'public function __construct('                  => 'OneLogin\\Saml2\\Settings::__construct() (new Settings( $config ) in Preflight and Config, and the validation-only copy src/sp-metadata.php builds)',
		'private $_sp = array();'                                  => 'OneLogin\\Saml2\\Settings::$_sp (the property Security\\use_settings_private_key() sets through reflection so php-saml decrypts with the previous managed key during a rotation overlap, and SpSigningKey\\use_for_signing() sets to hand php-saml the managed signing key; a rename or removal refuses those sign-ins as decryption_failed and sends every request unsigned)',
		'private $_security = array();'                            => 'OneLogin\\Saml2\\Settings::$_security (the property Security\\settings_with_message_signature_verified() reads and sets through reflection, and SpSigningKey\\use_for_signing() and force_unsigned() set; a rename or removal turns the logout signature check into a refusal of every message and sends every request unsigned)',
		'public function getIdPData('                   => 'OneLogin\\Saml2\\Settings::getIdPData() (the IdP entity ID, certificates and endpoints every identity, logout and signature check reads)',
		'public function getIdPSLOResponseUrl('         => 'OneLogin\\Saml2\\Settings::getIdPSLOResponseUrl() (whether the IdP has a logout response endpoint, src/security.php)',
		'public function getSPData('                    => 'OneLogin\\Saml2\\Settings::getSPData() (the SP entity ID, ACS and logout URLs the audience and Destination checks read)',
		'public function getSPMetadata('                => 'OneLogin\\Saml2\\Settings::getSPMetadata() (the SP metadata document, src/sp-metadata.php and src/preflight.php)',
		'public function getSPcert('                    => 'OneLogin\\Saml2\\Settings::getSPcert() (the signing certificate a signed LogoutResponse carries, src/security.php)',
		'public function getSPkey('                     => 'OneLogin\\Saml2\\Settings::getSPkey() (the key that decrypts an encrypted NameID and signs a LogoutResponse, src/security.php)',
		'public function getSecurityData('              => 'OneLogin\\Saml2\\Settings::getSecurityData() (the signature and algorithm policy the logout and preflight checks read)',
		'public function isDebugActive('                => 'OneLogin\\Saml2\\Settings::isDebugActive() (whether php-saml error detail is on, src/security.php)',
		'public function isStrict('                     => 'OneLogin\\Saml2\\Settings::isStrict() (whether php-saml validates strictly, src/preflight.php)',
		'public function validateMetadata('             => 'OneLogin\\Saml2\\Settings::validateMetadata() (the check on a generated SP metadata document, src/sp-metadata.php)',
	],
	'src/Saml2/LogoutRequest.php' => [
		'public function __construct('                  => 'OneLogin\\Saml2\\LogoutRequest::__construct() (the LogoutRequest the logout handlers build from the verified bytes, src/security.php)',
		'public $id;'                                   => 'OneLogin\\Saml2\\LogoutRequest::$id (the request ID the LogoutResponse answers, src/security.php)',
		'public static function getNameIdData('         => 'OneLogin\\Saml2\\LogoutRequest::getNameIdData() (the NameID and format a logout request names, src/security.php)',
		'public function isValid('                      => 'OneLogin\\Saml2\\LogoutRequest::isValid() (php-saml own validation of a LogoutRequest, src/security.php)',
		'public function getErrorException('            => 'OneLogin\\Saml2\\LogoutRequest::getErrorException() (the refusal reason a rejected LogoutRequest audit line names, src/security.php)',
		'public function getXML('                       => 'OneLogin\\Saml2\\LogoutRequest::getXML() (the request bytes php-saml processed, compared with the bytes the signature covered, src/security.php)',
	],
	'src/Saml2/LogoutResponse.php' => [
		'public function __construct('                  => 'OneLogin\\Saml2\\LogoutResponse::__construct() (a received LogoutResponse the verifier reads, and the one a logout request is answered with, src/security.php)',
		'public function isValid('                      => 'OneLogin\\Saml2\\LogoutResponse::isValid() (php-saml own validation of a LogoutResponse, src/security.php)',
		'public function getErrorException('            => 'OneLogin\\Saml2\\LogoutResponse::getErrorException() (the refusal reason a rejected LogoutResponse audit line names, src/security.php)',
		'public function getXML('                       => 'OneLogin\\Saml2\\LogoutResponse::getXML() (the response bytes php-saml processed, src/security.php)',
		'public function getIssuer('                    => 'OneLogin\\Saml2\\LogoutResponse::getIssuer() (the issuer the post-logout checks match to the IdP, src/security.php)',
		'public function getStatus('                    => 'OneLogin\\Saml2\\LogoutResponse::getStatus() (the status code the post-logout checks require, src/security.php)',
		'public function build('                        => 'OneLogin\\Saml2\\LogoutResponse::build() (builds the LogoutResponse that answers an IdP logout request, src/security.php)',
		'public function getResponse('                  => 'OneLogin\\Saml2\\LogoutResponse::getResponse() (the encoded response sent back, src/security.php)',
	],
	'src/Saml2/Utils.php' => [
		'public static function addSign('               => 'OneLogin\\Saml2\\Utils::addSign() (signs the LogoutResponse, src/security.php)',
		'public static function formatCert('            => 'OneLogin\\Saml2\\Utils::formatCert() (certificate normalization, src/preflight.php and src/sp-metadata.php)',
		'public static function formatPrivateKey('      => 'OneLogin\\Saml2\\Utils::formatPrivateKey() (private key normalization, src/preflight.php and src/sp-metadata.php)',
		'public static function getSelfRoutedURLNoQuery(' => 'OneLogin\\Saml2\\Utils::getSelfRoutedURLNoQuery() (the RelayState of a reused sign-in start, src/sign-in-binding.php)',
		'public static function loadXML('               => 'OneLogin\\Saml2\\Utils::loadXML() (the hardened XML loader every message parse goes through; the one place src/ reads untrusted XML)',
		'public static function parseSAML2Time('        => 'OneLogin\\Saml2\\Utils::parseSAML2Time() (the NotOnOrAfter and IssueInstant reads, src/security.php)',
		'public static function redirect('              => 'OneLogin\\Saml2\\Utils::redirect() (builds the HTTP-Redirect logout response URL, src/security.php)',
		'public static function validateBinarySign('    => 'OneLogin\\Saml2\\Utils::validateBinarySign() (the HTTP-Redirect signature check on logout messages, src/security.php)',
		'public static function validateSign('          => 'OneLogin\\Saml2\\Utils::validateSign() (the XML signature check on logout messages and assertions, src/security.php)',
	],
	'src/Saml2/IdPMetadataParser.php' => [
		'public static function parseXML('              => 'OneLogin\\Saml2\\IdPMetadataParser::parseXML() (the metadata readability test and the IdP read, src/admin.php and src/config.php)',
		'public static function parseFileXML('          => 'OneLogin\\Saml2\\IdPMetadataParser::parseFileXML() (the metadata file readability test, src/config.php)',
	],
];

// Installed beside upstream (Composer: the copy the autoloader loads), nested
// under it, or in this project's own vendor/ when the upstream path is a bare
// clone. Beside comes first: wp-simple-saml 0.5.5 ships a dead php-saml 3.0.2
// under its own vendor/ (bin/build.sh strips it), which lacks members the
// plugin calls (Settings::getIdPSLOResponseUrl()) and must not be the one
// pinned.
$php_saml = null;

foreach ( [ dirname( rtrim( $upstream, '/' ), 2 ) . '/onelogin/php-saml', rtrim( $upstream, '/' ) . '/vendor/onelogin/php-saml', dirname( __DIR__ ) . '/vendor/onelogin/php-saml' ] as $candidate ) {
	if ( is_dir( $candidate ) ) {
		$php_saml = $candidate;
		break;
	}
}

$php_saml_checked = 0;

if ( null === $php_saml && isset( $argv[1] ) ) {
	// A bare clone of upstream with nothing installed (the CI canary): there
	// is no php-saml to read. Say so; the default run below never skips.
	fwrite( STDERR, "Note: onelogin/php-saml not found for {$upstream}; php-saml method checks skipped.\n" );
} elseif ( null === $php_saml ) {
	$missing[] = 'php-saml: onelogin/php-saml was not found beside upstream, under it, or in vendor/ - the methods the VIP layer calls on it cannot be verified. Run composer install first.';
} else {
	foreach ( $required_php_saml_methods as $relative => $needles ) {
		$file = $php_saml . '/' . $relative;
		$code = is_file( $file ) ? (string) file_get_contents( $file ) : '';

		foreach ( $needles as $needle => $label ) {
			++$php_saml_checked;

			if ( false === strpos( $code, $needle ) ) {
				$missing[] = "php-saml: {$label} is missing from {$file}";
			}
		}
	}
}

// Multi-IdP selection (0.18.0, plan 0.17.0 sections 3.2 and 10.3). The registry (src/idps.php) picks
// ONE IdP per request, from request data, before upstream builds its one Auth. That is only sound while:
//  - instance() builds once from wpsimplesaml_config and caches in a static (selection per request);
//  - endpoint() calls instance() before it dispatches wpsimplesaml_action_* (so the IdP is chosen first);
//  - process_response() reads Admin\get_config() and calls processResponse() with no request ID;
//  - Admin\get_config() reads the metadata path, then the XML, then the array filter, in that order
//    (the seams an additional IdP answers through);
//  - cross_site_sso_redirect() rebuilds /sso/verify itself, so no per-IdP path segment survives the
//    forward (why the response's Issuer, not a path, selects the IdP);
//  - php-saml's strict issuer loop and getIssuers() order (Response, then Assertion) are what make an
//    assertion signed by another key under this IdP's issuer a refusal, not a sign-in.
// tests/UpstreamContractIdpSelectionTest.php breaks each of these in a copy and expects this script red.
$idp_checks = 0;

/**
 * The body of a named function, braces matched. '' when it cannot be found.
 *
 * @param string $code Source.
 * @param string $name Function name.
 * @return string
 */
$function_body = static function ( $code, $name ) {
	if ( ! preg_match( '/function\s+' . preg_quote( $name, '/' ) . '\s*\([^)]*\)\s*\{/', $code, $m, PREG_OFFSET_CAPTURE ) ) {
		return '';
	}

	$start = $m[0][1] + strlen( $m[0][0] );
	$depth = 1;

	for ( $i = $start, $n = strlen( $code ); $i < $n; $i++ ) {
		if ( '{' === $code[ $i ] ) {
			++$depth;
		} elseif ( '}' === $code[ $i ] && 0 === --$depth ) {
			return substr( $code, $start, $i - $start );
		}
	}

	return '';
};

$admin_flow_file = rtrim( $upstream, '/' ) . '/inc/admin/namespace.php';
$admin_flow      = is_file( $admin_flow_file ) ? (string) file_get_contents( $admin_flow_file ) : '';

$instance_body = $function_body( $flow, 'instance' );
$idp_checks   += 3;

foreach ( [
	'static $instance;'                    => 'a static $instance',
	"apply_filters( 'wpsimplesaml_config'" => 'its configuration from the wpsimplesaml_config filter',
	'new Auth( $config )'                  => 'one php-saml Auth built from that configuration',
] as $needle => $what ) {
	if ( false === strpos( $instance_body, $needle ) ) {
		$missing[] = "idp-selection: upstream instance() no longer has {$what} - src/idps.php picks one IdP per request on the assumption that Auth is built once, from wpsimplesaml_config, and cached";
	}
}

++$idp_checks;
$endpoint_body = $function_body( $flow, 'endpoint' );
$instance_call = strpos( $endpoint_body, 'instance()' );
$dispatch_call = strpos( $endpoint_body, "do_action( 'wpsimplesaml_action_' . \$action )" );

if ( '' === $endpoint_body || false === $instance_call || false === $dispatch_call || $instance_call > $dispatch_call ) {
	$missing[] = 'idp-selection: upstream endpoint() no longer calls instance() before it dispatches wpsimplesaml_action_* - the IdP selection (template_redirect 8, before upstream at 9) assumes the Auth is built first and from the selection';
}

++$idp_checks;
$process_body = $function_body( $flow, 'process_response' );
$config_call  = strpos( $process_body, '$config = Admin\\get_config();' );
$process_at   = strpos( $process_body, '$saml->processResponse();' );

if ( '' === $process_body || false === $config_call || false === $process_at || $config_call > $process_at ) {
	$missing[] = 'idp-selection: upstream process_response() no longer reads Admin\\get_config() and then calls $saml->processResponse() with no request ID - an additional IdP answers Admin\\get_config() through the metadata seams';
}

++$idp_checks;
$get_config = $function_body( $admin_flow, 'get_config' );
$positions  = [
	strpos( $get_config, "'wpsimplesaml_idp_metadata_xml_path'" ),
	strpos( $get_config, "'wpsimplesaml_idp_metadata_xml'" ),
	strpos( $get_config, "'wpsimplesaml_idp_metadata'" ),
];

if ( '' === $get_config || in_array( false, $positions, true ) || $positions[0] > $positions[1] || $positions[1] > $positions[2] ) {
	$missing[] = 'idp-selection: upstream Admin\\get_config() no longer reads wpsimplesaml_idp_metadata_xml_path, then wpsimplesaml_idp_metadata_xml, then wpsimplesaml_idp_metadata - the seams an additional IdP\'s entry reaches the config through (Idps, Config\\idp_metadata_xml_last())';
}

$idp_checks  += 3;
$forward_body = $function_body( $flow, 'cross_site_sso_redirect' );

foreach ( [
	"preg_replace( '#/wp-admin/?.*#', '/sso/verify', \$url )" => 'the admin-URL form of the /sso/verify rebuild',
	"trailingslashit( \$url ) . 'sso/verify'"                 => 'the site-root form of the /sso/verify rebuild',
	"get_site_url( get_blog_id( \$url ), '/sso/verify' )"     => 'the subsite form of the /sso/verify rebuild',
] as $needle => $what ) {
	if ( false === strpos( $forward_body, $needle ) ) {
		$missing[] = "idp-selection: upstream cross_site_sso_redirect() no longer has {$what} - the forward posts to a path upstream builds, so an IdP cannot ride in the path; the Issuer selects it (plan 0.17.0 D1). Re-read the selection before changing this pin";
	}
}

if ( null !== $php_saml ) {
	$response_file = $php_saml . '/src/Saml2/Response.php';
	$response_code = is_file( $response_file ) ? (string) file_get_contents( $response_file ) : '';
	$idp_checks   += 3;

	$loop = strpos( $response_code, '$issuers = $this->getIssuers();' );

	if ( false === $loop || false === strpos( (string) substr( $response_code, (int) $loop, 400 ), '$trimmedIssuer !== $idPEntityId' ) ) {
		$missing[] = "idp-selection: php-saml Response::isValid() no longer refuses every issuer that is not the IdP's entity ID, trimmed - an assertion signed by another key under this IdP's issuer is refused by the signature check against THIS IdP's certificates, and this loop is the second line ({$response_file})";
	}

	$issuers_body   = $function_body( $response_code, 'getIssuers' );
	$from_response  = strpos( $issuers_body, "'/samlp:Response/saml:Issuer'" );
	$from_assertion = strpos( $issuers_body, "_queryAssertion('/saml:Issuer')" );

	if ( '' === $issuers_body || false === $from_response || false === $from_assertion || $from_response > $from_assertion ) {
		$missing[] = "idp-selection: php-saml Response::getIssuers() no longer reads the Response's Issuer before the Assertion's - Idps\\response_issuer() reads them in that order, so the Issuer that selects the IdP is the one php-saml checks ({$response_file})";
	}

	if ( false === strpos( $issuers_body, 'ISSUER_MULTIPLE_IN_RESPONSE' ) ) {
		$missing[] = "idp-selection: php-saml Response::getIssuers() no longer refuses two Response Issuers - Idps\\issuer_of() answers '' for them and relies on that refusal ({$response_file})";
	}
}

// The e2e specs keep their own copies of the preflight check ids; a check
// added to src/preflight.php must reach them. The sibling script reads the
// list from src/preflight.php, so nothing here needs updating with a new check.
$e2e_output = [];
$e2e_status = 0;
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __DIR__ . '/check-e2e-check-ids.php' ) . ' 2>&1', $e2e_output, $e2e_status );

if ( 0 !== $e2e_status ) {
	$missing[] = 'e2e: ' . trim( implode( "\n    ", $e2e_output ) );
}

if ( $missing ) {
	fwrite( STDERR, "Upstream contract BROKEN. Missing:\n  - " . implode( "\n  - ", $missing ) . "\n" );
	fwrite( STDERR, "Do not patch vendor/. Adapt src/ or contribute the hook back upstream.\n" );
	exit( 1 );
}

echo 'Upstream contract OK (' . count( $required_hooks ) . ' hooks, ' . count( $required_strings ) . " structural checks, 2 ordering checks, 3 login call checks, 2 CLI removal checks, {$php_saml_checked} php-saml method checks, {$idp_checks} idp-selection checks, e2e check ids in sync).\n";
exit( 0 );
