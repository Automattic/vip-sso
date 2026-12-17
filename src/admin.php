<?php
/**
 * VIP SSO settings section.
 *
 * Renders on the same screen as upstream's "SSO Configuration" section:
 * Settings -> General on single sites, Network Admin -> Settings on
 * multisite (network mode). Upstream covers IdP metadata, SSO status, role
 * management on/off, delegation hosts, and config validation; this section
 * adds what upstream has no UI for: role mapping, attribute mapping, the
 * default role, auto-add behavior, and the login-link toggle.
 *
 * Any value managed by an env var / constant renders as a locked row with a
 * "managed by environment" note, so what admins see always matches what the
 * site does.
 */

namespace WPVIP\SSO\Admin;

use function WPVIP\SSO\env;
use function WPVIP\SSO\env_bool;
use function WPVIP\SSO\env_flag;
use function WPVIP\SSO\parse_flag;
use function WPVIP\SSO\setting;
use function WPVIP\SSO\Security\sso_debug_enabled;

use const WPVIP\SSO\OPTION_NAME;

/**
 * Hook the settings UI. Called from the plugin entry file.
 */
function admin_bootstrap() {
	add_action( 'admin_init', __NAMESPACE__ . '\\register_settings' );
	add_action( 'update_wpmu_options', __NAMESPACE__ . '\\save_network_settings' );
	add_action( 'wp_ajax_vip_sso_role_map_sites', __NAMESPACE__ . '\\ajax_role_map_sites' );
	add_action( 'admin_notices', __NAMESPACE__ . '\\kill_switch_notice' );
	add_action( 'network_admin_notices', __NAMESPACE__ . '\\kill_switch_notice' );
	add_action( 'admin_notices', __NAMESPACE__ . '\\unbound_admins_notice' );
	add_action( 'network_admin_notices', __NAMESPACE__ . '\\unbound_admins_notice' );
	add_action( 'network_admin_notices', __NAMESPACE__ . '\\network_settings_errors' );

	// Upstream's "SSO Configuration" section, fixed from here without
	// editing vendored code: labels for its controls (after upstream's
	// admin_init has registered them), and an error when its IdP metadata
	// paste cannot be used. Network mode saves through update_site_option().
	add_action( 'admin_init', __NAMESPACE__ . '\\label_upstream_fields', 99 );
	add_filter( 'pre_update_option_sso_idp_metadata', __NAMESPACE__ . '\\check_idp_metadata', 10, 2 );
	add_filter( 'pre_update_site_option_sso_idp_metadata', __NAMESPACE__ . '\\check_idp_metadata', 10, 2 );
}

/**
 * Give upstream's SSO Configuration controls real labels.
 *
 * Upstream registers every field without `label_for`, although each control
 * has an id equal to its field id, so core prints the row title as plain
 * text and the controls have no accessible name (or, for SSO Base URL, the
 * placeholder URL). Setting `label_for` on the registered field makes core
 * print `<label for>` instead. The metadata textarea is only rendered when
 * the metadata does not come from a file path (upstream then prints
 * "Managed via code"), so it is labelled only in that case.
 *
 * "SSO Debug via Cookies" is replaced by a disabled checkbox that says VIP
 * SSO ignores it: upstream used it to let a cookie turn forced SSO off.
 *
 * @action admin_init, 99
 */
function label_upstream_fields() {
	global $wp_settings_fields;

	$page = settings_page();
	$ids  = array( 'sso_enabled', 'sso_sp_base', 'sso_role_management', 'sso_whitelisted_hosts', 'sso_debug' );

	if ( ! apply_filters( 'wpsimplesaml_idp_metadata_xml_path', '' ) ) {
		$ids[] = 'sso_idp_metadata';
	}

	// phpcs:disable WordPress.WP.GlobalVariablesOverride.Prohibited -- WordPress has no API to amend a registered settings field; its callback and args live only in this global registry.
	foreach ( $ids as $id ) {
		if ( isset( $wp_settings_fields[ $page ]['sso_settings'][ $id ] ) && empty( $wp_settings_fields[ $page ]['sso_settings'][ $id ]['args']['label_for'] ) ) {
			$wp_settings_fields[ $page ]['sso_settings'][ $id ]['args']['label_for'] = $id;
		}
	}

	if ( isset( $wp_settings_fields[ $page ]['sso_settings']['sso_debug'] ) ) {
		$wp_settings_fields[ $page ]['sso_settings']['sso_debug']['callback'] = __NAMESPACE__ . '\\render_ignored_sso_debug_field';
	}

	// SSO Status: disabled with a note while VIP_SAML_FORCE decides.
	// Decided when the field renders, like the metadata box below.
	if ( isset( $wp_settings_fields[ $page ]['sso_settings']['sso_enabled'] ) && empty( $wp_settings_fields[ $page ]['sso_settings']['sso_enabled']['args']['vip_sso_wrapped'] ) ) {
		$status = $wp_settings_fields[ $page ]['sso_settings']['sso_enabled']['callback'];

		$wp_settings_fields[ $page ]['sso_settings']['sso_enabled']['args']['vip_sso_wrapped'] = true;
		$wp_settings_fields[ $page ]['sso_settings']['sso_enabled']['callback']                = function ( $args = array() ) use ( $status ) {
			render_sso_status_field( $status, $args );
		};
	}

	// SSO Role Management: a description that points to the role mapping
	// table. Upstream's select is printed unchanged.
	if ( isset( $wp_settings_fields[ $page ]['sso_settings']['sso_role_management'] ) && empty( $wp_settings_fields[ $page ]['sso_settings']['sso_role_management']['args']['vip_sso_wrapped'] ) ) {
		$role_management = $wp_settings_fields[ $page ]['sso_settings']['sso_role_management']['callback'];

		$wp_settings_fields[ $page ]['sso_settings']['sso_role_management']['args']['vip_sso_wrapped'] = true;
		$wp_settings_fields[ $page ]['sso_settings']['sso_role_management']['callback']                = function ( $args = array() ) use ( $role_management ) {
			render_role_management_field( $role_management, $args );
		};
	}

	// Decided when the field renders, not here: this runs on every admin
	// request, and the check reads the stored snapshot.
	if ( isset( $wp_settings_fields[ $page ]['sso_settings']['sso_idp_metadata'] ) && empty( $wp_settings_fields[ $page ]['sso_settings']['sso_idp_metadata']['args']['vip_sso_wrapped'] ) ) {
		$original = $wp_settings_fields[ $page ]['sso_settings']['sso_idp_metadata']['callback'];

		$wp_settings_fields[ $page ]['sso_settings']['sso_idp_metadata']['args']['vip_sso_wrapped'] = true;
		$wp_settings_fields[ $page ]['sso_settings']['sso_idp_metadata']['callback']                = function ( $args = array() ) use ( $original ) {
			render_idp_metadata_field( $original, $args );
		};
	}
	// phpcs:enable WordPress.WP.GlobalVariablesOverride.Prohibited
}

/**
 * Upstream's "SSO Role Management" select, followed by a description that
 * points to the Role mapping table on the same screen.
 * Upstream's markup is unchanged apart from aria-describedby on the select.
 *
 * @param callable $original Upstream's field callback.
 * @param mixed    $args     The field's arguments, as the Settings API passes them.
 */
function render_role_management_field( $original, $args ) {
	ob_start();
	call_user_func( $original, $args );
	$html = (string) ob_get_clean();

	echo preg_replace( '/<select\b/', '<select aria-describedby="sso_role_management-description"', $html, 1 ); // phpcs:ignore WordPress.Security.EscapeOutput -- upstream's own, already escaped markup.

	printf(
		'<p class="description" id="sso_role_management-description">%s</p>',
		role_management_description() // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in role_management_description().
	);
}

/**
 * Where the role mapping table is, as escaped HTML with one in-page link to
 * the table's id (see field_role_map()).
 *
 * @return string
 */
function role_management_description() {
	return sprintf(
		/* translators: 1: link to the Role mapping table, 2: guide path */
		esc_html__( 'When on, roles come from the %1$s table in the VIP SSO section of this screen and from the default role. Read "Multisite role mapping" in %2$s.', 'vip-sso' ),
		'<a href="#vip-sso-role-map">' . esc_html__( 'Role mapping', 'vip-sso' ) . '</a>',
		'<code>docs/guides/role-mapping.md</code>'
	);
}

/**
 * Upstream's "SSO Status" select. While `VIP_SAML_FORCE` decides forced SSO
 * the saved choice is not in effect, so the select is disabled and a note
 * names what decides and what is in effect, tied to the select with
 * aria-describedby (its label stays). The save side keeps the stored value
 * (UpstreamSettings\sanitize()). Otherwise upstream's markup is unchanged.
 *
 * @param callable $original Upstream's field callback.
 * @param mixed    $args     The field's arguments, as the Settings API passes them.
 */
function render_sso_status_field( $original, $args ) {
	if ( ! is_field_locked( 'sso_enabled' ) ) {
		call_user_func( $original, $args );
		return;
	}

	ob_start();
	call_user_func( $original, $args );
	$html = (string) ob_get_clean();

	echo preg_replace( '/<select\b/', '<select disabled aria-describedby="sso_enabled-locked sso_enabled-effective"', $html, 1 ); // phpcs:ignore WordPress.Security.EscapeOutput -- upstream's own, already escaped markup.

	locked_note( 'VIP_SAML_FORCE', 'sso_enabled-locked' );

	printf(
		'<p class="description" id="sso_enabled-effective">%s</p>',
		esc_html(
			\WPVIP\SSO\Security\force_sso( false )
				? __( 'Force Redirect is in effect. The value shown here is the saved choice and is not used.', 'vip-sso' )
				: __( 'Forced SSO is off. The value shown here is the saved choice and is not used.', 'vip-sso' )
		)
	);
}

/**
 * Upstream's "SSO IdP Metadata" control, or the pinned variant when code or
 * the environment sets the identity provider.
 *
 * @param callable $original Upstream's field callback.
 * @param mixed    $args     The field's arguments, as the Settings API passes them.
 */
function render_idp_metadata_field( $original, $args ) {
	$pinned = \WPVIP\SSO\Config\idp_pinned_by();

	if ( $pinned ) {
		render_pinned_idp_metadata_field( $original, $args, $pinned );
		return;
	}

	call_user_func( $original, $args );

	printf(
		'<p class="description">%s</p>',
		esc_html__( 'Paste the raw XML file from your identity provider, not the browser\'s rendered view of it.', 'vip-sso' )
	);
}

/**
 * The metadata control when code or the environment pins the identity
 * provider: the pinned provider is in effect and pasted
 * metadata is ignored, so the textarea is readonly (not disabled: it stays
 * focusable and still posts the stored value, which the save keeps). The note
 * names the sources, never the values, and is the textarea's accessible
 * description.
 *
 * @param callable $original Upstream's field callback.
 * @param mixed    $args     The field's arguments, as the Settings API passes them.
 * @param string[] $sources  Names that supply the pinned identity provider.
 */
function render_pinned_idp_metadata_field( $original, $args, array $sources ) {
	$note_id = 'sso_idp_metadata-managed';

	ob_start();
	call_user_func( $original, $args );
	$html = (string) ob_get_clean();

	echo preg_replace( '/<textarea\b/', '<textarea readonly aria-describedby="' . esc_attr( $note_id ) . '"', $html, 1 ); // phpcs:ignore WordPress.Security.EscapeOutput -- upstream's own, already escaped markup.

	printf(
		'<p class="description" id="%s">%s <code>%s</code></p>',
		esc_attr( $note_id ),
		esc_html__( 'Managed via code or the environment. The pinned identity provider is in effect, so metadata pasted here is ignored. Set by', 'vip-sso' ),
		esc_html( implode( ', ', $sources ) )
	);
}

/**
 * Upstream's "SSO Debug via Cookies" control, shown as ignored. Keeps
 * upstream's id and name, so the label from label_upstream_fields() still
 * names it. It is disabled and posts nothing, so saving the screen clears
 * the option. The explanation is visible text and the control's accessible
 * description.
 */
function render_ignored_sso_debug_field() {
	printf(
		'<input type="checkbox" name="sso_debug" id="sso_debug" value="1" %s %s aria-describedby="sso_debug-description">',
		checked( sso_debug_enabled(), true, false ),
		disabled( true, true, false )
	);
	printf(
		'<p class="description" id="sso_debug-description">%s</p>',
		esc_html__( 'VIP SSO ignores this option: a debug cookie does not turn off forced SSO. Saving these settings clears it.', 'vip-sso' )
	);
}

/**
 * Report IdP metadata that single sign-on cannot use, when it is saved.
 *
 * Upstream stores whatever is pasted and core then says "Settings saved.",
 * so a truncated or wrong paste is only visible as "Valid config: No" in
 * the SSO Config validation row. The value is still saved, as upstream
 * does; this only makes the problem visible at the field's own save.
 *
 * The notice is for a value that is being written. Core runs this filter
 * before it compares the new value with the stored one, so a save that
 * leaves the metadata as it was (or that the IdP trust gate, which runs at
 * priority 1 and hands back the stored value, refused) arrives here equal
 * to $old_value and says nothing: nothing was saved, and the gate's own
 * refusal message stands.
 *
 * @filter pre_update_option_sso_idp_metadata
 * @filter pre_update_site_option_sso_idp_metadata
 *
 * @param mixed $value     New value.
 * @param mixed $old_value Stored value; false when none (and when a caller passes no second argument).
 * @return mixed Unchanged.
 */
function check_idp_metadata( $value, $old_value = false ) {
	if ( ! is_string( $value ) || '' === trim( $value ) ) {
		return $value;
	}

	// Same value as stored: core writes nothing, so there is nothing to report.
	if ( $value === $old_value ) {
		return $value;
	}

	$problem = idp_metadata_problem( $value );

	if ( '' !== $problem ) {
		report_setting_error(
			'vip_sso_idp_metadata_invalid',
			sprintf(
				/* translators: %s: why the metadata cannot be used, one sentence. */
				__( 'SSO IdP Metadata was saved, but single sign-on cannot use it. %s Paste the complete metadata XML from your identity provider.', 'vip-sso' ),
				$problem
			)
		);
	}

	return $value;
}

/**
 * Why pasted IdP metadata cannot be used, or '' when it can. Parsed the
 * way upstream parses it (php-saml's IdPMetadataParser).
 *
 * @param string $xml Metadata XML.
 * @return string One sentence, or ''.
 */
function idp_metadata_problem( $xml ) {
	if ( ! class_exists( '\\OneLogin\\Saml2\\IdPMetadataParser' ) ) {
		return '';
	}

	// A broken paste is the expected case here: keep libxml's parse
	// warnings out of the PHP log, they are reported to the admin instead.
	$previous = libxml_use_internal_errors( true );
	libxml_clear_errors();

	try {
		$parsed = \OneLogin\Saml2\IdPMetadataParser::parseXML( trim( $xml ) );
	} catch ( \Throwable $e ) {
		$parsed = null;
	}

	// Name the failure class from the document itself.
	// The reasons are fixed sentences: they never repeat the paste.
	$reason = null === $parsed ? '' : idp_metadata_structure_problem( trim( $xml ) );

	libxml_clear_errors();
	libxml_use_internal_errors( $previous );

	if ( null === $parsed ) {
		return __( 'It is not well-formed XML.', 'vip-sso' );
	}

	if ( '' !== $reason ) {
		return $reason;
	}

	$idp = $parsed['idp'] ?? array();

	if ( empty( $idp['entityId'] ) || empty( $idp['singleSignOnService']['url'] ) ) {
		return __( 'It does not describe an identity provider with a sign-in URL (an IDPSSODescriptor with a SingleSignOnService).', 'vip-sso' );
	}

	if ( empty( $idp['x509cert'] ) && empty( $idp['x509certMulti'] ) ) {
		return __( 'It has no signing certificate.', 'vip-sso' );
	}

	// An aggregate with several identity providers: refused unless the
	// operator names one with VIP_SAML_IDP_ENTITY_ID. With
	// the complete VIP_SAML_IDP_* settings the document is not used at all.
	$entities = \WPVIP\SSO\Config\metadata_idp_entities( $xml );

	if ( is_array( $entities ) && count( $entities ) > 1 && null === \WPVIP\SSO\Config\idp_from_env() && '' === \WPVIP\SSO\Config\select_idp_entity( $xml ) ) {
		return sprintf(
			/* translators: %d: number of identity providers in the metadata. */
			__( 'It describes %d identity providers, and VIP SSO cannot tell which one to use. Paste the metadata of the one you use, or set VIP_SAML_IDP_ENTITY_ID to its entity ID.', 'vip-sso' ),
			count( $entities )
		);
	}

	return '';
}

/**
 * Which part of well-formed pasted metadata is missing, as one fixed
 * sentence, or '' when the structure is there. Runs inside the caller's
 * libxml internal-errors scope. Never repeats any of the paste.
 *
 * The stripped-namespace paste is the common one: a browser's XML viewer
 * drops the xmlns:md and xmlns:ds declarations, so the prefixes are
 * undefined and every element reads as having no namespace.
 *
 * @param string $xml Trimmed metadata XML that php-saml parsed.
 * @return string One sentence, or ''.
 */
function idp_metadata_structure_problem( $xml ) {
	$dom = new \DOMDocument();

	if ( ! \OneLogin\Saml2\Utils::loadXML( $dom, $xml ) ) {
		return __( 'It is not well-formed XML.', 'vip-sso' );
	}

	// libxml error 201: a namespace prefix is used without a declaration.
	// Only the two prefixes a metadata file uses are named.
	$missing = array();

	foreach ( libxml_get_errors() as $error ) {
		if ( 201 === $error->code && 1 === preg_match( '/^Namespace prefix (md|ds) on /', $error->message, $found ) ) {
			$missing[ $found[1] ] = 'xmlns:' . $found[1];
		}
	}

	if ( $missing ) {
		$order = array(
			'md' => 'xmlns:md',
			'ds' => 'xmlns:ds',
		);

		$missing = array_values( array_intersect_key( $order, $missing ) );

		return sprintf(
			/* translators: %s: the missing namespace declarations, for example "xmlns:md, xmlns:ds". */
			__( 'The XML is missing its namespace declarations (%s). Paste the raw metadata file, not the browser\'s rendered view.', 'vip-sso' ),
			implode( ', ', $missing )
		);
	}

	$xpath = new \DOMXPath( $dom );
	$xpath->registerNamespace( 'md', 'urn:oasis:names:tc:SAML:2.0:metadata' );
	$xpath->registerNamespace( 'ds', 'http://www.w3.org/2000/09/xmldsig#' );

	if ( 0 === $xpath->query( '//md:EntityDescriptor' )->length ) {
		return __( 'It has no EntityDescriptor element, so it is not SAML metadata. Paste the metadata of an identity provider (an IDPSSODescriptor).', 'vip-sso' );
	}

	if ( 0 === $xpath->query( '//md:EntityDescriptor/md:IDPSSODescriptor' )->length ) {
		return __( 'It has no IDPSSODescriptor element, so it does not describe an identity provider. It may be the metadata of a service provider.', 'vip-sso' );
	}

	if ( 0 === $xpath->query( '//md:IDPSSODescriptor/md:SingleSignOnService[string-length(normalize-space(@Location)) > 0]' )->length ) {
		return __( 'It has no SingleSignOnService with a Location, so there is no sign-in URL.', 'vip-sso' );
	}

	$certs = '//md:IDPSSODescriptor/md:KeyDescriptor[not(@use) or @use="signing"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate[string-length(normalize-space(.)) > 0]';

	if ( 0 === $xpath->query( $certs )->length ) {
		return __( 'It has no signing certificate.', 'vip-sso' );
	}

	return '';
}

/**
 * Whether upstream is operating in network mode (see network_mode()).
 *
 * @return bool
 */
function is_network_mode() {
	return (bool) apply_filters( 'wpsimplesaml_network_activated', false );
}

/**
 * The settings page our section attaches to; mirrors upstream's choice so
 * both sections appear on one screen.
 *
 * @return string
 */
function settings_page() {
	return is_network_mode() ? 'network_sso_settings' : 'general';
}

/**
 * Big red banner when the kill switch is on, everywhere in admin, so nobody
 * spends an afternoon debugging a feature that is deliberately off.
 */
function kill_switch_notice() {
	if ( ! \WPVIP\SSO\kill_switch_on() || ! current_user_can( 'manage_options' ) ) {
		return;
	}

	printf(
		'<div class="notice notice-error"><p><strong>%s</strong> %s</p></div>',
		esc_html__( 'VIP SSO kill switch is ON.', 'vip-sso' ),
		sprintf(
			/* translators: %s: the constant or environment variable that turned the kill switch on */
			esc_html__( 'All SAML SSO behavior is disabled and local login is active. Managed by %s.', 'vip-sso' ),
			'<code>' . esc_html( implode( ', ', \WPVIP\SSO\kill_switch_sources() ) ) . '</code>'
		)
	);
}

/**
 * Warn, on the VIP SSO settings screen only, that administrator-level accounts
 * are not bound and so cannot sign in with SSO.
 *
 * Strict binding (the default) refuses an existing administrator-level account
 * until an operator binds it. Shown when binding is strict, SSO is configured
 * and the census snapshot (Census\snapshot()) counts at least one such account
 * unbound, or could not finish the count; gone otherwise. A count only: no
 * login, email or ID.
 *
 * Shown to whoever may change these settings (manage_network_options on the
 * Network Settings screen, manage_options on Settings > General), on the
 * screen that carries the section: Network Settings in network mode, Settings
 * > General otherwise. The cheap tests run first.
 *
 * THE NOTICE READS THE SNAPSHOT AND COUNTS NOTHING (plan 0.14.0 section 3.2):
 * no census statement runs on this request, however large the network. With
 * no snapshot yet it says the accounts are being counted and names
 * `wp vip-sso preflight`; with a stale one it shows the old count and
 * "Updating."; with an incomplete one (`more`, or a job still paging) it keeps
 * the "More administrator-level accounts" sentence and adds "N of M sites
 * examined so far"; with one whose read failed (`read_error`) it says the
 * number may be low and names preflight for the cause. A snapshot that counted
 * none but is incomplete or failed is never silent: it says the count could
 * not be finished and names preflight for a live count. One that counted none
 * and is out of date says so with "Updating." (a complete, current zero is the
 * only silent state). A request that finds no
 * snapshot or a stale one books the census job (not for a read that failed
 * for good, Census\needs_recount()) (Census\ensure_booked(): no token write, a cron read when one is
 * already booked), which is how per-site mode gets its first count.
 * `wp vip-sso preflight` and `wp vip-sso bindings` count live.
 *
 * On Network Settings (network mode on a multisite) the sentence says "across
 * this network". "Configured" is Preflight\build_config() returning a config,
 * as preflight's no-config skip decides it; that makes no query.
 *
 * @action admin_notices
 * @action network_admin_notices
 */
function unbound_admins_notice() {
	$network = is_network_mode();

	if ( ! current_user_can( $network ? 'manage_network_options' : 'manage_options' ) || ! function_exists( 'get_current_screen' ) ) {
		return;
	}

	$screen = get_current_screen();

	if ( ! $screen || ( $network ? 'settings-network' : 'options-general' ) !== $screen->id ) {
		return;
	}

	if ( \WPVIP\SSO\Identity\MODE_STRICT !== \WPVIP\SSO\Identity\binding_mode( false ) ) {
		return;
	}

	$built = \WPVIP\SSO\Preflight\build_config();

	if ( empty( $built['config'] ) ) {
		return;
	}

	$snapshot = \WPVIP\SSO\Census\snapshot();

	if ( null === $snapshot ) {
		\WPVIP\SSO\Census\ensure_booked();

		printf(
			'<div class="notice notice-info" id="vip-sso-unbound-admins" role="region" aria-labelledby="vip-sso-unbound-admins-title"><p id="vip-sso-unbound-admins-title"><strong>%1$s</strong> %2$s %3$s</p></div>',
			esc_html__( 'Note:', 'vip-sso' ),
			esc_html__( 'VIP SSO is counting administrator-level accounts that are not bound.', 'vip-sso' ),
			sprintf(
				/* translators: %s: the command, in code markup */
				esc_html__( 'Run %s for the count now.', 'vip-sso' ),
				'<code>wp vip-sso preflight</code>'
			)
		);

		return;
	}

	$stale = \WPVIP\SSO\Census\needs_recount( $snapshot );
	$count = max( 0, (int) $snapshot['unbound'] );
	$error = (string) ( $snapshot['read_error'] ?? '' );

	if ( $stale ) {
		\WPVIP\SSO\Census\ensure_booked();
	}

	if ( 0 === $count ) {
		// Fail loud (SecUnit, 0.14.0): a zero from a count that did not finish
		// or whose read failed is not "none", so the screen says so.
		if ( '' !== $error || ! empty( $snapshot['more'] ) || empty( $snapshot['complete'] ) ) {
			printf(
				'<div class="notice notice-warning" id="vip-sso-unbound-admins" role="region" aria-labelledby="vip-sso-unbound-admins-title"><p id="vip-sso-unbound-admins-title"><strong>%1$s</strong> %2$s %3$s</p></div>',
				esc_html__( 'Warning:', 'vip-sso' ),
				esc_html__( 'VIP SSO could not finish counting administrator-level accounts that are not bound.', 'vip-sso' ),
				sprintf(
					/* translators: %s: the command, in code markup */
					esc_html__( 'Run %s for a live count.', 'vip-sso' ),
					'<code>wp vip-sso preflight</code>'
				)
			);
		} elseif ( $stale ) {
			// An out-of-date zero is not "none" either (verify 0.14.0 r1 V1-10):
			// the first unbound administrator may be the change being counted.
			printf(
				'<div class="notice notice-info" id="vip-sso-unbound-admins" role="region" aria-labelledby="vip-sso-unbound-admins-title"><p id="vip-sso-unbound-admins-title"><strong>%1$s</strong> %2$s %3$s</p><p>%4$s</p></div>',
				esc_html__( 'Note:', 'vip-sso' ),
				esc_html__( 'The last count found no administrator-level account that is not bound.', 'vip-sso' ),
				sprintf(
					/* translators: %s: the command, in code markup */
					esc_html__( 'Run %s for the count now.', 'vip-sso' ),
					'<code>wp vip-sso preflight</code>'
				),
				esc_html__( 'Updating.', 'vip-sso' )
			);
		}

		return;
	}

	$notes = array();

	// Its own sentence, as it was before the snapshot (verify 0.12.1 r3 V3-04).
	if ( ! empty( $snapshot['more'] ) ) {
		$notes[] = __( 'More administrator-level accounts may exist than were examined.', 'vip-sso' );
	}

	if ( '' !== $error ) {
		// The last run stopped at a read that failed: not "so far", it is not paging.
		$notes[] = __( 'The last count could not read every administrator-level account, so this number may be low. Run wp vip-sso preflight for the cause.', 'vip-sso' );
	} elseif ( empty( $snapshot['complete'] ) && (int) $snapshot['sites_total'] > 0 ) {
		$notes[] = sprintf(
			/* translators: 1: sites examined so far, 2: sites in the network */
			__( '%1$s of %2$s sites examined so far.', 'vip-sso' ),
			number_format_i18n( (int) $snapshot['sites_examined'] ),
			number_format_i18n( (int) $snapshot['sites_total'] )
		);
	}

	if ( $stale ) {
		$notes[] = __( 'Updating.', 'vip-sso' );
	}

	// Network Settings on a multisite: the count covers the sites of the
	// network, as sign-in does (red-team 0.12.1 PR-02), and says so.
	if ( 'network' === ( $snapshot['scope'] ?? 'site' ) ) {
		/* translators: %s: number of administrator-level accounts */
		$sentence = _n( '%s administrator-level account across this network cannot sign in with SSO until an operator binds it.', '%s administrator-level accounts across this network cannot sign in with SSO until an operator binds them.', $count, 'vip-sso' );
	} else {
		/* translators: %s: number of administrator-level accounts */
		$sentence = _n( '%s administrator-level account cannot sign in with SSO until an operator binds it.', '%s administrator-level accounts cannot sign in with SSO until an operator binds them.', $count, 'vip-sso' );
	}

	printf(
		'<div class="notice notice-warning" id="vip-sso-unbound-admins" role="region" aria-labelledby="vip-sso-unbound-admins-title"><p id="vip-sso-unbound-admins-title"><strong>%1$s</strong> %2$s</p>%3$s<ul class="ul-disc"><li><code>%4$s</code> %5$s</li><li><code>%6$s</code> %7$s</li></ul><p>%8$s</p></div>',
		esc_html__( 'Warning:', 'vip-sso' ),
		sprintf(
			esc_html( $sentence ),
			esc_html( number_format_i18n( $count ) )
		),
		$notes ? '<p>' . implode( '</p><p>', array_map( 'esc_html', $notes ) ) . '</p>' : '',
		esc_html( 'wp vip-sso bind <user> --next-sign-in' ),
		esc_html__( 'approves the account\'s next SSO sign-in.', 'vip-sso' ),
		esc_html( 'wp vip-sso bind <user> --name-id=<value>' ),
		esc_html__( 'binds the exact NameID the identity provider sends.', 'vip-sso' ),
		esc_html__( 'Read "Bind existing administrators before enabling SSO" in the VIP SSO roll-out guide (docs/guides/roll-out.md).', 'vip-sso' )
	);
}

/**
 * Register the VIP SSO section and fields.
 *
 * @action admin_init
 */
function register_settings() {
	$page = settings_page();

	add_settings_section(
		'vip_sso_settings',
		__( 'VIP SSO', 'vip-sso' ),
		function () {
			printf(
				'<p>%s</p>',
				esc_html__( 'User provisioning and role mapping for SAML SSO. IdP metadata and SSO status live in the SSO Configuration section below.', 'vip-sso' )
			);
		},
		$page
	);

	register_setting(
		$page,
		OPTION_NAME,
		array(
			'type'              => 'array',
			'sanitize_callback' => __NAMESPACE__ . '\\sanitize_settings',
		)
	);

	add_settings_field( 'vip_sso_role_attribute', __( 'Group attribute', 'vip-sso' ), __NAMESPACE__ . '\\field_role_attribute', $page, 'vip_sso_settings', array( 'label_for' => 'vip-sso-role-attribute' ) );
	add_settings_field( 'vip_sso_role_map', __( 'Role mapping', 'vip-sso' ), __NAMESPACE__ . '\\field_role_map', $page, 'vip_sso_settings' );
	add_settings_field( 'vip_sso_default_role', __( 'Default role', 'vip-sso' ), __NAMESPACE__ . '\\field_default_role', $page, 'vip_sso_settings', array( 'label_for' => 'vip-sso-default-role' ) );
	add_settings_field( 'vip_sso_attribute_map', __( 'Profile attributes', 'vip-sso' ), __NAMESPACE__ . '\\field_attribute_map', $page, 'vip_sso_settings' );

	if ( is_multisite() ) {
		add_settings_field( 'vip_sso_add_users', __( 'Multisite access', 'vip-sso' ), __NAMESPACE__ . '\\field_add_users_to_site', $page, 'vip_sso_settings' );
	}

	add_settings_field( 'vip_sso_login_link', __( 'Login screen', 'vip-sso' ), __NAMESPACE__ . '\\field_login_link', $page, 'vip_sso_settings' );
	add_settings_field( 'vip_sso_vip_support', __( 'VIP Support access', 'vip-sso' ), __NAMESPACE__ . '\\field_vip_support', $page, 'vip_sso_settings' );
	add_settings_field( 'vip_sso_two_factor', __( 'Two-factor after SSO', 'vip-sso' ), __NAMESPACE__ . '\\field_two_factor', $page, 'vip_sso_settings' );
	add_settings_field( 'vip_sso_idp_slo_url', __( 'Identity provider single logout URL', 'vip-sso' ), __NAMESPACE__ . '\\field_idp_slo_url', $page, 'vip_sso_settings', array( 'label_for' => 'vip-sso-idp-slo-url' ) );
	add_settings_field( 'vip_sso_status', __( 'Environment overrides', 'vip-sso' ), __NAMESPACE__ . '\\field_env_status', $page, 'vip_sso_settings' );
}

/**
 * Print the "managed by environment" lock note.
 *
 * @param string $env_name Env var name controlling the field.
 * @param string $id       Optional element id, for aria-describedby.
 */
function locked_note( $env_name, $id = '' ) {
	$source = \WPVIP\SSO\env_source( $env_name );

	printf(
		'<p class="description"%s>%s <code>%s</code></p>',
		$id ? ' id="' . esc_attr( $id ) . '"' : '',
		esc_html__( 'Locked: managed by', 'vip-sso' ),
		// The source that actually supplied it: VIP_SSO_CONFIG, the constant,
		// or the WPVIP_SSO_* environment variable (VIP Dashboard).
		esc_html( $source ?? $env_name )
	);
}

/**
 * Whether a boolean setting is set to an empty or unrecognized value, which
 * the plugin does not act on (red-team 0.12.1 PR-03, V-08). Reads the setting
 * only; the audit line is written where the setting is used.
 *
 * @param string $env_name Setting name.
 * @return bool
 */
function flag_value_ignored( $env_name ) {
	$raw = env( $env_name );

	return null !== $raw && null === parse_flag( $raw );
}

/**
 * The inline warning for a boolean setting with an empty or unrecognized
 * value, in preflight's words. Names the setting, never the value.
 *
 * @param string $env_name Setting name.
 * @param string $effect   What applies instead, as a sentence.
 * @return string
 */
function ignored_flag_message( $env_name, $effect ) {
	return sprintf(
		/* translators: 1: setting name, 2: a sentence saying what applies instead */
		__( '%1$s is empty or not a recognized value (use true or false) and is ignored. %2$s', 'vip-sso' ),
		$env_name,
		$effect
	);
}

/**
 * Print ignored_flag_message() under a field, as a warning the control is
 * described by.
 *
 * @param string $env_name Setting name.
 * @param string $effect   What applies instead, as a sentence.
 * @param string $id       Element id, "{control id}-ignored".
 */
function ignored_flag_note( $env_name, $effect, $id ) {
	printf(
		'<p class="description" id="%s"><strong>%s</strong> %s</p>',
		esc_attr( $id ),
		esc_html__( 'Warning:', 'vip-sso' ),
		esc_html( ignored_flag_message( $env_name, $effect ) )
	);
}

/**
 * The aria-describedby value for a control: its description, plus the lock
 * note when the field is locked and the ignored-value warning when one is
 * rendered, so all are read with the control.
 *
 * @param string $id      Control id; descriptions use "{$id}-description",
 *                        "{$id}-locked" and "{$id}-ignored".
 * @param bool   $locked  Whether the lock note is rendered.
 * @param bool   $ignored Whether the ignored-value warning is rendered.
 * @param string $extra   Id suffix of one more rendered note ("own-warning"
 *                        gives "{$id}-own-warning"); '' for none.
 * @return string Escaped attribute, with a leading space.
 */
function describedby( $id, $locked, $ignored = false, $extra = '' ) {
	$ids = $id . '-description' . ( $locked ? ' ' . $id . '-locked' : '' ) . ( $ignored ? ' ' . $id . '-ignored' : '' ) . ( '' !== $extra ? ' ' . $id . '-' . $extra : '' );

	return ' aria-describedby="' . esc_attr( $ids ) . '"';
}

/**
 * Field: SAML attribute carrying IdP group names.
 */
function field_role_attribute() {
	$locked = null !== env( 'VIP_SAML_ROLE_ATTRIBUTE' );
	$value  = $locked ? env( 'VIP_SAML_ROLE_ATTRIBUTE' ) : setting( 'role_attribute', 'groups' );
	?>
	<input type="text" class="regular-text" id="vip-sso-role-attribute" name="<?php echo esc_attr( OPTION_NAME ); ?>[role_attribute]"
		value="<?php echo esc_attr( $value ); ?>" placeholder="groups" <?php disabled( $locked ); ?><?php echo describedby( 'vip-sso-role-attribute', $locked ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in describedby(). ?>>
	<p class="description" id="vip-sso-role-attribute-description"><?php esc_html_e( 'Name of the SAML attribute that contains the identity provider group names, e.g. "groups" (Okta, Entra ID) or "memberOf" (AD FS).', 'vip-sso' ); ?></p>
	<?php
	if ( $locked ) {
		locked_note( 'VIP_SAML_ROLE_ATTRIBUTE', 'vip-sso-role-attribute-locked' );
	}
}

/**
 * Field: IdP group to WP role table with add/remove rows.
 *
 * Works without JavaScript: an editable table always ends in one blank row,
 * so a mapping can be added by filling it in and saving, and removed by
 * clearing its group and saving (sanitize_settings() skips rows with no
 * group). Add mapping and Remove are script enhancements, so they carry
 * core's hide-if-no-js class.
 *
 * Every row control has its own name ("IdP group, row 2", "Remove mapping
 * for CMS-Editors"): column headers alone do not name form controls for
 * screen readers. The script keeps the numbering and names current as rows
 * come and go, and moves focus somewhere sensible when a row is removed.
 */
function field_role_map() {
	$env_map = \WPVIP\SSO\env_json( 'VIP_SAML_ROLE_MAP' );
	$locked  = ! empty( $env_map );
	$map     = $locked ? $env_map : (array) setting( 'role_map', array() );
	$roles   = get_editable_roles_safe();
	$sites   = role_map_sites_enabled();

	if ( $sites && ! $locked ) {
		enqueue_role_map_sites_assets();
	}

	$rows = array();
	foreach ( $map as $group => $role ) {
		$rows[] = array( (string) $group, $role );
	}
	if ( ! $locked ) {
		$rows[] = array( '', '' );
	}

	printf(
		'<table class="widefat striped" style="max-width:%dpx" id="vip-sso-role-map" aria-describedby="%s" data-label-group="%s" data-label-role="%s" data-label-sites="%s" data-remove-named="%s" data-remove-row="%s">',
		$sites ? 960 : 640,
		esc_attr( 'vip-sso-role-map-description' . ( $locked ? ' vip-sso-role-map-locked' : '' ) ),
		/* translators: %d: row number in the role mapping table. */
		esc_attr__( 'IdP group, row %d', 'vip-sso' ),
		/* translators: %d: row number in the role mapping table. */
		esc_attr__( 'WordPress role, row %d', 'vip-sso' ),
		/* translators: %d: row number in the role mapping table. */
		esc_attr__( 'Sites, row %d (site IDs, blank for all sites)', 'vip-sso' ),
		/* translators: %s: IdP group name. */
		esc_attr__( 'Remove mapping for %s', 'vip-sso' ),
		/* translators: %d: row number in the role mapping table. */
		esc_attr__( 'Remove row %d', 'vip-sso' )
	);
	printf(
		'<caption class="screen-reader-text">%s</caption><thead><tr><th scope="col">%s</th><th scope="col">%s</th>%s<th scope="col"><span class="screen-reader-text">%s</span></th></tr></thead><tbody>',
		esc_html__( 'Role mapping', 'vip-sso' ),
		esc_html__( 'IdP group', 'vip-sso' ),
		esc_html__( 'WordPress role', 'vip-sso' ),
		$sites ? sprintf( '<th scope="col">%s</th>', esc_html__( 'Sites', 'vip-sso' ) ) : '',
		esc_html__( 'Actions', 'vip-sso' )
	);

	foreach ( $rows as $i => list( $group, $role ) ) {
		echo role_map_row( $i + 1, $group, $role, $roles, $locked, $sites ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in role_map_row().
	}

	echo '</tbody></table>';

	if ( ! $locked ) {
		// The blank row Add mapping clones. Starts with no role: an admin who
		// types a group and misses the dropdown must not map it to the first
		// role in the list, which is Administrator. The script renumbers it.
		printf( '<template id="vip-sso-role-map-template">%s</template>', role_map_row( 0, '', '', $roles, false, $sites ) ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in role_map_row().
	}

	printf(
		'<p><button type="button" class="%s" id="vip-sso-add-row" %s>%s</button></p>',
		$locked ? 'button' : 'button hide-if-no-js',
		disabled( $locked, true, false ),
		esc_html__( 'Add mapping', 'vip-sso' )
	);

	if ( $locked ) {
		locked_note( 'VIP_SAML_ROLE_MAP', 'vip-sso-role-map-locked' );
	}

	printf( '<p class="description" id="vip-sso-role-map-description">%s</p>', esc_html( role_map_description() ) );

	if ( $sites ) {
		printf( '<p class="description" id="vip-sso-role-map-sites-description">%s</p>', esc_html( role_map_sites_help( $locked ) ) );
	}

	if ( $locked ) {
		return;
	}

	printf(
		'<p class="description hide-if-js">%s</p>',
		esc_html__( 'To add a mapping, fill in the blank row and save; save again to add another. To remove a mapping, clear its IdP group and save.', 'vip-sso' )
	);
	?>
	<script>
	( function () {
		var table    = document.getElementById( 'vip-sso-role-map' );
		var add      = document.getElementById( 'vip-sso-add-row' );
		var template = document.getElementById( 'vip-sso-role-map-template' );
		if ( ! table || ! add || ! template ) {
			return;
		}
		var body    = table.tBodies[0];
		var strings = table.dataset;
		var fill    = function ( format, value ) {
			return format.replace( /%[ds]/, value );
		};
		// Row numbers, ids and names follow the rows' current order.
		var renumber = function () {
			Array.prototype.forEach.call( body.rows, function ( row, i ) {
				var n      = i + 1;
				var group  = row.querySelector( '.vip-sso-role-map-group' );
				var role   = row.querySelector( '.vip-sso-role-map-role' );
				var sites  = row.querySelector( '.vip-sso-role-map-sites' );
				var remove = row.querySelector( '.vip-sso-remove-row' );
				[ [ group, 'group', strings.labelGroup ], [ role, 'role', strings.labelRole ], [ sites, 'sites', strings.labelSites ] ].forEach( function ( item ) {
					var control = item[0];
					var label   = row.querySelector( '.vip-sso-role-map-label-' + item[1] );
					if ( control && label ) {
						control.id        = 'vip-sso-role-map-' + item[1] + '-' + n;
						label.htmlFor     = control.id;
						label.textContent = fill( item[2], n );
					}
				} );
				if ( remove ) {
					var name = group ? group.value.trim() : '';
					remove.setAttribute( 'aria-label', name ? fill( strings.removeNamed, name ) : fill( strings.removeRow, n ) );
				}
			} );
		};
		add.addEventListener( 'click', function () {
			var row = template.content.firstElementChild.cloneNode( true );
			body.appendChild( row );
			renumber();
			row.querySelector( '.vip-sso-role-map-group' ).focus();
		} );
		table.addEventListener( 'click', function ( e ) {
			var button = e.target.closest( '.vip-sso-remove-row' );
			if ( ! button || button.disabled ) {
				return;
			}
			// The focused button is about to leave the DOM: hand focus to the
			// row that takes its place, else the one above, else Add mapping.
			var row  = button.closest( 'tr' );
			var next = row.nextElementSibling || row.previousElementSibling;
			row.remove();
			renumber();
			var target = next ? next.querySelector( '.vip-sso-role-map-group' ) : null;
			( target || add ).focus();
		} );
		table.addEventListener( 'input', function ( e ) {
			if ( e.target.classList.contains( 'vip-sso-role-map-group' ) ) {
				renumber();
			}
		} );
	} )();
	</script>
	<?php
}

/** Sentinel the table posts for a row whose value is code-managed: keep what is stored for that group. */
const ROLE_MAP_KEEP_STORED = '__stored__';

/** Most sites one mapping row can be limited to from the screen. */
const ROLE_MAP_ROW_MAX_SITES = 100;

/** Matches one search page of the Sites picker returns. */
const ROLE_MAP_SITES_PAGE = 20;

/**
 * Whether the role map table offers the Sites control: a multisite network
 * in network mode. A `sites` mapping has no meaning anywhere else.
 *
 * @return bool
 */
function role_map_sites_enabled() {
	return is_multisite() && is_network_mode();
}

/**
 * The table's view of a stored `sites` value, or null when the table cannot
 * express it. The table has one role per row, so it
 * expresses exactly {"sites":{"2":["editor"],"5":["editor"]}}: only a
 * `sites` key, every site given the same single role. Anything else (a
 * `network` key, a different role list per site, a flat list) stays
 * code-managed and is kept as it is on save.
 *
 * @param mixed $value One stored role map value.
 * @return array|null { role: string, sites: int[] } with sites ascending.
 */
function role_map_row_scope( $value ) {
	if ( ! is_array( $value ) || array( 'sites' ) !== array_keys( $value ) || ! is_array( $value['sites'] ) || empty( $value['sites'] ) ) {
		return null;
	}

	$role = null;
	$ids  = array();

	foreach ( $value['sites'] as $site_id => $list ) {
		$list = is_string( $list ) ? array( $list ) : $list;

		if ( ! is_int( $site_id ) || $site_id < 1 || ! is_array( $list ) || ! array_is_list( $list ) || 1 !== count( $list ) || ! is_string( $list[0] ) || '' === trim( $list[0] ) ) {
			return null;
		}

		if ( null !== $role && $list[0] !== $role ) {
			return null;
		}

		$role  = $list[0];
		$ids[] = $site_id;
	}

	sort( $ids );

	return array(
		'role'  => $role,
		'sites' => $ids,
	);
}

/**
 * Parse the Sites control's value: site IDs separated by commas or spaces.
 *
 * @param mixed $raw Posted value.
 * @return int[]|null IDs, ascending and unique; empty for blank (all sites); null when anything is not a whole positive number.
 */
function parse_role_map_site_ids( $raw ) {
	if ( null === $raw ) {
		return array();
	}

	if ( ! is_string( $raw ) ) {
		return null;
	}

	$ids = array();

	foreach ( preg_split( '/[\s,]+/', trim( $raw ), -1, PREG_SPLIT_NO_EMPTY ) as $token ) {
		if ( ! preg_match( '/^[1-9][0-9]{0,9}$/', $token ) ) {
			return null;
		}

		$ids[ (int) $token ] = (int) $token;
	}

	sort( $ids );

	return $ids;
}

/**
 * Whether a site ID is a live site of this network: it exists, is on this
 * network, and is not deleted. One cached read, no blog switch.
 *
 * @param int $site_id Site ID.
 * @return bool
 */
function role_map_site_is_live( $site_id ) {
	return function_exists( 'get_site' ) && \WPVIP\SSO\Users\site_takes_mapped_roles( (int) $site_id );
}

/**
 * A site's name for the Sites control: its address. Not its title, which
 * would switch to the site to read an option.
 *
 * @param object $site WP_Site.
 * @return string
 */
function role_map_site_label( $site ) {
	return rtrim( (string) $site->domain . (string) $site->path, '/' );
}

/**
 * Labels for the sites a row already names. Bounded by ROLE_MAP_ROW_MAX_SITES
 * per row, a stored row only; the rest of the network is reached by search.
 *
 * @param int[] $ids Site IDs.
 * @return array<int,string> Site ID => label; a site that is gone says so.
 */
function role_map_site_labels( array $ids ) {
	$labels = array();

	foreach ( array_slice( $ids, 0, ROLE_MAP_ROW_MAX_SITES ) as $id ) {
		$site = get_site( (int) $id );

		if ( is_object( $site ) && role_map_site_is_live( $id ) ) {
			$labels[ $id ] = role_map_site_label( $site );
		} else {
			/* translators: %d: site ID. */
			$labels[ $id ] = sprintf( __( 'site %d (not found)', 'vip-sso' ), $id );
		}
	}

	return $labels;
}

/**
 * Scripts and styles for the Sites picker. The picker lists nothing up front:
 * it asks ajax_role_map_sites() for one page of matches as the admin types.
 */
function enqueue_role_map_sites_assets() {
	$file = dirname( __DIR__ ) . '/vip-sso.php';
	$ver  = \WPVIP\SSO\VERSION;

	wp_enqueue_style( 'vip-sso-role-map-sites', plugins_url( 'assets/role-map-sites.css', $file ), array(), $ver );
	wp_enqueue_script( 'vip-sso-role-map-sites', plugins_url( 'assets/role-map-sites.js', $file ), array(), $ver, true );
	wp_localize_script(
		'vip-sso-role-map-sites',
		'vipSsoRoleMapSites',
		array(
			'url'   => admin_url( 'admin-ajax.php' ),
			'nonce' => wp_create_nonce( 'vip_sso_role_map_sites' ),
			'max'   => ROLE_MAP_ROW_MAX_SITES,
			'i18n'  => array(
				'all'         => __( 'All sites', 'vip-sso' ),
				/* translators: %d: number of sites. */
				'only'        => __( 'Only these sites (%d):', 'vip-sso' ),
				'search'      => __( 'Search sites to add', 'vip-sso' ),
				/* translators: 1: site address, 2: site ID. */
				'siteNamed'   => __( '%1$s (ID %2$s)', 'vip-sso' ),
				/* translators: %s: site ID. */
				'siteId'      => __( 'Site ID %s', 'vip-sso' ),
				'removeShort' => __( 'Remove', 'vip-sso' ),
				/* translators: %s: site name. */
				'remove'      => __( 'Remove %s', 'vip-sso' ),
				/* translators: %s: site name. */
				'add'         => __( 'Add %s', 'vip-sso' ),
				/* translators: %s: site name. */
				'added'       => __( 'Added %s.', 'vip-sso' ),
				/* translators: %s: site name. */
				'removed'     => __( 'Removed %s.', 'vip-sso' ),
				'searching'   => __( 'Searching.', 'vip-sso' ),
				'none'        => __( 'No more sites match.', 'vip-sso' ),
				/* translators: %d: number of matches. */
				'found'       => __( '%d sites found. Choose one to add it.', 'vip-sso' ),
				/* translators: %d: number of matches shown. */
				'more'        => __( 'Showing the first %d matches. Type more of the address to narrow them.', 'vip-sso' ),
				/* translators: %d: most sites one row can have. */
				'limit'       => __( 'A row can be limited to at most %d sites. Remove one to add another.', 'vip-sso' ),
				'failed'      => __( 'The site search failed. Reload the page and try again.', 'vip-sso' ),
			),
		)
	);
}

/**
 * Ajax: one page of sites of this network for the Sites picker. Never more
 * than ROLE_MAP_SITES_PAGE rows, found by address (or ID) with one indexed
 * query, so a network of any size is searched, not listed. The privilege is
 * the one that saves the table: manage_network_options, in network mode.
 *
 * @action wp_ajax_vip_sso_role_map_sites
 */
function ajax_role_map_sites() {
	check_ajax_referer( 'vip_sso_role_map_sites' );

	if ( ! role_map_sites_enabled() || ! current_user_can( 'manage_network_options' ) ) {
		wp_send_json_error( null, 403 );
	}

	$term = isset( $_GET['term'] ) ? substr( sanitize_text_field( wp_unslash( $_GET['term'] ) ), 0, 100 ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- check_ajax_referer() above.

	$args = array(
		'network_id' => get_current_network_id(),
		'deleted'    => 0,
		'number'     => ROLE_MAP_SITES_PAGE + 1,
		'orderby'    => 'id',
		'order'      => 'ASC',
	);

	if ( '' !== $term ) {
		$args['search'] = $term;
	}

	$found = array_values( (array) get_sites( $args ) );

	// WP_Site_Query searches domain and path only, so a whole number is also
	// looked up as a site ID: an exact match on a live site of this network
	// (same test as saving a row), listed first and never twice.
	if ( 1 === preg_match( '/^[1-9][0-9]{0,9}$/', $term ) && role_map_site_is_live( (int) $term ) ) {
		$by_id = get_site( (int) $term );

		if ( is_object( $by_id ) ) {
			$found = array_values(
				array_filter(
					$found,
					static function ( $site ) use ( $by_id ) {
						return (int) $site->blog_id !== (int) $by_id->blog_id;
					}
				)
			);
			array_unshift( $found, $by_id );
		}
	}

	$more = count( $found ) > ROLE_MAP_SITES_PAGE;
	$out  = array();

	foreach ( array_slice( $found, 0, ROLE_MAP_SITES_PAGE ) as $site ) {
		$out[] = array(
			'id'    => (int) $site->blog_id,
			'label' => role_map_site_label( $site ),
		);
	}

	wp_send_json_success(
		array(
			'sites' => $out,
			'more'  => $more,
		)
	);
}

/**
 * One role-mapping table row.
 *
 * @param int          $n             1-based row number, for ids and names (0 in the template).
 * @param string       $group         IdP group name.
 * @param string|array $role          Role slug, or a multisite-syntax array.
 * @param array        $roles         Assignable roles, slug => label.
 * @param bool         $locked        Whether the map is managed by the environment.
 * @param bool         $sites_enabled Whether the Sites column is shown (network mode).
 * @return string Escaped HTML.
 */
function role_map_row( $n, $group, $role, array $roles, $locked, $sites_enabled = false ) {
	$group_id = 'vip-sso-role-map-group-' . $n;
	$role_id  = 'vip-sso-role-map-role-' . $n;
	$sites_id = 'vip-sso-role-map-sites-' . $n;
	$scope    = $sites_enabled ? role_map_row_scope( $role ) : null;

	// A value the table can express as role plus sites is edited like any other row.
	if ( null !== $scope ) {
		$role = $scope['role'];
	}

	$html = sprintf(
		'<tr><td data-colname="%6$s"><label class="screen-reader-text vip-sso-role-map-label-group" for="%1$s">%2$s</label><input type="text" id="%1$s" class="vip-sso-role-map-group" name="%3$s[role_map_groups][]" value="%4$s" %5$s></td>',
		esc_attr( $group_id ),
		/* translators: %d: row number in the role mapping table. */
		esc_html( sprintf( __( 'IdP group, row %d', 'vip-sso' ), $n ) ),
		esc_attr( OPTION_NAME ),
		esc_attr( $group ),
		disabled( $locked, true, false ),
		esc_attr__( 'IdP group', 'vip-sso' )
	);

	if ( is_array( $role ) ) {
		// Multisite-syntax values (arrays) the table cannot express are
		// code-managed; render read-only. An editable table still posts a
		// placeholder so its rows stay in step, and keeps what is stored.
		$html .= sprintf( '<td data-colname="%s"><code>%s</code>', esc_attr__( 'WordPress role', 'vip-sso' ), esc_html( wp_json_encode( $role ) ) );

		if ( ! $locked ) {
			$html .= sprintf( '<input type="hidden" name="%s[role_map_roles][]" value="%s">', esc_attr( OPTION_NAME ), esc_attr( ROLE_MAP_KEEP_STORED ) );
		}

		$html .= '</td>';
	} else {
		$html .= sprintf(
			'<td data-colname="%5$s"><label class="screen-reader-text vip-sso-role-map-label-role" for="%1$s">%2$s</label><select id="%1$s" class="vip-sso-role-map-role" name="%3$s[role_map_roles][]" %4$s>',
			esc_attr( $role_id ),
			/* translators: %d: row number in the role mapping table. */
			esc_html( sprintf( __( 'WordPress role, row %d', 'vip-sso' ), $n ) ),
			esc_attr( OPTION_NAME ),
			disabled( $locked, true, false ),
			esc_attr__( 'WordPress role', 'vip-sso' )
		);
		$html .= sprintf( '<option value="" %s>%s</option>', selected( $role, '', false ), esc_html__( 'Select a role', 'vip-sso' ) );
		foreach ( $roles as $slug => $label ) {
			$html .= sprintf( '<option value="%s" %s>%s</option>', esc_attr( $slug ), selected( $role, $slug, false ), esc_html( $label ) );
		}
		$html .= '</select></td>';
	}

	if ( $sites_enabled ) {
		$html .= role_map_sites_cell( $n, $sites_id, is_array( $role ), $locked, $scope ? $scope['sites'] : array() );
	}

	$remove_name = '' !== trim( $group )
		/* translators: %s: IdP group name. */
		? sprintf( __( 'Remove mapping for %s', 'vip-sso' ), $group )
		/* translators: %d: row number in the role mapping table. */
		: sprintf( __( 'Remove row %d', 'vip-sso' ), $n );

	// A core secondary `.button` (4.5:1 or better, 24px+ target) on every
	// row. Removing a row is reversible until Save, so it is not styled as
	// destructive. On editable rows it is script-only (hide-if-no-js); on a
	// locked table it stays, disabled, so the table keeps its shape.
	$html .= sprintf(
		'<td><button type="button" class="%s vip-sso-remove-row" aria-label="%s" %s>%s</button></td></tr>',
		$locked ? 'button' : 'button hide-if-no-js',
		esc_attr( $remove_name ),
		disabled( $locked, true, false ),
		esc_html__( 'Remove', 'vip-sso' )
	);

	return $html;
}

/**
 * The Sites cell of a role mapping row (network mode).
 *
 * Editable: one text input holding the row's site IDs, comma separated, blank
 * for all sites. It is the whole control without JavaScript; with it,
 * assets/role-map-sites.js swaps it for a searchable picker that writes the
 * same input. Locked: the scope as read-only text. A row the table cannot
 * express shows that it is set in code.
 *
 * @param int   $n        Row number.
 * @param string $sites_id Input id.
 * @param bool  $in_code  Whether the row's value is code-managed.
 * @param bool  $locked   Whether the map is managed by the environment.
 * @param int[] $ids      Site IDs of the row; empty for all sites.
 * @return string Escaped HTML.
 */
function role_map_sites_cell( $n, $sites_id, $in_code, $locked, array $ids ) {
	$colname = esc_attr__( 'Sites', 'vip-sso' );

	if ( $in_code ) {
		$html = sprintf( '<td data-colname="%s">%s', $colname, esc_html__( 'Set in code', 'vip-sso' ) );

		if ( ! $locked ) {
			$html .= sprintf( '<input type="hidden" name="%s[role_map_sites][]" value="">', esc_attr( OPTION_NAME ) );
		}

		return $html . '</td>';
	}

	$labels = role_map_site_labels( $ids );

	if ( $locked ) {
		if ( empty( $ids ) ) {
			return sprintf( '<td data-colname="%s">%s</td>', $colname, esc_html__( 'All sites', 'vip-sso' ) );
		}

		$items = '';

		foreach ( $ids as $id ) {
			/* translators: 1: site address, 2: site ID. */
			$items .= sprintf( '<li>%s</li>', esc_html( sprintf( __( '%1$s (ID %2$s)', 'vip-sso' ), $labels[ $id ] ?? '', $id ) ) );
		}

		return sprintf( '<td data-colname="%s"><ul class="vip-sso-sites-readonly">%s</ul></td>', $colname, $items );
	}

	return sprintf(
		'<td data-colname="%1$s" class="vip-sso-role-map-sites-cell"><label class="screen-reader-text vip-sso-role-map-label-sites" for="%2$s">%3$s</label><input type="text" id="%2$s" class="vip-sso-role-map-sites" name="%4$s[role_map_sites][]" value="%5$s" data-labels="%6$s" inputmode="numeric" autocomplete="off" placeholder="%7$s" aria-describedby="vip-sso-role-map-sites-description"></td>',
		$colname,
		esc_attr( $sites_id ),
		/* translators: %d: row number in the role mapping table. */
		esc_html( sprintf( __( 'Sites, row %d (site IDs, blank for all sites)', 'vip-sso' ), $n ) ),
		esc_attr( OPTION_NAME ),
		esc_attr( implode( ',', $ids ) ),
		esc_attr( wp_json_encode( (object) $labels ) ),
		esc_attr__( 'All sites', 'vip-sso' )
	);
}

/**
 * Help for the Sites column.
 *
 * @param bool $locked Whether the map is managed by the environment.
 * @return string
 */
function role_map_sites_help( $locked ) {
	if ( $locked ) {
		return __( 'Sites shows where each mapping applies: all sites, or only the sites listed.', 'vip-sso' );
	}

	return __( 'Sites limits a mapping to some sites of the network. Leave it as All sites to give the role on every site. With sites chosen, the group gets the role on those sites only and no other. When a user also matches a row limited to sites, the All sites rows and the default role do not apply to them, and they are removed from the sites that row does not list. Search for a site by its address or ID and choose it to add it. With JavaScript off, type site IDs separated by commas in the box instead.', 'vip-sso' );
}

/**
 * Help text for the Role mapping field. Roles are applied on every SSO
 * sign-in while role management is on (Users\reapply_roles_on_login()),
 * and any saved mapping turns it on unless VIP_SAML_MANAGE_ROLES says
 * otherwise (Users\manage_roles()).
 *
 * @return string
 */
function role_map_description() {
	// Only a recognized false turns role management off (Users\manage_roles()).
	if ( false === env_flag( 'VIP_SAML_MANAGE_ROLES', false ) ) {
		return __( 'Role management is turned off by VIP_SAML_MANAGE_ROLES, so these mappings are not applied at sign-in.', 'vip-sso' );
	}

	// An empty or unrecognized value decides nothing: the mappings apply.
	if ( flag_value_ignored( 'VIP_SAML_MANAGE_ROLES' ) ) {
		return ignored_flag_message( 'VIP_SAML_MANAGE_ROLES', __( 'These mappings decide whether roles are managed.', 'vip-sso' ) ) . ' ' . role_map_help();
	}

	return role_map_help();
}

/**
 * What the role mapping does at sign-in.
 *
 * @return string
 */
function role_map_help() {
	return __( 'Users whose IdP groups match a row get that role on every SSO sign-in, so group changes in the IdP take effect at their next SSO sign-in. Rows are checked top to bottom; a user matching several rows gets all matched roles.', 'vip-sso' );
}

/**
 * Field: role for users matching no mapping row.
 */
function field_default_role() {
	$locked = null !== env( 'VIP_SAML_DEFAULT_ROLE' );
	$value  = $locked ? env( 'VIP_SAML_DEFAULT_ROLE' ) : setting( 'default_role', '' );
	$roles  = get_editable_roles_safe();
	?>
	<select id="vip-sso-default-role" name="<?php echo esc_attr( OPTION_NAME ); ?>[default_role]" <?php disabled( $locked ); ?><?php echo describedby( 'vip-sso-default-role', $locked ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in describedby(). ?>>
		<option value=""><?php esc_html_e( 'Site default (Settings > General)', 'vip-sso' ); ?></option>
		<?php foreach ( $roles as $slug => $label ) : ?>
			<option value="<?php echo esc_attr( $slug ); ?>" <?php selected( $value, $slug ); ?>><?php echo esc_html( $label ); ?></option>
		<?php endforeach; ?>
	</select>
	<p class="description" id="vip-sso-default-role-description"><?php esc_html_e( 'Role given to SSO users whose IdP groups match no mapping row.', 'vip-sso' ); ?></p>
	<?php
	if ( $locked ) {
		locked_note( 'VIP_SAML_DEFAULT_ROLE', 'vip-sso-default-role-locked' );
	}
}

/**
 * Field: SAML attribute names for user profile fields.
 */
function field_attribute_map() {
	$env_locked = ! empty( \WPVIP\SSO\env_json( 'VIP_SAML_ATTRIBUTE_MAP' ) );

	$fields = array(
		'attr_email'      => array( __( 'Email attribute', 'vip-sso' ), 'email' ),
		'attr_first_name' => array( __( 'First name attribute', 'vip-sso' ), 'firstName' ),
		'attr_last_name'  => array( __( 'Last name attribute', 'vip-sso' ), 'lastName' ),
	);

	foreach ( $fields as $key => list( $label, $placeholder ) ) {
		$id = 'vip-sso-' . str_replace( '_', '-', $key );
		printf(
			'<p><label for="%1$s">%2$s</label><br><input type="text" class="regular-text" id="%1$s" name="%3$s[%4$s]" value="%5$s" placeholder="%6$s" %7$s%8$s></p>',
			esc_attr( $id ),
			esc_html( $label ),
			esc_attr( OPTION_NAME ),
			esc_attr( $key ),
			esc_attr( setting( $key, '' ) ),
			esc_attr( $placeholder ),
			disabled( $env_locked, true, false ),
			describedby( 'vip-sso-attribute-map', $env_locked ) // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in describedby().
		);
	}

	printf(
		'<p class="description" id="vip-sso-attribute-map-description">%s</p>',
		esc_html__( 'SAML attribute names as sent by your IdP. Leave blank for the defaults shown. Your IdP admin can read these from the SAML assertion.', 'vip-sso' )
	);

	if ( $env_locked ) {
		locked_note( 'VIP_SAML_ATTRIBUTE_MAP', 'vip-sso-attribute-map-locked' );
	}
}

/**
 * What the Multisite access checkbox does not control in network mode.
 *With role management on, a plain mapping row and the
 * default role are applied to every site of the network by
 * Users\apply_network_roles(), which adds the user to each site whatever the
 * checkbox says; only a `sites` mapping scopes roles to named sites.
 *
 * @return string
 */
function add_users_network_description() {
	return __( 'With role management on, a plain role mapping row and the default role apply to every site in the network, and add the user to every site whatever this checkbox says. The checkbox only controls sites where no role is mapped to the user. To limit a mapping to specific sites, choose them in the Sites column of the Role mapping table. When a user also matches a row limited to sites, the All sites rows and the default role do not apply to them, and they are removed from the sites that row does not list. Read "Multisite role mapping" in docs/guides/role-mapping.md.', 'vip-sso' );
}

/**
 * Field: multisite auto-add behavior.
 */
function field_add_users_to_site() {
	// An empty or unrecognized value decides nothing (Users\add_users_to_site()),
	// so it does not lock the field: the checkbox applies, with a warning.
	$ignored = flag_value_ignored( 'VIP_SAML_ADD_USERS_TO_SITE' );
	$locked  = is_field_locked( 'add_users_to_site' );
	$value   = $locked ? env_bool( 'VIP_SAML_ADD_USERS_TO_SITE' ) : (bool) setting( 'add_users_to_site', true );
	?>
	<label>
		<input type="checkbox" id="vip-sso-add-users-to-site" name="<?php echo esc_attr( OPTION_NAME ); ?>[add_users_to_site]" value="1" <?php checked( $value ); ?> <?php disabled( $locked ); ?><?php echo describedby( 'vip-sso-add-users-to-site', $locked, $ignored, is_network_mode() ? 'network' : '' ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in describedby(). ?>>
		<?php esc_html_e( 'Automatically add SSO users to network sites they visit, using the default role', 'vip-sso' ); ?>
	</label>
	<p class="description" id="vip-sso-add-users-to-site-description"><?php esc_html_e( 'Uncheck on large networks where site membership should be managed explicitly.', 'vip-sso' ); ?></p>
	<?php if ( is_network_mode() ) : ?>
	<p class="description" id="vip-sso-add-users-to-site-network"><?php echo esc_html( add_users_network_description() ); ?></p>
	<?php endif; ?>
	<?php
	if ( $locked ) {
		locked_note( 'VIP_SAML_ADD_USERS_TO_SITE', 'vip-sso-add-users-to-site-locked' );
	}

	if ( $ignored ) {
		ignored_flag_note( 'VIP_SAML_ADD_USERS_TO_SITE', __( 'The checkbox above applies.', 'vip-sso' ), 'vip-sso-add-users-to-site-ignored' );
	}
}

/**
 * Field: login-screen link visibility.
 */
function field_login_link() {
	// An empty or unrecognized value decides nothing (Security\show_login_link()),
	// so it does not lock the field: the checkbox applies, with a warning.
	$ignored = flag_value_ignored( 'VIP_SAML_HIDE_LOGIN_LINK' );
	$locked  = is_field_locked( 'hide_login_link' );
	$value   = $locked ? env_bool( 'VIP_SAML_HIDE_LOGIN_LINK' ) : (bool) setting( 'hide_login_link', false );
	?>
	<label>
		<input type="checkbox" id="vip-sso-hide-login-link" name="<?php echo esc_attr( OPTION_NAME ); ?>[hide_login_link]" value="1" <?php checked( $value ); ?> <?php disabled( $locked ); ?><?php echo describedby( 'vip-sso-hide-login-link', $locked, $ignored ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in describedby(). ?>>
		<?php esc_html_e( 'Hide the "SSO Login" link on the WordPress login screen', 'vip-sso' ); ?>
	</label>
	<p class="description" id="vip-sso-hide-login-link-description"><?php esc_html_e( 'Only relevant while SSO Status is "Display log-in link". Forced SSO never shows the login screen.', 'vip-sso' ); ?></p>
	<?php
	if ( $locked ) {
		locked_note( 'VIP_SAML_HIDE_LOGIN_LINK', 'vip-sso-hide-login-link-locked' );
	}

	if ( $ignored ) {
		ignored_flag_note( 'VIP_SAML_HIDE_LOGIN_LINK', __( 'The checkbox above applies.', 'vip-sso' ), 'vip-sso-hide-login-link-ignored' );
	}
}

/**
 * Field: VIP Support password access while SSO is forced (src/support.php).
 */
function field_vip_support() {
	// Support\is_enabled() lets any value of the setting decide, and reads
	// an empty or unrecognized one as off (the closed side), so the field
	// stays locked and unchecked, which is what happens, and the warning
	// says why.
	$ignored = flag_value_ignored( 'VIP_SAML_ALLOW_VIP_SUPPORT' );
	$locked  = is_field_locked( 'allow_vip_support' );
	$value   = $locked ? env_bool( 'VIP_SAML_ALLOW_VIP_SUPPORT' ) : (bool) setting( 'allow_vip_support', true );
	?>
	<label>
		<input type="checkbox" id="vip-sso-allow-vip-support" name="<?php echo esc_attr( OPTION_NAME ); ?>[allow_vip_support]" value="1" <?php checked( $value ); ?> <?php disabled( $locked ); ?><?php echo describedby( 'vip-sso-allow-vip-support', $locked, $ignored ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in describedby(). ?>>
		<?php esc_html_e( 'Allow WordPress VIP Support to sign in while SSO is forced', 'vip-sso' ); ?>
	</label>
	<p class="description" id="vip-sso-allow-vip-support-description"><?php esc_html_e( 'VIP Support engineers use temporary support accounts and reach your site only through the Automattic network. With this on, those accounts can sign in with a password; nobody else can, and every such sign-in is logged. With it off, VIP Support cannot reach wp-admin on this site while SSO is forced. Has no effect when SSO is not forced.', 'vip-sso' ); ?></p>
	<?php
	if ( $locked ) {
		locked_note( 'VIP_SAML_ALLOW_VIP_SUPPORT', 'vip-sso-allow-vip-support-locked' );
	}

	if ( $ignored ) {
		ignored_flag_note( 'VIP_SAML_ALLOW_VIP_SUPPORT', __( 'VIP Support access is off, whatever this checkbox says. Set it to true or false, or remove it.', 'vip-sso' ), 'vip-sso-allow-vip-support-ignored' );
	}
}

/**
 * Whether WordPress two-factor is available on this site, for the settings
 * screen: the answer of TwoFactor\available(), which is true only when the
 * Two Factor plugin and every method VIP SSO calls on it exist.
 *
 * @return bool
 */
function two_factor_available_for_screen() {
	return (bool) \WPVIP\SSO\TwoFactor\available();
}

/**
 * The recognized value a two-factor choice setting is set to (VIP_SAML_2FA_SCOPE
 * or VIP_SAML_2FA_UNENROLLED), or null when it is not set or not one of the
 * allowed values. An unrecognized value decides nothing, so it neither locks
 * the field nor is shown.
 *
 * @param string   $env_name Setting name.
 * @param string[] $allowed  Allowed values.
 * @return string|null
 */
function two_factor_choice( $env_name, array $allowed ) {
	$raw = env( $env_name );

	if ( ! is_scalar( $raw ) ) {
		return null;
	}

	$value = strtolower( trim( (string) $raw ) );

	return in_array( $value, $allowed, true ) ? $value : null;
}

/**
 * Whether a two-factor choice setting is set to a non-empty value that is not
 * one of the allowed values (and so is ignored).
 *
 * @param string   $env_name Setting name.
 * @param string[] $allowed  Allowed values.
 * @return bool
 */
function two_factor_choice_ignored( $env_name, array $allowed ) {
	return null !== env( $env_name ) && null === two_factor_choice( $env_name, $allowed );
}

/**
 * Print a group of radio buttons in a fieldset, described and locked like
 * the other fields.
 *
 * @param string   $id      Fieldset id; descriptions use "{$id}-description", "{$id}-locked", "{$id}-ignored".
 * @param string   $key     Settings array key (and radio group name).
 * @param string   $legend  Visible legend.
 * @param string   $help    One sentence under the group.
 * @param array    $choices Value => label.
 * @param string   $current Selected value.
 * @param bool     $locked  Whether the environment pins it.
 * @param string   $env_name Setting name, for the lock and ignored notes.
 * @param string   $ignored Sentence for the ignored-value warning; '' for none.
 */
function two_factor_radios( $id, $key, $legend, $help, array $choices, $current, $locked, $env_name, $ignored ) {
	?>
	<fieldset id="<?php echo esc_attr( $id ); ?>"<?php echo describedby( $id, $locked, '' !== $ignored ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in describedby(). ?>>
		<legend><strong><?php echo esc_html( $legend ); ?></strong></legend>
		<?php foreach ( $choices as $value => $label ) : ?>
			<label>
				<input type="radio" name="<?php echo esc_attr( OPTION_NAME . '[' . $key . ']' ); ?>" value="<?php echo esc_attr( $value ); ?>" <?php checked( $current, $value ); ?> <?php disabled( $locked ); ?>>
				<?php echo esc_html( $label ); ?>
			</label><br>
		<?php endforeach; ?>
	</fieldset>
	<p class="description" id="<?php echo esc_attr( $id ); ?>-description"><?php echo esc_html( $help ); ?></p>
	<?php
	if ( $locked ) {
		locked_note( $env_name, $id . '-locked' );
	}

	if ( '' !== $ignored ) {
		printf(
			'<p class="description" id="%s-ignored"><strong>%s</strong> %s</p>',
			esc_attr( $id ),
			esc_html__( 'Warning:', 'vip-sso' ),
			esc_html( sprintf( /* translators: 1: setting name, 2: a sentence saying what applies instead */ __( '%1$s is not a recognized value and is ignored. %2$s', 'vip-sso' ), $env_name, $ignored ) )
		);
	}
}

/**
 * Field: opt-in WordPress two-factor after SSO sign-in (src/two-factor.php).
 * One checkbox, who must have a factor, and what happens to users without one.
 */
function field_two_factor() {
	$scopes    = array( 'all', 'admins' );
	$modes     = array( 'refuse', 'enroll' );
	$ignored   = flag_value_ignored( 'VIP_SAML_REQUIRE_2FA' );
	$locked    = is_field_locked( 'require_2fa' );
	$value     = $locked ? env_bool( 'VIP_SAML_REQUIRE_2FA' ) : (bool) setting( 'require_2fa', false );
	$available = two_factor_available_for_screen();

	$scope_locked = is_field_locked( 'two_factor_scope' );
	$scope        = $scope_locked ? two_factor_choice( 'VIP_SAML_2FA_SCOPE', $scopes ) : setting( 'two_factor_scope', 'all' );
	$mode_locked  = is_field_locked( 'two_factor_unenrolled' );
	$mode         = $mode_locked ? two_factor_choice( 'VIP_SAML_2FA_UNENROLLED', $modes ) : setting( 'two_factor_unenrolled', 'refuse' );
	?>
	<label>
		<input type="checkbox" id="vip-sso-require-2fa" name="<?php echo esc_attr( OPTION_NAME ); ?>[require_2fa]" value="1" <?php checked( $value ); ?> <?php disabled( $locked ); ?><?php echo describedby( 'vip-sso-require-2fa', $locked, $ignored, 'status' ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in describedby(). ?>>
		<?php esc_html_e( 'Require WordPress two-factor authentication after SSO sign-in', 'vip-sso' ); ?>
	</label>
	<p class="description" id="vip-sso-require-2fa-description"><?php esc_html_e( 'After a user signs in with SSO, WordPress asks for a second factor from the Two Factor plugin (an authenticator app or backup codes) before it starts the session. Your identity provider\'s own multi-factor sign-in stays the first control; this adds a second one that a stolen identity provider account alone cannot pass. Turning it on ends every current SSO session, and those users sign in again. Read "Two-factor after SSO" in docs/guides/two-factor.md before enabling.', 'vip-sso' ); ?></p>
	<p class="description" id="vip-sso-require-2fa-status">
		<strong><?php echo $available ? esc_html__( 'Status:', 'vip-sso' ) : esc_html__( 'Error:', 'vip-sso' ); ?></strong>
		<?php
		echo $available
			? esc_html__( 'Two Factor is available on this site.', 'vip-sso' )
			: esc_html__( 'Two Factor is not available on this site. While this is on, SSO sign-ins are refused. Enable Two Factor, or turn this off.', 'vip-sso' );
		?>
	</p>
	<?php
	if ( $locked ) {
		locked_note( 'VIP_SAML_REQUIRE_2FA', 'vip-sso-require-2fa-locked' );
	}

	if ( $ignored ) {
		ignored_flag_note( 'VIP_SAML_REQUIRE_2FA', __( 'The checkbox above applies.', 'vip-sso' ), 'vip-sso-require-2fa-ignored' );
	}

	two_factor_radios(
		'vip-sso-2fa-scope',
		'two_factor_scope',
		__( 'Who must have two-factor', 'vip-sso' ),
		__( 'Users who already have a second factor are always asked for it. This chooses who must have one to sign in.', 'vip-sso' ),
		array(
			'all'    => __( 'Everyone who signs in with SSO', 'vip-sso' ),
			'admins' => __( 'Users with administrator capabilities', 'vip-sso' ),
		),
		in_array( $scope, $scopes, true ) ? $scope : 'all',
		$scope_locked,
		'VIP_SAML_2FA_SCOPE',
		two_factor_choice_ignored( 'VIP_SAML_2FA_SCOPE', $scopes ) ? __( 'The selection above applies.', 'vip-sso' ) : ''
	);

	two_factor_radios(
		'vip-sso-2fa-unenrolled',
		'two_factor_unenrolled',
		__( 'Users without two-factor', 'vip-sso' ),
		__( 'Letting them set up their own factor trusts whoever holds the identity provider account at that moment. Refusing, then allowing setup per user from the user\'s edit screen, does not.', 'vip-sso' ),
		array(
			'refuse' => __( 'Refuse sign-in until an administrator allows setup (recommended)', 'vip-sso' ),
			'enroll' => __( 'Let them sign in to set it up', 'vip-sso' ),
		),
		in_array( $mode, $modes, true ) ? $mode : 'refuse',
		$mode_locked,
		'VIP_SAML_2FA_UNENROLLED',
		two_factor_choice_ignored( 'VIP_SAML_2FA_UNENROLLED', $modes ) ? __( 'The selection above applies.', 'vip-sso' ) : ''
	);
}

/**
 * Field: the IdP's single logout URL (HTTP-Redirect binding). With this
 * set, logging out of WordPress also ends the IdP session (SP-initiated),
 * and the IdP can end the WordPress session from its own console
 * (IdP-initiated, front or back channel) - see docs/DESIGN.md.
 *
 * Pasted IdP metadata that already includes a SingleLogoutService needs
 * nothing here; this is for filling in an SLO URL a paste omitted, or for
 * env-only deployments.
 */
function field_idp_slo_url() {
	$locked = null !== env( 'VIP_SAML_IDP_SLO_URL' );
	$value  = $locked ? env( 'VIP_SAML_IDP_SLO_URL' ) : setting( 'idp_slo_url', '' );
	$own    = \WPVIP\SSO\Config\slo_url_is_own( \WPVIP\SSO\Config\idp_slo_url_configured() );
	?>
	<input type="url" class="regular-text" id="vip-sso-idp-slo-url" name="<?php echo esc_attr( OPTION_NAME ); ?>[idp_slo_url]"
		value="<?php echo esc_attr( $value ); ?>" placeholder="https://idp.example.com/slo" <?php disabled( $locked ); ?><?php echo describedby( 'vip-sso-idp-slo-url', $locked, false, $own ? 'own-warning' : '' ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in describedby(). ?>>
	<p class="description" id="vip-sso-idp-slo-url-description"><?php esc_html_e( 'The logout endpoint of your identity provider, not this site\'s own /sso/sls. Only needed when the identity provider\'s metadata does not include a SingleLogoutService.', 'vip-sso' ); ?></p>
	<?php
	if ( $own ) {
		?>
		<p class="description" id="vip-sso-idp-slo-url-own-warning"><strong><?php esc_html_e( 'Warning: this is this site\'s own /sso/sls address, so it is ignored. Unless your identity provider\'s metadata supplies its own logout service, sign-out sends no logout request to the identity provider. Enter the identity provider\'s logout URL instead.', 'vip-sso' ); ?></strong></p>
		<?php
	}

	if ( $locked ) {
		locked_note( 'VIP_SAML_IDP_SLO_URL', 'vip-sso-idp-slo-url-locked' );
	}
}

/**
 * Read-only field: which env overrides are active, and the SP endpoints an
 * IdP admin needs.
 */
function field_env_status() {
	// Every managed name, from the one map that defines them, plus the kill
	// switch (deliberately outside that map). Never repeat the list by hand.
	$overrides = array_filter(
		array_merge( array( 'VIP_SAML_KILL_SWITCH' ), array_keys( \WPVIP\SSO\config_key_map() ) ),
		function ( $name ) {
			// The kill switch is on if any source says so.
			return 'VIP_SAML_KILL_SWITCH' === $name ? \WPVIP\SSO\kill_switch_on() : null !== env( $name );
		}
	);

	if ( $overrides ) {
		printf(
			'<p>%s</p><ul style="list-style:disc;margin-left:1.5em">%s</ul>',
			esc_html__( 'These values are managed in code or the VIP Dashboard and cannot be changed here:', 'vip-sso' ),
			implode(
				'',
				array_map( // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- every item is built from esc_html().
					function ( $name ) {
						$source = 'VIP_SAML_KILL_SWITCH' === $name ? implode( ', ', \WPVIP\SSO\kill_switch_sources() ) : \WPVIP\SSO\env_source( $name );
						$label  = ( $source && $source !== $name ) ? $name . ' (' . $source . ')' : $name;
						return '<li><code>' . esc_html( $label ) . '</code></li>';
					},
					$overrides
				)
			)
		);
	} else {
		printf( '<p>%s</p>', esc_html__( 'None. All SSO behavior is controlled from this screen.', 'vip-sso' ) );
	}

	// From the SSO Base URL the config and the SP metadata are built from,
	// not this site's home URL: right with a custom SSO Base URL and on a
	// subsite of a network in network mode, where the main site is the SP.
	//Read once; in network mode the read switches sites.
	$sp_base = \WPVIP\SSO\Config\sp_base_url();

	printf(
		'<p class="description">%s<br><strong>%s</strong>: <code>%s</code><br><strong>%s</strong>: <code>%s</code></p>',
		esc_html__( 'Give these to your identity provider administrator:', 'vip-sso' ),
		esc_html__( 'SP metadata', 'vip-sso' ),
		esc_url( \WPVIP\SSO\Config\sp_endpoint_url( 'metadata', $sp_base ) ),
		esc_html__( 'ACS URL', 'vip-sso' ),
		esc_url( \WPVIP\SSO\Config\sp_endpoint_url( 'verify', $sp_base ) )
	);
}

/**
 * Whether the environment pins a settings field, so its control renders
 * disabled and posts nothing.
 *
 * Mirrors the lock test each field renderer uses. A locked field is never
 * stored from a save (see sanitize_settings()): a disabled control posts
 * nothing, so storing the post would write a stale blank or false that
 * resurfaces when the lock is removed.
 *
 * @param string $field Key in the vip_simple_saml_settings array.
 * @return bool
 */
function is_field_locked( $field ) {
	switch ( $field ) {
		case 'role_attribute':
			return null !== env( 'VIP_SAML_ROLE_ATTRIBUTE' );
		case 'default_role':
			return null !== env( 'VIP_SAML_DEFAULT_ROLE' );
		case 'attr_email':
		case 'attr_first_name':
		case 'attr_last_name':
			return ! empty( \WPVIP\SSO\env_json( 'VIP_SAML_ATTRIBUTE_MAP' ) );
		case 'hide_login_link':
			// Only a recognized value locks it, as for add_users_to_site below.
			return null !== env_flag( 'VIP_SAML_HIDE_LOGIN_LINK', false );
		case 'allow_vip_support':
			return null !== env( 'VIP_SAML_ALLOW_VIP_SUPPORT' );
		case 'add_users_to_site':
			// Only a recognized value locks it: an empty or unrecognized one
			// decides nothing at sign-in, so the checkbox is live and is stored.
			return null !== env_flag( 'VIP_SAML_ADD_USERS_TO_SITE', false );
		case 'require_2fa':
			// Only a recognized value decides, either way (it is the
			// break-glass off switch too), so only it locks the checkbox.
			return null !== env_flag( 'VIP_SAML_REQUIRE_2FA', false );
		case 'two_factor_scope':
			return null !== two_factor_choice( 'VIP_SAML_2FA_SCOPE', array( 'all', 'admins' ) );
		case 'two_factor_unenrolled':
			return null !== two_factor_choice( 'VIP_SAML_2FA_UNENROLLED', array( 'refuse', 'enroll' ) );
		case 'idp_slo_url':
			return null !== env( 'VIP_SAML_IDP_SLO_URL' );
		case 'role_map':
			return ! empty( \WPVIP\SSO\env_json( 'VIP_SAML_ROLE_MAP' ) );
		case 'sso_enabled':
			// Upstream's option, not in the settings array:
			// VIP_SAML_FORCE decides, so the SSO Status select is disabled.
			return \WPVIP\SSO\Config\force_decided_by_setting();
	}

	return false;
}

/**
 * Sanitize the posted settings array, converting the role-map row pairs into
 * a group => role map.
 *
 * @param array $input Raw POST values.
 * @return array
 */
function sanitize_settings( $input ) {
	$input = is_array( $input ) ? $input : array();
	$roles = array_keys( get_editable_roles_safe() );

	$role_attribute = sanitize_text_field( $input['role_attribute'] ?? 'groups' );

	$clean = array(
		'role_attribute'        => $role_attribute ? $role_attribute : 'groups',
		'default_role'          => in_array( $input['default_role'] ?? '', $roles, true ) ? $input['default_role'] : '',
		'attr_email'            => sanitize_text_field( $input['attr_email'] ?? '' ),
		'attr_first_name'       => sanitize_text_field( $input['attr_first_name'] ?? '' ),
		'attr_last_name'        => sanitize_text_field( $input['attr_last_name'] ?? '' ),
		'hide_login_link'       => ! empty( $input['hide_login_link'] ),
		'allow_vip_support'     => ! empty( $input['allow_vip_support'] ),
		'add_users_to_site'     => ! empty( $input['add_users_to_site'] ),
		'idp_slo_url'           => esc_url_raw( $input['idp_slo_url'] ?? '' ),
		'require_2fa'           => ! empty( $input['require_2fa'] ),
		// Anything but a known choice falls to the stricter one.
		'two_factor_scope'      => ( $input['two_factor_scope'] ?? '' ) === 'admins' ? 'admins' : 'all',
		'two_factor_unenrolled' => ( $input['two_factor_unenrolled'] ?? '' ) === 'enroll' ? 'enroll' : 'refuse',
		'role_map'              => array(),
	);

	// The site's own /sso/sls is not an IdP endpoint: refuse it and keep the
	// stored value. A locked field posts nothing, so it is
	// skipped here and warned about on the screen and in preflight instead.
	if ( '' !== $clean['idp_slo_url'] && ! is_field_locked( 'idp_slo_url' ) && \WPVIP\SSO\Config\slo_url_is_own( $clean['idp_slo_url'] ) ) {
		report_setting_error(
			'vip_sso_idp_slo_url_own',
			__( 'The identity provider single logout URL was not saved: it is this site\'s own /sso/sls address. Enter the logout URL of your identity provider instead.', 'vip-sso' )
		);

		$previous = \WPVIP\SSO\setting( 'idp_slo_url', null );

		if ( is_string( $previous ) ) {
			$clean['idp_slo_url'] = $previous;
		} else {
			unset( $clean['idp_slo_url'] );
		}
	}

	// A field the environment locks posts nothing (its control is disabled),
	// so keep whatever is stored, and store nothing if nothing was stored.
	// Removing the lock later then restores the earlier value or the default,
	// not a blank or false written while locked.
	$unset = new \stdClass();
	foreach ( array_keys( $clean ) as $field ) {
		if ( 'role_map' === $field || ! is_field_locked( $field ) ) {
			continue;
		}

		$stored = \WPVIP\SSO\setting( $field, $unset );

		if ( $unset === $stored ) {
			unset( $clean[ $field ] );
		} else {
			$clean[ $field ] = $stored;
		}
	}

	// Saved on while Two Factor is missing: stored (a constant could say the
	// same), but say that SSO sign-ins are refused until it is back. Not for a
	// locked field: the environment decides, and preflight reports it.
	if ( ! empty( $clean['require_2fa'] ) && ! is_field_locked( 'require_2fa' ) && ! two_factor_available_for_screen() ) {
		report_setting_error(
			'vip_sso_two_factor_unavailable',
			sprintf(
				/* translators: %s: the recovery steps, a sentence fragment that starts with a verb */
				__( 'Two-factor after SSO was saved, but Two Factor is not available on this site, so SSO sign-ins are refused until it is available or this setting is turned off. To recover now: %s', 'vip-sso' ),
				\WPVIP\SSO\Preflight\two_factor_recovery_text()
			)
		);
	}

	$groups    = array_map( 'sanitize_text_field', (array) ( $input['role_map_groups'] ?? array() ) );
	$map_roles = array_map( 'sanitize_text_field', (array) ( $input['role_map_roles'] ?? array() ) );

	// The Sites column, raw: a value that is not a string must reach the
	// check below as what it is, never be read as "all sites".
	$map_sites = array_map(
		static function ( $value ) {
			return is_string( $value ) ? trim( $value ) : $value;
		},
		(array) ( $input['role_map_sites'] ?? array() )
	);
	$stored    = (array) \WPVIP\SSO\setting( 'role_map', array() );

	// WordPress runs this sanitizer twice on an option's first save:
	// update_option() sanitizes, finds no existing row, and hands the result
	// to add_option(), which sanitizes it again. The second pass receives
	// this function's own output, which carries role_map and no row pairs,
	// so without this the first-ever save of the table silently stored an
	// empty map. Re-validate the already-converted shape instead.
	if ( ! isset( $input['role_map_groups'] ) && ! isset( $input['role_map_roles'] ) && is_array( $input['role_map'] ?? null ) ) {
		foreach ( $input['role_map'] as $group => $role ) {
			$group = sanitize_text_field( (string) $group );
			$scope = role_map_row_scope( $role );

			$groups[] = $group;

			if ( null !== $scope ) {
				// A scoped row: back to role plus site IDs, so it is checked
				// exactly as a posted one is.
				$map_roles[] = sanitize_text_field( $scope['role'] );
				$map_sites[] = implode( ',', $scope['sites'] );
			} elseif ( is_array( $role ) && isset( $stored[ $group ] ) && $stored[ $group ] === $role ) {
				// Code-managed shape the table cannot express: kept only
				// while it is what is already stored.
				$map_roles[] = ROLE_MAP_KEEP_STORED;
				$map_sites[] = '';
			} else {
				$map_roles[] = is_string( $role ) ? sanitize_text_field( $role ) : '';
				$map_sites[] = '';
			}
		}
	}

	// Never persist rows the environment currently locks; the env value is
	// authoritative and stale DB copies would surprise everyone later. The
	// locked table posts nothing (its controls are disabled), so there is
	// nothing to report either.
	if ( is_field_locked( 'role_map' ) ) {
		$clean['role_map'] = (array) \WPVIP\SSO\setting( 'role_map', array() );

		return $clean;
	}

	foreach ( $groups as $i => $group ) {
		$role  = $map_roles[ $i ] ?? '';
		$sites = $map_sites[ $i ] ?? '';

		// A row with no group is an unused row (the table always renders a
		// blank one), or a mapping the admin removed by clearing its group.
		// Either way there is nothing to report.
		if ( '' === trim( $group ) ) {
			continue;
		}

		// A row the table shows read-only keeps its stored value.
		if ( ROLE_MAP_KEEP_STORED === $role ) {
			if ( is_array( $stored[ $group ] ?? null ) ) {
				$clean['role_map'][ $group ] = $stored[ $group ];
				continue;
			}

			$role = '';
		}

		// Anything else that is dropped is reported, so a save never says
		// "Settings saved." while quietly discarding a row (WCAG 3.3.1).
		if ( '' === $role ) {
			report_setting_error(
				'vip_sso_role_map_row_' . $i,
				sprintf(
					/* translators: %s: IdP group name. */
					__( 'The role mapping for IdP group "%s" was not saved: no WordPress role was selected.', 'vip-sso' ),
					$group
				)
			);
			continue;
		}

		if ( ! in_array( $role, $roles, true ) ) {
			report_setting_error(
				'vip_sso_role_map_row_' . $i,
				sprintf(
					/* translators: 1: IdP group name, 2: role slug that was submitted. */
					__( 'The role mapping for IdP group "%1$s" was not saved: "%2$s" is not a role you can assign.', 'vip-sso' ),
					$group,
					$role
				)
			);
			continue;
		}

		if ( isset( $clean['role_map'][ $group ] ) ) {
			report_setting_error(
				'vip_sso_role_map_duplicate_' . $i,
				sprintf(
					/* translators: %s: IdP group name. */
					__( 'IdP group "%s" was mapped more than once. Only its last row was saved.', 'vip-sso' ),
					$group
				)
			);
		}

		if ( '' !== $sites && null !== $sites ) {
			$value = scoped_role_map_value( $group, $role, $sites, $stored[ $group ] ?? null, $i );

			// Refused: never fall back to the plain role, which would give
			// the role on every site. What the group already has stays, so
			// a bad edit does not remove a working mapping.
			if ( null === $value ) {
				if ( isset( $stored[ $group ] ) && ( is_string( $stored[ $group ] ) || is_array( $stored[ $group ] ) ) ) {
					$clean['role_map'][ $group ] = $stored[ $group ];
				}

				continue;
			}

			$clean['role_map'][ $group ] = $value;
			continue;
		}

		$clean['role_map'][ $group ] = $role;
	}

	return $clean;
}

/**
 * The stored value for a mapping row limited to sites, or null when the row
 * is refused (and the admin told). The privilege boundary of the Sites
 * control: the row is saved only when
 *
 * - the site is a multisite network in network mode, and the saver holds
 *   manage_network_options (WP-CLI aside, which is trusted);
 * - every ID is a whole positive number, at most ROLE_MAP_ROW_MAX_SITES of
 *   them;
 * - every ID is a live site of this network (get_site(): exists, this
 *   network, not deleted), except one this very group already stores, so a
 *   site deleted after the row was saved does not make an unrelated save drop
 *   the row. Sign-in skips such a site and preflight names it.
 *
 * (The role was checked by the caller against the roles the saver may
 * assign.) Stored shape: {"sites":{"2":["editor"],"5":["editor"]}}, the same
 * structure VIP_SAML_ROLE_MAP uses, which sign-in applies through the same
 * code path.
 *
 * @param string $group  IdP group.
 * @param string $role   A valid role slug.
 * @param string $raw    Posted Sites value.
 * @param mixed  $stored The group's stored value, if any.
 * @param int    $i      Row index, for the notice id.
 * @return array|null
 */
function scoped_role_map_value( $group, $role, $raw, $stored, $i ) {
	$refuse = static function ( $reason ) use ( $group, $i ) {
		report_setting_error(
			'vip_sso_role_map_sites_' . $i,
			sprintf(
				/* translators: 1: IdP group name, 2: reason. */
				__( 'The role mapping for IdP group "%1$s" was not saved: %2$s', 'vip-sso' ),
				$group,
				$reason
			)
		);

		return null;
	};

	$allowed = role_map_sites_enabled() && ( ( defined( 'WP_CLI' ) && WP_CLI ) || current_user_can( 'manage_network_options' ) );

	if ( ! $allowed ) {
		\WPVIP\SSO\Security\log_event( 'role_map_sites_refused', array( 'reason' => 'not_allowed' ) );

		return $refuse( __( 'limiting a mapping to sites is available to network administrators, in network mode only.', 'vip-sso' ) );
	}

	$ids = parse_role_map_site_ids( $raw );

	if ( null === $ids ) {
		return $refuse( __( 'the Sites value must be site IDs, whole numbers separated by commas.', 'vip-sso' ) );
	}

	if ( count( $ids ) > ROLE_MAP_ROW_MAX_SITES ) {
		return $refuse(
			sprintf(
				/* translators: %d: most sites one row can have. */
				__( 'a mapping can be limited to at most %d sites. Use All sites, or split the group across rows.', 'vip-sso' ),
				ROLE_MAP_ROW_MAX_SITES
			)
		);
	}

	$kept    = array();
	$scope   = role_map_row_scope( $stored );
	$already = $scope ? array_flip( $scope['sites'] ) : array();
	$bad     = array();

	foreach ( $ids as $id ) {
		if ( role_map_site_is_live( $id ) ) {
			$kept[] = $id;
		} elseif ( isset( $already[ $id ] ) ) {
			$kept[] = $id;
		} else {
			$bad[] = $id;
		}
	}

	if ( $bad ) {
		\WPVIP\SSO\Security\log_event( 'role_map_sites_refused', array( 'reason' => 'unknown_site' ) );

		return $refuse(
			sprintf(
				/* translators: %s: site IDs. */
				_n( 'site %s is not a site of this network.', 'sites %s are not sites of this network.', count( $bad ), 'vip-sso' ),
				implode( ', ', array_slice( $bad, 0, 5 ) )
			)
		);
	}

	$value = array();

	foreach ( $kept as $id ) {
		$value[ $id ] = array( $role );
	}

	return array( 'sites' => $value );
}

/**
 * Report a problem found while saving, next to core's own save notices.
 *
 * Settings > General goes through options.php, which shows settings errors
 * instead of "Settings saved." when any exist. Network Settings saves in
 * update_wpmu_options and never reads settings errors, so there the
 * messages wait in a per-user site transient for network_settings_errors()
 * on the next screen. Outside an admin save (WP-CLI, cron) there is nobody
 * to tell, and add_settings_error() is not even loaded.
 *
 * @param string $code    Unique code; becomes the notice's id.
 * @param string $message Plain text; escaped here.
 */
function report_setting_error( $code, $message ) {
	if ( function_exists( 'is_network_admin' ) && is_network_admin() ) {
		$key              = network_errors_key();
		$pending          = (array) get_site_transient( $key );
		$pending[ $code ] = $message;
		set_site_transient( $key, array_filter( $pending ), MINUTE_IN_SECONDS );

		return;
	}

	if ( function_exists( 'add_settings_error' ) ) {
		// settings_errors() prints the message unescaped.
		add_settings_error( OPTION_NAME, $code, esc_html( $message ), 'error' );
	}
}

/**
 * Site transient holding Network Settings save errors for the current user.
 *
 * @return string
 */
function network_errors_key() {
	return 'vip_sso_settings_errors_' . get_current_user_id();
}

/**
 * Print, once, the errors report_setting_error() queued during a Network
 * Settings save.
 *
 * @action network_admin_notices
 */
function network_settings_errors() {
	if ( ! current_user_can( 'manage_network_options' ) ) {
		return;
	}

	$key     = network_errors_key();
	$pending = get_site_transient( $key );

	if ( empty( $pending ) || ! is_array( $pending ) ) {
		return;
	}

	delete_site_transient( $key );

	foreach ( $pending as $code => $message ) {
		printf(
			'<div id="setting-error-%s" class="notice notice-error"><p><strong>%s</strong></p></div>',
			esc_attr( $code ),
			esc_html( $message )
		);
	}
}

/**
 * Save handler for the Network Settings screen, which does not run
 * register_setting sanitizers. Mirrors upstream's approach.
 *
 * @action update_wpmu_options
 */
function save_network_settings() {
	if ( ! is_network_mode() || ! current_user_can( 'manage_network_options' ) ) {
		return;
	}

	// Upstream's nonce for this screen has already been verified by core's
	// options save flow; check ours is present all the same.
	check_admin_referer( 'siteoptions' );

	if ( ! isset( $_POST[ OPTION_NAME ] ) ) {
		return;
	}

	$clean = sanitize_settings( wp_unslash( $_POST[ OPTION_NAME ] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput

	update_site_option( OPTION_NAME, $clean );

	// A role-granting save is audited: who, and how many rows are limited to sites.
	$scoped = 0;

	foreach ( (array) ( $clean['role_map'] ?? array() ) as $value ) {
		if ( null !== role_map_row_scope( $value ) ) {
			++$scoped;
		}
	}

	if ( $scoped ) {
		\WPVIP\SSO\Security\log_event(
			'role_map_sites_saved',
			array(
				'user_id' => (int) get_current_user_id(),
				'rows'    => $scoped,
			)
		);
	}
}

/**
 * Editable roles without assuming the admin include is loaded.
 *
 * @return array role slug => display name.
 */
function get_editable_roles_safe() {
	if ( ! function_exists( 'get_editable_roles' ) ) {
		require_once ABSPATH . 'wp-admin/includes/user.php';
	}

	return array_map(
		function ( $role ) {
			return translate_user_role( $role['name'] );
		},
		get_editable_roles()
	);
}
