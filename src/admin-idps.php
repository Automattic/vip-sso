<?php
/**
 * The "SSO identity providers" admin page: add, edit and remove the additional
 * identity providers a site or network trusts (0.18.0, plan 0.17.0 sections
 * 5 and 6.2, decisions D12 to D15).
 *
 * - One page of its own: Settings > SSO identity providers (a site), or Network
 *   Admin > Settings > SSO identity providers in network mode. No Dashboard
 *   field (D15).
 * - Who: `manage_options` on a single site; `manage_network_options` on a
 *   multisite in either mode, which is the trust guard's rule (IdpTrust), so a
 *   site administrator never adds a trust root in per-site mode. The guard
 *   also covers the option itself on every other route.
 * - How: two `admin-post.php` handlers, each with its own nonce. Capability
 *   first, then nonce, then validation; every refusal writes
 *   `idp_list_change_refused` (names and a reason, never a value) and every
 *   change `idp_list_changed`.
 * - What is stored: the parsed fields `Idps\normalize()` expects, never the
 *   pasted metadata. Metadata fills only the fields the form left empty; an
 *   aggregate is cut to the one entity the Entity ID field names. Anything that
 *   looks like a private key is refused outright and never echoed or kept.
 * - Conflicts the loader would resolve by skipping BOTH entries (a key, an
 *   entity ID or an email domain two entries share, the cap) are refused here
 *   instead, so a save never silently takes a working IdP out.
 * - A list set in code (VIP_SAML_IDPS, VIP_SSO_CONFIG['idps']) is shown read-only
 *   with a note, and both handlers refuse (D12).
 *
 * Only src/idps.php reads the option; this file goes through Idps\stored() and
 * writes with the Idps\OPTION constant.
 */

namespace WPVIP\SSO\AdminIdps;

use WPVIP\SSO\Idps;
use WPVIP\SSO\Security;

const PAGE          = 'vip-sso-idps';
const SAVE_ACTION   = 'vip_sso_idp_save';
const REMOVE_ACTION = 'vip_sso_idp_remove';
const PREFIX        = 'vip_sso_idp_';

/**
 * The one-use result flash kept for the saving administrator (site transient, per user), and how long: the
 * result, its reason and any warnings, for one site. The screen shows a notice only against it, never on a
 * query argument alone.
 */
const WARN_TRANSIENT = 'vip_sso_idp_warn_';
const WARN_SECONDS   = 300;

/** The form field each conflict reason belongs to. */
const CONFLICT_FIELDS = array(
	'entity_id_duplicate' => 'entity_id',
	'domain_overlap'      => 'domains',
	'cap'                 => '',
);

/** The text fields of the form, by suffix of the `vip_sso_idp_` control name. */
const FIELDS = array( 'key', 'label', 'metadata', 'entity_id', 'sso_url', 'slo_url', 'cert', 'cert_new', 'domains', 'sites', 'nameid_format', 'authn_context', 'subject_attribute', 'role_attribute', 'attribute_map', 'role_map', 'enabled' );

/**
 * Hook the page and its handlers. Called from the plugin entry file.
 */
function bootstrap() {
	add_action( 'admin_menu', __NAMESPACE__ . '\\register_menu' );
	add_action( 'network_admin_menu', __NAMESPACE__ . '\\register_network_menu' );
	add_action( 'admin_post_' . SAVE_ACTION, __NAMESPACE__ . '\\handle_save' );
	add_action( 'admin_post_' . REMOVE_ACTION, __NAMESPACE__ . '\\handle_remove' );
}

/**
 * The capability the page, both handlers and the menu require.
 *
 * @return string
 */
function required_cap() {
	return is_multisite() ? 'manage_network_options' : 'manage_options';
}

/**
 * Whether the list lives in the network (network mode) or in each site.
 *
 * @return bool
 */
function in_network() {
	return (bool) apply_filters( 'wpsimplesaml_network_activated', false );
}

/**
 * The page's menu item under Settings; a site's page, never in network mode.
 *
 * @action admin_menu
 */
function register_menu() {
	if ( ! in_network() ) {
		add_options_page( __( 'SSO identity providers', 'vip-sso' ), __( 'SSO identity providers', 'vip-sso' ), required_cap(), PAGE, __NAMESPACE__ . '\\render' );
	}
}

/**
 * The page's menu item under Network Admin > Settings, in network mode only.
 *
 * @action network_admin_menu
 */
function register_network_menu() {
	if ( in_network() ) {
		add_submenu_page( 'settings.php', __( 'SSO identity providers', 'vip-sso' ), __( 'SSO identity providers', 'vip-sso' ), required_cap(), PAGE, __NAMESPACE__ . '\\render' );
	}
}

/**
 * The page's address, with query arguments.
 *
 * @param array $args Query arguments.
 * @return string
 */
function page_url( array $args = array() ) {
	$base = in_network() ? network_admin_url( 'settings.php' ) : admin_url( 'options-general.php' );

	return $base . '?' . http_build_query( array_merge( array( 'page' => PAGE ), $args ), '', '&' );
}

// ---- handlers ----

/**
 * Save handler (`admin-post.php?action=vip_sso_idp_save`).
 *
 * @action admin_post_vip_sso_idp_save
 */
function handle_save() {
	authorize( SAVE_ACTION, 'save' );

	$post   = wp_unslash( $_POST ); // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- authorize() verified the nonce; every field is validated by Idps\normalize() or a strict parser before use.
	$result = save( $post );

	$args = array(
		'vip_sso_idp_result' => $result['ok'] ? 'saved' : 'refused',
		'vip_sso_idp_reason' => $result['reason'],
		'vip_sso_idp_key'    => $result['key'],
	);

	// Warn-only (plan D8): a saved role map that grants Super Admin gets a notice, nothing is refused.
	// Warn-only too: an elliptic curve certificate passes the key floor but cannot verify a sign-in.
	// Kept for this administrator and this site and shown once, never read from the address.
	$warns = array();

	if ( $result['ok'] && role_map_names_superadmin( (string) ( $post[ PREFIX . 'role_map' ] ?? '' ) ) ) {
		$warns[] = 'superadmin';
	}

	if ( 'ec' === ( $result['warn'] ?? '' ) ) {
		$warns[] = 'ec';
	}

	keep_flash( $args['vip_sso_idp_result'], $result['reason'], $warns );

	wp_safe_redirect( page_url( array_filter( $args ) ) );
	exit;
}

/**
 * Keep the one-use result flash for this administrator and this site.
 *
 * @param string   $result `saved`, `removed` or `refused`.
 * @param string   $reason Reason code, '' when none.
 * @param string[] $warns  Warnings earned by the save: `superadmin`, `ec`.
 */
function keep_flash( $result, $reason, array $warns = array() ) {
	set_site_transient(
		WARN_TRANSIENT . (int) get_current_user_id(),
		array(
			'result' => (string) $result,
			'reason' => (string) $reason,
			'warns'  => array_values( $warns ),
			'site'   => (int) get_current_blog_id(),
		),
		WARN_SECONDS
	);
}

/**
 * Whether a role map's JSON text maps any group to `superadmin`, in any shape
 * (a slug, a list, or the multisite network/sites form), at any depth. Values
 * only: a group named "superadmin" grants nothing by its name.
 *
 * @param string $json Role map text as submitted.
 * @return bool
 */
function role_map_names_superadmin( $json ) {
	$map = json_decode( $json, true );

	if ( ! is_array( $map ) ) {
		return false;
	}

	$found = false;
	$scan  = static function ( $value ) use ( &$scan, &$found ) {
		if ( is_array( $value ) ) {
			array_walk( $value, $scan );
		} elseif ( is_string( $value ) && 'superadmin' === trim( $value ) ) {
			$found = true;
		}
	};

	array_walk( $map, $scan );

	return $found;
}

/**
 * Remove handler (`admin-post.php?action=vip_sso_idp_remove`).
 *
 * @action admin_post_vip_sso_idp_remove
 */
function handle_remove() {
	authorize( REMOVE_ACTION, 'remove' );

	$key    = isset( $_POST[ PREFIX . 'key' ] ) && is_string( $_POST[ PREFIX . 'key' ] ) ? wp_unslash( $_POST[ PREFIX . 'key' ] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- verified by authorize(); matched against the stored keys.
	$result = remove( $key );

	$args = array(
		'vip_sso_idp_result' => $result['ok'] ? 'removed' : 'refused',
		'vip_sso_idp_reason' => $result['reason'],
	);

	keep_flash( $args['vip_sso_idp_result'], $result['reason'] );

	wp_safe_redirect( page_url( array_filter( $args ) ) );
	exit;
}

/**
 * Capability, then nonce. A failure is audited and ends the request.
 *
 * @param string $action Nonce action, also the admin-post action.
 * @param string $verb   `save` or `remove`, for the audit line.
 */
function authorize( $action, $verb ) {
	if ( ! current_user_can( required_cap() ) ) {
		log_refused( $verb, '', 'capability' );
		wp_die( esc_html__( 'You are not allowed to change the SSO identity providers.', 'vip-sso' ), '', array( 'response' => 403 ) );
	}

	$nonce = isset( $_POST['_wpnonce'] ) && is_string( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- this is the nonce check.

	if ( ! wp_verify_nonce( $nonce, $action ) ) {
		log_refused( $verb, '', 'nonce' );
		wp_die( esc_html__( 'The link you followed has expired. Go back, reload the page and try again.', 'vip-sso' ), '', array( 'response' => 403 ) );
	}
}

// ---- save and remove ----

/**
 * Validate a submitted form and store the list. The caller has checked the
 * capability and the nonce.
 *
 * @param array $post Unslashed form values, `vip_sso_idp_*` names.
 * @return array { ok: bool, reason: string, field: string, key: string }
 */
function save( array $post ) {
	$values   = form_values( $post );
	$original = isset( $post[ PREFIX . 'original' ] ) && is_string( $post[ PREFIX . 'original' ] ) ? $post[ PREFIX . 'original' ] : '';
	$stored   = Idps\stored();

	if ( 'code' === Idps\source() ) {
		return refuse_save( 'save', $values, $original, 'code_source', '' );
	}

	$key_field = '';

	foreach ( $values as $field => $text ) {
		if ( 1 === preg_match( '/PRIVATE KEY/i', $text ) ) {
			$key_field = '' === $key_field ? $field : $key_field;
		}
	}

	if ( '' !== $key_field ) {
		// refuse_save() blanks every field that holds private-key text, not only the first.
		return refuse_save( 'save', $values, $original, 'private_key', $key_field );
	}

	$built = build_entry( $values, $original );

	if ( isset( $built['reason'] ) ) {
		return refuse_save( 'save', $values, $original, $built['reason'], $built['field'], $built['detail'] ?? '' );
	}

	$entry   = $built['entry'];
	$editing = '' !== $original;
	$old     = array_values( array_filter( $stored, static fn( $item ) => $item['key'] === $entry['key'] ) )[0] ?? null;

	if ( $editing && null === $old ) {
		return refuse_save( 'save', $values, $original, 'unknown', 'key' );
	}

	if ( ! $editing && null !== $old ) {
		return refuse_save( 'save', $values, $original, 'key_duplicate', 'key' );
	}

	$others   = array_values( array_filter( $stored, static fn( $item ) => $item['key'] !== $entry['key'] ) );
	$conflict = conflict( $entry, $others, ! $editing );

	if ( null !== $conflict ) {
		return refuse_save( 'save', $values, $original, $conflict, CONFLICT_FIELDS[ $conflict ] );
	}

	$list = $editing ? array_map( static fn( $item ) => $item['key'] === $entry['key'] ? $entry : $item, $stored ) : array_merge( $stored, array( $entry ) );

	write_list( $list );
	log_changed( $editing ? 'update' : 'add', $entry['key'], $editing ? array_keys( array_filter( $entry, static fn( $value, $name ) => $value !== $old[ $name ], ARRAY_FILTER_USE_BOTH ) ) : array(), count( $list ) );

	$saved = array(
		'ok'     => true,
		'reason' => '',
		'field'  => '',
		'key'    => $entry['key'],
	);

	if ( array() !== array_filter( $entry['certs'], __NAMESPACE__ . '\\cert_is_ec' ) ) {
		$saved['warn'] = 'ec';
	}

	return $saved;
}

/**
 * Whether a saved certificate has an elliptic curve key (the save warns: the
 * key floor accepts it, but VIP SSO cannot verify ECDSA signatures).
 *
 * @param string $cert Certificate.
 * @return bool
 */
function cert_is_ec( $cert ) {
	return \WPVIP\SSO\Preflight\cert_key_is_ec( $cert );
}

/**
 * Remove one entry from the stored list. The caller has checked the capability
 * and the nonce.
 *
 * @param string $key Entry key.
 * @return array { ok: bool, reason: string, field: string, key: string }
 */
function remove( $key ) {
	$stored = Idps\stored();
	$left   = array_values( array_filter( $stored, static fn( $item ) => $item['key'] !== $key ) );
	$reason = 'code' === Idps\source() ? 'code_source' : ( count( $left ) === count( $stored ) ? 'unknown' : '' );

	if ( '' !== $reason ) {
		log_refused( 'remove', $key, $reason );

		return array(
			'ok'     => false,
			'reason' => $reason,
			'field'  => '',
			'key'    => '',
		);
	}

	write_list( $left );
	log_changed( 'remove', $key, array(), count( $left ) );

	return array(
		'ok'     => true,
		'reason' => '',
		'field'  => '',
		'key'    => '',
	);
}

/**
 * Refuse a save: audit it and keep what was typed for the form (minus any
 * private key) for five minutes.
 *
 * @param string $verb     `save`.
 * @param array  $values   Form values.
 * @param string $original Key of the entry being edited, '' when adding.
 * @param string $reason   Reason code.
 * @param string $field    Form field the reason belongs to.
 * @param string $detail   A fixed sentence that says more (metadata problems).
 * @return array save()'s result.
 */
function refuse_save( $verb, array $values, $original, $reason, $field, $detail = '' ) {
	log_refused( $verb, '' !== $original ? $original : $values['key'], $reason, $field );

	$values['metadata'] = strlen( $values['metadata'] ) > 65536 ? '' : $values['metadata'];

	// Private-key text is never kept, in any field, whatever the reason for the refusal.
	foreach ( $values as $name => $text ) {
		if ( 1 === preg_match( '/PRIVATE KEY/i', $text ) ) {
			$values[ $name ] = '';
		}
	}

	set_site_transient(
		'vip_sso_idp_form_' . (int) get_current_user_id(),
		array(
			'values'   => $values,
			'original' => $original,
			'reason'   => $reason,
			'field'    => $field,
			'detail'   => $detail,
			'site'     => (int) get_current_blog_id(),
		),
		5 * MINUTE_IN_SECONDS
	);

	return array(
		'ok'     => false,
		'reason' => $reason,
		'field'  => $field,
		'key'    => '',
	);
}

/**
 * The submitted text of every form field, trimmed; absent or not text is ''.
 *
 * @param array $post Unslashed form values.
 * @return array<string,string>
 */
function form_values( array $post ) {
	$values = array();

	foreach ( FIELDS as $field ) {
		$values[ $field ] = isset( $post[ PREFIX . $field ] ) && is_string( $post[ PREFIX . $field ] ) ? trim( $post[ PREFIX . $field ] ) : '';
	}

	return $values;
}

/**
 * Build the registry entry from the form, validated by Idps\normalize().
 *
 * @param array  $values   form_values().
 * @param string $original Key of the entry being edited ('' when adding; the key is then fixed).
 * @return array { entry } or { reason, field, detail? }.
 */
function build_entry( array $values, $original ) {
	$meta = array(
		'entity_id' => '',
		'sso_url'   => '',
		'slo_url'   => '',
		'certs'     => array(),
	);

	if ( '' !== $values['metadata'] ) {
		$meta = from_metadata( $values['metadata'], $values['entity_id'] );

		if ( is_string( $meta ) ) {
			return array(
				'reason' => 'metadata',
				'field'  => 'metadata',
				'detail' => $meta,
			);
		}
	}

	$maps = array();

	foreach ( array( 'attribute_map', 'role_map' ) as $field ) {
		$maps[ $field ] = '' === $values[ $field ] ? array() : json_decode( $values[ $field ], true );

		if ( ! is_array( $maps[ $field ] ) ) {
			return array(
				'reason' => 'json',
				'field'  => $field,
			);
		}
	}

	$certs = array_values( array_filter( array( $values['cert'], $values['cert_new'] ), 'strlen' ) );
	$sites = array();

	foreach ( in_network() ? preg_split( '/[\s,]+/', $values['sites'], -1, PREG_SPLIT_NO_EMPTY ) : array() as $site ) {
		$sites[] = ctype_digit( $site ) && strlen( $site ) < 10 ? (int) $site : $site;
	}

	$entry = Idps\normalize(
		array(
			'key'                     => '' !== $original ? $original : $values['key'],
			'label'                   => $values['label'],
			'entity_id'               => '' !== $values['entity_id'] ? $values['entity_id'] : $meta['entity_id'],
			'sso_url'                 => '' !== $values['sso_url'] ? $values['sso_url'] : $meta['sso_url'],
			'slo_url'                 => '' !== $values['slo_url'] ? $values['slo_url'] : $meta['slo_url'],
			'certs'                   => array() !== $certs ? $certs : $meta['certs'],
			'email_domains'           => $values['domains'],
			'sites'                   => $sites,
			'nameid_format'           => $values['nameid_format'],
			'requested_authn_context' => $values['authn_context'],
			'subject_attribute'       => $values['subject_attribute'],
			'role_attribute'          => $values['role_attribute'],
			'attribute_map'           => $maps['attribute_map'],
			'role_map'                => $maps['role_map'],
			'enabled'                 => '1' === $values['enabled'],
		)
	);

	if ( is_string( $entry ) ) {
		$fields = array(
			'shape'     => 'key',
			'key'       => 'key',
			'label'     => 'label',
			'entity_id' => 'entity_id',
			'sso_url'   => 'sso_url',
			'slo_url'   => 'slo_url',
			'certs'     => 'cert',
			'cert_key'  => 'cert',
			'domains'   => 'domains',
			'sites'     => 'sites',
			'field'     => 'subject_attribute',
			'map'       => 'role_map',
		);

		return array(
			'reason' => $entry,
			'field'  => $fields[ $entry ] ?? 'key',
		);
	}

	return compact( 'entry' );
}

/**
 * The fields of pasted IdP metadata, cut to one entity.
 *
 * @param string $xml       Metadata document.
 * @param string $entity_id The Entity ID field: names the entity when the document has several.
 * @return array|string { entity_id, sso_url, slo_url, certs }, or one fixed sentence saying why not.
 */
function from_metadata( $xml, $entity_id ) {
	if ( strlen( $xml ) > \WPVIP\SSO\Config\MAX_METADATA_BYTES ) {
		return __( 'The metadata is too large.', 'vip-sso' );
	}

	$nodes = \WPVIP\SSO\Config\metadata_idp_entity_nodes( $xml );
	$match = null === $nodes || count( $nodes ) < 2 ? $nodes : array_values( array_filter( $nodes, static fn( $node ) => '' !== $entity_id && $node->getAttribute( 'entityID' ) === $entity_id ) );

	if ( null === $nodes || array() === $nodes ) {
		$problem = \WPVIP\SSO\Admin\idp_metadata_problem( $xml );

		return '' !== $problem ? $problem : __( 'It does not describe an identity provider.', 'vip-sso' );
	}

	if ( count( $match ) !== 1 ) {
		return sprintf(
			/* translators: %d: number of identity providers in the metadata. */
			__( 'It describes %d identity providers. Enter the entity ID of the one to use in the Entity ID field, or paste only that one.', 'vip-sso' ),
			count( $nodes )
		);
	}

	$single = new \DOMDocument();
	$single->appendChild( $single->importNode( $match[0], true ) );
	$cut = (string) $single->saveXML();

	$problem = \WPVIP\SSO\Admin\idp_metadata_problem( $cut );

	if ( '' !== $problem ) {
		return $problem;
	}

	$previous = libxml_use_internal_errors( true );
	$idp      = \OneLogin\Saml2\IdPMetadataParser::parseXML( $cut )['idp'] ?? array();

	libxml_clear_errors();
	libxml_use_internal_errors( $previous );

	return array(
		'entity_id' => (string) ( $idp['entityId'] ?? '' ),
		'sso_url'   => (string) ( $idp['singleSignOnService']['url'] ?? '' ),
		'slo_url'   => (string) ( $idp['singleLogoutService']['url'] ?? '' ),
		'certs'     => array_values( (array) ( $idp['x509certMulti']['signing'] ?? ( isset( $idp['x509cert'] ) ? array( $idp['x509cert'] ) : array() ) ) ),
	);
}

/**
 * What the loader would skip BOTH entries for, found before it is saved.
 *
 * @param array $entry  The new entry.
 * @param array $others Every other stored entry.
 * @param bool  $adding Whether the entry is new.
 * @return string|null Reason code, or null when nothing conflicts.
 */
function conflict( array $entry, array $others, $adding ) {
	$primary = Idps\primary();

	if ( $adding && count( $others ) >= Idps\MAX_ADDITIONAL ) {
		return 'cap';
	}

	if ( ! $entry['enabled'] ) {
		return null;
	}

	$claimed = array_diff( $primary['email_domains'], array( '*' ) );
	$ids     = array_merge( $primary['entity_ids'], Idps\primary_filter_entity_ids() );

	foreach ( array_filter( $others, static fn( $item ) => $item['enabled'] ) as $item ) {
		$ids[]   = $item['entity_id'];
		$claimed = array_merge( $claimed, $item['email_domains'] );
	}

	if ( in_array( $entry['entity_id'], $ids, true ) ) {
		return 'entity_id_duplicate';
	}

	return array() !== array_intersect( $entry['email_domains'], $claimed ) ? 'domain_overlap' : null;
}

/**
 * Store the list: a network option in network mode, a site option otherwise,
 * never autoloaded. The trust guard sees this write like any other.
 *
 * @param array $entries Entries in order.
 */
function write_list( array $entries ) {
	$value = array(
		'version' => 1,
		'idps'    => array_values( $entries ),
	);

	if ( in_network() ) {
		update_site_option( Idps\OPTION, $value );
	} else {
		update_option( Idps\OPTION, $value, false );
	}

	Idps\reset_request_state();
}

/**
 * Audit: the list changed. Names only, never a value.
 *
 * @param string   $action `add`, `update` or `remove`.
 * @param string   $key    Entry key.
 * @param string[] $fields Names of the fields that changed (update).
 * @param int      $count  Entries in the list now.
 */
function log_changed( $action, $key, array $fields, $count ) {
	Security\log_event(
		'idp_list_changed',
		array(
			'site_id' => (int) get_current_blog_id(),
			'user_id' => (int) get_current_user_id(),
			'action'  => $action,
			'key'     => $key,
			'fields'  => implode( ',', $fields ),
			'count'   => (int) $count,
		)
	);
}

/**
 * Audit: a change was refused. Names and a reason, never a value; the key only
 * when it has the key format.
 *
 * @param string $action `save` or `remove`.
 * @param string $key    Entry key as submitted.
 * @param string $reason Reason code.
 * @param string $field  Form field, when there is one.
 */
function log_refused( $action, $key, $reason, $field = '' ) {
	Security\log_event(
		'idp_list_change_refused',
		array(
			'site_id' => (int) get_current_blog_id(),
			'user_id' => (int) get_current_user_id(),
			'action'  => $action,
			'key'     => 1 === preg_match( Idps\KEY_PATTERN, $key ) ? $key : '',
			'reason'  => $reason,
			'field'   => $field,
		)
	);
}

// ---- messages ----

/**
 * The sentence for a reason code: Idps\normalize()'s reasons, the conflicts
 * and the handler refusals. Fixed text; nothing submitted is repeated.
 *
 * @param string $reason Reason code.
 * @return string
 */
function reason_message( $reason ) {
	$messages = array(
		'key'                 => __( 'The key must start with a lowercase letter or digit, use only lowercase letters, digits and hyphens, be at most 32 characters, and not be "primary".', 'vip-sso' ),
		'label'               => __( 'Enter a label of 1 to 64 characters. It is shown on the sign-in page.', 'vip-sso' ),
		'entity_id'           => __( 'Enter the entity ID of the identity provider (no spaces, at most 1,024 characters).', 'vip-sso' ),
		'sso_url'             => __( 'Enter the sign-in URL as an https address with no user name or password.', 'vip-sso' ),
		'slo_url'             => __( 'The sign-out URL must be an https address, or empty.', 'vip-sso' ),
		'certs'               => __( 'Enter one or two valid signing certificates. Paste the public certificate (PEM, or its base64 text) only.', 'vip-sso' ),
		'cert_key'            => sprintf(
			/* translators: 1: minimum RSA key size in bits, 2: minimum elliptic curve key size in bits. */
			__( 'A signing certificate has a key that is too weak. The minimum is RSA %1$d bits or an elliptic curve key of %2$d bits. DSA keys are not accepted.', 'vip-sso' ),
			Idps\MIN_RSA_BITS,
			Idps\MIN_EC_BITS
		),
		'domains'             => __( 'Enter at least one email domain, such as example.com: lowercase host names, no wildcard.', 'vip-sso' ),
		'sites'               => __( 'Site IDs must be whole numbers above zero, separated by commas.', 'vip-sso' ),
		'field'               => __( 'A text field is longer than 255 characters or holds control characters.', 'vip-sso' ),
		'map'                 => __( 'A map must be a JSON object of text or list values with at most 500 entries.', 'vip-sso' ),
		'json'                => __( 'The role map and the attribute map must be valid JSON objects.', 'vip-sso' ),
		'metadata'            => __( 'The pasted metadata cannot be used.', 'vip-sso' ),
		'private_key'         => __( 'That field holds a private key. It was not saved or kept. Paste the public certificate only.', 'vip-sso' ),
		'key_duplicate'       => __( 'Another identity provider already uses this key.', 'vip-sso' ),
		'entity_id_duplicate' => __( 'This entity ID belongs to the primary identity provider or another one. Both would stop loading.', 'vip-sso' ),
		'domain_overlap'      => __( 'An email domain here is already claimed by the primary identity provider or another one. Both would stop loading.', 'vip-sso' ),
		'cap'                 => sprintf(
			/* translators: %d: maximum number of additional identity providers. */
			__( 'At most %d additional identity providers are allowed.', 'vip-sso' ),
			Idps\MAX_ADDITIONAL
		),
		'code_source'         => __( 'The list is set in code (VIP_SAML_IDPS or VIP_SSO_CONFIG), so this screen cannot change it.', 'vip-sso' ),
		'unknown'             => __( 'That identity provider does not exist.', 'vip-sso' ),
		'binding_off'         => __( 'Not loaded while identity binding is off.', 'vip-sso' ),
	);

	return $messages[ $reason ] ?? __( 'The change was not saved.', 'vip-sso' );
}

// ---- rendering ----

/**
 * A query argument as text, '' when absent. Read only to choose what to show.
 *
 * @param string $name Name.
 * @return string
 */
function query_arg( $name ) {
	return isset( $_GET[ $name ] ) && is_string( $_GET[ $name ] ) ? sanitize_text_field( wp_unslash( $_GET[ $name ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only; every action is a POST with a nonce.
}

/**
 * The page.
 */
function render() {
	if ( ! current_user_can( required_cap() ) ) {
		wp_die( esc_html__( 'You are not allowed to view the SSO identity providers.', 'vip-sso' ), '', array( 'response' => 403 ) );
	}

	$code   = 'code' === Idps\source();
	$stored = Idps\stored();
	$result = query_arg( 'vip_sso_idp_result' );
	$remove = query_arg( 'remove' );

	// The refused form's values, bound to the site that refused them as the flash is: a site transient
	// is network-wide, so another site neither shows nor takes them (red team 0.18.3, PR-183-03).
	$stash = get_site_transient( 'vip_sso_idp_form_' . (int) get_current_user_id() );
	$stash = is_array( $stash ) && (int) ( $stash['site'] ?? 0 ) === (int) get_current_blog_id() ? $stash : array();

	$flash = get_site_transient( WARN_TRANSIENT . (int) get_current_user_id() );
	$flash = is_array( $flash ) && (int) ( $flash['site'] ?? 0 ) === (int) get_current_blog_id() ? $flash : array();

	if ( array() !== $stash ) {
		delete_site_transient( 'vip_sso_idp_form_' . (int) get_current_user_id() );
	}

	$stash = 'refused' === $result ? $stash : array();

	// Taken here, on the site it was made for, whatever the address says; it shows only when the address
	// names the result it was made for, so the address alone shows no notice.
	if ( array() !== $flash ) {
		delete_site_transient( WARN_TRANSIENT . (int) get_current_user_id() );
	}

	$earned = '' !== $result && (string) ( $flash['result'] ?? '' ) === $result;
	$warns  = $earned && 'saved' === $result && is_array( $flash['warns'] ?? null ) ? array_map( 'strval', $flash['warns'] ) : array();

	echo '<div class="wrap"><h1>' . esc_html__( 'SSO identity providers', 'vip-sso' ) . '</h1>';

	if ( $earned ) {
		render_notice( $result, (string) ( $flash['reason'] ?? '' ), $stash, $warns );
	}

	echo '<p>' . esc_html__( 'The primary identity provider is configured in the VIP SSO settings and stays as it is. Add more identity providers here when different people sign in through different providers. Each one needs its own email domains, so one provider can never sign in another provider\'s accounts.', 'vip-sso' ) . '</p>';

	if ( $code ) {
		echo '<div class="notice notice-info inline"><p>' . esc_html( reason_message( 'code_source' ) ) . '</p></div>';
	}

	render_list( $stored, $code );
	render_certificates( $stored );

	$entries = array_column( $stored, null, 'key' );

	if ( ! $code && '' !== $remove && isset( $entries[ $remove ] ) ) {
		render_remove( $entries[ $remove ] );
	} elseif ( ! $code ) {
		$edit = isset( $stash['values'] ) ? $stash['original'] : query_arg( 'edit' );
		render_form( $stash, $entries[ $edit ] ?? null, count( $stored ) );
	}

	echo '</div>';
}

/**
 * The Role map field's help text, by what VIP_SAML_MANAGE_ROLES says: off, on,
 * or not set (a map still applies, but an empty one changes no role of an
 * existing account, because an additional identity provider with no map
 * manages nothing). Fixed text.
 *
 * @return string
 */
function role_map_help() {
	$manage = \WPVIP\SSO\env_flag( 'VIP_SAML_MANAGE_ROLES', false );

	if ( false === $manage ) {
		return __( 'For example {"Editors":"editor"}. VIP_SAML_MANAGE_ROLES is off, so roles are not managed: this map is not applied, and an empty map changes no role of an existing account.', 'vip-sso' );
	}

	if ( null === $manage ) {
		return __( 'For example {"Editors":"editor"}. VIP_SAML_MANAGE_ROLES is not set, so roles are managed only while this map has entries: an empty map changes no role of an existing account, and a new account gets the default role.', 'vip-sso' );
	}

	return __( 'For example {"Editors":"editor"}. Empty means the default role only.', 'vip-sso' );
}

/**
 * The result of the last action, from fixed sentences only.
 *
 * @param string $result `saved`, `removed` or `refused`.
 * @param string $reason Reason code.
 * @param array  $stash  What the refused save kept.
 * @param array  $warns  Warnings this administrator's save on this site earned: `superadmin`, `ec`.
 */
function render_notice( $result, $reason, array $stash, array $warns = array() ) {
	if ( 'saved' === $result || 'removed' === $result ) {
		printf(
			'<div class="notice notice-success is-dismissible" role="status"><p>%s</p></div>',
			esc_html( 'saved' === $result ? __( 'Identity provider saved.', 'vip-sso' ) : __( 'Identity provider removed.', 'vip-sso' ) )
		);

		if ( 'saved' === $result && in_array( 'superadmin', $warns, true ) ) {
			printf(
				'<div class="notice notice-warning" role="status"><p><strong>%1$s</strong> %2$s</p></div>',
				esc_html__( 'Warning:', 'vip-sso' ),
				esc_html__( 'This identity provider\'s role map grants Super Admin. People it signs in with those groups become Super Admins on this network, and this identity provider is run by another organization. It was saved as entered; remove the entry from the role map if that is not intended.', 'vip-sso' )
			);
		}

		if ( 'saved' === $result && in_array( 'ec', $warns, true ) ) {
			printf(
				'<div class="notice notice-warning" role="status"><p><strong>%1$s</strong> %2$s</p></div>',
				esc_html__( 'Warning:', 'vip-sso' ),
				esc_html__( 'A signing certificate here has an elliptic curve (EC) key. VIP SSO cannot verify ECDSA signatures, so every sign-in through this identity provider will fail. It was saved as entered; ask the identity provider for an RSA signing certificate of 2048 bits or more.', 'vip-sso' )
			);
		}
	} elseif ( 'refused' === $result ) {
		$field = isset( $stash['field'] ) && '' !== $stash['field'] ? '#' . PREFIX . $stash['field'] : '';

		printf(
			'<div class="notice notice-error" role="alert"><p><strong>%1$s</strong> %2$s %3$s</p></div>',
			esc_html__( 'Error:', 'vip-sso' ),
			'' !== $field ? '<a href="' . esc_url( $field ) . '">' . esc_html( reason_message( $reason ) ) . '</a>' : esc_html( reason_message( $reason ) ),
			esc_html( $stash['detail'] ?? '' )
		);
	}
}

/**
 * The list: the primary first (a link to its settings), then every stored entry.
 *
 * @param array $stored Stored entries.
 * @param bool  $code   Whether the list is set in code (read-only).
 */
function render_list( array $stored, $code ) {
	$primary  = Idps\primary();
	$rejected = Idps\rejected();
	$network  = in_network();
	$settings = $network ? network_admin_url( 'settings.php' ) : admin_url( 'options-general.php' );

	echo '<table class="wp-list-table widefat fixed striped"><caption class="screen-reader-text">' . esc_html__( 'Trusted identity providers', 'vip-sso' ) . '</caption><thead><tr>';

	foreach ( array( __( 'Label', 'vip-sso' ), __( 'Key', 'vip-sso' ), __( 'Entity ID', 'vip-sso' ), __( 'Email domains', 'vip-sso' ), $network ? __( 'Offered on sites', 'vip-sso' ) : '', __( 'Status', 'vip-sso' ), __( 'Actions', 'vip-sso' ) ) as $heading ) {
		echo '' === $heading ? '' : '<th scope="col">' . esc_html( $heading ) . '</th>';
	}

	echo '</tr></thead><tbody>';

	$rows = array_merge( array( $primary + array( 'primary' => true ) ), $stored );

	foreach ( $rows as $row ) {
		$is_primary = ! empty( $row['primary'] );
		$status     = $is_primary ? __( 'Primary', 'vip-sso' ) : ( ! $row['enabled'] ? __( 'Disabled', 'vip-sso' ) : ( isset( $rejected[ $row['key'] ] ) ? __( 'Not loaded: ', 'vip-sso' ) . reason_message( $rejected[ $row['key'] ] ) : __( 'Active', 'vip-sso' ) ) );
		$actions    = $is_primary
			? '<a href="' . esc_url( $settings ) . '">' . esc_html__( 'Settings', 'vip-sso' ) . '</a>'
			: ( $code ? '' : sprintf(
				'<a href="%1$s">%2$s<span class="screen-reader-text"> %4$s</span></a> | <a href="%3$s">%5$s<span class="screen-reader-text"> %4$s</span></a>',
				esc_url( page_url( array( 'edit' => $row['key'] ) ) . '#vip-sso-idp-form' ),
				esc_html__( 'Edit', 'vip-sso' ),
				esc_url( page_url( array( 'remove' => $row['key'] ) ) . '#vip-sso-idp-remove' ),
				esc_html( $row['label'] ),
				esc_html__( 'Remove', 'vip-sso' )
			) );

		printf(
			'<tr><td>%1$s</td><td><code>%2$s</code></td><td>%3$s</td><td>%4$s</td>%5$s<td>%6$s</td><td>%7$s</td></tr>',
			esc_html( $row['label'] ),
			esc_html( $row['key'] ),
			esc_html( '' !== $row['entity_id'] ? $row['entity_id'] : __( 'From the metadata', 'vip-sso' ) ),
			esc_html( implode( ', ', '*' === ( $row['email_domains'][0] ?? '' ) ? array( __( 'Every other domain', 'vip-sso' ) ) : $row['email_domains'] ) ),
			$network ? '<td>' . esc_html( array() === $row['sites'] ? __( 'All sites', 'vip-sso' ) : implode( ', ', $row['sites'] ) ) . '</td>' : '',
			esc_html( $status ),
			$actions // phpcs:ignore WordPress.Security.EscapeOutput -- built above from esc_url() and esc_html().
		);
	}

	echo '</tbody></table>';

	// An entry whose certificate was refused is not in the list above: name it and say why.
	$listed = array_column( $stored, 'key' );

	foreach ( $rejected as $name => $reason ) {
		if ( in_array( $reason, array( 'certs', 'cert_key' ), true ) && 0 !== strpos( (string) $name, '#' ) && ! in_array( (string) $name, $listed, true ) ) {
			printf( '<p>%s</p>', esc_html( sprintf( /* translators: 1: key of the identity provider, 2: why. */ __( 'Identity provider %1$s was not loaded. %2$s', 'vip-sso' ), $name, reason_message( $reason ) ) ) );
		}
	}

	foreach ( array_filter( array_keys( $rejected ), static fn( $name ) => 0 === strpos( (string) $name, '#' ) ) as $name ) {
		printf( '<p>%s</p>', esc_html( sprintf( /* translators: 1: entry position in the list, 2: why. */ __( 'Entry %1$s in the code list was skipped. %2$s', 'vip-sso' ), $name, reason_message( $rejected[ $name ] ) ) ) );
	}
}

/**
 * Each stored entry's signing certificates: SHA-256 fingerprint and expiry, to
 * compare with the identity provider's console. Public facts only.
 *
 * @param array $stored Stored entries.
 */
function render_certificates( array $stored ) {
	if ( array() === $stored ) {
		return;
	}

	echo '<h2>' . esc_html__( 'Signing certificates', 'vip-sso' ) . '</h2>';
	echo '<table class="wp-list-table widefat fixed striped"><caption class="screen-reader-text">' . esc_html__( 'Signing certificates of the additional identity providers', 'vip-sso' ) . '</caption><thead><tr>';

	foreach ( array( __( 'Identity provider', 'vip-sso' ), __( 'SHA-256 fingerprint', 'vip-sso' ), __( 'Expires', 'vip-sso' ) ) as $heading ) {
		echo '<th scope="col">' . esc_html( $heading ) . '</th>';
	}

	echo '</tr></thead><tbody>';

	foreach ( $stored as $entry ) {
		foreach ( $entry['certs'] as $cert ) {
			$details = Idps\cert_details( $cert );

			printf(
				'<tr><td>%1$s</td><td><code>%2$s</code></td><td>%3$s</td></tr>',
				esc_html( $entry['label'] ),
				esc_html( null === $details ? __( 'unreadable', 'vip-sso' ) : $details['fingerprint'] ),
				esc_html( null === $details ? '' : $details['expires_on'] )
			);
		}
	}

	echo '</tbody></table>';
}

/**
 * The removal confirmation step.
 *
 * @param array $entry The entry.
 */
function render_remove( array $entry ) {
	echo '<form method="post" id="vip-sso-idp-remove" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
	echo '<h2>' . esc_html( sprintf( /* translators: %s: label of the identity provider. */ __( 'Remove %s?', 'vip-sso' ), $entry['label'] ) ) . '</h2>';
	echo '<p>' . esc_html__( 'Its responses are refused from then on, and sessions that began there are refused on sites that force SSO. Accounts bound to it stay bound to it, and no other identity provider, the primary included, can sign in to them, until you rebind them.', 'vip-sso' ) . '</p>';
	echo '<input type="hidden" name="action" value="' . esc_attr( REMOVE_ACTION ) . '" /><input type="hidden" name="' . esc_attr( PREFIX . 'key' ) . '" value="' . esc_attr( $entry['key'] ) . '" />';
	wp_nonce_field( REMOVE_ACTION );
	echo '<p><button type="submit" class="button button-primary">' . esc_html__( 'Confirm removal', 'vip-sso' ) . '</button> <a class="button" href="' . esc_url( page_url() ) . '">' . esc_html__( 'Cancel', 'vip-sso' ) . '</a></p></form>';
}

/**
 * The add and edit form, in fieldsets with legends. A refused save refills
 * it from what was typed; a stored entry fills it for an edit.
 *
 * @param array      $stash Refused save's kept values and reason.
 * @param array|null $entry The entry being edited, null when adding.
 * @param int        $count Stored entries.
 */
function render_form( array $stash, $entry, $count ) {
	$editing = null !== $entry;
	$values  = $stash['values'] ?? ( $editing ? entry_values( $entry ) : array_merge( array_fill_keys( FIELDS, '' ), array( 'enabled' => '1' ) ) );
	$errors  = isset( $stash['field'] ) && '' !== $stash['field'] ? array( $stash['field'] => reason_message( $stash['reason'] ) . ' ' . ( $stash['detail'] ?? '' ) ) : array();
	$groups  = array(
		__( 'Identity provider', 'vip-sso' ) => array(
			array( 'key', __( 'Key', 'vip-sso' ), 'text', __( 'Lowercase letters, digits and hyphens. Used in sign-in links (vip_sso_idp=key); cannot change once saved.', 'vip-sso' ), true ),
			array( 'label', __( 'Label', 'vip-sso' ), 'text', __( 'Shown on the sign-in page, for example "Sign in with Brand B".', 'vip-sso' ), true ),
			array( 'enabled', __( 'Enabled', 'vip-sso' ), 'checkbox', __( 'A disabled provider is kept but never offered or trusted.', 'vip-sso' ), false ),
			array( 'metadata', __( 'Metadata (optional)', 'vip-sso' ), 'area', __( 'Paste the identity provider\'s metadata XML to fill the empty fields below. Only the parsed fields are stored. With several providers in one document, enter the entity ID below.', 'vip-sso' ), false ),
		),
		__( 'Sign-in', 'vip-sso' )           => array(
			array( 'entity_id', __( 'Entity ID', 'vip-sso' ), 'text', '', 'server' ),
			array( 'sso_url', __( 'Sign-in URL', 'vip-sso' ), 'text', __( 'The single sign-on service URL (https).', 'vip-sso' ), 'server' ),
			array( 'slo_url', __( 'Sign-out URL (optional)', 'vip-sso' ), 'text', __( 'Stored for later; sign-out through this provider is not used yet.', 'vip-sso' ), false ),
			array( 'cert', __( 'Signing certificate', 'vip-sso' ), 'area', __( 'The public certificate (PEM or base64). Never paste a private key.', 'vip-sso' ), 'server' ),
			array( 'cert_new', __( 'Next signing certificate (optional)', 'vip-sso' ), 'area', __( 'For a certificate rotation: a second certificate trusted alongside the first.', 'vip-sso' ), false ),
		),
		__( 'Accounts', 'vip-sso' )          => array(
			array( 'domains', __( 'Email domains', 'vip-sso' ), 'text', __( 'The domains this provider answers for, separated by spaces or commas. An email in any other domain is refused. At least one; no wildcard.', 'vip-sso' ), true ),
			array( 'nameid_format', __( 'NameID format (optional)', 'vip-sso' ), 'text', '', false ),
			array( 'authn_context', __( 'Requested authentication context (optional)', 'vip-sso' ), 'text', '', false ),
			array( 'subject_attribute', __( 'Subject attribute (optional)', 'vip-sso' ), 'text', '', false ),
			array( 'attribute_map', __( 'Attribute map (optional JSON)', 'vip-sso' ), 'area', __( 'For example {"user_email":"mail"}.', 'vip-sso' ), false ),
		),
		__( 'Roles', 'vip-sso' )             => array(
			array( 'role_attribute', __( 'Group attribute (optional)', 'vip-sso' ), 'text', '', false ),
			array( 'role_map', __( 'Role map (optional JSON)', 'vip-sso' ), 'area', role_map_help(), false ),
		),
	);

	if ( in_network() ) {
		$groups[ __( 'Sites', 'vip-sso' ) ] = array( array( 'sites', __( 'Offered on sites (optional)', 'vip-sso' ), 'text', __( 'Site IDs, separated by commas. Empty means every site. In network mode this limits only where the sign-in buttons show and where a sign-in can start. It does not limit which sites accept this identity provider\'s users.', 'vip-sso' ), false ) );
	}

	echo '<form method="post" id="vip-sso-idp-form" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
	echo '<h2>' . esc_html( $editing ? sprintf( /* translators: %s: label of the identity provider. */ __( 'Edit %s', 'vip-sso' ), $entry['label'] ) : __( 'Add an identity provider', 'vip-sso' ) ) . '</h2>';

	if ( ! $editing && $count >= Idps\MAX_ADDITIONAL ) {
		echo '<p>' . esc_html( reason_message( 'cap' ) ) . '</p></form>';
		return;
	}

	echo '<input type="hidden" name="action" value="' . esc_attr( SAVE_ACTION ) . '" /><input type="hidden" name="' . esc_attr( PREFIX . 'original' ) . '" value="' . esc_attr( $editing ? $entry['key'] : '' ) . '" />';
	wp_nonce_field( SAVE_ACTION );

	foreach ( $groups as $legend => $rows ) {
		echo '<fieldset><legend><h3 class="title">' . esc_html( $legend ) . '</h3></legend><table class="form-table" role="presentation"><tbody>';

		foreach ( $rows as $row ) {
			render_row( $row, (string) ( $values[ $row[0] ] ?? '' ), $errors[ $row[0] ] ?? '', $editing && 'key' === $row[0] );
		}

		echo '</tbody></table></fieldset>';
	}

	submit_button( $editing ? __( 'Save identity provider', 'vip-sso' ) : __( 'Add identity provider', 'vip-sso' ) );
	echo '</form>';
}

/**
 * One form row: label, control, help and error tied to the control.
 *
 * @param array  $row      { field, label, type, help, required: true, false, or 'server' for a field the server needs but the browser may leave empty }.
 * @param string $value    Current value.
 * @param string $error    Error sentence for this field, or ''.
 * @param bool   $locked Whether the control is read-only.
 */
function render_row( array $row, $value, $error, $locked ) {
	list( $field, $label, $type, $help, $required ) = $row;

	$id    = PREFIX . $field;
	$notes = array_filter( array( '' !== $help ? $id . '-help' : '', '' !== $error ? $id . '-error' : '' ) );
	$attrs = sprintf(
		' id="%1$s" name="%1$s"%2$s%3$s%4$s%5$s',
		esc_attr( $id ),
		// `server`: needed, but the browser must not block the submit, because pasted metadata fills the field on the server.
		true === $required ? ' required aria-required="true"' : ( $required ? ' aria-required="true"' : '' ),
		$locked ? ' readonly' : '',
		'' !== $error ? ' aria-invalid="true"' : '',
		array() !== $notes ? ' aria-describedby="' . esc_attr( implode( ' ', $notes ) ) . '"' : ''
	);

	echo '<tr><th scope="row"><label for="' . esc_attr( $id ) . '">' . esc_html( $label . ( $required ? ' ' . __( '(required)', 'vip-sso' ) : '' ) ) . '</label></th><td>';

	if ( 'area' === $type ) {
		echo '<textarea class="large-text code" rows="5" spellcheck="false"' . $attrs . '>' . esc_textarea( $value ) . '</textarea>'; // phpcs:ignore WordPress.Security.EscapeOutput -- $attrs is escaped where it is built.
	} elseif ( 'checkbox' === $type ) {
		echo '<input type="checkbox" value="1"' . $attrs . checked( '1', $value, false ) . ' />'; // phpcs:ignore WordPress.Security.EscapeOutput -- $attrs is escaped where it is built.
	} else {
		echo '<input type="text" class="regular-text" autocomplete="off"' . $attrs . ' value="' . esc_attr( $value ) . '" />'; // phpcs:ignore WordPress.Security.EscapeOutput -- $attrs is escaped where it is built.
	}

	echo '' !== $help ? '<p class="description" id="' . esc_attr( $id . '-help' ) . '">' . esc_html( $help ) . '</p>' : '';
	echo '' !== $error ? '<p id="' . esc_attr( $id . '-error' ) . '"><strong>' . esc_html__( 'Error:', 'vip-sso' ) . '</strong> ' . esc_html( trim( $error ) ) . '</p>' : '';
	echo '</td></tr>';
}

/**
 * A stored entry as form values.
 *
 * @param array $entry Entry.
 * @return array<string,string>
 */
function entry_values( array $entry ) {
	$json = static fn( $map ) => array() === $map ? '' : (string) wp_json_encode( $map, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );

	return array(
		'key'               => $entry['key'],
		'label'             => $entry['label'],
		'metadata'          => '',
		'entity_id'         => $entry['entity_id'],
		'sso_url'           => $entry['sso_url'],
		'slo_url'           => $entry['slo_url'],
		'cert'              => $entry['certs'][0],
		'cert_new'          => $entry['certs'][1] ?? '',
		'domains'           => implode( ' ', $entry['email_domains'] ),
		'sites'             => implode( ', ', $entry['sites'] ),
		'nameid_format'     => $entry['nameid_format'],
		'authn_context'     => $entry['requested_authn_context'],
		'subject_attribute' => $entry['subject_attribute'],
		'role_attribute'    => $entry['role_attribute'],
		'attribute_map'     => $json( $entry['attribute_map'] ),
		'role_map'          => $json( $entry['role_map'] ),
		'enabled'           => $entry['enabled'] ? '1' : '',
	);
}
