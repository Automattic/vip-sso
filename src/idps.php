<?php
/**
 * Identity provider registry: more than one trusted IdP per site or network.
 *
 * The primary IdP is what every install configures today (the same settings,
 * constants, paste box and metadata file, read by the same code). It is never
 * stored here. Additional IdPs are a list of parsed entries from one of two
 * sources, never both and never merged:
 *
 * - code: `VIP_SSO_CONFIG['idps']`, the `VIP_SAML_IDPS` constant, the
 *   `WPVIP_SSO_IDPS` Dashboard variable or the `VIP_SAML_IDPS` environment
 *   variable (JSON text or a PHP array). When any is set it is the whole list,
 *   even when it is empty or unreadable: the screen never fills a gap in it.
 * - the `vip_sso_idps` option (a network option in network mode, a site
 *   option otherwise; the only place that name is read).
 *
 * The list is never read from `vip_simple_saml_config_source`: adding a trust
 * root is a trust expansion, like a security downgrade. Filters may narrow
 * what a site offers (`vip_sso_offered_idps`), never add.
 *
 * An invalid entry is skipped, never half-loaded, and the others keep
 * working. Entries that conflict (a key, an entity ID or an email domain two
 * of them share, or an entity ID the primary has) are all skipped, because
 * either could be the one that was meant. While the binding mode is `off`
 * nothing binds an account to the IdP that made it, so no additional IdP is
 * loaded at all.
 *
 * One IdP per request. `active()` decides once, from request data alone, and
 * then never changes: upstream builds one php-saml Auth per request and
 * caches it. Code that needs another IdP's configuration (preflight) runs
 * inside `with_idp()`, which answers for that IdP until the callback returns
 * and leaves the request's selection alone.
 *
 * With no additional IdP loaded, `active()` is the primary and reads nothing
 * from the request, so a site that never adds one behaves as it always has.
 */

namespace WPVIP\SSO\Idps;

use function WPVIP\SSO\Config\log_once;

const OPTION         = 'vip_sso_idps';
const BOUND_OPTION   = 'vip_sso_idp_bound'; // Remembers the entity IDs an account was bound under through an additional IdP (Identity\note_additional_idp()).
const PRIMARY        = 'primary';
const QUERY_ARG      = 'vip_sso_idp';
const KEY_PATTERN    = '/\A[a-z0-9][a-z0-9-]{0,31}\z/';
const MAX_ADDITIONAL = 9;
const MAX_LABEL      = 64;
const MAX_DOMAINS    = 50;
const MAX_SITES      = 1000;
const MAX_MAP        = 500;
const MAX_RAW_LIST   = 50;
const MAX_CODE_BYTES = 262144;
const MIN_RSA_BITS   = 2048; // The key-size floor for an additional IdP's certificate (RSA).
const MIN_EC_BITS    = 256; // The same, for an elliptic curve key. DSA is refused.

/**
 * The names an additional IdP answers for itself, never from the primary:
 * environment and constant names, and the settings keys that feed the same
 * values. Name or key => the entry field (`cert` and `cert_new` are the first
 * and second of `certs`). Pinned by IdpsScopedNamesTest.
 */
const SCOPED = array(
	'VIP_SAML_IDP_ENTITY_ID'           => 'entity_id',
	'VIP_SAML_IDP_SSO_URL'             => 'sso_url',
	'VIP_SAML_IDP_CERT'                => 'cert',
	'VIP_SAML_IDP_CERT_NEW'            => 'cert_new',
	'VIP_SAML_IDP_SLO_URL'             => 'slo_url',
	'VIP_SAML_NAMEID_FORMAT'           => 'nameid_format',
	'VIP_SAML_REQUESTED_AUTHN_CONTEXT' => 'requested_authn_context',
	'VIP_SAML_ATTRIBUTE_MAP'           => 'attribute_map',
	'VIP_SAML_SUBJECT_ATTRIBUTE'       => 'subject_attribute',
	'VIP_SAML_ROLE_ATTRIBUTE'          => 'role_attribute',
	'VIP_SAML_ROLE_MAP'                => 'role_map',
	'role_map'                         => 'role_map',
	'role_attribute'                   => 'role_attribute',
	'attribute_map'                    => 'attribute_map',
	'idp_slo_url'                      => 'slo_url',
);

/**
 * The request's state, by reference: the per-blog loads, the locked
 * selection, the with_idp() stack, and the flag that keeps primary() from
 * reading an additional IdP's answers.
 *
 * @return array
 */
function &memo() {
	static $memo = array();

	return $memo;
}

/**
 * Forget everything this request decided: tests, a long-running WP-CLI
 * command, and the admin screen after a save. Production code never calls it
 * between a selection and the end of a request.
 */
function reset_request_state() {
	$memo = &memo();
	$memo = array();
}

// ---- the list ----

/**
 * The code source's list, or null when no code source is set.
 *
 * @return array|null Raw entries; an unreadable source is an empty list.
 */
function code_list() {
	$raw = null;

	if ( defined( 'VIP_SSO_CONFIG' ) && is_array( constant( 'VIP_SSO_CONFIG' ) ) && isset( constant( 'VIP_SSO_CONFIG' )['idps'] ) ) {
		$raw = constant( 'VIP_SSO_CONFIG' )['idps'];
	} elseif ( defined( 'VIP_SAML_IDPS' ) ) {
		$raw = constant( 'VIP_SAML_IDPS' );
	} else {
		$raw = \WPVIP\SSO\dashboard_env_var( 'VIP_SAML_IDPS' );
		$raw = null !== $raw ? $raw : getenv( 'VIP_SAML_IDPS' );
	}

	if ( null === $raw || false === $raw || '' === $raw ) {
		return null;
	}

	if ( is_string( $raw ) ) {
		$raw = strlen( $raw ) <= MAX_CODE_BYTES ? json_decode( $raw, true ) : null;
	}

	if ( is_array( $raw ) && isset( $raw['idps'] ) ) {
		$raw = $raw['idps'];
	}

	return is_array( $raw ) ? $raw : array();
}

/**
 * Where the list comes from.
 *
 * @return string 'code', 'option' (a stored list) or 'none'.
 */
function source() {
	return load()['source'];
}

/**
 * Read, validate and conflict-check the list once per request and blog (a
 * per-site list is that site's), so no memo carries one site's IdPs to another.
 *
 * @return array { source: string, stored: array, loaded: array, rejected: array }
 */
function load() {
	$memo = &memo();
	$blog = get_current_blog_id();

	if ( isset( $memo['load'][ $blog ] ) ) {
		return $memo['load'][ $blog ];
	}

	// A callback on the metadata filter reached the registry while its IDs are
	// being read (PA-vip-sso-229, R2-02, R2-03): answer with the fail-closed
	// placeholder and memoize nothing, so no registry that skipped the
	// collision check is ever cached.
	if ( ! empty( $memo['reading_filter_ids'] ) ) {
		return array(
			'source'   => 'none',
			'stored'   => array(),
			'loaded'   => array(),
			'rejected' => array(),
		);
	}

	// The primary may translate, which in wp-admin resolves the current user and
	// reads this registry again. Warm it first, outside the build window below,
	// so that re-entrant read gets a finished list, not the fail-closed empty one (PB-1).
	primary();

	$list   = code_list();
	$source = null === $list ? 'none' : 'code';

	if ( null === $list ) {
		$stored = apply_filters( 'wpsimplesaml_network_activated', false )
			? get_site_option( OPTION, array() )
			: get_option( OPTION, array() );
		$list   = is_array( $stored ) && isset( $stored['idps'] ) && is_array( $stored['idps'] ) ? $stored['idps'] : array();
		$source = array() === $list ? 'none' : 'option';
	}

	// Read once here, outside the build window and before the placeholder, so a
	// site callback on the filter is not served the placeholder (R2-01, R2-02).
	// Only when there is an entry to check: a site with no additional identity
	// provider runs the metadata filter no more often than 0.18.1 did.
	// Not at all when no entry is enabled: a disabled entry takes no entity ID
	// (build() checks enabled entries only), so the read would buy nothing
	// (PA-vip-sso-233, verify r2 V2-03).
	$filter_ids = has_enabled_entry( $list ) ? primary_filter_entity_ids() : array();

	// While building, a re-entrant read sees no additional IdP: fail closed.
	$memo['load'][ $blog ] = array(
		'source'   => $source,
		'stored'   => array(),
		'loaded'   => array(),
		'rejected' => array(),
	);
	$memo['load'][ $blog ] = build( array_slice( array_values( $list ), 0, MAX_RAW_LIST ), $source, $filter_ids );

	return $memo['load'][ $blog ];
}

/**
 * Whether any raw entry would be enabled once normalized (normalize() reads
 * `enabled` the same way). A non-array entry is rejected there and counts for
 * nothing here.
 *
 * @param array $raw_list Raw entries.
 * @return bool
 */
function has_enabled_entry( array $raw_list ) {
	foreach ( $raw_list as $raw ) {
		if ( is_array( $raw ) && ( ! isset( $raw['enabled'] ) || true === $raw['enabled'] ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Run a callback while the metadata filter's value so far is known to the
 * registry. The plugin's own callback on `wpsimplesaml_idp_metadata_xml` calls
 * this around the read that may load the registry for the first time in a
 * request. primary_filter_entity_ids() then takes the entity IDs from that
 * value instead of applying the filter again from inside its own
 * application (PA-vip-sso-233, verify r1 V1-01 rest): the filter runs once.
 * The value is what the callbacks before the plugin's (the paste box and
 * site callbacks at priority 10 or earlier) supplied; the previous value is
 * put back after, so a nested read keeps its own.
 *
 * @param mixed    $xml      The chain's value at the plugin's callback.
 * @param callable $callback Run with no arguments.
 * @return mixed The callback's result.
 */
function with_outer_metadata( $xml, callable $callback ) {
	$memo     = &memo();
	$previous = $memo['outer_metadata'] ?? null;

	$memo['outer_metadata'] = is_string( $xml ) ? $xml : null;

	try {
		return $callback();
	} finally {
		$memo['outer_metadata'] = $previous;
	}
}

/**
 * Normalize every raw entry, then reject conflicts and whatever the binding
 * mode and the cap rule out. Each rejection writes one `config_value_ignored`
 * line naming the entry (its key when it has a valid one, else its position)
 * and the reason; never a value.
 *
 * @param array         $raw_list   Raw entries in source order.
 * @param string        $source     Source name.
 * @param string[]|null $filter_ids The entity IDs the metadata filter supplies for the
 *                                  primary, read once by load(). Null reads them here,
 *                                  once, on first need.
 * @return array load()'s shape.
 */
function build( array $raw_list, $source, $filter_ids = null ) {
	$out     = array(
		'source'   => $source,
		'stored'   => array(),
		'loaded'   => array(),
		'rejected' => array(),
	);
	$reject  = static function ( $name, $reason ) use ( &$out ) {
		$out['rejected'][ $name ] = $reason;
		log_once( 'config_value_ignored', 'VIP_SAML_IDPS:' . $name, array( 'reason' => $reason ) );
	};
	$primary = primary();
	$seen    = array();
	$taken   = null === $filter_ids ? null : array_merge( $primary['entity_ids'], $filter_ids );

	foreach ( $raw_list as $i => $raw ) {
		$entry = normalize( $raw );

		if ( is_string( $entry ) ) {
			$reject( is_array( $raw ) && isset( $raw['key'] ) && is_string( $raw['key'] ) && 1 === preg_match( KEY_PATTERN, $raw['key'] ) ? $raw['key'] : '#' . $i, $entry );
			continue;
		}

		$out['stored'][] = $entry;

		// A key is unique among every entry; an entity ID and a domain among the enabled ones.
		$tokens = array( 'key:' . $entry['key'] );

		if ( $entry['enabled'] ) {
			$tokens = array_merge( $tokens, array( 'id:' . $entry['entity_id'] ), array_map( static fn( $d ) => 'domain:' . $d, $entry['email_domains'] ) );
		}

		foreach ( $tokens as $token ) {
			$seen[ $token ] = ( $seen[ $token ] ?? 0 ) + 1;
		}
	}

	$off             = \WPVIP\SSO\Identity\MODE_OFF === \WPVIP\SSO\Identity\binding_mode( false );
	$primary_domains = array_diff( $primary['email_domains'], array( '*' ) );

	foreach ( $out['stored'] as $entry ) {
		if ( ! $entry['enabled'] ) {
			continue;
		}

		$shared = static fn( $domain ) => $seen[ 'domain:' . $domain ] > 1 || in_array( $domain, $primary_domains, true );
		$reason = '';

		if ( $seen[ 'key:' . $entry['key'] ] > 1 ) {
			$reason = 'key_duplicate';
		} elseif ( $seen[ 'id:' . $entry['entity_id'] ] > 1 || in_array( $entry['entity_id'], $taken ??= array_merge( $primary['entity_ids'], primary_filter_entity_ids() ), true ) ) {
			$reason = 'entity_id_duplicate';
		} elseif ( array() !== array_filter( $entry['email_domains'], $shared ) ) {
			$reason = 'domain_overlap';
		} elseif ( $off ) {
			$reason = 'binding_off';
		} elseif ( count( $out['loaded'] ) >= MAX_ADDITIONAL ) {
			$reason = 'cap';
		}

		if ( '' !== $reason ) {
			$reject( $entry['key'], $reason );
			continue;
		}

		$out['loaded'][ $entry['key'] ] = $entry;
	}

	return $out;
}

/**
 * Delete the stored list: this site's option and, with `$network`, the
 * network's site option. Called by uninstall.php (which cannot name the
 * option itself: only this file does).
 *
 * @param bool $network Also delete the network option.
 */
function delete_everywhere( bool $network = false ): void {
	delete_option( OPTION );
	delete_option( BOUND_OPTION );

	if ( $network ) {
		delete_site_option( OPTION );
		delete_site_option( BOUND_OPTION );
	}

	reset_request_state();
}

/**
 * The stored entries that passed validation, enabled or not, in source order
 * (the admin list). Not what signs anyone in: that is all().
 *
 * @return array[]
 */
function stored() {
	return load()['stored'];
}

/**
 * Entries that were not loaded and why.
 *
 * @return array<string,string> Entry key (or '#position') => reason.
 */
function rejected() {
	return load()['rejected'];
}

/**
 * Every IdP this scope trusts: the primary first, then the additional IdPs
 * that loaded, by key.
 *
 * @return array<string,array>
 */
function all() {
	return array( PRIMARY => primary() ) + load()['loaded'];
}

/**
 * The primary IdP: today's configuration, read where it always was. Only what
 * the registry needs is here (the chooser label, the email domains it
 * answers for and its entity ID); its trust fields stay in the config
 * pipeline. `entity_id` is the constant or environment value, '' when the
 * primary is configured by a metadata document (the document is parsed by the
 * config build, which must not run to answer this).
 *
 * @return array
 */
function primary() {
	$memo = &memo();
	$blog = get_current_blog_id();

	if ( isset( $memo['primary'][ $blog ] ) ) {
		return $memo['primary'][ $blog ];
	}

	$memo['reading_primary'] = true;

	try {
		$id = \WPVIP\SSO\env( 'VIP_SAML_IDP_ENTITY_ID' );
	} finally {
		$memo['reading_primary'] = false;
	}

	$label   = primary_value( 'VIP_SAML_IDP_LABEL', 'idp_label' );
	$domains = domain_list( primary_value( 'VIP_SAML_IDP_EMAIL_DOMAINS', 'idp_email_domains' ), true );
	$named   = is_string( $label ) && '' !== trim( $label );
	$id      = is_string( $id ) ? trim( $id ) : '';

	// Cache the record BEFORE anything translates or runs a filter. In wp-admin
	// translation resolves the current user, which runs the session check, which
	// reads the registry again: a read in that window must find this record, not
	// build another (PB-1, unbounded recursion). The default label is filled in below.
	$memo['primary'][ $blog ] = array(
		'key'           => PRIMARY,
		'label'         => $named ? mb_substr( sanitize_text_field( $label ), 0, MAX_LABEL ) : 'SSO Login',
		'entity_id'     => $id,
		'entity_ids'    => primary_entity_ids( $id ),
		'email_domains' => is_array( $domains ) && array() !== $domains ? $domains : array( '*' ),
		'sites'         => array(),
		'enabled'       => true,
	);

	if ( ! $named ) {
		$default = sanitize_text_field( (string) apply_filters( 'wpsimplesaml_log_in_text', __( 'SSO Login', 'vip-sso' ) ) );

		$memo['primary'][ $blog ]['label'] = $default;
	}

	return $memo['primary'][ $blog ];
}

/**
 * Every entity ID the primary may answer to, for the places the registry
 * compares entity IDs (the duplicate checks at load and at save, preflight).
 * The constant or environment value when set. Otherwise the IdP entities of
 * the metadata the primary is configured from: the local file
 * (`VIP_SAML_IDP_METADATA_XML_PATH`) and the pasted document, both read as the
 * configuration build reads them, without running it. A document with several
 * IdPs gives every one of them, so none can be reused. `primary()['entity_id']`
 * stays '' for a metadata-only primary: response selection and binding still
 * treat it as unknown, as before. Metadata another plugin supplies through the
 * `wpsimplesaml_idp_metadata_xml` filter is not read here (it would run a filter
 * while the primary record is built): see primary_filter_entity_ids().
 *
 * @param string $configured The constant or environment entity ID ('' when unset).
 * @return string[]
 */
function primary_entity_ids( $configured ) {
	if ( '' !== $configured ) {
		return array( $configured );
	}

	$memo = &memo();
	$ids  = array();

	$memo['reading_primary'] = true;

	try {
		$docs = array(
			\WPVIP\SSO\Config\read_metadata_file( \WPVIP\SSO\Config\metadata_xml_path_setting() ),
			\WPVIP\SSO\Config\stored_idp_metadata(),
		);

	} finally {
		$memo['reading_primary'] = false;
	}

	return entities_of( $docs );
}

/**
 * The IdP entities of metadata documents, trimmed, each once.
 *
 * @param array $docs Metadata XML documents (non-strings are skipped).
 * @return string[]
 */
function entities_of( array $docs ) {
	$ids = array();

	foreach ( $docs as $doc ) {
		foreach ( is_string( $doc ) && '' !== trim( $doc ) ? (array) \WPVIP\SSO\Config\metadata_idp_entities( $doc ) : array() as $entity ) {
			if ( is_string( $entity ) && '' !== trim( $entity ) ) {
				$ids[] = trim( $entity );
			}
		}
	}

	return array_values( array_unique( $ids ) );
}

/**
 * The entity IDs a `wpsimplesaml_idp_metadata_xml` callback supplies for the
 * primary (another plugin's or a site's metadata), for the collision checks
 * only: the save path, the load-time conflict check and preflight. Read
 * through the plugin's metadata slot (the direct paste-box reader, so a
 * multisite makes no blog switch, R6-01), with a primary frame so the plugin's
 * own callbacks do not answer for an additional IdP. Never called while the
 * primary record is built (V1-01). A static guard returns nothing while
 * re-entered, so a callback that reaches the registry cannot recurse.
 * Empty when the primary has a configured entity ID.
 *
 * @return string[]
 */
function primary_filter_entity_ids() {
	$memo = &memo();

	if ( ! empty( $memo['reading_filter_ids'] ) || '' !== primary()['entity_id'] ) {
		return array();
	}

	// Called from inside the filter's own application by the plugin's callback:
	// that application's value so far already supplies the IDs, so do not
	// apply the filter again (PA-vip-sso-233).
	if ( isset( $memo['outer_metadata'] ) ) {
		return entities_of( array( $memo['outer_metadata'] ) );
	}

	$memo['reading_filter_ids'] = true;

	$memo['stack'][] = array( 'key' => PRIMARY );

	try {
		$doc = \WPVIP\SSO\Config\apply_filters_with_direct_paste_box( 'wpsimplesaml_idp_metadata_xml', '' );
	} finally {
		array_pop( $memo['stack'] );
		$memo['reading_filter_ids'] = false;
	}

	return entities_of( array( $doc ) );
}

/**
 * A primary-only value: VIP_SSO_CONFIG, then the constant or environment,
 * then the settings screen. These names are new and not in the config key map.
 *
 * @param string $name Constant name.
 * @param string $key  Settings key, also the VIP_SSO_CONFIG key.
 * @return mixed|null
 */
function primary_value( $name, $key ) {
	if ( defined( 'VIP_SSO_CONFIG' ) && is_array( constant( 'VIP_SSO_CONFIG' ) ) && ! in_array( constant( 'VIP_SSO_CONFIG' )[ $key ] ?? null, array( null, '' ), true ) ) {
		return constant( 'VIP_SSO_CONFIG' )[ $key ];
	}

	$value = \WPVIP\SSO\env( $name );

	return null !== $value ? $value : \WPVIP\SSO\setting( $key );
}

// ---- validation ----

/**
 * Validate one raw entry and return it in canonical form.
 *
 * @param mixed $raw Raw entry: an array shaped as the option's `idps` items.
 * @return array|string The entry, or the reason it is refused: `shape`, `key`,
 *                      `label`, `entity_id`, `sso_url`, `slo_url`, `certs`, `cert_key`,
 *                      `domains`, `sites`, `field` (a text field) or `map`.
 */
function normalize( $raw ) {
	if ( ! is_array( $raw ) ) {
		return 'shape';
	}

	$key   = $raw['key'] ?? null;
	$label = isset( $raw['label'] ) && is_string( $raw['label'] ) ? trim( sanitize_text_field( $raw['label'] ) ) : '';
	$id    = $raw['entity_id'] ?? null;

	if ( ! is_string( $key ) || 1 !== preg_match( KEY_PATTERN, $key ) || PRIMARY === $key ) {
		return 'key';
	}

	if ( '' === $label || mb_strlen( $label ) > MAX_LABEL ) {
		return 'label';
	}

	if ( ! is_string( $id ) || 1 !== preg_match( '/\A[^\x00-\x20\x7f]{1,1024}\z/', $id ) ) {
		return 'entity_id';
	}

	if ( ! valid_url( $raw['sso_url'] ?? null ) ) {
		return 'sso_url';
	}

	if ( ! empty( $raw['slo_url'] ) && ! valid_url( $raw['slo_url'] ) ) {
		return 'slo_url';
	}

	$certs   = array();
	$sources = array_slice( is_array( $raw['certs'] ?? null ) ? array_values( $raw['certs'] ) : array(), 0, 3 );

	foreach ( $sources as $cert ) {
		$x509 = is_string( $cert ) ? \WPVIP\SSO\Preflight\read_cert( $cert ) : false;

		if ( false === $x509 ) {
			return 'certs';
		}

		if ( ! key_is_strong( $x509 ) ) {
			return 'cert_key';
		}

		$certs[] = (string) \OneLogin\Saml2\Utils::formatCert( \WPVIP\SSO\normalize_pem( $cert ) );
	}

	$certs   = array_values( array_unique( $certs ) );
	$domains = domain_list( $raw['email_domains'] ?? null, false );
	$sites   = $raw['sites'] ?? array();

	if ( array() === $certs || count( $certs ) > 2 ) {
		return 'certs';
	}

	if ( ! is_array( $domains ) || array() === $domains ) {
		return 'domains';
	}

	if ( ! is_array( $sites ) || count( $sites ) > MAX_SITES || array() !== array_filter( $sites, static fn( $s ) => ! is_int( $s ) || $s < 1 ) ) {
		return 'sites';
	}

	$entry = array(
		'key'           => $key,
		'label'         => $label,
		'entity_id'     => $id,
		'sso_url'       => trim( $raw['sso_url'] ),
		'certs'         => $certs,
		'slo_url'       => empty( $raw['slo_url'] ) ? '' : trim( $raw['slo_url'] ),
		'email_domains' => $domains,
		'sites'         => array_values( array_unique( $sites ) ),
		'enabled'       => ! isset( $raw['enabled'] ) || true === $raw['enabled'],
	);

	foreach ( array( 'nameid_format', 'requested_authn_context', 'subject_attribute', 'role_attribute' ) as $field ) {
		$value = $raw[ $field ] ?? '';

		if ( ! is_string( $value ) || strlen( $value ) > 255 || 1 === preg_match( '/[\x00-\x1f\x7f]/', $value ) ) {
			return 'field';
		}

		$entry[ $field ] = trim( $value );
	}

	foreach ( array( 'attribute_map', 'role_map' ) as $field ) {
		$map = $raw[ $field ] ?? array();

		if ( ! is_array( $map ) || count( $map ) > MAX_MAP || array() !== array_filter( $map, static fn( $v ) => ! is_string( $v ) && ! is_array( $v ) ) ) {
			return 'map';
		}

		$entry[ $field ] = $map;
	}

	return $entry;
}

/**
 * Whether a certificate's public key meets the floor: RSA of 2048 bits or
 * more, or an elliptic curve of 256 bits or more. DSA and every other key
 * type are refused. CPU only: no query.
 *
 * @param \OpenSSLCertificate $x509 A parsed certificate.
 * @return bool
 */
function key_is_strong( $x509 ) {
	$key     = openssl_pkey_get_public( $x509 );
	$details = false !== $key ? openssl_pkey_get_details( $key ) : false;

	\WPVIP\SSO\Preflight\drain_openssl_errors();

	if ( ! is_array( $details ) ) {
		return false;
	}

	$bits = (int) ( $details['bits'] ?? 0 );

	if ( OPENSSL_KEYTYPE_RSA === ( $details['type'] ?? null ) ) {
		return $bits >= MIN_RSA_BITS;
	}

	return OPENSSL_KEYTYPE_EC === ( $details['type'] ?? null ) && $bits >= MIN_EC_BITS;
}

/**
 * A stored certificate's public facts: its SHA-256 fingerprint (uppercase hex
 * pairs separated by colons, the form an IdP console shows) and its expiry
 * date. Never the body.
 *
 * @param string $cert Certificate (PEM or base64 body).
 * @return array|null { fingerprint, expires_on }, null when it does not parse.
 */
function cert_details( $cert ) {
	$print = \WPVIP\SSO\SpKey\fingerprint( $cert );
	$info  = \WPVIP\SSO\Preflight\cert_info( $cert, time() );

	if ( '' === $print || null === $info ) {
		return null;
	}

	return array(
		'fingerprint' => implode( ':', str_split( strtoupper( $print ), 2 ) ),
		'expires_on'  => $info['expires_on'],
	);
}

/**
 * Whether a value is an https URL with a host and no credentials (http only
 * on a local environment, as the rest of the plugin treats local development).
 *
 * @param mixed $url Value.
 * @return bool
 */
function valid_url( $url ) {
	if ( ! is_string( $url ) || strlen( $url ) > 2048 || 1 === preg_match( '/[\x00-\x20\x7f]/', trim( $url ) ) ) {
		return false;
	}

	$parts  = wp_parse_url( trim( $url ) );
	$scheme = is_array( $parts ) ? ( $parts['scheme'] ?? '' ) : '';

	return is_array( $parts ) && ! empty( $parts['host'] ) && ! isset( $parts['user'] ) && ! isset( $parts['pass'] )
		&& ( 'https' === $scheme || ( 'http' === $scheme && 'local' === wp_get_environment_type() ) );
}

/**
 * A list of email domains: an array or a string split on commas and white
 * space; lowercased ASCII host names only, no wildcard unless $star (the
 * primary's `*`). Anything else makes the whole list invalid.
 *
 * @param mixed $value Array or string.
 * @param bool  $star  Whether `*` is allowed.
 * @return string[]|null Unique domains in order, or null when any is invalid.
 */
function domain_list( $value, $star ) {
	if ( is_string( $value ) ) {
		$value = preg_split( '/[\s,]+/', $value, -1, PREG_SPLIT_NO_EMPTY );
	}

	if ( ! is_array( $value ) || count( $value ) > MAX_DOMAINS ) {
		return null;
	}

	$out = array();

	foreach ( $value as $domain ) {
		$domain = is_string( $domain ) ? strtolower( trim( $domain ) ) : '';
		$label  = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';

		if ( ! ( $star && '*' === $domain ) && ( strlen( $domain ) > 253 || 1 !== preg_match( '/\A' . $label . '(?:\.' . $label . ')*\z/', $domain ) ) ) {
			return null;
		}

		$out[] = $domain;
	}

	return array_values( array_unique( $out ) );
}

// ---- offering and selection ----

/**
 * The keys offered on a site, primary first. In network mode an additional
 * IdP lists the sites it is offered on (none listed means all); the primary is
 * offered everywhere. `vip_sso_offered_idps( string[] $keys, int $site_id )`
 * may only remove keys: anything it adds is dropped, a non-array is ignored.
 *
 * @param int|null $site_id Site ID; default the current site.
 * @return string[]
 */
function offered( $site_id = null ) {
	$site    = null === $site_id ? get_current_blog_id() : (int) $site_id;
	$network = (bool) apply_filters( 'wpsimplesaml_network_activated', false );
	$keys    = array();

	foreach ( all() as $key => $entry ) {
		if ( PRIMARY === $key || ! $network || array() === $entry['sites'] || in_array( $site, $entry['sites'], true ) ) {
			$keys[] = (string) $key;
		}
	}

	$filtered = apply_filters( 'vip_sso_offered_idps', $keys, $site );

	return is_array( $filtered ) ? array_values( array_intersect( $keys, array_filter( $filtered, 'is_string' ) ) ) : $keys;
}

/**
 * The selection rule, from already-read request facts.
 *
 * - `response`: the IdP whose entity ID equals the Issuer, byte for byte. An
 *   Issuer no additional IdP has goes to the primary when the primary's entity
 *   ID is that Issuer or unknown here (a metadata document), where php-saml's
 *   issuer check then refuses a mismatch; otherwise, and with no Issuer,
 *   `idp_unknown`.
 * - `start`: the named key when it is a loaded IdP offered on this site, else
 *   `idp_unknown` or `idp_not_offered`; no key and one IdP offered, that one;
 *   several, the `vip_sso_sign_in_idp( string $key, string[] $offered, string
 *   $redirect )` filter's choice among them, else no selection (the chooser).
 * - anything else: the primary.
 *
 * @param string $route    'start', 'response' or 'other'.
 * @param string $idp      The `vip_sso_idp` value ('' when absent).
 * @param string $issuer   The response's one Issuer ('' when there is no single one).
 * @param string $redirect The `redirect_to` the start carries.
 * @return array { 0: string|null key, 1: string refusal reason or '' }
 */
function select( $route, $idp, $issuer, $redirect = '' ) {
	$all = all();

	if ( 'response' === $route ) {
		foreach ( $all as $key => $entry ) {
			if ( PRIMARY !== $key && '' !== $issuer && $issuer === $entry['entity_id'] ) {
				return array( (string) $key, '' );
			}
		}

		$known = $all[ PRIMARY ]['entity_id'];

		return '' !== $issuer && ( '' === $known || $known === $issuer ) ? array( PRIMARY, '' ) : array( null, 'idp_unknown' );
	}

	if ( 'start' !== $route ) {
		return array( PRIMARY, '' );
	}

	$offered = offered();

	if ( '' !== $idp ) {
		if ( 1 !== preg_match( KEY_PATTERN, $idp ) || ! isset( $all[ $idp ] ) ) {
			return array( null, 'idp_unknown' );
		}

		return in_array( $idp, $offered, true ) ? array( $idp, '' ) : array( null, 'idp_not_offered' );
	}

	if ( array() === $offered ) {
		return array( null, 'idp_not_offered' );
	}

	if ( 1 === count( $offered ) ) {
		return array( $offered[0], '' );
	}

	$pick = apply_filters( 'vip_sso_sign_in_idp', '', $offered, $redirect );

	return array( is_string( $pick ) && in_array( $pick, $offered, true ) ? $pick : null, '' );
}

/**
 * What this request is, from request data alone: the `sso` action (the first
 * segment of the `sso` query var), the method, the posted response and the
 * `vip_sso_idp` query argument (GET only; the value is validated by select()
 * before anything is keyed by it).
 *
 * @return array { route: string, idp: string, issuer: string, redirect: string }
 */
function request_inputs() {
	$action = \WPVIP\SSO\SpKey\request_action();
	$post   = isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'] && isset( $_POST['SAMLResponse'] ) && is_string( $_POST['SAMLResponse'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the selection reads what the signed response says; nothing is acted on here.
	$route  = 'other';

	if ( 'verify' === $action || ( 'login' === $action && $post ) ) {
		$route = 'response';
	} elseif ( 'login' === $action || 'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' ) ) {
		$route = 'start';
	}

	return array(
		'route'    => $route,
		'idp'      => isset( $_GET[ QUERY_ARG ] ) && is_string( $_GET[ QUERY_ARG ] ) ? $_GET[ QUERY_ARG ] : '', // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a key, matched against KEY_PATTERN and the loaded keys before any use.
		'issuer'   => 'response' === $route && $post ? response_issuer( $_POST['SAMLResponse'] ) : '', // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- base64 text, raw as php-saml reads it; decoded strictly and compared byte for byte.
		'redirect' => isset( $_GET['redirect_to'] ) && is_string( $_GET['redirect_to'] ) ? wp_unslash( $_GET['redirect_to'] ) : '', // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- handed to a filter that picks among offered keys; never output.
	);
}

/**
 * The one Issuer a posted response states: the Response's `saml:Issuer`, else
 * the Assertion's (an encrypted assertion has none visible). php-saml's trim.
 *
 * @param string $encoded The posted SAMLResponse.
 * @return string '' when there is no single answer: not strict base64, over the
 *                size cap, a DOCTYPE, not a Response, two Response Issuers, or
 *                an Assertion Issuer that differs from the Response's.
 */
function response_issuer( $encoded ) {
	// The one memoized parse of the posted document (Security\parsed_response()),
	// which php-saml's loader refuses a DOCTYPE in; strict base64 only, as the
	// sign-in screen requires.
	$doc = strlen( $encoded ) <= \WPVIP\SSO\Config\MAX_METADATA_BYTES * 4 / 3 && false !== base64_decode( $encoded, true ) ? \WPVIP\SSO\Security\parsed_response( $encoded ) : null; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- SAML POST binding; the screen refuses anything not strict base64.

	if ( null === $doc || 'Response' !== $doc->documentElement->localName || 'urn:oasis:names:tc:SAML:2.0:protocol' !== $doc->documentElement->namespaceURI ) {
		return '';
	}

	$xpath = new \DOMXPath( $doc );
	$xpath->registerNamespace( 'p', 'urn:oasis:names:tc:SAML:2.0:protocol' );
	$xpath->registerNamespace( 'a', 'urn:oasis:names:tc:SAML:2.0:assertion' );

	$texts = static function ( $query ) use ( $xpath ) {
		$out = array();

		foreach ( $xpath->query( $query ) as $node ) {
			$out[] = trim( $node->textContent );
		}

		return $out;
	};

	return issuer_of( $texts( '/p:Response/a:Issuer' ), $texts( '/p:Response/a:Assertion/a:Issuer' ) );
}

/**
 * Combine the Issuers found at the two places into the one the selection uses.
 *
 * @param string[] $response  Issuers directly under the Response.
 * @param string[] $assertion Issuers of its unencrypted Assertions.
 * @return string '' unless exactly one Issuer is stated, or every statement agrees.
 */
function issuer_of( array $response, array $assertion ) {
	$all = array_unique( array_merge( $response, $assertion ) );

	if ( count( $response ) > 1 || 1 !== count( $all ) ) {
		return '';
	}

	return (string) reset( $all );
}

/**
 * The IdP this request is for, decided once and then locked: whatever builds
 * the config first (an endpoint at template_redirect 8, upstream at 9, a
 * login at wp_authenticate) gets the same answer, and nothing can change it.
 * Inside `with_idp()` it answers for that IdP instead.
 *
 * @return array|null The entry (the primary's for `primary`), or null when the
 *                    request is refused (see refusal()) or needs a choice
 *                    (see needs_choice()); callers refuse or show the chooser
 *                    before anything is built.
 */
function active() {
	$memo = &memo();

	if ( ! empty( $memo['stack'] ) ) {
		return end( $memo['stack'] );
	}

	if ( ! isset( $memo['selection'] ) ) {
		$all    = all();
		$input  = 1 === count( $all ) ? array() : request_inputs();
		$result = array() === $input ? array( PRIMARY, '' ) : select( $input['route'], $input['idp'], $input['issuer'], $input['redirect'] );

		$memo['selection'] = array(
			'entry'   => null === $result[0] ? null : $all[ $result[0] ],
			'refusal' => $result[1],
		);
	}

	return $memo['selection']['entry'];
}

/**
 * Why active() is null: `idp_unknown`, `idp_not_offered`, or '' (no refusal).
 *
 * @return string
 */
function refusal() {
	active();

	return memo()['selection']['refusal'] ?? '';
}

/**
 * Whether a sign-in start named no IdP, several are offered and no filter
 * chose: the chooser's case (active() is null and refusal() is '').
 *
 * @return bool
 */
function needs_choice() {
	return null === active() && '' === refusal();
}

/**
 * Run a callback with another loaded IdP answering as the active one, then
 * restore. The request's locked selection is not touched, and an exception
 * restores it too. For per-IdP checks (preflight) and, later, per-IdP logout:
 * never a way to change who signs in.
 *
 * @param string   $key      A key from all().
 * @param callable $callback Run with no arguments.
 * @return mixed The callback's result.
 * @throws \InvalidArgumentException When the key is not a loaded IdP.
 */
function with_idp( $key, callable $callback ) {
	$all = all();

	if ( ! is_string( $key ) || ! isset( $all[ $key ] ) ) {
		throw new \InvalidArgumentException( 'vip-sso: not a loaded identity provider.' );
	}

	$memo = &memo();

	$memo['stack'][] = $all[ $key ];

	try {
		return $callback();
	} finally {
		array_pop( $memo['stack'] );
	}
}

// ---- the IdP-scoped names ----

/**
 * Whether a name is answered from the active IdP's entry, now: a name in
 * SCOPED, an additional IdP active, and the registry not reading the primary.
 * The membership test comes first so asking about any other name never
 * selects anything.
 *
 * @param string $name Constant name or settings key.
 * @return bool
 */
function scopes( $name ) {
	if ( ! isset( SCOPED[ $name ] ) || ! empty( memo()['reading_primary'] ) ) {
		return false;
	}

	$entry = active();

	return null !== $entry && PRIMARY !== $entry['key'];
}

/**
 * The active additional IdP's value for a scoped name, or null when its entry
 * leaves it unset (an empty value or map). Never the primary's value: callers
 * that get null apply the built-in default.
 *
 * @param string $name Constant name or settings key in SCOPED.
 * @return mixed|null
 */
function scoped_value( $name ) {
	$entry = scopes( $name ) ? active() : null;

	if ( null === $entry ) {
		return null;
	}

	$field = SCOPED[ $name ];
	$value = 'cert' === $field ? ( $entry['certs'][0] ?? '' ) : ( 'cert_new' === $field ? ( $entry['certs'][1] ?? '' ) : ( $entry[ $field ] ?? '' ) );

	return array() === $value || '' === $value ? null : $value;
}
