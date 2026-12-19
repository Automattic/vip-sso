<?php
/**
 * Configuration pipeline.
 *
 * Upstream's admin layer builds the php-saml settings array from the
 * point-and-click UI (Settings -> General, or Network Settings) at priority
 * 10 on `wpsimplesaml_config`, replacing whatever earlier filters returned.
 * The VIP layer therefore attaches AROUND it, never before it:
 *
 *   - `wpsimplesaml_idp_metadata_xml_path` (10): env-provided metadata file
 *     wins; upstream's UI then shows "Managed via code" for the paste box.
 *   - `wpsimplesaml_idp_metadata_xml` (11, idp_metadata_xml() below):
 *     synthesizes a minimal valid metadata XML document from the individual
 *     VIP_SAML_IDP_* env vars. Required, not cosmetic - see its docblock.
 *     One later than upstream's paste-box callback (10), so it sees the
 *     stored document and decides after it (IDP_METADATA_XML_PRIORITY).
 *   - `wpsimplesaml_idp_metadata_xml` (PHP_INT_MAX, idp_metadata_xml_last()):
 *     sets aside XML the parser cannot read that a site callback after
 *     idp_metadata_xml() returned, only when the VIP_SAML_IDP_* settings
 *     are complete. A document that parses is never touched.
 *   - `wpsimplesaml_idp_metadata` (10): explicit env IdP values override the
 *     parsed metadata.
 *   - `wpsimplesaml_config` (20, finalize): runs after upstream's builder.
 *     Falls back to a fully env-built config when the UI is unconfigured,
 *     enforces strict mode, merges SP certs, applies the kill switch.
 *   - `wpsimplesaml_config` (PHP_INT_MIN, open_build, and PHP_INT_MAX,
 *     observe_final): together they audit a filter after finalize() that
 *     turns signing or strict mode off, or that supplies a config when
 *     finalize() declined to build one. They change nothing, with one
 *     exception: observe_final() puts back `wantAssertionsEncrypted` and
 *     `wantMessagesSigned` when VIP's settings turned them on and a later
 *     layer turned them off (see enforce_required_security()).
 *
 * Precedence, highest first: kill switch > env/constants > admin UI.
 */

namespace WPVIP\SSO\Config;

use function WPVIP\SSO\env;
use function WPVIP\SSO\env_bool;
use function WPVIP\SSO\env_source;
use function WPVIP\SSO\normalize_pem;
use function WPVIP\SSO\setting;

/**
 * The additional identity provider this request is for, or null for the
 * primary (and for a request with no IdP selected). Asks active(), so the
 * first call selects: only code that builds a config calls it.
 *
 * @return array|null The registry entry.
 */
function additional_idp() {
	$idp = \WPVIP\SSO\Idps\active();

	return null !== $idp && \WPVIP\SSO\Idps\PRIMARY !== $idp['key'] ? $idp : null;
}

/**
 * The key the per-build memos below are filed under: '' for the primary, the
 * entry's key for an additional IdP (a nested with_idp() build included), so
 * what one IdP's build recorded is never read as another's. Never selects:
 * it reads the locked selection or the with_idp() frame, so a memo write made
 * while the registry loads cannot lock the request to the primary.
 *
 * @return string
 */
function idp_scope() {
	$memo  = \WPVIP\SSO\Idps\memo();
	$stack = $memo['stack'] ?? array();
	$idp   = $stack ? end( $stack ) : ( $memo['selection']['entry'] ?? null );

	return is_array( $idp ) && \WPVIP\SSO\Idps\PRIMARY !== $idp['key'] ? (string) $idp['key'] : '';
}

/**
 * The site part of a per-build memo key: the blog ID, with the IdP's key
 * after it for an additional IdP.
 *
 * @return int|string
 */
function memo_site() {
	$scope = idp_scope();

	return '' === $scope ? get_current_blog_id() : get_current_blog_id() . ':' . $scope;
}

/**
 * Filter callback for `wpsimplesaml_idp_metadata_xml_path` (priority 10).
 *
 * @param string $path Path from earlier filters or empty.
 * @return string
 */
function idp_metadata_xml_path( $path ) {
	// The metadata file is the primary's. An additional IdP is built from its
	// own entry, so upstream reads no file for it.
	if ( null !== additional_idp() ) {
		return '';
	}

	$env_path = metadata_xml_path_setting();

	if ( '' !== $env_path && file_exists( $env_path ) && ! metadata_replaced_by_idp_settings( 'file', $env_path ) ) {
		// A file that describes several identity providers is refused, not
		// read for its first one. Not offered, so upstream
		// builds from the XML chain instead (its WP_Error when that is
		// empty), and preflight names the count.
		if ( null === idp_from_env() && metadata_file_is_ambiguous( $env_path ) ) {
			return $path;
		}

		return $env_path;
	}

	return $path;
}

/**
 * Whether a metadata document is set aside because upstream's parser cannot
 * read it while a complete set of VIP_SAML_IDP_* settings names the identity
 * provider anyway (verify 0.12.1 r2 V2-04).
 *
 * THE GAP. Upstream's builder returns a WP_Error for a document its parser
 * throws on (pasted metadata that is not XML, a metadata file that is not).
 * finalize() then fell back to build_from_env(), so /sso/login redirected to
 * the IdP. But upstream's process_response() calls Admin\get_config()
 * directly, outside the `wpsimplesaml_config` chain, got the same WP_Error,
 * and refused every response at /sso/verify as `invalid_config`: the two
 * ends disagreed and nobody could sign in.
 *
 * THE ANSWER. The complete IdP settings already outrank any document
 * (idp_metadata() replaces the parsed IdP with them), so a document the
 * parser cannot read is not handed to upstream at all: the metadata file is
 * not offered (idp_metadata_xml_path()) and broken pasted XML is replaced by
 * the carrier built from the settings (idp_metadata_xml()). Upstream's
 * builder then succeeds on both paths, direct and filtered, with the IdP
 * the settings name, and finalize() hardens that config like any other. The
 * trust root is unchanged: it was the settings before and it is now.
 *
 * Without complete IdP settings nothing changes: a broken document is still
 * upstream's WP_Error, there is no config, and /sso/login refuses too. A
 * document that parses is never replaced. One `config_value_ignored` line
 * names what was set aside (the option or setting name, never its content):
 * `sso_idp_metadata` only when the unreadable text is the stored option,
 * METADATA_XML_FILTER_NAME when a callback on the filter supplied it
 * (verify 0.12.1 r4 V4-03), so the operator is sent to the right place.
 *
 * Costs one extra parse of the document per build, only on a site that has
 * both a document and the complete settings; the result is remembered for
 * the request.
 *
 * @param string $kind  'xml' for a document string, 'file' for a local path.
 * @param string $value The XML, or the path of an existing local file.
 * @return bool True when the document must not reach upstream's parser.
 */
function metadata_replaced_by_idp_settings( $kind, $value ) {
	static $unreadable = array();

	if ( ! is_string( $value ) || '' === trim( $value ) || null === idp_from_env() || ! class_exists( '\\OneLogin\\Saml2\\IdPMetadataParser' ) ) {
		return false;
	}

	// A file is identified by what stat() says of it, so an edited file is read again.
	$key = 'file' === $kind
		? 'file:' . $value . ':' . (int) @filemtime( $value ) . ':' . (int) @filesize( $value ) // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a file that vanished reads as 0 and is parsed (and fails) below.
		: 'xml:' . hash( 'sha256', $value );

	if ( ! isset( $unreadable[ $key ] ) ) {
		// A broken document is the expected case here: keep libxml's parse
		// warnings out of the PHP log; the audit line below reports it.
		$previous = libxml_use_internal_errors( true );

		try {
			// The same two calls, with the same trim, as upstream's Admin\get_config().
			if ( 'file' === $kind ) {
				\OneLogin\Saml2\IdPMetadataParser::parseFileXML( $value );
			} else {
				\OneLogin\Saml2\IdPMetadataParser::parseXML( trim( $value ) );
			}

			$unreadable[ $key ] = false;
		} catch ( \Throwable $e ) {
			$unreadable[ $key ] = true;
		}

		libxml_clear_errors();
		libxml_use_internal_errors( $previous );
	}

	if ( $unreadable[ $key ] ) {
		$name = 'VIP_SAML_IDP_METADATA_XML_PATH';

		if ( 'file' !== $kind ) {
			// The stored option is already loaded for this build: no query.
			$stored = stored_idp_metadata();
			$name   = is_string( $stored ) && trim( $stored ) === trim( $value ) ? 'sso_idp_metadata' : METADATA_XML_FILTER_NAME;
		}

		record_metadata_set_aside( $name );
	}

	return $unreadable[ $key ];
}

/**
 * Record a metadata document set aside for the VIP_SAML_IDP_* settings: one
 * `config_value_ignored` line, and the name remembered for preflight
 * (metadata_set_aside()) outside the hourly limit on the audit line. The
 * name only, never the document or the path.
 *
 * @param string $name `sso_idp_metadata`, METADATA_XML_FILTER_NAME or
 *                     `VIP_SAML_IDP_METADATA_XML_PATH`.
 */
function record_metadata_set_aside( $name ) {
	$GLOBALS['vip_sso_metadata_set_aside'][ memo_site() ][ $name ] = true;

	log_once( 'config_value_ignored', $name );
}

/**
 * The name a `config_value_ignored` line and preflight's detail give XML
 * that is not the stored `sso_idp_metadata` option: a callback on the
 * filter returned it (verify 0.12.1 r4 V4-03). The hook name itself, so the
 * token has no spaces.
 */
const METADATA_XML_FILTER_NAME = 'wpsimplesaml_idp_metadata_xml';

/**
 * The pasted metadata as stored: the network option in network mode, the
 * site's own otherwise. The same read, with the same rule, as upstream's
 * Admin\get_config_from_db(), without its blog switch.
 *
 * @return mixed The option value; '' when nothing is stored.
 */
function stored_idp_metadata() {
	return is_multisite() && apply_filters( 'wpsimplesaml_network_activated', false )
		? get_site_option( 'sso_idp_metadata', '' )
		: get_option( 'sso_idp_metadata', '' );
}

/**
 * The metadata documents set aside on this site in this request
 * (metadata_replaced_by_idp_settings()): `sso_idp_metadata` for the pasted
 * document, METADATA_XML_FILTER_NAME for XML a filter callback supplied,
 * `VIP_SAML_IDP_METADATA_XML_PATH` for the file. Names only.
 *
 * Filled while the SSO configuration is built, so it is empty until a build
 * ran. Preflight\build_config() clears it before its own build, so a
 * long-running process reports the document as it is now.
 *
 * @param bool $reset True to forget what was recorded for this site.
 * @return string[]
 */
function metadata_set_aside( $reset = false ) {
	$site = memo_site();

	if ( $reset ) {
		unset( $GLOBALS['vip_sso_metadata_set_aside'][ $site ] );

		return array();
	}

	return array_keys( $GLOBALS['vip_sso_metadata_set_aside'][ $site ] ?? array() );
}

/**
 * VIP_SAML_IDP_METADATA_XML_PATH when it is a local file path, else ''.
 *
 * Both metadata filters below call file_exists() on the setting, and they
 * run on every request that builds the SSO configuration (sign-in
 * included). A URL or stream wrapper value there (ftp://, https://,
 * phar://) would make PHP open a network connection or unpack an archive
 * each time (SEC-15). Such a value is treated exactly like a path with no
 * file, and reported once per request as `config_value_ignored` (the
 * setting name only, never the value).
 *
 * @return string
 */
function metadata_xml_path_setting() {
	$name  = 'VIP_SAML_IDP_METADATA_XML_PATH';
	$value = env( $name );

	if ( null === $value || '' === $value || false === $value ) {
		return '';
	}

	if ( ! is_local_path( $value ) ) {
		log_once( 'config_value_ignored', $name );
		return '';
	}

	return $value;
}

/**
 * Whether a value is a local filesystem path: a non-empty string that does
 * not start with a URL scheme or PHP stream wrapper (`ftp:`, `https:`,
 * `phar:`, `compress.zlib:`, `data:`, and also `file:`), in any case.
 *
 * Not wp_is_stream(): that compares the scheme case-sensitively against
 * stream_get_wrappers() and only recognizes `scheme://`, so `FTP://host/x`
 * and `Ftp://host/x` (which PHP's file functions still open as FTP) and
 * `data:,x` (no slashes) all read as local paths. A scheme rule refuses
 * every wrapper, registered or not, whatever its case. A Windows drive path
 * (`C:\...`) also matches and is refused; VIP runs on Linux.
 *
 * The scheme is read as PHP's wrapper locator reads it, any run of
 * letters, digits, `+`, `.`, and `-`, so `9ftp://` and `.ftp://` are
 * refused too (SEC-010-2). Also refused, rather than looked up as a missing
 * file (SEC-010-3): a value with a control character anywhere (a NUL hides
 * the rest of the value from file functions and from display), a value
 * that starts with whitespace or an invisible character (a no-break space,
 * a byte order mark, a zero-width or bidirectional character), and a value
 * that is not valid UTF-8. No real metadata path looks like any of these.
 *
 * @param mixed $path Candidate path.
 * @return bool
 */
function is_local_path( $path ) {
	if ( ! is_string( $path ) || '' === $path || 1 !== preg_match( '//u', $path ) ) {
		return false;
	}

	if ( 1 === preg_match( '/[\x00-\x1F\x7F]/', $path ) ) {
		return false;
	}

	if ( 1 === preg_match( '/^[\s\p{Z}\p{Cf}\x{034F}\x{115F}\x{1160}\x{3164}\x{FFA0}]/u', $path ) ) {
		return false;
	}

	return 1 !== preg_match( '~^[a-z0-9+.\-]+:~i', $path );
}

/**
 * The priority of idp_metadata_xml() on `wpsimplesaml_idp_metadata_xml`:
 * one later than upstream's Admin\get_config_from_db(), the paste-box
 * callback, which upstream adds at the default priority (10) on
 * `plugins_loaded`, after this plugin's bootstrap() has run. At the same
 * priority upstream's callback ran second and returned the stored document
 * whenever one existed, so the carrier idp_metadata_xml() returns for a
 * broken pasted document was thrown away and /sso/verify still refused
 * (verify 0.12.1 r3 V3-02). bin/check-upstream-contract.php pins upstream's
 * registration, so a change of its priority fails the contract check.
 *
 * A site callback at 10, whenever it is added, now runs before this one and
 * one at a later priority after it, as upstream's own does.
 */
const IDP_METADATA_XML_PRIORITY = 11;

/**
 * The priority of idp_metadata_xml_last() on the same hook: after every
 * site callback registered at an ordinary priority.
 */
const IDP_METADATA_XML_LAST_PRIORITY = PHP_INT_MAX;

/**
 * Filter callback for `wpsimplesaml_idp_metadata_xml` (priority
 * IDP_METADATA_XML_PRIORITY, after upstream's paste box).
 *
 * Upstream's response verification validates with the instance() Auth
 * object, built through the `wpsimplesaml_config` chain (where finalize()
 * falls back to env), so harden() and finalize() govern sign-in. It also
 * calls Admin\get_config() directly, only to refuse on a WP_Error and to
 * take the Destination host from the sso_sp_base option. That direct call
 * parses IdP metadata XML unconditionally and fails on an empty string, so
 * an env-only deployment needs XML on this hook or every verify fails with
 * invalid-config after a successful redirect. The parsed result is
 * immediately replaced by idp_metadata() with the same env values, so this
 * XML is a parse-safe carrier, never the source of truth.
 *
 * For the same reason the carrier also replaces XML from earlier filters
 * that the parser cannot read, when the settings are complete
 * (metadata_replaced_by_idp_settings()).
 *
 * @param string $xml XML from earlier filters (upstream's paste box and any
 *                     site callback up to priority 10; empty if
 *                     unconfigured).
 * @return string
 */
function idp_metadata_xml( $xml ) {
	// The registry may load for the first time here. Hand it the chain's value so
	// far, so its collision check does not apply the filter again (PA-vip-sso-233).
	$additional = \WPVIP\SSO\Idps\with_outer_metadata( $xml, __NAMESPACE__ . '\\additional_idp' );

	// An additional IdP: its own entry, whatever the paste box holds.
	if ( null !== $additional && null !== idp_from_env() ) {
		return build_idp_metadata_xml( idp_from_env() );
	}

	if ( ! empty( $xml ) ) {
		// Pasted (or filter-supplied) XML upstream's parser cannot read,
		// with a complete set of IdP settings: the carrier takes its place,
		// so /sso/login and /sso/verify build from the same IdP (V2-04).
		if ( metadata_replaced_by_idp_settings( 'xml', $xml ) ) {
			return build_idp_metadata_xml( idp_from_env() );
		}

		return $xml;
	}

	// Same guard as idp_metadata_xml_path(): only an existing local file
	// the path branch offers is handled there.
	$path = metadata_xml_path_setting();

	if ( '' !== $path && file_exists( $path ) && ! metadata_replaced_by_idp_settings( 'file', $path ) ) {
		return $xml; // The file path branch handles it.
	}

	$idp = idp_from_env();

	if ( ! $idp ) {
		return $xml;
	}

	return build_idp_metadata_xml( $idp );
}

/**
 * Filter callback for `wpsimplesaml_idp_metadata_xml` at
 * IDP_METADATA_XML_LAST_PRIORITY (decision D7).
 *
 * A site callback after idp_metadata_xml() (priority 12 or higher) that
 * returned XML upstream's parser cannot read left the two ends of a sign-in
 * disagreeing when the VIP_SAML_IDP_* settings are complete: finalize()
 * built /sso/login from the settings, and upstream's direct
 * Admin\get_config() call refused every response at /sso/verify as
 * `invalid_config`. Such text is set aside here for the carrier, exactly as
 * idp_metadata_xml() sets aside a broken stored document, with the same
 * remembered parse (unchanged XML is not parsed a second time) and the same
 * `config_value_ignored` line and preflight warning.
 *
 * An empty final value (a callback at 12 or higher returned '') is the same
 * disagreement: upstream's parser throws on an empty string at /sso/verify
 * while finalize() builds /sso/login from the settings. It gets the carrier
 * too, with one line naming the filter. Except when upstream reads a
 * metadata file instead (the path filter offers one): upstream then never
 * parses this XML, so an empty value is expected and is left alone.
 *
 * The trust root does not change: with complete settings the identity
 * provider is the one they name whatever the document says
 * (idp_metadata()). A document that parses is returned untouched, so a
 * callback at 12 or higher still decides the final value for every real
 * document. Without complete settings nothing is replaced and both ends
 * refuse, as before.
 *
 * A callback a site adds at PHP_INT_MAX after bootstrap() runs after this
 * one; its broken XML is upstream's WP_Error at /sso/verify, as before.
 *
 * @param mixed $xml XML from the whole chain before this callback.
 * @return mixed The XML, or the carrier in place of an empty value or of
 *               text the parser cannot read.
 */
function idp_metadata_xml_last( $xml ) {
	// An additional IdP: the entry's own document is the last word, so
	// upstream's direct Admin\get_config() call in process_response() parses
	// the IdP that was selected, whatever a callback in between returned.
	if ( null !== additional_idp() && null !== idp_from_env() ) {
		return build_idp_metadata_xml( idp_from_env() );
	}

	if ( is_string( $xml ) && '' !== trim( $xml ) ) {
		if ( metadata_replaced_by_idp_settings( 'xml', $xml ) ) {
			return build_idp_metadata_xml( idp_from_env() );
		}

		return one_idp_metadata( $xml );
	}

	if ( ! is_string( $xml ) && null !== $xml && false !== $xml ) {
		return $xml; // Not a value upstream's trim() reads as empty: left as it is.
	}

	$idp = idp_from_env();

	if ( null === $idp ) {
		return $xml;
	}

	// Upstream reads the file and never this XML when a path is offered.
	$path = apply_filters( 'wpsimplesaml_idp_metadata_xml_path', '' );

	if ( is_string( $path ) && '' !== trim( $path ) ) {
		return $xml;
	}

	record_metadata_set_aside( METADATA_XML_FILTER_NAME );

	return build_idp_metadata_xml( $idp );
}

/**
 * The identity provider entities a metadata document describes
 * (plan 0.15.0 section 3.6): the `entityID` of every
 * `md:EntityDescriptor` that has an `md:IDPSSODescriptor`, in document order.
 *
 * A single `EntityDescriptor`, an `EntitiesDescriptor` aggregate (InCommon
 * MDQ answers one, an institution may download one), and an aggregate that
 * also lists service providers all read the same way: entities with no IdP
 * role are not counted. Everything else an IdP publishes is not looked at:
 * `md:Extensions` (`shibmd:Scope`, `mdui`, `mdrpi`), a WS-Federation
 * `md:RoleDescriptor` (Entra), `md:Organization`, a signature on the
 * document. The document is operator-supplied, parsed with php-saml's loader
 * (no DOCTYPE, no network), and its own signature is not verified: the paste
 * is the trust anchor (decision D-M1).
 *
 * @param mixed $xml Metadata document.
 * @return string[]|null Entity IDs ('' for one with no entityID); null when the text is not readable XML.
 */
function metadata_idp_entities( $xml ) {
	$nodes = metadata_idp_entity_nodes( $xml );

	if ( null === $nodes ) {
		return null;
	}

	return array_map(
		static fn( $node ) => $node->getAttribute( 'entityID' ),
		$nodes
	);
}

/**
 * The `md:EntityDescriptor` elements of a metadata document that carry an
 * `md:IDPSSODescriptor`.
 *
 * @param mixed $xml Metadata document.
 * @return \DOMElement[]|null Null when the text is not readable XML.
 */
function metadata_idp_entity_nodes( $xml ) {
	if ( ! is_string( $xml ) || '' === trim( $xml ) || ! class_exists( '\\OneLogin\\Saml2\\Utils' ) ) {
		return null;
	}

	$previous = libxml_use_internal_errors( true );

	try {
		$dom = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), trim( $xml ) );
	} catch ( \Throwable $e ) {
		$dom = false;
	}

	$nodes = null;

	if ( $dom instanceof \DOMDocument ) {
		$xpath = new \DOMXPath( $dom );
		$xpath->registerNamespace( 'md', 'urn:oasis:names:tc:SAML:2.0:metadata' );
		$found = $xpath->query( '//md:EntityDescriptor[md:IDPSSODescriptor]' );
		$nodes = array();

		foreach ( $found ? $found : array() as $node ) {
			$nodes[] = $node;
		}
	}

	libxml_clear_errors();
	libxml_use_internal_errors( $previous );

	return $nodes;
}

/**
 * The metadata document to use when it describes more than one identity
 * provider (plan 0.15.0 section 3.6).
 *
 * One entity or none: the document, untouched. Several: the operator must
 * name the one they use with `VIP_SAML_IDP_ENTITY_ID`; when that names exactly
 * one entity the document is cut down to that `EntityDescriptor`. Otherwise
 * '' (refused): php-saml's parser would take the first identity provider and
 * say nothing.
 *
 * @param mixed $xml Metadata document.
 * @return mixed The document, the single entity cut from it, or ''.
 */
function select_idp_entity( $xml ) {
	$nodes = metadata_idp_entity_nodes( $xml );

	if ( null === $nodes || count( $nodes ) <= 1 ) {
		return $xml;
	}

	$named = env( 'VIP_SAML_IDP_ENTITY_ID' );

	if ( is_string( $named ) && '' !== $named ) {
		$match = array_values(
			array_filter(
				$nodes,
				static fn( $node ) => $node->getAttribute( 'entityID' ) === $named
			)
		);

		if ( 1 === count( $match ) ) {
			$single = new \DOMDocument();
			$single->appendChild( $single->importNode( $match[0], true ) );
			$text = $single->saveXML();

			return false === $text ? '' : $text;
		}
	}

	return '';
}

/**
 * The XML chain's last step for a document that parses: a document that
 * describes several identity providers is cut to the one the operator names,
 * or refused (idp_metadata_xml_last()).
 *
 * Complete VIP_SAML_IDP_* settings outrank any document
 * (idp_metadata()), so with them nothing is cut or refused. A refusal returns
 * '' (upstream's parser throws, its `invalid-idp-metadata` WP_Error), writes
 * one `config_value_ignored` line with the entity count and remembers the
 * count for preflight (metadata_ambiguous()). Never the entity IDs.
 *
 * @param string $xml A document that parses.
 * @return string
 */
function one_idp_metadata( $xml ) {
	if ( null !== idp_from_env() ) {
		return $xml;
	}

	$entities = metadata_idp_entities( $xml );

	if ( null === $entities || count( $entities ) <= 1 ) {
		return $xml;
	}

	$single = select_idp_entity( $xml );

	if ( '' !== $single ) {
		return $single;
	}

	$stored = stored_idp_metadata();
	$name   = is_string( $stored ) && trim( $stored ) === trim( $xml ) ? 'sso_idp_metadata' : METADATA_XML_FILTER_NAME;

	record_metadata_ambiguous( $name, count( $entities ) );

	return '';
}

/**
 * Whether a metadata file describes more than one identity provider and the
 * operator has not named one. Read once per request and file state; a file
 * that cannot be read is not ambiguous (upstream's own error covers it).
 *
 * @param string $path Local path of an existing file.
 * @return bool
 */
function metadata_file_is_ambiguous( $path ) {
	static $counts = array();

	// Identified by what stat() says of it, so an edited file is read again.
	$key = $path . ':' . (int) @filemtime( $path ) . ':' . (int) @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a file that vanished reads as 0 and is not ambiguous.

	if ( ! isset( $counts[ $key ] ) ) {
		$entities       = metadata_idp_entities( read_metadata_file( $path ) );
		$counts[ $key ] = null === $entities ? 0 : count( $entities );
	}

	if ( $counts[ $key ] <= 1 ) {
		return false;
	}

	record_metadata_ambiguous( 'VIP_SAML_IDP_METADATA_XML_PATH', $counts[ $key ] );

	return true;
}

/**
 * A local metadata file's text, or '' when it is not a readable regular file
 * of a size the plugin reads (MAX_METADATA_BYTES). Never a URL or stream.
 *
 * @param string $path Path.
 * @return string
 */
function read_metadata_file( $path ) {
	if ( ! is_string( $path ) || ! is_local_path( $path ) || ! is_file( $path ) || ! is_readable( $path ) ) {
		return '';
	}

	$size = filesize( $path );

	if ( false === $size || $size > MAX_METADATA_BYTES ) {
		return '';
	}

	$xml = file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPressVIPMinimum.Performance.FetchingRemoteData.FileGetContentsUnknown -- a local file, the same one upstream's parser reads.

	return is_string( $xml ) ? $xml : '';
}

/**
 * Record a metadata document refused because it describes several identity
 * providers: one `config_value_ignored` line with the count, and the count
 * remembered for preflight (metadata_ambiguous()).
 *
 * @param string $name  `sso_idp_metadata`, METADATA_XML_FILTER_NAME or `VIP_SAML_IDP_METADATA_XML_PATH`.
 * @param int    $count Identity provider entities in the document.
 */
function record_metadata_ambiguous( $name, $count ) {
	$GLOBALS['vip_sso_metadata_ambiguous'][ memo_site() ] = array(
		'name'  => $name,
		'count' => (int) $count,
	);

	log_once( 'config_value_ignored', $name, array( 'idp_entities' => (int) $count ) );
}

/**
 * The metadata document this site refused in this request because it
 * describes several identity providers (record_metadata_ambiguous()).
 *
 * @param bool $reset Forget it first (preflight, before it builds the config).
 * @return array{name: string, count: int}|null
 */
function metadata_ambiguous( $reset = false ) {
	$site = memo_site();

	if ( $reset ) {
		unset( $GLOBALS['vip_sso_metadata_ambiguous'][ $site ] );
	}

	return $GLOBALS['vip_sso_metadata_ambiguous'][ $site ] ?? null;
}

/**
 * The IdP metadata text the operator supplied, as upstream parses it, or ''
 * when there is none or a filter supplied it (decision D-M1).
 *
 * Operator sources are exactly two: the file VIP_SAML_IDP_METADATA_XML_PATH
 * names (constant, environment or VIP_SSO_CONFIG), and the metadata pasted on
 * the settings screen (the stored `sso_idp_metadata` option). The chain's
 * result counts as the pasted text only when it IS that text (or the single
 * entity cut from it): a callback on the filter that changed or replaced it
 * is code, not the operator's paste, and so is a path another filter offers.
 * Lessons 0.9.x: name the operator-only sources, never "whatever is
 * configured".
 *
 * @return string
 */
function operator_metadata_xml() {
	// The pasted metadata and the file are the primary's.
	if ( null !== additional_idp() ) {
		return '';
	}

	$path = apply_filters( 'wpsimplesaml_idp_metadata_xml_path', '' );

	if ( is_string( $path ) && '' !== trim( $path ) ) {
		$env_path = metadata_xml_path_setting();

		return ( '' !== $env_path && $path === $env_path ) ? trim( read_metadata_file( $path ) ) : '';
	}

	$stored = stored_idp_metadata();

	if ( ! is_string( $stored ) || '' === trim( $stored ) ) {
		return '';
	}

	$chain = trim( (string) apply_filters_with_direct_paste_box( 'wpsimplesaml_idp_metadata_xml', '' ) );

	if ( '' === $chain ) {
		return '';
	}

	return ( trim( $stored ) === $chain || trim( (string) select_idp_entity( trim( $stored ) ) ) === $chain ) ? $chain : '';
}

/**
 * SHA-256 fingerprints of every signing certificate in the operator-supplied
 * IdP metadata (operator_metadata_xml()), as php-saml's parser reads them:
 * every `KeyDescriptor` that is not encryption-only, each certificate once.
 * Empty when there is no operator metadata. Remembered per document.
 *
 * Identity\operator_named_certs() keeps only those the built configuration
 * also holds, so a certificate that is not in the verifying configuration
 * never joins anything through this list.
 *
 * @return string[]
 */
function operator_metadata_signing_certs() {
	static $memo = array();

	$xml = operator_metadata_xml();

	if ( '' === $xml || ! class_exists( '\\OneLogin\\Saml2\\IdPMetadataParser' ) ) {
		return array();
	}

	$key = hash( 'sha256', $xml );

	if ( ! isset( $memo[ $key ] ) ) {
		$previous = libxml_use_internal_errors( true );

		try {
			$parsed = \OneLogin\Saml2\IdPMetadataParser::parseXML( $xml );
		} catch ( \Throwable $e ) {
			$parsed = array();
		}

		libxml_clear_errors();
		libxml_use_internal_errors( $previous );

		$idp   = is_array( $parsed['idp'] ?? null ) ? $parsed['idp'] : array();
		$found = array();

		foreach ( array_merge( array( $idp['x509cert'] ?? '' ), (array) ( $idp['x509certMulti']['signing'] ?? array() ) ) as $cert ) {
			$fingerprint = \WPVIP\SSO\Security\signing_cert_fingerprint( $cert );

			if ( '' !== $fingerprint && ! in_array( $fingerprint, $found, true ) ) {
				$found[] = $fingerprint;
			}
		}

		$memo[ $key ] = $found;
	}

	return $memo[ $key ];
}

/**
 * Build a minimal, valid SAML IdP metadata XML document from the settings
 * idp_from_env() already produces. DOMDocument, not string interpolation -
 * entity IDs and SSO URLs are operator-controlled, not attacker input, but
 * there is no reason to hand-escape XML when the DOM API does it correctly.
 *
 * @param array $idp Shape produced by idp_from_env(): entityId,
 *                    singleSignOnService.url, x509cert, optionally
 *                    x509certMulti.signing (rotation window, second cert).
 * @return string
 */
function build_idp_metadata_xml( array $idp ) {
	$dom = new \DOMDocument( '1.0' );

	$md = 'urn:oasis:names:tc:SAML:2.0:metadata';
	$ds = 'http://www.w3.org/2000/09/xmldsig#';

	$entity_descriptor = $dom->createElementNS( $md, 'md:EntityDescriptor' );
	$entity_descriptor->setAttribute( 'entityID', $idp['entityId'] );
	$dom->appendChild( $entity_descriptor );

	$idp_descriptor = $dom->createElementNS( $md, 'md:IDPSSODescriptor' );
	$idp_descriptor->setAttribute( 'protocolSupportEnumeration', 'urn:oasis:names:tc:SAML:2.0:protocol' );
	$entity_descriptor->appendChild( $idp_descriptor );

	$certs = array( $idp['x509cert'] );

	if ( ! empty( $idp['x509certMulti']['signing'][1] ) ) {
		$certs[] = $idp['x509certMulti']['signing'][1];
	}

	foreach ( $certs as $cert ) {
		$key_descriptor = $dom->createElementNS( $md, 'md:KeyDescriptor' );
		$key_descriptor->setAttribute( 'use', 'signing' );
		$idp_descriptor->appendChild( $key_descriptor );

		$key_info = $dom->createElementNS( $ds, 'ds:KeyInfo' );
		$key_descriptor->appendChild( $key_info );

		$x509_data = $dom->createElementNS( $ds, 'ds:X509Data' );
		$key_info->appendChild( $x509_data );

		$x509_certificate = $dom->createElementNS( $ds, 'ds:X509Certificate', $cert );
		$x509_data->appendChild( $x509_certificate );
	}

	if ( ! empty( $idp['singleLogoutService']['url'] ) ) {
		$slo_service = $dom->createElementNS( $md, 'md:SingleLogoutService' );
		$slo_service->setAttribute( 'Binding', 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect' );
		$slo_service->setAttribute( 'Location', $idp['singleLogoutService']['url'] );
		$idp_descriptor->appendChild( $slo_service );
	}

	$sso_service = $dom->createElementNS( $md, 'md:SingleSignOnService' );
	$sso_service->setAttribute( 'Binding', 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect' );
	$sso_service->setAttribute( 'Location', $idp['singleSignOnService']['url'] );
	$idp_descriptor->appendChild( $sso_service );

	return $dom->saveXML();
}

/** SAML 2.0 SOAP binding URN, as an IdP lists it on a SingleLogoutService. */
const SOAP_BINDING = 'urn:oasis:names:tc:SAML:2.0:bindings:SOAP';

/** Largest IdP metadata file read to look for a SOAP logout service (bytes). */
const MAX_METADATA_BYTES = 5242880;

/**
 * Whether the IdP uses back-channel (SOAP) logout, read from the IdP
 * metadata the plugin already holds (ASR-02).
 *
 * php-saml settings keep one singleLogoutService (IdPMetadataParser prefers
 * HTTP-Redirect), so the SOAP binding is not in the built config. It is read
 * from the same document upstream's Admin\get_config() feeds its parser, by
 * the same precedence: a metadata file (`wpsimplesaml_idp_metadata_xml_path`,
 * which VIP_SAML_IDP_METADATA_XML_PATH feeds, from a constant, the
 * environment or VIP_SSO_CONFIG) when one exists, else the
 * XML filter chain (`wpsimplesaml_idp_metadata_xml`: pasted metadata, any
 * customer callback, and the carrier idp_metadata_xml() builds from
 * VIP_SAML_IDP_* settings, which never lists a SOAP service), with
 * upstream's paste-box callback swapped for a direct option read so a
 * multisite makes no blog switch (apply_filters_with_direct_paste_box()). So the answer
 * is per site in per-site mode and per network in network mode, exactly as
 * the trust root is.
 *
 * Reads only values already loaded for the config and one local file the
 * config already reads; never a remote document. Called lazily: by the
 * unauthenticated SOAP branch of /sso/sls once per request, and by
 * preflight. The sign-in path never calls it, so it adds no queries there.
 *
 * @return array { advertised: bool, source: string, reason: string }
 *     reason: advertised | no_soap_binding | settings_only | no_metadata |
 *     unreadable_metadata. source names where the document came from (or ''
 *     when there is none).
 */
function soap_logout_advertisement() {
	$path = apply_filters( 'wpsimplesaml_idp_metadata_xml_path', '' );

	if ( is_string( $path ) && '' !== trim( $path ) ) {
		$source = metadata_xml_path_setting() === $path ? 'VIP_SAML_IDP_METADATA_XML_PATH' : 'the wpsimplesaml_idp_metadata_xml_path filter';

		// Upstream parses the file only when it exists, and never falls back
		// to the XML filter once a path is set. Same here. A path that is not
		// a local file (a URL or stream wrapper) is never opened.
		if ( ! is_local_path( $path ) || ! is_file( $path ) || ! is_readable( $path ) ) {
			return soap_advertisement( false, $source, 'unreadable_metadata' );
		}

		$size = filesize( $path );

		if ( false === $size || $size > MAX_METADATA_BYTES ) {
			return soap_advertisement( false, $source, 'unreadable_metadata' );
		}

		$xml = file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPressVIPMinimum.Performance.FetchingRemoteData.FileGetContentsUnknown -- a local file, the same one upstream's parser reads.

		return soap_advertisement_from_xml( is_string( $xml ) ? $xml : '', $source );
	}

	// The XML upstream trusts: the whole wpsimplesaml_idp_metadata_xml chain,
	// customer callbacks included, trimmed as Admin\get_config() trims it.
	$xml = trim( (string) apply_filters_with_direct_paste_box( 'wpsimplesaml_idp_metadata_xml', '' ) );

	$idp = idp_from_env();

	// Nothing, or only the carrier idp_metadata_xml() builds from the
	// individual settings: no metadata document exists (R6-02). A real
	// document that lacks SOAP is labeled from the document instead.
	if ( '' === $xml ) {
		return soap_advertisement( false, '', null !== $idp ? 'settings_only' : 'no_metadata' );
	}

	if ( null !== $idp && trim( build_idp_metadata_xml( $idp ) ) === $xml ) {
		return soap_advertisement( false, '', 'settings_only' );
	}

	return soap_advertisement_from_xml( $xml, 'metadata XML' );
}

/**
 * The upstream callback that supplies pasted metadata to the XML filter.
 */
const UPSTREAM_PASTE_BOX = 'HumanMade\\SimpleSaml\\Admin\\get_config_from_db';

/**
 * Apply the metadata XML filter chain with upstream's paste-box callback
 * swapped for one that reads the same option directly (R6-01, R7-01, R8-01).
 *
 * Upstream's Admin\get_config_from_db() reads it through get_sso_settings(),
 * which computes the SP base with get_home_url( main site ) and so switches
 * blogs on a multisite, a cost the preflight budget does not allow. The
 * replacement has the same contract (the option when it is non-empty, else
 * the incoming value) and takes upstream's place in place
 * (apply_filters_with_paste_box_as()), so the chain yields what upstream's
 * own chain yields.
 *
 * @param string $hook    Filter name.
 * @param string $initial Initial value.
 * @return mixed
 */
function apply_filters_with_direct_paste_box( $hook, $initial ) {
	return apply_filters_with_paste_box_as(
		$hook,
		$initial,
		static function ( $fallback ) {
			$value = stored_idp_metadata();

			return $value ? $value : $fallback;
		}
	);
}

/**
 * Apply a filter chain with upstream's paste-box callback swapped, for this
 * one application, for another callable that stands exactly where it stood.
 *
 * The swap is IN PLACE: the `function` of upstream's entry in core's
 * registry is replaced, keeping its priority slot, its key and its position
 * among the callbacks at that priority. So every other callback, customer
 * ones at the same priority included, runs before or after it exactly as it
 * does in upstream's own chain, and sees and may replace what the
 * replacement gave it. A `finally` puts upstream's function back in the same
 * entry, so the order at that priority is byte-identical before and after,
 * also after a throw, and a later application of the filter in the request
 * is unchanged. Removing the callback and adding it back, as upstream's own
 * settings screen does, moves it to the end of its priority instead: a site
 * callback at 10 registered after upstream's would then run before it for
 * the rest of the request (plan 0.13.0 section 3.7).
 *
 * A customer callback that calls exit or wp_die skips the `finally`, so
 * upstream's function is not put back; the request ends there and nothing
 * later in it applies the filter (V1-02).
 *
 * When upstream's callback is not hooked the chain is applied as is. When
 * the registry is not core's WP_Hook shape the callback is removed and added
 * back at the same priority instead (the order is then not kept). A nested
 * application of the filter during the swap finds upstream's function not
 * there and runs the chain as it stands, with the enclosing call's
 * replacement in place.
 *
 * @param string   $hook        Filter name.
 * @param mixed    $initial     Initial value.
 * @param callable $replacement Takes the value so far, returns the value to
 *                              pass on. Not a callable already hooked on
 *                              $hook at upstream's priority.
 * @return mixed
 */
function apply_filters_with_paste_box_as( $hook, $initial, callable $replacement ) {
	// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- $hook is upstream's own filter name, passed through to run its chain unchanged.
	$priority = has_filter( $hook, UPSTREAM_PASTE_BOX );

	if ( false === $priority ) {
		return apply_filters( $hook, $initial );
	}

	$registry = $GLOBALS['wp_filter'][ $hook ] ?? null;

	if ( is_object( $registry ) && isset( $registry->callbacks ) && is_array( $registry->callbacks ) ) {
		$id = null;

		foreach ( $registry->callbacks[ $priority ] ?? array() as $key => $entry ) {
			if ( is_array( $entry ) && isset( $entry['function'] ) && UPSTREAM_PASTE_BOX === $entry['function'] ) {
				$id = $key;
				break;
			}
		}

		if ( null === $id ) {
			// Already swapped by an enclosing call: run the chain as it stands.
			return apply_filters( $hook, $initial );
		}

		$registry->callbacks[ $priority ][ $id ]['function'] = $replacement;

		try {
			return apply_filters( $hook, $initial );
		} finally {
			if ( isset( $registry->callbacks[ $priority ][ $id ] ) && $replacement === $registry->callbacks[ $priority ][ $id ]['function'] ) {
				$registry->callbacks[ $priority ][ $id ]['function'] = UPSTREAM_PASTE_BOX;
			}
		}
	}

	remove_filter( $hook, UPSTREAM_PASTE_BOX, $priority );
	add_filter( $hook, $replacement, $priority );

	try {
		return apply_filters( $hook, $initial );
	} finally {
		remove_filter( $hook, $replacement, $priority );
		add_filter( $hook, UPSTREAM_PASTE_BOX, $priority );
	}
	// phpcs:enable WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound
}

/**
 * @param bool   $advertised Whether a SOAP SingleLogoutService is listed.
 * @param string $source     Where the document came from.
 * @param string $reason     Reason code.
 * @return array
 */
function soap_advertisement( $advertised, $source, $reason ) {
	return array(
		'advertised' => (bool) $advertised,
		'source'     => (string) $source,
		'reason'     => (string) $reason,
	);
}

/**
 * Read one metadata document for an IDPSSODescriptor SingleLogoutService on
 * the SOAP binding with a Location. Same first descriptor
 * IdPMetadataParser::parseXML() takes. Parsed with php-saml's loader (no
 * DOCTYPE, no network), which is operator-supplied metadata, never request
 * input.
 *
 * @param string $xml    Metadata document.
 * @param string $source Where it came from.
 * @return array soap_advertisement() shape.
 */
function soap_advertisement_from_xml( $xml, $source ) {
	$previous = libxml_use_internal_errors( true );
	$found    = null;

	try {
		$dom = '' === trim( $xml ) ? false : \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), $xml );

		if ( $dom ) {
			$xpath = new \DOMXPath( $dom );
			$xpath->registerNamespace( 'md', 'urn:oasis:names:tc:SAML:2.0:metadata' );

			$descriptor = $xpath->query( '//md:EntityDescriptor/md:IDPSSODescriptor' )->item( 0 );

			if ( $descriptor ) {
				$found = false;

				foreach ( $xpath->query( './md:SingleLogoutService', $descriptor ) as $service ) {
					if ( SOAP_BINDING === $service->getAttribute( 'Binding' ) && '' !== trim( $service->getAttribute( 'Location' ) ) ) {
						$found = true;
						break;
					}
				}
			}
		}
	} catch ( \Throwable $e ) {
		$found = null;
	}

	libxml_clear_errors();
	libxml_use_internal_errors( $previous );

	if ( null === $found ) {
		return soap_advertisement( false, $source, 'unreadable_metadata' );
	}

	if ( $found ) {
		return soap_advertisement( true, $source, 'advertised' );
	}

	return soap_advertisement( false, $source, 'no_soap_binding' );
}

/**
 * Filter callback for `wpsimplesaml_idp_metadata` (priority 10). Overrides
 * the parsed IdP section when explicit env values are configured.
 *
 * @param array $settings Parsed metadata settings ([ 'idp' => ... ]).
 * @return array
 */
function idp_metadata( $settings ) {
	$idp = idp_from_env();

	if ( $idp ) {
		$settings = drop_own_metadata_slo( is_array( $settings ) ? $settings : array() );

		if ( empty( $idp['singleLogoutService'] ) && ! empty( $settings['idp']['singleLogoutService'] ) ) {
			$idp['singleLogoutService'] = $settings['idp']['singleLogoutService']; // from pasted metadata
		}

		$settings['idp'] = $idp;

		return $settings;
	}

	// A SingleLogoutService in the metadata that names this site is never
	// used, so a genuine one from env or the settings screen
	// can still fill the gap below.
	$settings = drop_own_metadata_slo( $settings );

	// Not env-configured (pasted-metadata mode): an SLO URL from env or the
	// settings screen still applies, without requiring the rest of the IdP
	// to also come from env. Only overrides when the parsed metadata itself
	// gave no SingleLogoutService - a pasted metadata document's own value
	// wins, same as every other IdP field here.
	$slo_url = idp_slo_url_setting();

	if ( $slo_url && is_array( $settings ) && ! empty( $settings['idp'] ) && empty( $settings['idp']['singleLogoutService'] ) ) {
		$settings['idp']['singleLogoutService'] = array(
			'url'     => $slo_url,
			'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect',
		);
	}

	return $settings;
}

/**
 * Drop a SingleLogoutService from parsed IdP metadata when its Location is
 * this site's own single logout address. Pasted metadata
 * and VIP_SAML_IDP_METADATA_XML_PATH both reach the config through the
 * `wpsimplesaml_idp_metadata` filter, so this one place covers both. A
 * LogoutRequest sent to the site itself would loop. Remembers, for this
 * build, whether it dropped one (metadata_slo_dropped()).
 *
 * @param mixed $settings Parsed metadata settings ([ 'idp' => ... ]).
 * @return mixed The settings, without an own SingleLogoutService.
 */
function drop_own_metadata_slo( $settings ) {
	$url = is_array( $settings ) && is_array( $settings['idp'] ?? null ) && is_array( $settings['idp']['singleLogoutService'] ?? null )
		? ( $settings['idp']['singleLogoutService']['url'] ?? '' )
		: '';
	$own = is_string( $url ) && slo_url_is_own( $url );

	metadata_slo_dropped( $own );

	if ( $own ) {
		unset( $settings['idp']['singleLogoutService'] );
	}

	return $settings;
}

/**
 * Whether the latest config build for the current site dropped a
 * SingleLogoutService from the IdP metadata because it named this site.
 *The settings status block and preflight read it after a
 * build; it adds no read of its own.
 *
 * @param bool|null $set True or false to record a build's result; null to read it.
 * @return bool
 */
function metadata_slo_dropped( $set = null ) {
	static $dropped = array();

	$blog = memo_site();

	if ( null !== $set ) {
		$dropped[ $blog ] = (bool) $set;
	}

	return ! empty( $dropped[ $blog ] );
}

/**
 * The IdP single logout URL as configured: env var, falling back to the
 * settings-screen value, before any check. Preflight and the
 * settings screen read this to say what was supplied; sign-out reads
 * idp_slo_url_setting().
 *
 * @return string
 */
function idp_slo_url_configured() {
	$value = env( 'VIP_SAML_IDP_SLO_URL', setting( 'idp_slo_url', '' ) );

	return is_string( $value ) ? $value : '';
}

/**
 * The IdP single logout URL that sign-out uses: the configured value, or an
 * empty string when it points at this site's own /sso/sls.
 * Shared by both the fully-env-configured IdP path and the pasted-metadata
 * path so the settings-screen field works either way. A URL that names this
 * site would send the LogoutRequest to the site itself and loop, so it is
 * never put into the config.
 *
 * @return string
 */
function idp_slo_url_setting() {
	$url = idp_slo_url_configured();

	return slo_url_is_own( $url ) ? '' : $url;
}

/**
 * Whether a URL names this site's own single logout endpoint: any address
 * that WordPress routes to the `sls` action. Upstream
 * registers `add_rewrite_endpoint( 'sso', EP_ROOT )`, so the rule matches
 * `sso` as the first path segment and the action is the first segment after
 * it; `index.php` before the path, repeated slashes, percent-encoded
 * characters (WordPress matches the decoded path too) and anything after the
 * action all still reach it. The `sso` query variable reaches it from any
 * path of the site. Scheme, letter case, a trailing slash and the fragment do
 * not matter; the host and the path do.
 *
 * @param mixed $url A configured URL.
 * @return bool
 */
function slo_url_is_own( $url ) {
	$route = slo_url_route( $url );

	if ( null === $route ) {
		return false;
	}

	$keys = slo_own_keys();

	if ( ! $route['query_route'] ) {
		return in_array( $route['key'], $keys, true );
	}

	// ?sso=sls: the site answers it from any path under its own base.
	foreach ( $keys as $key ) {
		$base = substr( $key, 0, -strlen( '/sso/sls' ) );

		if ( $route['key'] === $base || 0 === strpos( $route['key'], $base . '/' ) ) {
			return true;
		}
	}

	return false;
}

/**
 * The comparison keys of this site's own single logout URLs, worked out once
 * per request (V-01). The main site's home URL comes from the per-request
 * read sp_home_url() already shares with the config build, so this check
 * adds no switch_to_blog() of its own; the config is built several times a
 * request, so recomputing the keys for every check multiplied the work.
 *
 * The memo is keyed on the inputs that are cheap to read (current site, the
 * network-mode flag, raw-read mode, the stored SSO Base URL and this site's
 * home URL), so a change to any of them inside one request recomputes. The
 * main site's own home URL is not in the key: it is constant for a request.
 *
 * @param bool $reset Test-only: forget the memo.
 * @return string[]
 */
function slo_own_keys( $reset = false ) {
	static $memo = null;

	if ( $reset ) {
		$memo = null;
		sp_main_home_root( true );

		return array();
	}

	$network   = (bool) apply_filters( 'wpsimplesaml_network_activated', false );
	$signature = array( memo_site(), $network, sp_base_raw_mode(), stored_sp_base( '' ), home_url( '/' ) );

	if ( is_array( $memo ) && $memo['signature'] === $signature ) {
		return $memo['keys'];
	}

	// The SSO Base URL is read from the store, not through sp_base_url():
	// upstream's get_sso_settings() looks up the main site's home URL on
	// every call, a blog switch this check does not need. A blank or absent
	// value falls back to the SP root, as sp_base_url() does, and that read
	// is shared with the config build (sp_main_home_root()).
	$base = stored_sp_base( '' );

	if ( ! is_string( $base ) || '' === trim( $base ) ) {
		$base = sp_home_url( '/' );
	}

	$own = array( sp_home_url( '/sso/sls' ), sp_endpoint_url( 'sls', $base ) );

	if ( ! $network ) {
		$own[] = home_url( '/sso/sls' );
	}

	$keys = array();

	foreach ( $own as $candidate ) {
		$key = slo_url_key( $candidate );

		if ( null !== $key ) {
			$keys[] = $key;
		}
	}

	$memo = array(
		'signature' => $signature,
		'keys'      => $keys,
	);

	return $keys;
}

/**
 * A comparison key for a URL: lowercase host plus the path, normalized the
 * way WordPress routes it, and cut after the `sso/sls` pair so anything
 * following the action does not matter. The ?sso=sls form on a path with no
 * `sso` segment is folded into /sso/sls. Null for anything that is not a URL
 * with a host.
 *
 * @param mixed $url A URL.
 * @return string|null
 */
function slo_url_key( $url ) {
	$route = slo_url_route( $url );

	if ( null === $route ) {
		return null;
	}

	if ( $route['query_route'] && ! $route['path_route'] ) {
		return $route['key'] . '/sso/sls';
	}

	return $route['key'];
}

/**
 * How a URL reaches the site's `sls` action, if it can.
 *
 * @param mixed $url A URL.
 * @return array|null { key: string, path_route: bool, query_route: bool }, or null when it is not a URL with a host.
 */
function slo_url_route( $url ) {
	if ( ! is_string( $url ) || '' === trim( $url ) ) {
		return null;
	}

	$parts = wp_parse_url( trim( $url ) );

	if ( ! is_array( $parts ) || empty( $parts['host'] ) ) {
		return null;
	}

	// WordPress matches the rewrite rule on the raw path and on the path
	// decoded once; the decoded form is the superset. Case-insensitive on
	// purpose: matching more than WordPress routes only warns more.
	$path     = strtolower( rawurldecode( (string) ( $parts['path'] ?? '' ) ) );
	$segments = array();

	foreach ( explode( '/', $path ) as $segment ) {
		if ( '' !== $segment && 'index.php' !== $segment ) {
			$segments[] = $segment;
		}
	}

	$path_route = false;

	foreach ( $segments as $i => $segment ) {
		if ( 'sso' === $segment && 'sls' === ( $segments[ $i + 1 ] ?? '' ) ) {
			$segments   = array_slice( $segments, 0, $i + 2 );
			$path_route = true;
			break;
		}
	}

	$query_route = false;

	if ( isset( $parts['query'] ) ) {
		parse_str( (string) $parts['query'], $query );

		if ( isset( $query['sso'] ) && is_string( $query['sso'] ) ) {
			$query_route = 'sls' === strtolower( current( explode( '/', ltrim( $query['sso'], '/' ) ) ) );
		}
	}

	return array(
		'key'         => strtolower( rtrim( (string) $parts['host'], '.' ) ) . ( $segments ? '/' . implode( '/', $segments ) : '' ),
		'path_route'  => $path_route,
		'query_route' => $query_route,
	);
}

/**
 * Filter callback for `wpsimplesaml_config` (priority 20). Runs after
 * upstream's UI-driven builder and has the final word.
 *
 * @param array|\WP_Error $config Config from upstream (or WP_Error when the
 *                                pasted metadata failed to parse).
 * @return array|\WP_Error
 */
function finalize( $config ) {
	// Request-scoped: every build starts clean, so a long-running WP-CLI
	// process or a switch_to_blog() build reads only the latest build.
	set_signing_override( null );
	set_late_config_supplied( false );
	set_refused_security( array() );
	set_required_security( array() );

	if ( \WPVIP\SSO\kill_switch_on() ) {
		record_build_frame( array( 'declined' => true ) );
		return array();
	}

	// UI unconfigured (or broken) but env fully specifies an IdP: build from env.
	if ( empty( $config ) || is_wp_error( $config ) ) {
		$env_config = build_from_env();

		if ( null === $env_config ) {
			// Nothing configured anywhere; stay inert. The record lets
			// observe_final() see a config a later filter supplies.
			record_build_frame( array( 'declined' => true ) );
			return $config;
		}

		$config = $env_config;
	}

	// Whether VIP_SAML_WANT_ASSERTIONS_SIGNED (or its default) decided the
	// strict `assertion` mode, read with the side-effect-free parse so this
	// adds no audit line of its own. A value the parse does not understand
	// keeps the stricter mode. Only the strict mode can be downgraded: the
	// `covering` default turns php-saml's wantAssertionsSigned off by design.
	$decided  = SIGNATURE_MODE_COVERING !== parse_want_assertions_signed( env( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ) );
	$incoming = isset( $config['security'] ) && is_array( $config['security'] )
		&& array_key_exists( 'wantAssertionsSigned', $config['security'] );

	$hardened        = harden( $config );
	$required        = required_security();
	$hardened_signed = ! empty( $hardened['security']['wantAssertionsSigned'] );
	$layer           = null;

	// (a) A `security` key in the incoming config wins over harden()'s
	// default. It comes from a wpsimplesaml_config filter between upstream's
	// builder and this one (priority 11 to 19, or 10 registered after
	// upstream): upstream's builder replaces anything earlier.
	if ( $incoming && $hardened_signed !== $decided ) {
		$layer = 'wpsimplesaml_config';

		if ( $decided ) {
			log_once( 'assertion_signing_disabled', 'wpsimplesaml_config' );
		}
	}

	$final        = apply_filters( 'vip_simple_saml_settings', $hardened );
	$final_signed = $hardened_signed;

	// (b) vip_simple_saml_settings has the last word. A non-array return is
	// left to today's behavior: no comparison.
	if ( is_array( $final ) ) {
		$final_signed = ! empty( $final['security']['wantAssertionsSigned'] );

		if ( $final_signed !== $hardened_signed ) {
			$layer = 'vip_simple_saml_settings';

			// A layer turning the requirement off is a downgrade only from
			// the strict mode; from `covering` it only undid a stricter layer.
			if ( $hardened_signed && $decided ) {
				log_once( 'assertion_signing_disabled', 'vip_simple_saml_settings' );
			}
		}
	}

	// Encryption and message signing, when VIP's settings turned them on,
	// stay on whatever vip_simple_saml_settings did (E3). wantAssertionsSigned
	// is not part of this: a layer may still turn it off, and the comparison
	// above and below audits that.
	if ( is_array( $final ) ) {
		$final = enforce_required_security( $final, $required, 'vip_simple_saml_settings' );
	}

	// (c) Code that ends where the environment setting started overrode
	// nothing, so there is nothing to name. Any audit line already written
	// stays: the downgrade happened, even if a later layer undid it.
	if ( $final_signed === $decided ) {
		$layer = null;
	}

	// The managed SP encryption key, for a request that decrypts, unless the
	// operator's keypair (environment or filter) is already there. After the
	// filter on purpose: an operator keypair always wins.
	$final = \WPVIP\SSO\SpKey\apply_to_config( $final, time() );

	set_signing_override( $layer );

	// What observe_final() at PHP_INT_MAX compares a late filter against.
	record_build_frame(
		array(
			'decided'  => $decided,
			'layer'    => $layer,
			'signed'   => $final_signed,
			'strict'   => is_array( $final ) ? ! empty( $final['strict'] ) : true,
			'has_key'  => is_array( $final ) && isset( $final['security']['wantAssertionsSigned'] ),
			'required' => $required,
		)
	);

	return $final;
}

/**
 * Filter callback for `wpsimplesaml_config` at PHP_INT_MAX: audits what a
 * filter that runs after finalize() (priority above 20) did to the config
 * finalize() returned. It writes audit lines and updates
 * signing_overridden_by(); its only change to the config is the E3
 * enforcement below.
 *
 * - wantAssertionsSigned turned from true to false after finalize():
 *   `assertion_signing_disabled` named `wpsimplesaml_config_late`.
 * - strict mode off in the final config: `strict_mode_disabled`, named
 *   `vip_simple_saml_settings` when finalize() already returned it off,
 *   otherwise `wpsimplesaml_config_late`. Upstream's own `wp saml` response
 *   debugging command turns strict off at priority 100 on purpose, so a
 *   line from a CLI run of that command is expected.
 * - signing_overridden_by() is recomputed from the final value: unchanged
 *   when the late filters left the outcome alone, null when they brought it
 *   back to what the environment setting decided, `wpsimplesaml_config_late`
 *   otherwise.
 *
 * - finalize() declined to build a config (kill switch, nothing
 *   configured) and the final config is a non-empty array: a filter after
 *   finalize() supplied its own config, which none of VIP SSO's hardening
 *   touched. `config_supplied_after_finalize` named
 *   `wpsimplesaml_config_late`, and late_config_supplied() turns true for
 *   preflight. No signing or strict mode line: there is no hardened config
 *   to compare against. With the kill switch on, enforce_kill_switch() and
 *   the request-level refusal still apply; this is visibility only.
 *
 * - wantAssertionsEncrypted or wantMessagesSigned turned off or removed
 *   after finalize(), when VIP's settings turned it on: put back, and
 *   `config_value_refused` named for the setting with layer
 *   `wpsimplesaml_config_late` (enforce_required_security()). This is the
 *   one change observe_final() makes to the config.
 *
 * Does nothing to the audit when finalize() did not run for this build (it
 * was removed); the accessors are then cleared rather than left stale.
 *
 * This catches configuration mistakes, not hostile code: a callback added
 * later at PHP_INT_MAX, remove_filter() on this callback, or code that
 * builds php-saml settings on its own all bypass it. The same holds for
 * the enforcement.
 *
 * @param mixed $config Final config.
 * @return mixed The config; encryption and message signing put back when a
 *               later filter turned off what VIP's settings turned on.
 */
function observe_final( $config ) {
	$frame = build_frames( 'close' );

	set_late_config_supplied( false );

	if ( null === $frame ) {
		set_signing_override( null );
		set_refused_security( array() );
		return \WPVIP\SSO\SpKey\keep_decrypt_only( $config );
	}

	if ( ! empty( $frame['declined'] ) ) {
		set_signing_override( null );

		if ( is_array( $config ) && ! empty( $config ) ) {
			set_late_config_supplied( true );
			log_once( 'config_supplied_after_finalize', 'wpsimplesaml_config_late' );
		} else {
			audit_ignored_site_settings();
		}

		return \WPVIP\SSO\SpKey\keep_decrypt_only( $config );
	}

	if ( ! is_array( $config ) ) {
		set_signing_override( $frame['layer'] );
		return \WPVIP\SSO\SpKey\keep_decrypt_only( $config );
	}

	$late   = 'wpsimplesaml_config_late';
	$config = enforce_required_security( $config, $frame['required'] ?? array(), $late );
	$layer  = $frame['layer'];
	$final  = ! empty( $config['security']['wantAssertionsSigned'] );

	if ( $final !== $frame['signed'] ) {
		$layer = $final === $frame['decided'] ? null : $late;

		if ( $frame['signed'] && $frame['decided'] ) {
			log_once( 'assertion_signing_disabled', $late );
		}
	}

	// A later filter that removed the key is the layer to name, even when
	// the value it leaves (php-saml's default, false) matches what an
	// earlier layer set: compare presence, not only truthiness (F-1).
	if ( ! empty( $frame['has_key'] ) && ! isset( $config['security']['wantAssertionsSigned'] ) ) {
		$layer = $late;
	}

	set_signing_override( $layer );

	if ( empty( $config['strict'] ) ) {
		log_once( 'strict_mode_disabled', $frame['strict'] ? $late : 'vip_simple_saml_settings' );
	}

	// The managed encryption key stays decrypt-only whatever a callback after
	// finalize() did (red team 0.15.0 V-I1): signing flags off, no certificate
	// beside it. The managed signing key is never in the settings here; it is
	// handed to php-saml only right before something is signed (SpSigningKey).
	return \WPVIP\SSO\SpKey\keep_decrypt_only( $config );
}

/**
 * Whether a settings option holds a value. A stored empty string, 0, or
 * empty array is the same as nothing stored.
 *
 * @param mixed $value Option value.
 * @return bool
 */
function option_filled( $value ): bool {
	return is_string( $value ) ? '' !== trim( $value ) : ! empty( $value );
}

/**
 * The WP Simple SAML settings stored on the current site that network mode
 * ignores. On a multisite in network mode SSO reads the
 * network (sitemeta) settings; a network moved from WP Simple SAML
 * activated per site, or as an mu-plugin, keeps `sso_idp_metadata` and
 * `sso_enabled` in each site's own options, so the network settings are
 * empty and every sign-in answers "Invalid SSO settings".
 *
 * Reports `sso_idp_metadata` when the network value is empty and the
 * current site's own is not, and `sso_enabled` alongside it under the same
 * test. The network reads come from the cache (get_site_option(), primed by
 * preflight, read by upstream on any sign-in); the site reads happen only
 * once the network IdP metadata is empty, so a configured network pays
 * nothing. Only the current site is read: switching to the main site would
 * cost a switch_to_blog() (a DESCRIBE query on VIP) per call, so a run on a
 * subsite does not look at the main site's options.
 *
 * Callers decide whether an IdP set in code or a path makes
 * the settings moot; this reads options only.
 *
 * @return string[] Option names, [] when there is nothing to report.
 */
function ignored_site_settings(): array {
	if ( ! is_multisite() || ! apply_filters( 'wpsimplesaml_network_activated', false ) ) {
		return array();
	}

	if ( option_filled( get_site_option( 'sso_idp_metadata', '' ) ) || ! option_filled( get_option( 'sso_idp_metadata', '' ) ) ) {
		return array();
	}

	$found = array( 'sso_idp_metadata' );

	if ( ! option_filled( get_site_option( 'sso_enabled', '' ) ) && option_filled( get_option( 'sso_enabled', '' ) ) ) {
		$found[] = 'sso_enabled';
	}

	return $found;
}

/**
 * Audit a sign-in that cannot work because the settings are on the site and
 * the network reads the network. Called by observe_final()
 * when no config was built; writes one `sign_in_response_refused` line per
 * site and request, reason `network_settings_empty_site_settings_present`,
 * naming the option names (never values). Upstream answers these requests
 * with its own "Invalid SSO settings" die, which is left as it is. Like the
 * log_once() lines it reports a standing condition on an anonymous request,
 * so across requests it is written at most once per hour per site
 * (Security\audit_line_recently_written()).
 *
 * Does nothing outside the /sso/* endpoints, with the kill switch on, or
 * when there is no stored site setting. The one added read, the site's
 * `sso_idp_metadata` option, happens only on a request that is failing
 * already, never on a working sign-in or an ordinary page.
 */
function audit_ignored_site_settings(): void {
	static $logged = array();

	$query = $GLOBALS['wp_query'] ?? null;

	if ( ! is_object( $query ) || ! isset( $query->query_vars['sso'] ) || \WPVIP\SSO\kill_switch_on() ) {
		return;
	}

	$site = get_current_blog_id();

	if ( isset( $logged[ $site ] ) ) {
		return;
	}

	$settings = ignored_site_settings();

	if ( ! $settings ) {
		return;
	}

	$logged[ $site ] = true;

	if ( \WPVIP\SSO\Security\audit_line_recently_written( 'ignored_site_settings|' . $site ) ) {
		return;
	}

	\WPVIP\SSO\Security\log_event(
		'sign_in_response_refused',
		array(
			'reason'   => 'network_settings_empty_site_settings_present',
			'settings' => $settings,
			'site_id'  => $site,
		)
	);
}

/**
 * Filter callback for `wpsimplesaml_config` at PHP_INT_MAX, after
 * observe_final(): no config while the kill switch is on, even one a filter
 * after finalize() supplied at a lower priority (QA-050-1).
 *
 * Best effort only. A filter at PHP_INT_MAX added after VIP SSO bootstraps
 * (a theme, a later plugin, an `init` callback) runs after this one, and
 * its config survives (SEC-P1). The control is the request-level refusal:
 * Security\block_sso_request_when_killed() refuses every SSO action, and
 * the action hooks refuse again. VIP SSO's own readers check the switch
 * directly (Security\saml_auth(), Preflight\build_config(),
 * Security\custom_sso_for_platform_2fa()), so they agree whatever the
 * filter order.
 *
 * @param mixed $config Final config.
 * @return mixed The config, or [] while the kill switch is on.
 */
function enforce_kill_switch( $config ) {
	return \WPVIP\SSO\kill_switch_on() ? array() : $config;
}

/**
 * Filter callback for `wpsimplesaml_config` at PHP_INT_MIN: opens a build
 * for finalize() to record into and observe_final() to close. Changes
 * nothing.
 *
 * @param mixed $config Config so far.
 * @return mixed The config, unchanged.
 */
function open_build( $config ) {
	build_frames( 'open' );
	return $config;
}

/**
 * Record what finalize() decided into the open build. A finalize() call
 * outside a filter run (no open build) records nothing.
 *
 * @param array $frame `decided`, `layer`, `signed`, `strict`, `has_key`; or
 *                     only `declined` => true when finalize() built no
 *                     config (kill switch, nothing configured).
 */
function record_build_frame( array $frame ): void {
	build_frames( 'record', $frame );
}

/**
 * One entry per config build in progress, opened by open_build() and
 * closed by observe_final(). A stack, not a single slot: a late filter that
 * builds the config again (apply_filters( 'wpsimplesaml_config', [] )
 * inside a filter) runs a nested open, finalize(), and close, and the outer
 * observer must still read the outer build. An entry stays false until
 * finalize() records into it, so an early return or a removed finalize()
 * reads as "nothing recorded" and never as an older build. Capped so a
 * site that removed observe_final() cannot grow it without bound in a
 * long-running process.
 *
 * @param string     $op    `open`, `record`, or `close`.
 * @param array|null $frame Frame to record.
 * @return array|null The closed build's frame; null otherwise, or when
 *                    nothing was recorded.
 */
function build_frames( string $op, ?array $frame = null ): ?array {
	static $frames = array();

	if ( 'open' === $op ) {
		if ( count( $frames ) >= 32 ) {
			array_shift( $frames );
		}

		$frames[] = false;

		return null;
	}

	if ( 'record' === $op ) {
		if ( $frames ) {
			$frames[ array_key_last( $frames ) ] = $frame;
		}

		return null;
	}

	$closed = array_pop( $frames );

	return is_array( $closed ) ? $closed : null;
}

/**
 * Put back an encryption or message-signing requirement VIP's settings
 * turned on and a later layer turned off or removed (E3).
 *
 * `wantAssertionsEncrypted` (VIP_SAML_WANT_ASSERTIONS_ENCRYPTED with the SP
 * keypair) and `wantMessagesSigned` (VIP_SAML_WANT_MESSAGES_SIGNED) are
 * one-way: a layer may turn either on, never off. A downgrade is written as
 * `config_value_refused` (the setting name and the layer, never a value),
 * once per request, and refused_security() names the layer for preflight.
 * `wantAssertionsSigned` is deliberately not handled here: a layer may still
 * turn it off, and finalize() and observe_final() audit that as
 * `assertion_signing_disabled`.
 *
 * @param array  $config   php-saml settings.
 * @param array  $required php-saml security keys VIP's settings turned on.
 * @param string $layer    `wpsimplesaml_config`, `vip_simple_saml_settings`,
 *                         or `wpsimplesaml_config_late`.
 * @return array The settings, with the required keys true.
 */
function enforce_required_security( array $config, array $required, string $layer ): array {
	foreach ( $required as $key ) {
		if ( ! empty( $config['security'][ $key ] ) ) {
			continue;
		}

		if ( ! isset( $config['security'] ) || ! is_array( $config['security'] ) ) {
			$config['security'] = array();
		}

		$config['security'][ $key ] = true;

		$name = REQUIRED_SECURITY_SETTINGS[ $key ] ?? $key;

		$refused = refused_security();

		if ( ! isset( $refused[ $name ] ) ) {
			$refused[ $name ] = $layer;
			set_refused_security( $refused );
		}

		log_once( 'config_value_refused', $name, array( 'layer' => $layer ) );
	}

	return $config;
}

/**
 * The setting behind each php-saml security key enforce_required_security()
 * holds on, for the audit line and preflight.
 */
const REQUIRED_SECURITY_SETTINGS = array(
	'wantAssertionsEncrypted' => 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED',
	'wantMessagesSigned'      => 'VIP_SAML_WANT_MESSAGES_SIGNED',
);

/**
 * The php-saml security keys VIP's settings turned on in the latest config
 * build (see harden()).
 *
 * @return string[]
 */
function required_security(): array {
	return required_security_holder();
}

/**
 * Set the value required_security() returns. harden() sets it; finalize()
 * clears it on every build.
 *
 * @param string[] $keys php-saml security keys.
 */
function set_required_security( array $keys ): void {
	required_security_holder( true, $keys );
}

/**
 * Request-scoped storage behind required_security().
 *
 * @param bool     $write Whether to store $keys.
 * @param string[] $keys  Value to store when $write is true.
 * @return string[] The stored value.
 */
function required_security_holder( bool $write = false, array $keys = array() ): array {
	static $value = array();

	$scope = idp_scope();

	if ( $write ) {
		$value[ $scope ] = $keys;
	}

	return $value[ $scope ] ?? array();
}

/**
 * Which code layer, in the latest config build, tried to turn off a
 * requirement VIP's settings turned on and was refused, by setting name:
 * [ 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED' => 'vip_simple_saml_settings' ].
 * The first layer to try is named. Empty when none did. Read by
 * `wp vip-sso preflight`.
 *
 * @return array<string, string>
 */
function refused_security(): array {
	return refused_security_holder();
}

/**
 * Set the value refused_security() returns. finalize() clears it on every
 * build; tests use it to seed or clear the value.
 *
 * @param array<string, string> $refused Layer by setting name.
 */
function set_refused_security( array $refused ): void {
	refused_security_holder( true, $refused );
}

/**
 * Request-scoped storage behind refused_security().
 *
 * @param bool                  $write   Whether to store $refused.
 * @param array<string, string> $refused Value to store when $write is true.
 * @return array<string, string> The stored value.
 */
function refused_security_holder( bool $write = false, array $refused = array() ): array {
	static $value = array();

	$scope = idp_scope();

	if ( $write ) {
		$value[ $scope ] = $refused;
	}

	return $value[ $scope ] ?? array();
}

/**
 * Signature modes of VIP_SAML_WANT_ASSERTIONS_SIGNED.
 * `covering`: a verified IdP signature on the Response or the Assertion that
 * covers the one assertion. `assertion`: the Assertion itself is signed.
 */
const SIGNATURE_MODE_COVERING  = 'covering';
const SIGNATURE_MODE_ASSERTION = 'assertion';

/**
 * Which code layer, in the latest config build, left wantAssertionsSigned
 * different from what VIP_SAML_WANT_ASSERTIONS_SIGNED (or its default)
 * decided: `wpsimplesaml_config` (a `security` key in the incoming config,
 * from a filter that runs before finalize()), `vip_simple_saml_settings`,
 * `wpsimplesaml_config_late` (a filter after finalize(), recorded by
 * observe_final()), or null when no code changed it. Read by
 * `wp vip-sso preflight` to name the filter in signature_policy.
 *
 * @return string|null
 */
function signing_overridden_by(): ?string {
	return signing_override_holder();
}

/**
 * Set the value signing_overridden_by() returns. finalize() resets it on
 * every run; tests use it to seed or clear the value.
 *
 * @param string|null $layer `wpsimplesaml_config`, `vip_simple_saml_settings`,
 *                           `wpsimplesaml_config_late`, or null.
 */
function set_signing_override( ?string $layer ): void {
	signing_override_holder( true, $layer );
}

/**
 * Request-scoped storage behind signing_overridden_by() and
 * set_signing_override(), kept in one static so it never leaks into
 * $GLOBALS.
 *
 * @param bool        $write Whether to store $layer.
 * @param string|null $layer Value to store when $write is true.
 * @return string|null The stored value.
 */
function signing_override_holder( bool $write = false, ?string $layer = null ): ?string {
	static $value = array();

	$scope = idp_scope();

	if ( $write ) {
		$value[ $scope ] = $layer;
	}

	return $value[ $scope ] ?? null;
}

/**
 * Whether, in the latest config build, finalize() declined to build a
 * config (kill switch, nothing configured) and a `wpsimplesaml_config`
 * filter after it supplied one of its own, which VIP SSO's hardening never
 * touched. Set by observe_final(). Read by `wp vip-sso preflight` to warn
 * in its config check.
 *
 * @return bool
 */
function late_config_supplied(): bool {
	return late_config_holder();
}

/**
 * Set the value late_config_supplied() returns. finalize() and
 * observe_final() reset it on every build.
 *
 * @param bool $supplied Whether a late filter supplied the config.
 */
function set_late_config_supplied( bool $supplied ): void {
	late_config_holder( true, $supplied );
}

/**
 * Request-scoped storage behind late_config_supplied(), kept in one static
 * so it never leaks into $GLOBALS.
 *
 * @param bool $write    Whether to store $supplied.
 * @param bool $supplied Value to store when $write is true.
 * @return bool The stored value.
 */
function late_config_holder( bool $write = false, bool $supplied = false ): bool {
	static $value = array();

	$scope = idp_scope();

	if ( $write ) {
		$value[ $scope ] = $supplied;
	}

	return $value[ $scope ] ?? false;
}

/**
 * Post-process any config (UI-built or env-built) with VIP requirements:
 * strict mode, no debug, env overrides for SP identity, SP cert pair, and
 * the signature policy.
 *
 * The two signature requirements only check the IdP's signature with the
 * IdP certificate, so they apply with or without an SP keypair. Signing our
 * own requests (needs the SP private key) and requiring encrypted
 * assertions (needs it to decrypt) stay behind the keypair.
 *
 * An explicit `security` key already in the incoming config wins over these
 * defaults, with one limit: it may turn `wantAssertionsEncrypted` and
 * `wantMessagesSigned` on, never off when VIP_SAML_WANT_ASSERTIONS_ENCRYPTED
 * (with the SP keypair) or VIP_SAML_WANT_MESSAGES_SIGNED turned them on
 * (enforce_required_security()). `vip_simple_saml_settings` runs after this
 * function (see finalize()) under the same limit.
 *
 * @param array $config php-saml settings array.
 * @return array
 */
function harden( array $config ) {
	$config['strict'] = true;
	$config['debug']  = false;

	$sp_entity_id = env( 'VIP_SAML_SP_ENTITY_ID' );

	if ( $sp_entity_id ) {
		$config['sp']['entityId'] = $sp_entity_id;
	}

	$nameid = env( 'VIP_SAML_NAMEID_FORMAT' );

	if ( $nameid ) {
		// The explicit override: whatever the operator names is requested.
		$config['sp']['NameIDFormat'] = $nameid;
	} else {
		// No override: ask for no particular Format, which
		// every identity provider answers with its own default. Upstream's
		// builder always names emailAddress, so that value (or none) is the
		// "not chosen" state; any other value a filter between upstream's
		// builder and this one set stays.
		$incoming = $config['sp']['NameIDFormat'] ?? '';

		if ( '' === $incoming || NAME_ID_FORMAT_UPSTREAM_DEFAULT === $incoming ) {
			$config['sp']['NameIDFormat'] = NAME_ID_FORMAT_UNSPECIFIED;
		}
	}

	$sp_cert = normalize_pem( env( 'VIP_SAML_SP_CERT' ) );
	$sp_key  = normalize_pem( env( 'VIP_SAML_SP_KEY' ) );

	$want_signed = want_assertions_signed();

	$security = array(
		'wantAssertionsSigned'  => $want_signed,
		'wantMessagesSigned'    => env_bool( 'VIP_SAML_WANT_MESSAGES_SIGNED', false ),
		// None by default: a RequestedAuthnContext the
		// identity provider cannot satisfy is refused (Entra AADSTS75011).
		'requestedAuthnContext' => requested_authn_context(),
	);

	if ( $sp_cert && $sp_key ) {
		$config['sp']['x509cert']   = $sp_cert;
		$config['sp']['privateKey'] = $sp_key;

		$security = array_merge(
			array(
				'authnRequestsSigned'  => env_bool( 'VIP_SAML_SIGN_REQUESTS', true ),
				'logoutRequestSigned'  => env_bool( 'VIP_SAML_SIGN_REQUESTS', true ),
				'logoutResponseSigned' => env_bool( 'VIP_SAML_SIGN_REQUESTS', true ),
			),
			$security,
			array(
				'wantAssertionsEncrypted' => env_bool( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED', false ),
			)
		);
	}

	// What VIP's settings turned on. A later layer may add to these, never
	// take one away (E3); finalize() and observe_final() hold the later layers
	// to the same list.
	$required = array_keys(
		array_filter(
			array(
				'wantAssertionsEncrypted' => ! empty( $security['wantAssertionsEncrypted'] ),
				'wantMessagesSigned'      => ! empty( $security['wantMessagesSigned'] ),
			)
		)
	);

	set_required_security( $required );

	$config['security'] = array_merge( $security, $config['security'] ?? array() );
	$config             = enforce_required_security( $config, $required, 'wpsimplesaml_config' );

	// No `assertion_signing_disabled` line here: the setting itself can no
	// longer lower the protection (`covering` is the default, not a
	// downgrade). The code layers that can are audited by finalize() and
	// observe_final(), only when the setting decided the strict mode.

	return $config;
}

/**
 * The NameIDPolicy Format a request carries when VIP_SAML_NAMEID_FORMAT is
 * not set: `unspecified`, which php-saml sends as
 * `Format="...unspecified"`, meaning "your choice", so every identity
 * provider answers with its own default instead of refusing a Format it is
 * not configured for.
 */
const NAME_ID_FORMAT_UNSPECIFIED = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';

/**
 * The Format upstream's settings builder always names. harden() reads it as
 * "no Format chosen" and replaces it with NAME_ID_FORMAT_UNSPECIFIED.
 */
const NAME_ID_FORMAT_UPSTREAM_DEFAULT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';

/**
 * Most class URIs, and the longest one, VIP_SAML_REQUESTED_AUTHN_CONTEXT
 * accepts. The values go into the AuthnRequest.
 */
const REQUESTED_AUTHN_CONTEXT_MAX_CLASSES = 16;
const REQUESTED_AUTHN_CONTEXT_MAX_LENGTH  = 1024;

/**
 * The strict VIP_SAML_REQUESTED_AUTHN_CONTEXT parse behind
 * requested_authn_context(), with no audit side effect, so a read-only
 * caller (wp vip-sso preflight) reads the setting exactly as harden() does.
 *
 * Understood values: `none` (no RequestedAuthnContext in the request),
 * `default` (php-saml's: PasswordProtectedTransport), or a comma-separated
 * list (or a list of strings, from VIP_SSO_CONFIG) of authentication context
 * class URIs. Case and surrounding spaces of `none` and `default` do not
 * matter. A list entry must be an absolute URI with no white space, control
 * character, `<`, `>`, `&` or quote, at most 1,024 characters, and the list
 * at most 16 entries; `none` and `default` cannot be mixed into a list. One
 * bad entry makes the whole value unrecognized: nothing is partly applied.
 *
 * @param mixed $value Raw value from env().
 * @return bool|string[]|null False for none, true for default, the class URIs
 *                            for a list; null when the value is not understood.
 */
function parse_requested_authn_context( $value ) {
	if ( is_array( $value ) ) {
		$parts = array_values( $value );
	} elseif ( is_string( $value ) ) {
		$parts = explode( ',', $value );
	} else {
		return null;
	}

	$parts = array_map(
		static fn( $part ) => is_string( $part ) ? trim( $part ) : null,
		$parts
	);

	if ( array() === $parts || in_array( null, $parts, true ) || in_array( '', $parts, true ) ) {
		return null;
	}

	if ( 1 === count( $parts ) ) {
		$keyword = strtolower( $parts[0] );

		if ( 'none' === $keyword ) {
			return false;
		}

		if ( 'default' === $keyword ) {
			return true;
		}
	}

	$parts = array_values( array_unique( $parts ) );

	if ( count( $parts ) > REQUESTED_AUTHN_CONTEXT_MAX_CLASSES ) {
		return null;
	}

	foreach ( $parts as $part ) {
		if ( strlen( $part ) > REQUESTED_AUTHN_CONTEXT_MAX_LENGTH || 1 !== preg_match( '/^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"\'&\x00-\x1F\x7F]+$/', $part ) ) {
			return null;
		}
	}

	return $parts;
}

/**
 * What the AuthnRequest asks for as the authentication context:
 *`requestedAuthnContext` of php-saml's `security` array.
 * False (none: the request carries no RequestedAuthnContext) unless
 * VIP_SAML_REQUESTED_AUTHN_CONTEXT says `default` or a list of class URIs.
 * An empty value counts as not set; a value that is not understood is
 * ignored, the default (none) applies, and `config_value_ignored` is written
 * once per request with the setting name, never the value. Every source can
 * supply it: it asks the identity provider for less, so it is not a
 * downgrade.
 *
 * @return bool|string[] False, true or the class URIs.
 */
function requested_authn_context() {
	$name  = 'VIP_SAML_REQUESTED_AUTHN_CONTEXT';
	$value = env( $name );

	if ( null === $value || '' === $value ) {
		return false;
	}

	$parsed = parse_requested_authn_context( $value );

	if ( null === $parsed ) {
		log_once( 'config_value_ignored', setting_audit_name( $name ) );
		return false;
	}

	return $parsed;
}

/**
 * Whether php-saml must require the IdP to sign the assertion itself, which
 * is the strict `assertion` signature mode (signature_mode()).
 *
 * @return bool
 */
function want_assertions_signed() {
	return SIGNATURE_MODE_ASSERTION === signature_mode();
}

/**
 * The signature mode VIP_SAML_WANT_ASSERTIONS_SIGNED decides
 * (plan 3.1): `covering` or `assertion`.
 *
 * - `covering` (the default, when unset or empty): the IdP signature on the
 *   Response root or on the Assertion is accepted, provided it covers the
 *   one assertion. php-saml's wantAssertionsSigned is false. Not a downgrade:
 *   no audit line. The covering floor (Security\require_covering_signature())
 *   checks the covering on every sign-in whatever the mode.
 * - `assertion` (true, 1, yes, on, assertion): the Assertion itself must be
 *   signed, as every release before 0.15.0 required.
 *
 * A value this does not understand (a typo such as `flase`) keeps the
 * stricter `assertion` mode and is reported once per request as
 * `config_value_ignored` (the setting name only, never the value). An empty
 * value counts as not set, the same rule env() applies to VIP_SSO_CONFIG and
 * WPVIP_SSO_* variables.
 *
 * A `vip_simple_saml_config_source` value is read like any other: it can
 * choose `assertion`, and `covering` equals the default, so a source can
 * only tighten. env() asks the source only when no constant,
 * VIP_SSO_CONFIG key or environment variable pinned the setting, so a source
 * can never lower a mode one of those chose. Code that leaves php-saml's
 * wantAssertionsSigned false when this decided `assertion` is the downgrade,
 * audited as `assertion_signing_disabled` (finalize(), observe_final()).
 *
 * @return string `covering` or `assertion`.
 */
function signature_mode() {
	$name   = 'VIP_SAML_WANT_ASSERTIONS_SIGNED';
	$parsed = parse_want_assertions_signed( env( $name ) );

	if ( null === $parsed ) {
		log_once( 'config_value_ignored', setting_audit_name( $name ) );
		return SIGNATURE_MODE_ASSERTION;
	}

	return $parsed;
}

/**
 * The `name` an audit line gives a setting's value: the setting itself,
 * or `vip_simple_saml_config_source` when no constant, VIP_SSO_CONFIG key,
 * or environment variable supplied it and the value came from a
 * `vip_simple_saml_config_source` filter (code), so the line does not
 * point at a setting that does not exist.
 *
 * @param string $name Setting name, e.g. VIP_SAML_WANT_ASSERTIONS_SIGNED.
 * @return string
 */
function setting_audit_name( $name ) {
	if ( null === env_source( $name ) && null !== env( $name ) ) {
		return 'vip_simple_saml_config_source';
	}

	return $name;
}

/**
 * The VIP_SAML_WANT_ASSERTIONS_SIGNED parse behind signature_mode(), with no
 * audit side effect, so a read-only caller (wp vip-sso preflight, the config
 * source rule) reads the setting exactly as harden() does.
 *
 * - Unset, empty, boolean false, and `0`, `false`, `no`, `off`, `covering`
 *   (any case, surrounding spaces ignored): `covering`.
 * - Boolean true, and `1`, `true`, `yes`, `on`, `assertion`: `assertion`.
 * - Anything else: null, and the caller keeps the stricter `assertion` mode.
 *
 * @param mixed $value Raw value from env().
 * @return string|null SIGNATURE_MODE_COVERING or SIGNATURE_MODE_ASSERTION
 *                     when the value is understood; null when it is not.
 */
function parse_want_assertions_signed( $value ) {
	if ( null === $value || '' === $value || false === $value ) {
		return SIGNATURE_MODE_COVERING;
	}

	if ( true === $value ) {
		return SIGNATURE_MODE_ASSERTION;
	}

	$normalized = is_scalar( $value ) ? strtolower( trim( (string) $value ) ) : null;

	if ( in_array( $normalized, array( '0', 'false', 'no', 'off', SIGNATURE_MODE_COVERING ), true ) ) {
		return SIGNATURE_MODE_COVERING;
	}

	if ( in_array( $normalized, array( '1', 'true', 'yes', 'on', SIGNATURE_MODE_ASSERTION ), true ) ) {
		return SIGNATURE_MODE_ASSERTION;
	}

	return null;
}

/**
 * The strict VIP_SAML_FORCE parse behind Security\force_sso() and the
 * force_sso preflight check, with no audit side effect.
 *
 * Only a recognized value decides: true/1/yes/on (case-insensitive,
 * surrounding spaces ignored) or boolean true forces; false/0/no/off or
 * boolean false does not. An empty value or one that is not recognized (a
 * typo such as `enabled` or `ture`) decides nothing, so forcing chosen
 * elsewhere (the settings screen) stays in force.
 *
 * @param mixed $value Raw value from env().
 * @return bool|null True or false when the value is understood; null when it
 *                   is empty or not understood.
 */
function parse_force( $value ) {
	if ( is_bool( $value ) ) {
		return $value;
	}

	$normalized = is_scalar( $value ) ? strtolower( trim( (string) $value ) ) : null;

	if ( in_array( $normalized, array( '1', 'true', 'yes', 'on' ), true ) ) {
		return true;
	}

	if ( in_array( $normalized, array( '0', 'false', 'no', 'off' ), true ) ) {
		return false;
	}

	return null;
}

/**
 * Whether `VIP_SAML_FORCE` decides forced SSO, so the SSO Status on the
 * settings screen is not in effect. True only for a value
 * Security\force_sso() acts on: a recognized one, from VIP_SSO_CONFIG, code, the
 * environment or a vip_simple_saml_config_source filter. An empty or unrecognized value
 * decides nothing, so the screen still does.
 *
 * @return bool
 */
function force_decided_by_setting() {
	$raw = env( 'VIP_SAML_FORCE' );

	return null !== $raw && null !== parse_force( $raw );
}

/**
 * The names that pin the whole identity provider in code or the environment:
 *the entity ID, sign-in URL and certificate settings,
 * each with the source that supplies it (VIP_SSO_CONFIG key, constant, or
 * WPVIP_SSO_* variable). Empty unless all three are set and idp_from_env()
 * builds an identity provider from them.
 *
 * @return string[] Source names, no values.
 */
function idp_pinned_by() {
	if ( null === idp_from_env() ) {
		return array();
	}

	$sources = array();

	foreach ( array( 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT' ) as $name ) {
		$source = \WPVIP\SSO\env_source( $name );

		if ( null !== $source && ! in_array( $source, $sources, true ) ) {
			$sources[] = $source;
		}
	}

	return $sources;
}

/**
 * Write a config audit line at most once per request (per PHP process) for
 * each site, event, and setting: `config_value_ignored` when a configured
 * value was not understood and the secure default applies,
 * `assertion_signing_disabled` when an override turned the requirement off,
 * `config_value_refused` when env() ignored a config-source value that would
 * have turned it off,
 * `strict_mode_disabled` when the final config has strict mode off, and
 * `config_supplied_after_finalize` when a late filter supplied a config
 * finalize() declined to build.
 * `wpsimplesaml_config` can run several times in one request (upstream,
 * telemetry, the status ability), so without the guard one setting would
 * write several identical lines. On multisite the line carries `site_id`.
 *
 * Across requests the line is written at most once per hour for each site,
 * event and setting (verify 0.12.1 V1-05): the config is built on every
 * anonymous /sso/* request, so a standing condition would otherwise write
 * at request rate. See Securityudit_line_recently_written(): an object
 * cache add, never an option or transient write; without a persistent
 * object cache the limit is once per request, as before. A caller that
 * reports an act, not a standing condition (a refused settings save, which
 * only a signed-in administrator can make), passes $each_request and keeps
 * one line per request.
 *
 * @param string $event        Audit event name.
 * @param string $name         Setting name. Never pass the value: it may be a secret.
 * @param array  $extra        Further fixed labels for the line, such as `source`.
 *                             Never a configured value.
 * @param bool   $each_request True to skip the hourly limit across requests.
 */
function log_once( $event, $name, array $extra = array(), $each_request = false ) {
	// Per site: one process can build the config for several sites (a
	// multisite switch_to_blog(), a long-running WP-CLI command), and each
	// site's downgrade deserves its own line.
	$site = get_current_blog_id();
	$memo = memo_site();

	// A global rather than a static so a long-running process or a test can reset it.
	if ( isset( $GLOBALS['vip_sso_config_audit_logged'][ $memo ][ $event ][ $name ] ) ) {
		return;
	}

	$GLOBALS['vip_sso_config_audit_logged'][ $memo ][ $event ][ $name ] = true;

	if ( ! $each_request && \WPVIP\SSO\Security\audit_line_recently_written( 'config|' . $memo . '|' . $event . '|' . $name ) ) {
		return;
	}

	$data = array_merge( array( 'name' => $name ), $extra );

	// Single-site lines keep their shape: there is only one site to name.
	if ( is_multisite() ) {
		$data['site_id'] = $site;
	}

	\WPVIP\SSO\Security\log_event( $event, $data );
}

/**
 * Full php-saml settings built from env alone, used when the admin UI has no
 * metadata. Returns null unless env specifies a complete IdP.
 *
 * @return array|null
 */
function build_from_env() {
	$idp = idp_from_env();

	if ( ! $idp ) {
		// A metadata file from env also counts as "fully env-configured",
		// but that path flows through upstream's parser and never gets here.
		return null;
	}

	return array(
		'baseurl' => sp_home_url( '/sso/' ),
		'sp'      => array(
			'entityId'                 => env( 'VIP_SAML_SP_ENTITY_ID', sp_home_url( '/' ) ),
			'singleLogoutService'      => array(
				'url' => sp_home_url( '/sso/sls' ), // handled by Security\action_sls()
			),
			'assertionConsumerService' => array(
				// No trailing slash: the one form upstream's UI builder, SP
				// metadata and the settings screen use.
				'url'     => sp_home_url( '/sso/verify' ),
				'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST',
			),
			'NameIDFormat'             => env( 'VIP_SAML_NAMEID_FORMAT', NAME_ID_FORMAT_UNSPECIFIED ),
		),
		'idp'     => $idp,
	);
}

/**
 * The SP's own base URL. In network mode the main site is the SP for the
 * whole network (upstream's `sso_sp_base` default), so env-built config on
 * a subsite must not advertise the subsite as the SP - the IdP only knows
 * one ACS URL, and cross-site delegation forwards the response from there.
 *
 * @param string $path Path appended to the site root.
 * @return string
 */
function sp_home_url( $path = '/' ) {
	if ( is_multisite() && apply_filters( 'wpsimplesaml_network_activated', false ) ) {
		$root = sp_main_home_root();

		return '' === (string) $path ? untrailingslashit( $root ) : untrailingslashit( $root ) . '/' . ltrim( (string) $path, '/' );
	}

	return home_url( $path );
}

/**
 * The main site's home URL with a trailing slash, read once per request.
 * get_home_url( main ) is a switch_to_blog() and back on every call; the
 * config is built several times a request, so sp_home_url() shares this one
 * read among all its callers, including the own-URL check (V-01).
 *
 * The memo is unkeyed: it assumes the main site's home URL is constant within
 * a request (verify 0.15.2 r3 V3-02). It goes stale only if a `home_url` or
 * `option_home` filter changes the main site's home URL mid-request, or a
 * plugin calls switch_to_network(); sp_home_url() then keeps the first value
 * for the rest of the request. Core switch_to_blog() does not change
 * get_main_site_id(), so ordinary switching is unaffected. Needs site code,
 * so there is no attacker path.
 *
 * @param bool $reset Test-only: forget the read (slo_own_keys( true ) does).
 * @return string
 */
function sp_main_home_root( $reset = false ) {
	static $root = null;

	if ( $reset ) {
		$root = null;

		return '';
	}

	if ( null === $root ) {
		$root = untrailingslashit( (string) get_home_url( get_main_site_id(), '/' ) ) . '/';
	}

	return $root;
}

/**
 * Whether the SSO Base URL filter is switched off for a raw read.
 *
 * @param bool|null $set True or false to change it; null to read it.
 * @return bool
 */
function sp_base_raw_mode( $set = null ) {
	static $raw = false;

	if ( null !== $set ) {
		$raw = (bool) $set;
	}

	return $raw;
}

/**
 * Read filter for upstream's SSO Base URL (`option_sso_sp_base` per site,
 * `site_option_sso_sp_base` in network mode).
 *
 * Version 0.8.0 could store '' in `sso_sp_base`. Upstream's get_sso_settings()
 * passes its default (the home URL) as the get_option() default, which only
 * applies when the option is absent, so a stored '' built the SP entity ID and
 * ACS URL from nothing and broke the settings screen, /sso/metadata and
 * /sso/login. A stored empty value (or white space only) now reads as the
 * default. Nothing is written on read; a blank save or `wp option delete`
 * clears the row. Any other value, and anything that is not a string, passes
 * unchanged.
 *
 * @param mixed $value Stored value.
 * @return mixed
 */
function default_blank_sp_base( $value ) {
	if ( ! is_string( $value ) || '' !== trim( $value ) || sp_base_raw_mode() ) {
		return $value;
	}

	return sp_home_url( '/' );
}

/**
 * The stored SSO Base URL exactly as saved, past the read filter; $fallback
 * when none is stored. Same store and same cached read as upstream's, so no
 * query of its own.
 *
 * @param mixed $fallback Returned when the option is absent.
 * @return mixed
 */
function stored_sp_base( $fallback = '' ) {
	$was = sp_base_raw_mode();

	sp_base_raw_mode( true );

	try {
		return is_multisite() && apply_filters( 'wpsimplesaml_network_activated', false )
			? get_site_option( 'sso_sp_base', $fallback )
			: get_option( 'sso_sp_base', $fallback );
	} finally {
		sp_base_raw_mode( $was );
	}
}

/**
 * Explicit IdP settings from env, or null when not (fully) configured.
 *
 * @return array|null
 */
function idp_from_env() {
	$entity_id = env( 'VIP_SAML_IDP_ENTITY_ID' );
	$sso_url   = env( 'VIP_SAML_IDP_SSO_URL' );
	$cert      = normalize_pem( env( 'VIP_SAML_IDP_CERT' ) );

	if ( ! $entity_id || ! $sso_url || ! $cert ) {
		return null;
	}

	$idp = array(
		'entityId'            => $entity_id,
		'singleSignOnService' => array(
			'url'     => $sso_url,
			'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect',
		),
		'x509cert'            => $cert,
	);

	// Single logout: the IdP's SLO endpoint is always set on the HTTP-Redirect
	// binding here, so outgoing logout messages and the answer to a request go by
	// redirect. Incoming messages are also accepted over HTTP-POST and SOAP
	// (Security\action_sls()); a POST answer needs IdP metadata that lists
	// only an HTTP-POST SingleLogoutService.
	// Settings-screen value is the fallback, same precedence as every other
	// UI-backed field (env wins, then the option, per idp_slo_url_setting()).
	$slo_url = idp_slo_url_setting();

	if ( $slo_url ) {
		$idp['singleLogoutService'] = array(
			'url'     => $slo_url,
			'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect',
		);
	}

	// Second cert during IdP certificate rotation windows.
	$cert_new = normalize_pem( env( 'VIP_SAML_IDP_CERT_NEW' ) );

	if ( $cert_new ) {
		$idp['x509certMulti'] = array(
			'signing' => array( $cert, $cert_new ),
		);
	}

	return $idp;
}
