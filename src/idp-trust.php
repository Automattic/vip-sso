<?php
/**
 * Identity provider trust is a network decision in per-site mode
 * (red-team 0.8.0 V-01).
 *
 * With VIP_SAML_NETWORK_MODE set to false on a multisite, each site has its
 * own identity provider settings: upstream's SSO IdP Metadata field on the
 * site's Settings > General screen (`sso_idp_metadata`, saved by anyone with
 * `manage_options` there), the identity provider fields of VIP SSO's own
 * settings option, plus the email attribute that decides which account a
 * sign-in matches (`attr_email`) and the name attributes that are copied
 * into that account's network-wide profile at every sign-in
 * (`attr_first_name`, `attr_last_name`, red-team 0.12.1 PR-01).
 * Users and the sign-in cookie are network-wide, so a site administrator
 * who points their site at an identity provider they control can sign in
 * there as any account on the network that the binding check lets through
 * (or who points `attr_email` at an attribute users edit themselves can
 * match any unbound account), and carry that session to the other sites
 * on a network that shares its cookie. Choosing which identity provider a
 * site trusts, and how it matches accounts, is therefore a network
 * administrator's decision.
 *
 * In per-site mode on a multisite, a change to any of these trust fields by
 * a user without `manage_network_options` is refused: the stored value is
 * kept, the settings screen shows an error, and one
 * `idp_trust_change_refused` audit line names the site, the user, the option
 * and the field names (never the values). A network administrator's change
 * is stored and writes `idp_trust_changed`. The refusal runs on two hooks of
 * each option, so it covers options.php, the REST settings route, any other
 * update_option() call, and the first save on a site (update_option() hands
 * a missing option to add_option() after `pre_update_option_*`, and a direct
 * add_option() call passes through `sanitize_option_*`):
 *
 * - `sanitize_option_{$option}` priority 1, ahead of the settings
 *   sanitizer registered with register_setting() (10);
 * - `pre_update_option_{$option}` priority 1, ahead of
 *   Admin\check_idp_metadata() (10), which then only sees the kept value.
 *
 * Unchanged, as operator paths: WP-CLI (`wp option update`, `wp vip-sso`),
 * and an identity provider set by constant, VIP_SSO_CONFIG or environment
 * variable, which never passes through these options. Unchanged too: network
 * mode (the settings are network options that only network administrators
 * can save) and a single site (its administrator is the top administrator).
 * A value pinned in code still wins over the stored value; the stored value
 * stays guarded anyway, because it becomes live the moment the pin is
 * removed.
 *
 * The list of additional identity providers (`Idps\OPTION`, 0.18.0) is the
 * same kind of trust root and is gated on the same two hooks, by the same
 * rule, compared as a whole (idps_canonical()). It is not in trust_options():
 * that list is upstream's single-value options, pinned against upstream.
 *
 * A field that was not submitted at all (a read-only control a browser left
 * out, or a form without it) keeps the stored value silently, and so does a
 * resubmitted value that differs from the stored one only in line endings
 * or surrounding white space (browsers send a textarea back with CRLF line
 * endings). Neither is a change, so neither is refused or logged.
 *
 * For a refused user the trust controls render read-only, with a note that
 * names who can change them, tied to each control with aria-describedby.
 *
 * The SSO Base URL (`sso_sp_base`) is guarded the same way,
 * against its effective value. Upstream renders the field with home_url('/')
 * when the option was never stored, and the browser posts that default back
 * with every save of Settings > General. A gate that compared the post with
 * the absent option read that as a change, refused it and stored '' (verify
 * 0.8.0 r3 V-01), which broke the settings screen, /sso/metadata and
 * /sso/login. So the effective old value is the stored value, else (absent
 * or '') home_url('/'); both sides are compared after trim, esc_url_raw and
 * untrailingslashit; a refused or unchanged save never writes: on
 * `pre_update_option_*` it returns the stored value as it was (false when
 * there is none, so update_option() returns before any write), and on
 * `sanitize_option_*`, which add_option() also reads, it returns the
 * effective value, never ''. A sub-site administrator may not reset the
 * field to the default either unless it already is the effective value.
 */

namespace WPVIP\SSO\IdpTrust;

use WPVIP\SSO\Idps;
use WPVIP\SSO\Security;

use function WPVIP\SSO\config_key_map;
use const WPVIP\SSO\OPTION_NAME;

/** Upstream's pasted IdP metadata option. */
const METADATA_OPTION = 'sso_idp_metadata';

/** Upstream's SSO Base URL option: the SP entity ID and ACS URL the site accepts assertions for. */
const SP_BASE_OPTION = 'sso_sp_base';

/** Ahead of register_setting() sanitizers and Admin\check_idp_metadata() (both 10). */
const PRIORITY = 1;

/** After upstream's settings_fields() (admin_init 10) and Admin\label_upstream_fields() (99). */
const RENDER_PRIORITY = 100;

/** Settings error code, one per request. */
const ERROR_CODE = 'vip_sso_idp_trust_refused';

/**
 * Register the gate. Called from vip-sso.php.
 */
function bootstrap() {
	foreach ( trust_options() as $option ) {
		add_filter( 'sanitize_option_' . $option, __NAMESPACE__ . '\\sanitize_upstream', PRIORITY, 2 );
		add_filter( 'pre_update_option_' . $option, __NAMESPACE__ . '\\pre_update_upstream', PRIORITY, 3 );
	}
	// Network mode saves the SSO Base URL as a network (site) option, which only network administrators reach: blank means the default, never ''.
	add_filter( 'pre_update_site_option_' . SP_BASE_OPTION, __NAMESPACE__ . '\\pre_update_network_sp_base', PRIORITY, 3 );
	add_filter( 'pre_add_site_option_' . SP_BASE_OPTION, __NAMESPACE__ . '\\pre_add_network_sp_base', PRIORITY );
	// The additional identity providers (0.18.0): a trust root a site administrator must never add in per-site mode, by any route.
	add_filter( 'sanitize_option_' . Idps\OPTION, __NAMESPACE__ . '\\sanitize_idps', PRIORITY );
	add_filter( 'pre_update_option_' . Idps\OPTION, __NAMESPACE__ . '\\pre_update_idps', PRIORITY, 2 );
	add_filter( 'sanitize_option_' . OPTION_NAME, __NAMESPACE__ . '\\sanitize_settings', PRIORITY );
	add_filter( 'pre_update_option_' . OPTION_NAME, __NAMESPACE__ . '\\pre_update_settings', PRIORITY, 2 );
	add_action( 'admin_init', __NAMESPACE__ . '\\render_read_only', RENDER_PRIORITY );
}

/**
 * Upstream's single-value options that are part of the trust relationship:
 * the pasted IdP metadata, refused or passed as a whole, and the SSO Base
 * URL, which sets the SP entity ID (the audience) and the ACS URL, compared
 * with its effective value (see the file header). tests/IdpTrustTest.php
 * pins this list against the settings upstream registers.
 *
 * @return string[]
 */
function trust_options() {
	return array( METADATA_OPTION, SP_BASE_OPTION );
}

/**
 * A list of additional identity providers as the gate compares it: its
 * entries as JSON, '' for no entries (absent, empty, or not a list).
 *
 * @param mixed $value Option value.
 * @return string
 */
function idps_canonical( $value ) {
	$list = is_array( $value ) && isset( $value['idps'] ) && is_array( $value['idps'] ) ? $value['idps'] : array();

	return array() === $list ? '' : (string) wp_json_encode( $list );
}

/**
 * Keep or pass a new list of additional identity providers: only
 * `manage_network_options` changes it in per-site mode. A save that is not a
 * change, or that left the value out, is kept silently; a change by anyone
 * else is refused and audited (names only). Covers options.php, REST and any
 * update_option() or add_option() call.
 *
 * @param mixed $value     Value being saved.
 * @param mixed $old_value Stored value (false when there is none).
 * @return mixed The value to store.
 */
function gate_idps( $value, $old_value ) {
	if ( ! gated() ) {
		return $value;
	}

	$same = idps_canonical( $value ) === idps_canonical( $old_value );

	if ( may_change_trust() ) {
		if ( ! $same ) {
			record( 'idp_trust_changed', Idps\OPTION, array( Idps\OPTION ) );
		}

		return $value;
	}

	if ( ! $same && null !== $value ) {
		refuse( Idps\OPTION, array( Idps\OPTION ) );
	}

	return keep( $old_value );
}

/**
 * Filter callback for `sanitize_option_{$option}` of the IdP list (priority 1).
 *
 * @param mixed $value Value being saved.
 * @return mixed
 */
function sanitize_idps( $value ) {
	return gate_idps( $value, get_option( Idps\OPTION ) );
}

/**
 * Filter callback for `pre_update_option_{$option}` of the IdP list (priority 1).
 *
 * @param mixed $value     Value being saved.
 * @param mixed $old_value Stored value.
 * @return mixed
 */
function pre_update_idps( $value, $old_value ) {
	return gate_idps( $value, $old_value );
}

/**
 * Settings keys that decide WHICH account a sign-in matches. Upstream finds
 * the account by the email address in the assertion attribute that
 * `wpsimplesaml_attribute_mapping` names for `user_email`, network-wide, and
 * Users\attribute_mapping() takes that name from `attr_email`. A site
 * administrator who points it at an attribute users can edit themselves
 * could match any unbound account on the network (verify 0.8.0 r2 V-03).
 * Settings that only shape the account on this site (role attribute, role
 * map, default role) are not here: in per-site mode the single-site role
 * branch applies and cannot grant Super Admin. The name attributes are not
 * such a setting; see PROFILE_FIELDS.
 * `VIP_SAML_ATTRIBUTE_MAP` and `VIP_SAML_NAMEID_FORMAT` are read from code
 * and environment only.
 */
const MATCH_FIELDS = array( 'attr_email' );

/**
 * Settings keys that decide which assertion attribute is copied into an
 * account's profile. Since name sync the first and last
 * name attributes rewrite first_name, last_name and a default display_name
 * of an EXISTING account at every sign-in, and those fields are stored once
 * for the whole network. A site administrator who points one at another
 * attribute the identity provider releases would publish that value as the
 * name of every account that signs in on the site, Super Admins included,
 * on every site (red-team 0.12.1 PR-01). So they are trust fields: guarded
 * and rendered read-only exactly like MATCH_FIELDS.
 */
const PROFILE_FIELDS = array( 'attr_first_name', 'attr_last_name' );

/**
 * What a blank trust field resolves to, where one does. A blank `attr_email`
 * is dropped by Users\attribute_mapping() and upstream's own default,
 * `email`, applies, so '' and 'email' are the same setting and saving either
 * for the other is not a change (verify 0.8.0 r3 V-04). The
 * name attributes fall back to upstream's `firstName` and `lastName` the
 * same way.
 */
const FIELD_DEFAULTS = array(
	'attr_email'      => 'email',
	'attr_first_name' => 'firstName',
	'attr_last_name'  => 'lastName',
);

/**
 * The trust fields of VIP SSO's settings option: every key of the config
 * key map that names the identity provider (`idp_*`), derived from
 * the map so a new identity provider key is guarded the moment it is added,
 * then the account-matching keys (MATCH_FIELDS) and the profile attribute
 * keys (PROFILE_FIELDS). tests/IdpTrustTest.php pins
 * the list, and every setting() key src/ reads must be either here or on its
 * known non-trust list.
 *
 * @return string[]
 */
function trust_fields() {
	$idp = array_filter(
		config_key_map(),
		static function ( $key ) {
			return false !== strpos( $key, 'idp' );
		}
	);

	return array_values( array_merge( array_values( $idp ), MATCH_FIELDS, PROFILE_FIELDS ) );
}

/**
 * Whether this request is subject to the gate: a multisite in per-site mode,
 * outside WP-CLI.
 *
 * @return bool
 */
function gated() {
	if ( ! is_multisite() || is_operator_path() ) {
		return false;
	}

	// The same switch WPVIP\SSO\setting() reads to pick network or site options.
	return ! (bool) apply_filters( 'wpsimplesaml_network_activated', false );
}

/**
 * WP-CLI is run by an operator with shell access, whatever --user it names.
 *
 * @return bool
 */
function is_operator_path() {
	return defined( 'WP_CLI' ) && WP_CLI;
}

/**
 * Whether the current user may change which identity provider a site trusts.
 *
 * @return bool
 */
function may_change_trust() {
	return current_user_can( 'manage_network_options' );
}

/**
 * A metadata or URL value compared as the setting means it: line endings and
 * surrounding white space do not count, and absent is empty.
 *
 * @param mixed $value Option value.
 * @return string
 */
function normalize_metadata( $value ) {
	if ( ! is_scalar( $value ) ) {
		return '';
	}

	return trim( str_replace( array( "\r\n", "\r" ), "\n", (string) $value ) );
}

/**
 * Filter callback for `sanitize_option_{$option}` of each trust_options()
 * option (priority 1).
 *
 * @param mixed  $value  Value being saved.
 * @param string $option Option name.
 * @return mixed
 */
function sanitize_upstream( $value, $option ) {
	return gate_upstream( $option, $value, get_option( $option ), true );
}

/**
 * Filter callback for `pre_update_option_{$option}` of each trust_options()
 * option (priority 1).
 *
 * @param mixed  $value     Value being saved.
 * @param mixed  $old_value Stored value.
 * @param string $option    Option name.
 * @return mixed
 */
function pre_update_upstream( $value, $old_value, $option ) {
	return gate_upstream( $option, $value, $old_value, false );
}

/**
 * Keep or pass a new value of one upstream trust option.
 *
 * @param string $option    Option name, one of trust_options().
 * @param mixed  $value     Value being saved.
 * @param mixed  $old_value Stored value (false when there is none).
 * @param bool   $sanitize  True on `sanitize_option_*` (add_option() also reads it), false on `pre_update_option_*`.
 * @return mixed The value to store.
 */
function gate_upstream( $option, $value, $old_value, $sanitize = false ) {
	if ( SP_BASE_OPTION === $option ) {
		return gated() ? gate_sp_base( $value, $old_value, $sanitize ) : blank_sp_base_as_default( $value, $old_value, $sanitize );
	}

	if ( ! gated() || ! in_array( $option, trust_options(), true ) ) {
		return $value;
	}

	$same = normalize_metadata( $value ) === normalize_metadata( $old_value );

	if ( may_change_trust() ) {
		if ( ! $same ) {
			record( 'idp_trust_changed', $option, array( $option ) );
		}

		return $value;
	}

	// No change, or not submitted at all: keep the stored value, silently.
	if ( $same || null === $value ) {
		return keep( $old_value );
	}

	refuse( $option, array( $option ) );

	return keep( $old_value );
}

/**
 * A URL compared as the SSO Base URL means it: white space and trailing
 * slashes do not count, and absent is empty.
 *
 * @param mixed $value Option value.
 * @return string
 */
function normalize_url( $value ) {
	$value = normalize_metadata( $value );

	return '' === $value ? '' : untrailingslashit( (string) esc_url_raw( $value ) );
}

/**
 * The SSO Base URL the site uses now: the stored value, else upstream's
 * per-site default, home_url('/'). A stored '' counts as absent, because the
 * field still renders the default for it and a browser posts that back.
 *
 * @param mixed $stored Stored value, false when there is none.
 * @return string
 */
function effective_sp_base( $stored ) {
	return '' !== normalize_url( $stored ) ? (string) $stored : home_url( '/' );
}

/**
 * Keep or pass a new SSO Base URL, compared with its effective value.
 *
 * A sub-site administrator's save that is not a change (the posted default of
 * a never-saved site, a stored value with other white space or a trailing
 * slash, a field that was not submitted) is kept silently. A different value,
 * including blank, is refused and audited. Neither ever writes '': a refusal
 * hands back the stored value as it was on `pre_update_option_*` (false when
 * there is none, so update_option() writes nothing), and the effective value
 * on `sanitize_option_*`, which add_option() reads.
 *
 * @param mixed $value     Value being saved.
 * @param mixed $old_value Stored value (false when there is none).
 * @param bool  $sanitize  True on `sanitize_option_*`.
 * @return mixed The value to store.
 */
function gate_sp_base( $value, $old_value, $sanitize ) {
	// The stored value as saved: the read filter shows a stored '' as the default, which would make a blank save over it look like a change.
	$old_value = \WPVIP\SSO\Config\stored_sp_base( false );
	$effective = effective_sp_base( $old_value );
	$same      = normalize_url( $value ) === normalize_url( $effective );

	if ( may_change_trust() ) {
		// Blank over no value (or over a stored blank) is no change: both mean the default.
		$blank_over_blank = '' === normalize_url( $value ) && '' === normalize_url( $old_value );

		if ( null !== $value && ! $same && ! $blank_over_blank ) {
			record( 'idp_trust_changed', SP_BASE_OPTION, array( SP_BASE_OPTION ) );
		}

		return blank_sp_base_as_default( $value, $old_value, $sanitize );
	}

	if ( ! $same && null !== $value ) {
		refuse( SP_BASE_OPTION, array( SP_BASE_OPTION ) );
	}

	return $sanitize ? $effective : $old_value;
}

/**
 * A blank SSO Base URL means "use the default", for every user and mode that
 * saves the per-site option: a stored '' breaks the settings
 * screen, /sso/metadata and /sso/login. Upstream's field renders the default
 * for an absent option, so blank is the same as no value.
 *
 * `sanitize_option_*` sees the blank value: it notes that and hands on the
 * default, so a direct add_option() stores a valid value, never ''.
 * `pre_update_option_*` then sees the noted request: it deletes a stored
 * option (the default applies again) and returns the stored value as it was,
 * so update_option() writes nothing, or returns false when there is none.
 * Any other value passes untouched.
 *
 * @param mixed $value     Value being saved.
 * @param mixed $old_value Stored value (false when there is none).
 * @param bool  $sanitize  True on `sanitize_option_*`.
 * @return mixed The value to store.
 */
function blank_sp_base_as_default( $value, $old_value, $sanitize ) {
	if ( $sanitize ) {
		unset( $GLOBALS['vip_sso_sp_base_blank'] );

		if ( null === $value || '' !== normalize_url( $value ) ) {
			return $value;
		}

		$GLOBALS['vip_sso_sp_base_blank'] = true;

		return home_url( '/' );
	}

	if ( empty( $GLOBALS['vip_sso_sp_base_blank'] ) ) {
		return $value;
	}

	unset( $GLOBALS['vip_sso_sp_base_blank'] );

	if ( false !== $old_value ) {
		delete_option( SP_BASE_OPTION );
	}

	return $old_value;
}

/**
 * Filter callback for `pre_update_site_option_sso_sp_base` (priority 1):
 * a blank network SSO Base URL deletes the stored one (the main site's home
 * URL applies again) and returns the stored value as it was, so nothing is
 * written; with none stored it returns false, so nothing is written either.
 * Network mode has no trust gate and no audit line for this option.
 *
 * @param mixed  $value     Value being saved.
 * @param mixed  $old_value Stored value (false when there is none).
 * @param string $option    Option name.
 * @return mixed
 */
function pre_update_network_sp_base( $value, $old_value, $option = SP_BASE_OPTION ) {
	if ( null === $value || '' !== normalize_url( $value ) ) {
		return $value;
	}

	if ( false !== $old_value ) {
		delete_site_option( $option );
	}

	return $old_value;
}

/**
 * Filter callback for `pre_add_site_option_sso_sp_base` (priority 1): a
 * direct add of a blank network SSO Base URL stores the default, never ''.
 *
 * @param mixed $value Value being added.
 * @return mixed
 */
function pre_add_network_sp_base( $value ) {
	if ( null === $value || '' !== normalize_url( $value ) ) {
		return $value;
	}

	return get_home_url( get_main_site_id(), '/' );
}

/**
 * The stored value to keep; '' when there was none, so add_option() stores
 * an empty value, not the refused one.
 *
 * @param mixed $old_value Stored value or false.
 * @return mixed
 */
function keep( $old_value ) {
	return false === $old_value ? '' : $old_value;
}

/**
 * Filter callback for `sanitize_option_vip_simple_saml_settings` (priority 1).
 *
 * Runs on the submitted value, before the settings sanitizer. A trust field
 * the request left out is filled from the stored option, so the sanitizer
 * keeps it instead of emptying it; a value that was not submitted at all
 * (null) carries only the stored trust fields. Then the refusal runs, so it
 * also covers a direct add_option(), which never reaches
 * `pre_update_option_*`.
 *
 * @param mixed $value Submitted value.
 * @return mixed
 */
function sanitize_settings( $value ) {
	if ( ! gated() || may_change_trust() ) {
		return $value;
	}

	$old = get_option( OPTION_NAME );
	$old = is_array( $old ) ? $old : array();

	if ( null === $value ) {
		return array_intersect_key( $old, array_flip( trust_fields() ) );
	}

	if ( is_array( $value ) ) {
		foreach ( trust_fields() as $field ) {
			if ( ! array_key_exists( $field, $value ) && array_key_exists( $field, $old ) ) {
				$value[ $field ] = $old[ $field ];
			}
		}
	}

	return gate_settings( $value, $old );
}

/**
 * Filter callback for `pre_update_option_vip_simple_saml_settings` (priority 1).
 *
 * @param mixed $value     Sanitized value being saved.
 * @param mixed $old_value Stored value.
 * @return mixed
 */
function pre_update_settings( $value, $old_value ) {
	if ( ! gated() ) {
		return $value;
	}

	return gate_settings( $value, $old_value );
}

/**
 * Keep the stored trust fields of a new settings value, or pass it.
 *
 * Only the trust fields are refused; every other field in the same save
 * (role map, debug, allowed hosts, ...) is stored as submitted.
 *
 * @param mixed $value     New value.
 * @param mixed $old_value Stored value.
 * @return mixed
 */
function gate_settings( $value, $old_value ) {
	$old     = is_array( $old_value ) ? $old_value : array();
	$changed = changed_fields( $value, $old );

	if ( ! $changed ) {
		return $value;
	}

	if ( may_change_trust() ) {
		record( 'idp_trust_changed', OPTION_NAME, $changed );
		return $value;
	}

	refuse( OPTION_NAME, $changed );

	if ( ! is_array( $value ) ) {
		return is_array( $old_value ) ? $old_value : array();
	}

	foreach ( $changed as $field ) {
		if ( array_key_exists( $field, $old ) ) {
			$value[ $field ] = $old[ $field ];
		} else {
			unset( $value[ $field ] );
		}
	}

	return $value;
}

/**
 * Trust fields whose value differs between two settings arrays. Absent,
 * null and '' are the same (no value).
 *
 * @param mixed $value New value.
 * @param array $old   Stored value.
 * @return string[]
 */
function changed_fields( $value, array $old ) {
	$new     = is_array( $value ) ? $value : array();
	$changed = array();

	foreach ( trust_fields() as $field ) {
		$a = $new[ $field ] ?? '';
		$b = $old[ $field ] ?? '';

		if ( isset( FIELD_DEFAULTS[ $field ] ) ) {
			$a = '' === normalize_metadata( $a ) ? FIELD_DEFAULTS[ $field ] : $a;
			$b = '' === normalize_metadata( $b ) ? FIELD_DEFAULTS[ $field ] : $b;
		}

		if ( is_scalar( $a ) && is_scalar( $b ) ? normalize_metadata( $a ) !== normalize_metadata( $b ) : $a !== $b ) {
			$changed[] = $field;
		}
	}

	return $changed;
}

/**
 * Refuse: one settings error per request, one audit line per option.
 *
 * @param string   $option Option name.
 * @param string[] $fields Field names refused.
 */
function refuse( $option, array $fields ) {
	if ( function_exists( 'add_settings_error' ) && empty( $GLOBALS['vip_sso_idp_trust_error_added'] ) ) {
		$GLOBALS['vip_sso_idp_trust_error_added'] = true;
		add_settings_error( $option, ERROR_CODE, refusal_message( $fields ), 'error' );
	}

	record( 'idp_trust_change_refused', $option, $fields );
}

/**
 * The refusal shown on the settings screen. It names the account-matching
 * settings too when the refused fields include one (`attr_email`), and the
 * name attribute settings when they include one of those.
 *
 * @param string[] $fields Field names refused or shown read-only.
 * @return string
 */
function refusal_message( array $fields = array() ) {
	$match   = (bool) array_intersect( $fields, MATCH_FIELDS );
	$profile = (bool) array_intersect( $fields, PROFILE_FIELDS );

	if ( $match && $profile ) {
		return __( 'Only a network administrator can change the identity provider, account-matching or name attribute settings for this site.', 'vip-sso' );
	}

	if ( $profile ) {
		return __( 'Only a network administrator can change the identity provider or name attribute settings for this site.', 'vip-sso' );
	}

	if ( $match ) {
		return __( 'Only a network administrator can change the identity provider or account-matching settings for this site.', 'vip-sso' );
	}

	return __( 'Only a network administrator can change the identity provider for this site.', 'vip-sso' );
}

/**
 * One audit line per event and option in a request: the gate runs on two
 * hooks of each save. Names only, never values.
 *
 * @param string   $event  `idp_trust_changed` or `idp_trust_change_refused`.
 * @param string   $option Option name.
 * @param string[] $fields Field names.
 */
function record( $event, $option, array $fields ) {
	$key = $event . '|' . $option;

	if ( isset( $GLOBALS['vip_sso_idp_trust_logged'][ $key ] ) ) {
		return;
	}

	$GLOBALS['vip_sso_idp_trust_logged'][ $key ] = true;

	$data = array(
		'site_id' => (int) get_current_blog_id(),
		'user_id' => (int) get_current_user_id(),
		'option'  => $option,
		'fields'  => implode( ',', $fields ),
	);

	if ( 'idp_trust_changed' === $event ) {
		Security\log_event( 'idp_trust_changed', $data );
		return;
	}

	Security\log_event( 'idp_trust_change_refused', $data );
}

/**
 * Action callback for `admin_init` (priority 100): for a user the gate
 * refuses, wrap the SSO settings field callbacks so their trust controls
 * render read-only with a note. Only fields whose ID starts with `sso_` or
 * `vip-sso`/`vip_sso` are wrapped, and within them only controls named for
 * a trust field are changed.
 */
function render_read_only() {
	global $wp_settings_fields;

	if ( ! gated() || may_change_trust() || empty( $wp_settings_fields ) || ! is_array( $wp_settings_fields ) ) {
		return;
	}

	foreach ( $wp_settings_fields as $page => $sections ) {
		foreach ( (array) $sections as $section => $fields ) {
			foreach ( (array) $fields as $id => $field ) {
				if ( ! is_string( $id ) || ! preg_match( '/^(sso_|vip[-_]sso)/i', $id ) || empty( $field['callback'] ) || ! is_callable( $field['callback'] ) ) {
					continue;
				}

				$original = $field['callback'];
				$note_id  = 'vip-sso-idp-trust-note-' . sanitize_html_class( $id );

				$wp_settings_fields[ $page ][ $section ][ $id ]['callback'] = static function ( ...$args ) use ( $original, $note_id ) { // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- WordPress has no API to amend a registered settings field; its callback lives only in this global registry.
					ob_start();
					call_user_func_array( $original, $args );
					echo read_only_markup( (string) ob_get_clean(), $note_id ); // phpcs:ignore WordPress.Security.EscapeOutput -- the field's own escaped output; read_only_markup() escapes what it adds.
				};
			}
		}
	}
}

/**
 * Whether a control name is a trust field: upstream's metadata box, or
 * `vip_simple_saml_settings[<trust field>]`.
 *
 * @param string $name Control name attribute, decoded.
 * @return bool
 */
function is_trust_control( $name ) {
	if ( in_array( $name, trust_options(), true ) ) {
		return true;
	}

	foreach ( trust_fields() as $field ) {
		if ( OPTION_NAME . '[' . $field . ']' === $name ) {
			return true;
		}
	}

	return false;
}

/**
 * Make the trust controls in a field's markup read-only and describe them
 * with a note. Markup without a trust control comes back unchanged.
 *
 * @param string $html    Field markup.
 * @param string $note_id ID for the note.
 * @return string
 */
function read_only_markup( $html, $note_id ) {
	$found  = false;
	$fields = array();

	$html = (string) preg_replace_callback(
		'/<(input|textarea)\b([^>]*)>/i',
		static function ( $m ) use ( $note_id, &$found, &$fields ) {
			$attrs = $m[2];

			if ( ! preg_match( '/\sname=(["\'])(.*?)\1/i', $attrs, $name ) || ! is_trust_control( html_entity_decode( $name[2], ENT_QUOTES ) ) ) {
				return $m[0];
			}

			$found    = true;
			$fields[] = (string) preg_replace( '/^.*\[(.+)\]$/', '$1', html_entity_decode( $name[2], ENT_QUOTES ) );
			$closed   = '/' === substr( rtrim( $attrs ), -1 );
			$attrs    = $closed ? substr( rtrim( $attrs ), 0, -1 ) : $attrs;
			$attrs    = rtrim( $attrs );

			if ( preg_match( '/\saria-describedby=(["\'])(.*?)\1/i', $attrs ) ) {
				$attrs = (string) preg_replace_callback(
					'/\saria-describedby=(["\'])(.*?)\1/i',
					static function ( $d ) use ( $note_id ) {
						return ' aria-describedby="' . esc_attr( trim( $d[2] . ' ' . $note_id ) ) . '"';
					},
					$attrs,
					1
				);
			} else {
				$attrs .= ' aria-describedby="' . esc_attr( $note_id ) . '"';
			}

			if ( ! preg_match( '/\sreadonly\b/i', $attrs ) ) {
				$attrs .= ' readonly';
			}

			return '<' . $m[1] . $attrs . ( $closed ? ' />' : '>' );
		},
		$html
	);

	if ( ! $found ) {
		return $html;
	}

	return $html . sprintf(
		'<p class="description" id="%s">%s</p>',
		esc_attr( $note_id ),
		esc_html(
			refusal_message( $fields ) . ' '
			. __( 'A network administrator can change it on this screen, with WP-CLI, or in code (VIP_SSO_CONFIG, constants, or environment variables).', 'vip-sso' )
		)
	);
}
