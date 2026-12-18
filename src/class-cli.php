<?php
/**
 * WP-CLI diagnostics: `wp vip-sso status` and `wp vip-sso preflight`, the
 * account-binding commands `bind`, `unbind` and `bindings`, and (0.17.0) the
 * `wp vip-sso two-factor` commands (Two_Factor_CLI, src/class-two-factor-cli.php).
 *
 * Prints configuration state without ever printing secrets. Useful over
 * `vip cli` when a customer says "SSO is broken" and you need to know in
 * thirty seconds whether it is config, certs, or the IdP.
 *
 * The binding commands act on the environment's own authority (WP-CLI does not
 * use WordPress sign-in), which is also why they work while forced SSO has
 * locked every administrator out. They print account IDs, roles, status and
 * dates, and never a NameID, email address or login.
 */

namespace WPVIP\SSO;

use WP_CLI;

class CLI {

	/**
	 * Show SSO configuration status for the current site.
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso status
	 *
	 * @subcommand status
	 */
	public function status() {
		$kill = kill_switch_on();

		// Upstream's builder returns WP_Error when the pasted metadata is
		// missing or unparseable and nothing in env rescues it - the exact
		// state this command exists to diagnose. build_config() unwraps it
		// to an empty config and its message, the same way preflight does,
		// and names the type when a filter returned a non-array, so
		// config_valid says why there is no config.
		$built  = Preflight\build_config();
		$config = $built['config'];
		$valid  = null !== $built['settings'];
		$error  = $built['error'];
		$two    = Preflight\two_factor_state();

		$rows = array(
			array(
				'key'   => 'kill_switch',
				'value' => $kill ? 'ON (SSO disabled)' : 'off',
			),
			array(
				'key'   => 'config_present',
				'value' => empty( $config ) ? 'no' : 'yes',
			),
			array(
				'key'   => 'config_valid',
				'value' => $valid ? 'yes' : ( $error ? 'NO: ' . $error : 'no' ),
			),
			array(
				'key'   => 'force_sso',
				'value' => apply_filters( 'wpsimplesaml_force', false ) ? 'yes' : 'no',
			),
			// URLs from settings can carry user:pass@; redacted as in preflight.
			// A non-text value shows its type only, never its __toString().
			array(
				'key'   => 'sp_entity_id',
				'value' => Abilities\config_url( $config, array( 'sp', 'entityId' ), '-' ),
			),
			array(
				'key'   => 'acs_url',
				'value' => Abilities\config_url( $config, array( 'sp', 'assertionConsumerService', 'url' ), '-' ),
			),
			array(
				'key'   => 'idp_entity_id',
				'value' => Abilities\config_url( $config, array( 'idp', 'entityId' ), '-' ),
			),
			array(
				'key'   => 'idp_sso_url',
				'value' => Abilities\config_url( $config, array( 'idp', 'singleSignOnService', 'url' ), '-' ),
			),
			array(
				'key'   => 'sp_cert_configured',
				'value' => is_array( $config['sp'] ?? null ) && ! empty( $config['sp']['x509cert'] ) ? 'yes' : 'no',
			),
			// Public facts only: which keypair decrypts, never the key.
			array(
				'key'   => 'sp_key_source',
				'value' => SpKey\inspect( $config, time() )['source'],
			),
			array(
				'key'   => 'role_map_entries',
				'value' => (string) count( env_json( 'VIP_SAML_ROLE_MAP' ) ),
			),
			array(
				'key'   => 'identity_binding',
				'value' => Abilities\identity_binding_label(),
			),
			// The opt-in two-factor step after SAML sign-in, from the same
			// builder the status ability reads (Preflight\two_factor_state()).
			array(
				'key'   => 'require_2fa',
				'value' => $two['required'] ? 'yes' : 'no',
			),
			array(
				'key'   => 'two_factor_scope',
				'value' => $two['scope'],
			),
			array(
				'key'   => 'two_factor_unenrolled',
				'value' => $two['unenrolled'],
			),
			array(
				'key'   => 'two_factor_available',
				'value' => $two['available'] ? 'yes' : 'no',
			),
			// The metadata endpoint answers 503 while the kill switch is on. The row says so in place of the URL
			// (QA-050-5): "(kill switch on)" did not say what a request to it gets.
			array(
				'key'   => 'metadata_url',
				'value' => $kill ? '(answers 503 while the kill switch is on)' : Abilities\metadata_url(),
			),
		);

		// Additional identity providers: the count loaded and the entries that
		// were not, with the reason, as preflight's `idps` check says it. Rows
		// appear only when the registry holds something, so a single-IdP
		// report is what it was.
		if ( array() !== Idps\stored() || array() !== Idps\rejected() ) {
			$rejected = array();

			foreach ( Idps\rejected() as $name => $reason ) {
				$rejected[] = $name . ': ' . $reason;
			}

			$rows[] = array(
				'key'   => 'idps_loaded',
				'value' => (string) count( Idps\all() ),
			);
			$rows[] = array(
				'key'   => 'idps_rejected',
				'value' => array() === $rejected ? '0' : count( $rejected ) . ' (' . implode( ', ', $rejected ) . ')',
			);
		}

		// Values can carry text a filter supplied (an
		// entity ID, an error message): no terminal escapes or
		// invisible characters reach the table, as in preflight.
		foreach ( $rows as &$row ) {
			$row['value'] = Preflight\terminal_safe( $row['value'] );
		}
		unset( $row );

		WP_CLI\Utils\format_items( 'table', $rows, array( 'key', 'value' ) );

		if ( $kill ) {
			WP_CLI::warning( 'Kill switch is on: SSO is fully disabled and local login is active.' );
		} elseif ( $valid ) {
			WP_CLI::success( 'SAML configuration is structurally valid.' );
		} else {
			WP_CLI::warning( 'SSO is not active on this site.' );
		}
	}

	/**
	 * Check whether this site is ready for SSO, one check at a time.
	 *
	 * Each check reports pass, warn, fail, or skip: certificates, endpoints,
	 * role mapping, VIP Support access, two-factor, config sources, and
	 * the logout index. Read-only: nothing is written and
	 * no request leaves the site. Exits 1 when any check fails, 0 otherwise
	 * (warnings allowed), so it can gate a deploy pipeline.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format: table or json.
	 * ---
	 * default: table
	 * ---
	 *
	 * [--expiry-warn-days=<days>]
	 * : Warn when a certificate expires within this many days.
	 * ---
	 * default: 30
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso preflight
	 *     wp vip-sso preflight --format=json
	 *     wp vip-sso preflight --expiry-warn-days=60
	 *
	 * @subcommand preflight
	 *
	 * @param array $args       Positional arguments (none).
	 * @param array $assoc_args Options.
	 */
	public function preflight( $args, $assoc_args ) {
		$format = (string) ( $assoc_args['format'] ?? 'table' );
		$days   = (string) ( $assoc_args['expiry-warn-days'] ?? (string) Preflight\DEFAULT_EXPIRY_WARN_DAYS );

		// Validated here rather than with a docblock `options:` list, whose
		// own error does not say which formats are accepted.
		if ( ! in_array( $format, array( 'table', 'json' ), true ) ) {
			WP_CLI::error( sprintf( 'Invalid format "%s". Use table or json.', $format ) );
		}

		if ( ! ctype_digit( $days ) ) {
			WP_CLI::error( sprintf( 'Invalid --expiry-warn-days "%s". Use a whole number of days, 0 or more.', $days ) );
		}

		$report = Preflight\run( array( 'expiry_warn_days' => (int) $days ) );

		if ( 'json' === $format ) {
			WP_CLI::line( (string) wp_json_encode( $report, JSON_UNESCAPED_SLASHES ) );
			WP_CLI::halt( $report['ready'] ? 0 : 1 );
		}

		// Messages carry admin-controlled text; strip terminal controls.
		WP_CLI\Utils\format_items( 'table', Preflight\table_rows( $report ), array( 'id', 'status', 'message' ) );

		$summary = sprintf(
			'%d passed, %d warning(s), %d failed, %d skipped.',
			$report['summary']['pass'],
			$report['summary']['warn'],
			$report['summary']['fail'],
			$report['summary']['skip']
		);

		if ( ! $report['ready'] ) {
			WP_CLI::error( 'Not ready: ' . $summary );
		}

		WP_CLI::success( 'Ready: ' . $summary );
	}

	/**
	 * Create the replay and NameID claim tables.
	 *
	 * The tables hold sign-in replay protection and first-login NameID
	 * bindings. Activating the plugin creates them; run this once per
	 * environment after installing through client-mu-plugins or the
	 * Integrations Center, where activation never fires. Safe to repeat: when
	 * the tables are already recorded as installed it does nothing and sends
	 * the database no CREATE or ALTER.
	 *
	 * Sign-ins are refused, not allowed through unprotected, while a table is
	 * missing. After dropping one by hand, run this with --force.
	 *
	 * ## OPTIONS
	 *
	 * [--force]
	 * : Run the table definitions again even when the tables are recorded as installed.
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso install-tables
	 *     wp vip-sso install-tables --force
	 *
	 * @subcommand install-tables
	 *
	 * @param array $args       Positional arguments (none).
	 * @param array $assoc_args Options.
	 */
	public function install_tables( $args, $assoc_args ) {
		$result = install_store( 'cli', $this->flag( $assoc_args, 'force' ), $this->store_installer() );

		if ( ! $result['ok'] ) {
			$hints = array(
				'create_failed'    => 'A table could not be created or was not found afterward. Check that the database user may create tables.',
				'self_test_failed' => 'The tables exist but a test claim did not behave. Check that both tables use InnoDB.',
			);

			WP_CLI::error(
				sprintf(
					'Could not install the VIP SSO tables (%1$s). %2$s',
					Preflight\terminal_safe( $result['reason'] ),
					$hints[ $result['reason'] ] ?? ''
				)
			);
		}

		if ( ! $result['ran'] ) {
			WP_CLI::success( sprintf( 'The VIP SSO tables are already installed (schema %d). Nothing to do; use --force to run the definitions again.', Store\SCHEMA_VERSION ) );
			return;
		}

		WP_CLI::success( sprintf( 'Installed the VIP SSO tables (schema %d).', Store\SCHEMA_VERSION ) );
	}

	/**
	 * Show, rotate or delete the managed SP keypairs.
	 *
	 * With no VIP_SAML_SP_CERT and VIP_SAML_SP_KEY set, VIP SSO makes two RSA-3072
	 * keypairs the first time its SP metadata is requested and keeps each private
	 * key sealed in the database. The encryption keypair is published as an
	 * encryption key only: it decrypts and never signs, so an identity provider
	 * that encrypts assertions by default can sign people in. The signing keypair
	 * is published as a signing key only: it signs sign-in requests, logout
	 * requests and logout responses with RSA-SHA256 and never decrypts, so an
	 * identity provider that requires signed requests by default (Keycloak) can
	 * sign people in. With VIP_SAML_SIGN_REQUESTS set to false no signing keypair
	 * is made or used. A keypair from VIP_SAML_SP_CERT and VIP_SAML_SP_KEY always
	 * wins over both.
	 *
	 * `status` prints, for each keypair, the source, the certificate's
	 * fingerprint and dates, and whether the key opens. It never prints a key.
	 * `rotate` makes a new keypair (the encryption one unless --use=signing) and
	 * keeps the old one published for an overlap window, so give the identity
	 * provider the new SP metadata within it. A replaced encryption key still
	 * decrypts during the window; requests are signed with a new signing key at
	 * once. `delete` removes a keypair; the next metadata request makes a new
	 * one. After the WordPress salts change the sealed keys no longer open: run
	 * `rotate` for each and send the new SP metadata to the identity provider.
	 *
	 * In network mode the keypairs are the network's; with per-site SSO configs
	 * on a multisite (VIP_SAML_NETWORK_MODE=false) they are each site's own, so
	 * run the command with --url.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : status, rotate or delete.
	 *
	 * [--use=<use>]
	 * : With rotate or delete: which keypair, encryption or signing.
	 * ---
	 * default: encryption
	 * options:
	 *   - encryption
	 *   - signing
	 * ---
	 *
	 * [--overlap-days=<days>]
	 * : With rotate: days the replaced keypair stays published (and, for encryption, usable), 1 to 90 (default 30).
	 *
	 * [--yes]
	 * : Answer yes to the confirmation prompt of rotate and delete.
	 *
	 * [--format=<format>]
	 * : With status: table or json.
	 * ---
	 * default: table
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso sp-key status
	 *     wp vip-sso sp-key rotate --overlap-days=14 --yes
	 *     wp vip-sso sp-key rotate --use=signing --yes
	 *     wp vip-sso sp-key delete --use=signing --yes
	 *
	 * @subcommand sp-key
	 *
	 * @param array $args       Positional arguments: the action.
	 * @param array $assoc_args Options.
	 */
	public function sp_key( $args, $assoc_args ) {
		$action = (string) ( $args[0] ?? '' );
		$now    = time();

		if ( ! in_array( $action, array( 'status', 'rotate', 'delete' ), true ) || count( $args ) > 1 ) {
			WP_CLI::error( 'Give one action: status, rotate or delete.' );
		}

		if ( 'status' === $action ) {
			$this->sp_key_status( $assoc_args, $now );
			return;
		}

		$use = (string) ( $assoc_args['use'] ?? SpKey\USE_ENCRYPTION );

		if ( ! in_array( $use, array( SpKey\USE_ENCRYPTION, SpKey\USE_SIGNING ), true ) ) {
			WP_CLI::error( sprintf( 'Invalid --use "%s". Use encryption or signing.', $use ) );
		}

		$name = SpKey\USE_SIGNING === $use ? 'SP signing keypair' : 'SP encryption keypair';

		if ( SpKey\operator_keypair_configured() && 'rotate' === $action ) {
			WP_CLI::error( 'VIP_SAML_SP_CERT or VIP_SAML_SP_KEY is set, so the managed keypair is not in use and nothing was changed. Rotate that keypair where it is set.' );
		}

		if ( SpKey\USE_SIGNING === $use && 'rotate' === $action && ! \WPVIP\SSO\SpSigningKey\requested() ) {
			WP_CLI::error( 'VIP_SAML_SIGN_REQUESTS is false, so requests are not signed and nothing was changed. Remove that setting to sign with the managed signing keypair.' );
		}

		$days = (string) ( $assoc_args['overlap-days'] ?? (string) SpKey\OVERLAP_DAYS );

		if ( 'rotate' === $action && ( ! ctype_digit( $days ) || (int) $days < 1 || (int) $days > SpKey\OVERLAP_MAX_DAYS ) ) {
			WP_CLI::error( sprintf( 'Invalid --overlap-days "%s". Use a whole number from 1 to %d.', $days, SpKey\OVERLAP_MAX_DAYS ) );
		}

		// As unbind: with no terminal to ask, WP_CLI::confirm() ends with exit 0 and no message.
		if ( empty( $assoc_args['yes'] ) && ! $this->stdin_is_tty() ) {
			WP_CLI::error( 'There is no terminal to ask for confirmation, so nothing was changed. Add --yes to continue without a prompt.' );
		}

		if ( 'delete' === $action ) {
			WP_CLI::confirm(
				SpKey\USE_SIGNING === $use
					? 'Delete the managed SP signing keypair? Requests go out unsigned until a new one is made and the identity provider has the SP metadata with it.'
					: 'Delete the managed SP encryption keypair? Responses encrypted to it will be refused until the identity provider has the SP metadata of a new one.',
				$assoc_args
			);
			SpKey\delete_keypair( $use );
			WP_CLI::success( sprintf( 'Deleted the managed %s. The next SP metadata request makes a new one.', $name ) );
			return;
		}

		WP_CLI::confirm( sprintf( 'Make a new %s? The identity provider must be given the new SP metadata.', $name ), $assoc_args );

		$result = SpKey\rotate( (int) $days, $now, $use );

		if ( ! $result['ok'] ) {
			$hints = array(
				'generate_failed' => 'OpenSSL could not generate a keypair.',
				'seal_failed'     => 'The private key could not be sealed: libsodium or the WordPress salts are unavailable.',
				'write_failed'    => 'The keypair could not be saved.',
			);

			WP_CLI::error( sprintf( 'Nothing was changed. %s', $hints[ $result['reason'] ] ?? 'The keypair was not rotated.' ) );
		}

		WP_CLI::success(
			SpKey\USE_SIGNING === $use
				? sprintf( 'Made a new SP signing keypair. Requests are signed with it from now on; the replaced certificate stays published for %d day(s). Give the identity provider the SP metadata now (wp vip-sso status shows the URL).', (int) $days )
				: sprintf( 'Made a new SP encryption keypair. The replaced one stays published and usable for %d day(s). Give the identity provider the SP metadata now (wp vip-sso status shows the URL).', (int) $days )
		);
	}

	/**
	 * The status action of sp-key: public facts of both keypairs, as a table or
	 * JSON. The encryption keypair's keys are as in 0.15.0; the signing
	 * keypair's carry a `signing_` prefix.
	 *
	 * @param array $assoc_args Options.
	 * @param int   $now        Current Unix time.
	 */
	private function sp_key_status( array $assoc_args, $now ) {
		$format = (string) ( $assoc_args['format'] ?? 'table' );

		if ( ! in_array( $format, array( 'table', 'json' ), true ) ) {
			WP_CLI::error( sprintf( 'Invalid format "%s". Use table or json.', $format ) );
		}

		$config = Preflight\build_config()['config'];
		$rows   = array_merge(
			$this->sp_key_status_rows( SpKey\inspect( $config, $now ), '' ),
			$this->sp_key_status_rows( SpKey\inspect( $config, $now, SpKey\USE_SIGNING ), 'signing_' )
		);

		if ( 'json' === $format ) {
			WP_CLI::line( (string) wp_json_encode( array_column( $rows, 'value', 'key' ), JSON_UNESCAPED_SLASHES ) );
			return;
		}

		WP_CLI\Utils\format_items( 'table', $rows, array( 'key', 'value' ) );
	}

	/**
	 * The status rows of one keypair.
	 *
	 * @param array  $info   SpKey\inspect() of it.
	 * @param string $prefix Key prefix.
	 * @return array<int, array{key: string, value: string}>
	 */
	private function sp_key_status_rows( array $info, string $prefix ): array {
		$date = static fn( $time ) => $time > 0 ? gmdate( 'Y-m-d', (int) $time ) : '-';
		$rows = array(
			'source'                      => $info['source'],
			'state'                       => 'managed' === $info['source'] ? ( 'ok' === $info['state'] ? ( $info['openable'] ? 'ok' : 'cannot be opened' ) : 'unreadable record' ) : '-',
			'fingerprint_sha256'          => '' !== $info['fingerprint'] ? $info['fingerprint'] : '-',
			'created'                     => $date( $info['created'] ),
			'expires'                     => $date( $info['not_after'] ),
			'previous_until'              => $date( $info['previous_until'] ),
			'previous_fingerprint_sha256' => '' !== $info['previous_fingerprint'] ? $info['previous_fingerprint'] : '-',
		);
		$out  = array();

		foreach ( $rows as $key => $value ) {
			$out[] = array(
				'key'   => $prefix . $key,
				'value' => (string) $value,
			);
		}

		return $out;
	}

	/**
	 * Bind an account to the identity provider principal allowed to sign in to it.
	 *
	 * With --name-id, binds the account to that exact NameID and format now.
	 * With --name-id and --subject-attribute, binds it to that value of that
	 * assertion attribute instead, for an identity provider whose NameID is
	 * transient (see below).
	 * With --next-sign-in, approves the account's next matching sign-in to bind
	 * whatever NameID arrives, for a short window. In strict mode (the default)
	 * an administrator-level account that is not bound cannot sign in with SSO
	 * at all, so bind it before enabling SSO. Works while forced SSO has locked
	 * everyone out of wp-admin: WP-CLI does not use WordPress sign-in.
	 *
	 * The NameID is compared byte for byte, case included: it must be exactly
	 * what the identity provider sends. When unsure, use --next-sign-in and have
	 * the person sign in now. Anyone whose assertion matches the account can use
	 * the approval until it is used or expires, so keep the window short.
	 *
	 * A transient NameID changes at every sign-in and cannot be bound. When the
	 * assertion carries a stable attribute (pairwise-id, subject-id,
	 * eduPersonTargetedID, Entra's object ID, or the one named by
	 * VIP_SAML_SUBJECT_ATTRIBUTE), VIP SSO binds that instead, and only while
	 * the NameID is transient or absent. bind it ahead of time with
	 * --subject-attribute: the value and the attribute Name must be what the
	 * assertion carries. pairwise-id and subject-id values are
	 * unique@scope; the scope is not case sensitive.
	 *
	 * An account that already has a binding needs --replace. Nothing prints the
	 * NameID, email address or login of any account: the output names the user ID.
	 *
	 * The binding records the identity provider (its entityId) configured for
	 * the site the command runs on: with --name-id now, with --next-sign-in at
	 * that sign-in. With per-site SSO configs on a multisite
	 * (VIP_SAML_NETWORK_MODE=false) run it with --url for the site whose
	 * identity provider the person signs in through: a sign-in through another
	 * site's identity provider is refused, and cannot use the approval.
	 *
	 * ## OPTIONS
	 *
	 * <user>
	 * : User ID, email address, or login.
	 *
	 * [--name-id=<value>]
	 * : The exact NameID the identity provider sends for this person. Use - to
	 * read it from standard input, which keeps it out of the shell history and
	 * the process list. 1 to 1024 bytes; whitespace is not trimmed.
	 *
	 * [--format=<uri>]
	 * : The NameID Format the identity provider sends: a URI such as
	 * urn:oasis:names:tc:SAML:2.0:nameid-format:persistent, or none when the
	 * assertion has no Format. With --name-id only. Default: VIP_SAML_NAMEID_FORMAT
	 * when set, else urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress.
	 * Transient formats cannot be bound. Not with --subject-attribute.
	 *
	 * [--subject-attribute=<name>]
	 * : Bind --name-id as the value of this assertion attribute (its Name, such
	 * as urn:oasis:names:tc:SAML:attribute:pairwise-id) instead of as a NameID.
	 * It must be one VIP SSO reads as a subject: the built-in list, or the one
	 * VIP_SAML_SUBJECT_ATTRIBUTE names. With --name-id only.
	 *
	 * [--next-sign-in]
	 * : Approve the account's next matching sign-in to bind whatever NameID arrives.
	 *
	 * [--window=<minutes>]
	 * : How long the approval lasts, 1 to 1440 minutes (default 15). With
	 * --next-sign-in only.
	 *
	 * [--replace]
	 * : Replace an existing binding. The recorded identity provider and signing
	 * certificate fingerprint are cleared with it; the person's next sign-in
	 * records them again.
	 *
	 * [--idp=<key>]
	 * : With several identity providers on this site or network, the one the
	 * binding or approval belongs to (`primary`, or an additional provider's
	 * key). Default: the primary. The NameID Format default and the subject
	 * attributes are that provider's. An account is bound through one provider
	 * at a time: to move one to another provider, approve it there with
	 * --replace --next-sign-in --idp=<key>; only a sign-in verified by that
	 * provider can use the approval.
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso bind 12 --next-sign-in
	 *     wp vip-sso bind 12 --replace --next-sign-in --idp=brand-b
	 *     wp vip-sso bind 12 --name-id=7c1f0a2e-5d4b-4e1a-9a52-0d5c1e3a9b10 --format=urn:oasis:names:tc:SAML:2.0:nameid-format:persistent
	 *     printf %s 'person@corp.example' | wp vip-sso bind 12 --name-id=-
	 *     wp vip-sso bind 12 --name-id=k3j2h1g@gatech.edu --subject-attribute=urn:oasis:names:tc:SAML:attribute:pairwise-id
	 *     wp vip-sso bind 12 --replace --next-sign-in --window=30
	 *
	 * @subcommand bind
	 *
	 * @param array $args       Positional arguments: the user.
	 * @param array $assoc_args Options.
	 */
	public function bind( $args, $assoc_args ) {
		if ( 1 !== count( $args ) ) {
			WP_CLI::error( 'Give exactly one user: bind <user> --name-id=<value> or bind <user> --next-sign-in.' );
		}

		$next    = $this->flag( $assoc_args, 'next-sign-in' );
		$replace = $this->flag( $assoc_args, 'replace' );
		$has_id  = array_key_exists( 'name-id', $assoc_args );

		if ( $has_id === $next ) {
			WP_CLI::error( 'Give exactly one of --name-id=<value> and --next-sign-in.' );
		}

		if ( ! $next && array_key_exists( 'window', $assoc_args ) ) {
			WP_CLI::error( '--window applies only with --next-sign-in.' );
		}

		if ( $next && array_key_exists( 'format', $assoc_args ) ) {
			WP_CLI::error( '--format applies only with --name-id.' );
		}

		$idp_key      = $this->idp_key( $assoc_args );
		$by_attribute = array_key_exists( 'subject-attribute', $assoc_args );

		if ( $by_attribute && ! $has_id ) {
			WP_CLI::error( '--subject-attribute applies only with --name-id.' );
		}

		if ( $by_attribute && array_key_exists( 'format', $assoc_args ) ) {
			WP_CLI::error( '--format does not apply with --subject-attribute: an attribute value has no NameID Format.' );
		}

		// The default is applied here, not as a docblock default: WP-CLI would
		// fill that in and --window could no longer be told from an absent one.
		$minutes = Identity\DEFAULT_WINDOW_MINUTES;

		if ( $next && array_key_exists( 'window', $assoc_args ) ) {
			$window = $assoc_args['window'];

			if ( ! is_string( $window ) && ! is_int( $window ) ) {
				$window = '';
			}

			$window = (string) $window;

			if ( ! ctype_digit( $window ) || (int) $window < 1 || (int) $window > Identity\MAX_WINDOW_MINUTES ) {
				WP_CLI::error( sprintf( 'Invalid --window. Use a whole number of minutes from 1 to %d.', Identity\MAX_WINDOW_MINUTES ) );
			}

			$minutes = (int) $window;
		}

		$hash = '';

		if ( $has_id ) {
			// The IdP's own NameID Format default and subject attribute, never the primary's.
			$attribute = $by_attribute ? $this->as_idp( $idp_key, fn() => $this->subject_attribute( $assoc_args['subject-attribute'] ) ) : '';
			$format    = $by_attribute ? '' : $this->as_idp( $idp_key, fn() => $this->bind_format( $assoc_args ) );
			$name      = $assoc_args['name-id'];

			if ( '-' === $name ) {
				$name = $this->read_stdin();
			}

			if ( ! $this->valid_name_id( $name ) ) {
				WP_CLI::error( 'Invalid --name-id. Give 1 to 1024 bytes of text with no control characters (UTF-8, whitespace is kept as given).' );
			}

			if ( $by_attribute ) {
				// The value as a sign-in would bind it (the same function), so the hashes agree.
				$canonical = Identity\canonical_subject_value( $attribute, $name );

				if ( null === $canonical ) {
					WP_CLI::error( 'Invalid --name-id for that attribute: pairwise-id and subject-id values are unique@scope (the unique part 1 to 127 letters, digits, = or -, starting and ending with a letter or digit; the scope a domain name).' );
				}

				$hash = Security\subject_hash( $attribute, $canonical );
				unset( $canonical );
			} else {
				$hash = Security\name_id_hash( $name, $format );
			}

			unset( $name );
		}

		$user = $this->find_user( (string) $args[0] );

		if ( ! $user ) {
			WP_CLI::error( 'No user matches that ID, email address or login.' );
		}

		$id = (int) $user->ID;

		// The sign-in guard refuses a VIP Support account at priority 6, before
		// any binding is read; a binding on one would never be used.
		if ( get_user_meta( $id, '_vip_support_user', true ) ) {
			WP_CLI::error( sprintf( 'User %d is a VIP Support account. Single sign-on cannot be used to access it, so it is not bound.', $id ) );
		}

		if ( 'none' !== Identity\stored_binding( $id )['state'] && ! $replace ) {
			WP_CLI::error( sprintf( 'User %d already has a binding. Add --replace to replace it, or run wp vip-sso unbind first.', $id ) );
		}

		if ( Identity\MODE_OFF === Identity\binding_mode( false ) ) {
			WP_CLI::warning( 'Identity binding is off (VIP_SAML_IDENTITY_BINDING): the binding is stored but not enforced until the setting is removed or changed.' );
		}

		// The IdP configured for this site, as a sign-in here would verify it: the primary's, or the named additional IdP's.
		$idp = Idps\PRIMARY === $idp_key ? Identity\verified_idp() : (string) Idps\all()[ $idp_key ]['entity_id'];

		if ( '' === $idp && Identity\per_site_mode() ) {
			WP_CLI::error( 'This site has no identity provider configured, so the binding cannot record which one it belongs to. Run the command with --url for the site whose identity provider the person signs in through.' );
		}

		if ( $next ) {
			$expires = Identity\approve_next_sign_in( $id, $minutes, $idp );

			// The approval is written under the account lock, like every binding row: nothing was written.
			if ( $expires < 1 ) {
				if ( 'store_unavailable' === Identity\last_write_failure() ) {
					WP_CLI::error( sprintf( 'The approval for user %d was not written because the table that makes bindings unique is not available. Run wp vip-sso install-tables, then run the command again.', $id ) );
				}

				WP_CLI::error( sprintf( 'Busy, retry: another request is changing the binding of user %d right now (a sign-in or another command). Nothing was written. Run the command again in a few seconds; a lock left by a request that died clears itself within %d seconds.', $id, \WPVIP\SSO\Store\BINDING_LOCK_TTL ) );
			}

			WP_CLI::success(
				sprintf(
					'Approved the next sign-in for user %d until %s. Ask the person to sign in now; anyone whose assertion matches this account can use the approval.',
					$id,
					gmdate( 'Y-m-d\TH:i:s\Z', $expires )
				)
			);

			return;
		}

		$holder = Identity\binding_held_by_other( $id, $hash, $idp );

		if ( $holder ) {
			WP_CLI::error( sprintf( 'User %d is already bound to that NameID and format. One identity maps to one account: run wp vip-sso unbind %d first if that binding is wrong.', $holder, $holder ) );
		}

		if ( ! Identity\write_binding( $id, $hash, 'operator', $replace, $idp ) ) {
			$failure = Identity\last_write_failure();

			// Lost the claim to another account that has not written its user meta yet: the holder is not findable.
			if ( 'duplicate' === $failure ) {
				$holder = Identity\binding_held_by_other( $id, $hash, $idp );

				if ( $holder ) {
					WP_CLI::error( sprintf( 'User %d is already bound to that NameID and format. One identity maps to one account: run wp vip-sso unbind %d first if that binding is wrong.', $holder, $holder ) );
				}

				// No account's user meta shows the binding, so name the account the claim table says holds the NameID.
				$owner    = \WPVIP\SSO\Store\name_id_owner( Identity\claim_scope( $idp ), $hash );
				$claimant = is_array( $owner ) ? (int) $owner['user_id'] : 0;

				if ( $claimant > 0 && $claimant !== $id ) {
					WP_CLI::error( sprintf( 'User %1$d holds the claim on that NameID and format: it is being bound to it right now, or a request that was binding it ended before it finished. One identity maps to one account. If no sign-in of user %1$d is in progress, run wp vip-sso unbind %1$d to free the NameID at once, then run the command again.', $claimant ) );
				}

				WP_CLI::error( 'Another account is already bound to that NameID and format, or is being bound to it right now. One identity maps to one account: check wp vip-sso bindings --status=all, run wp vip-sso unbind on the wrong account if there is one, and run the command again.' );
			}

			if ( 'store_unavailable' === $failure ) {
				WP_CLI::error( sprintf( 'The binding for user %d was not written because the table that makes bindings unique is not available. Run wp vip-sso install-tables, then run the command again.', $id ) );
			}

			if ( 'binding_busy' === $failure ) {
				WP_CLI::error( sprintf( 'Busy, retry: another request is changing the binding of user %d right now (a sign-in or another command). Nothing was written. Run the command again in a few seconds; a lock left by a request that died clears itself within %d seconds.', $id, \WPVIP\SSO\Store\BINDING_LOCK_TTL ) );
			}

			WP_CLI::error( sprintf( 'The binding for user %d could not be written. Check it with wp vip-sso bindings --status=all and run the command again.', $id ) );
		}

		// An explicit binding supersedes an approval left over from before it: write_binding() removed it under the
		// account lock, with the write (and made the settings screen notice count again).

		WP_CLI::success(
			sprintf(
				'Bound user %d. The next sign-in must present this %s exactly, byte for byte.%s',
				$id,
				$by_attribute ? 'attribute value (when its NameID is transient or absent)' : 'NameID and format',
				'' === $idp ? '' : ' Identity provider: ' . $this->idp_label( $idp ) . '.'
			)
		);
	}

	/**
	 * Remove the SSO binding of one or more accounts.
	 *
	 * Deletes each account's binding, its logout index entry and any pending
	 * approval. The account then follows the unbound rules at its next sign-in:
	 * in strict mode an administrator-level account cannot sign in with SSO until
	 * it is bound again. Sessions already open are not ended (see
	 * `wp user session destroy`). Use it after an identity provider migration or
	 * a NameID format change, or to repair a binding that is wrong.
	 *
	 * ## OPTIONS
	 *
	 * <user>...
	 * : One or more user IDs, email addresses, or logins.
	 *
	 * [--yes]
	 * : Answer yes to the confirmation prompt.
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso unbind 12
	 *     wp user list --meta_key=_vip_saml_name_id_hash --field=ID | xargs wp vip-sso unbind --yes
	 *
	 * @subcommand unbind
	 *
	 * @param array $args       Positional arguments: the users.
	 * @param array $assoc_args Options.
	 */
	public function unbind( $args, $assoc_args ) {
		if ( ! $args ) {
			WP_CLI::error( 'Give at least one user.' );
		}

		$ids     = array();
		$unknown = 0;

		foreach ( $args as $arg ) {
			$user = $this->find_user( (string) $arg );

			if ( $user ) {
				$ids[ (int) $user->ID ] = true;
			} else {
				++$unknown;
			}
		}

		if ( $unknown ) {
			WP_CLI::error( sprintf( '%d argument(s) did not match a user. Nothing was changed.', $unknown ) );
		}

		$ids = array_keys( $ids );

		// WP_CLI::confirm() reads one line from standard input. With none to
		// read (a pipe, cron, CI), it ends the command with exit 0 and no
		// message, which looks like success. Refuse instead (followup 20).
		if ( empty( $assoc_args['yes'] ) && ! $this->stdin_is_tty() ) {
			WP_CLI::error( 'There is no terminal to ask for confirmation, so nothing was changed. Add --yes to remove the binding without a prompt.' );
		}

		WP_CLI::confirm( sprintf( 'Remove the SSO binding of %d account(s)?', count( $ids ) ), $assoc_args );

		$removed = 0;
		$busy    = array();

		foreach ( $ids as $id ) {
			// With every NameID claim the account holds, so a claim left by a request that died is freed at once.
			if ( Identity\clear_binding( $id, true ) ) {
				++$removed;
				Security\log_event(
					'identity_unbound',
					array(
						'user_id' => $id,
						'source'  => 'operator',
					)
				);
			} elseif ( in_array( Identity\last_write_failure(), array( 'binding_busy', 'store_unavailable' ), true ) ) {
				// The account lock was not free, or the table could not decide: nothing was removed for this account.
				$busy[ $id ] = Identity\last_write_failure();
			}
		}

		if ( $busy ) {
			WP_CLI::error(
				sprintf(
					'Removed the binding of %d account(s); %d had none; %d not changed because %s: %s. Nothing was written for those. Run the command again for them in a few seconds; run wp vip-sso install-tables first if the table is missing.',
					$removed,
					count( $ids ) - $removed - count( $busy ),
					count( $busy ),
					in_array( 'binding_busy', $busy, true ) ? 'another request is changing their binding right now (busy, retry)' : 'the table that makes bindings unique is not available',
					implode( ', ', array_keys( $busy ) )
				)
			);
		}

		WP_CLI::success( sprintf( 'Removed the binding of %d account(s); %d had none.', $removed, count( $ids ) - $removed ) );
	}

	/**
	 * List administrator-level accounts and where each stands with account binding.
	 *
	 * Administrator-level means a role that holds an administrator-level
	 * capability (manage_options, user management, plugin and theme code, the
	 * network capabilities) and, on multisite, Super Admins. Status is one of
	 * unbound (cannot sign in with SSO in strict mode until bound), bound,
	 * legacy (bound before account binding existed, from the 0.6.0 behavior that
	 * could re-point a binding: review these), or pending (an unexpired
	 * `bind --next-sign-in` approval). Prints the account ID, roles, status,
	 * source and dates, never an email address, login or NameID, and always the
	 * true count. The idp column is the key of the identity provider the
	 * binding was made under (`primary`, or an additional provider's key, the
	 * value --idp takes), `removed:<key>` when that provider is no longer loaded
	 * (never `primary`), or - when none is recorded (a binding written before 0.8.0: with per-site
	 * SSO configs an administrator-level account with none cannot sign in until
	 * it is bound again). The entity_id column is that provider's entity ID,
	 * redacted, or - when none is recorded. The cert column is the
	 * first 12 characters of the SHA-256 fingerprint of the identity provider
	 * signing certificate the binding was made under, or - when none is
	 * recorded yet (the person's next sign-in records it).
	 *
	 * ## OPTIONS
	 *
	 * [--status=<status>]
	 * : unbound, bound, legacy, pending, or all. pending also lists a bound
	 * account with an approval waiting to replace its binding.
	 * ---
	 * default: unbound
	 * ---
	 *
	 * [--idp=<key>]
	 * : Only accounts bound through this identity provider (`primary`, or an
	 * additional provider's key). An account with no provider recorded is the
	 * primary's.
	 *
	 * [--limit=<n>]
	 * : Rows to print, 1 to 1000. The count and ids formats ignore it.
	 * ---
	 * default: 100
	 * ---
	 *
	 * [--format=<format>]
	 * : table, json, csv, ids, or count.
	 * ---
	 * default: table
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso bindings
	 *     wp vip-sso bindings --status=legacy
	 *     wp vip-sso bindings --status=all --format=json
	 *     wp vip-sso bindings --format=count
	 *
	 * @subcommand bindings
	 *
	 * @param array $args       Positional arguments (none).
	 * @param array $assoc_args Options.
	 */
	public function bindings( $args, $assoc_args ) {
		$status = (string) ( $assoc_args['status'] ?? 'unbound' );
		$format = (string) ( $assoc_args['format'] ?? 'table' );
		$limit  = (string) ( $assoc_args['limit'] ?? '100' );
		$idp    = array_key_exists( 'idp', $assoc_args ) ? $this->idp_key( $assoc_args ) : '';

		// Validated here rather than with a docblock `options:` list, whose
		// own error does not say which values are accepted.
		if ( ! in_array( $status, array( 'unbound', 'bound', 'legacy', 'pending', 'all' ), true ) ) {
			WP_CLI::error( 'Invalid --status. Use unbound, bound, legacy, pending, or all.' );
		}

		if ( ! in_array( $format, array( 'table', 'json', 'csv', 'ids', 'count' ), true ) ) {
			WP_CLI::error( 'Invalid --format. Use table, json, csv, ids, or count.' );
		}

		if ( ! ctype_digit( $limit ) || (int) $limit < 1 || (int) $limit > Identity\LIST_CAP ) {
			WP_CLI::error( sprintf( 'Invalid --limit. Use a whole number from 1 to %d.', Identity\LIST_CAP ) );
		}

		// Counted now, with the same budget as preflight; no snapshot is read or written.
		$census   = Census\count_live( Census\CENSUS_CLI_SECONDS );
		$accounts = $census['accounts'];
		$overview = $census['overview'];
		$matching = array();

		foreach ( $overview as $id => $row ) {
			if ( $this->status_matches( $row, $status ) && ( '' === $idp || ( '' === $row['idp'] ? Idps\PRIMARY : Identity\loaded_idp_key( $row['idp'] ) ) === $idp ) ) {
				$matching[] = $id;
			}
		}

		$error = (string) ( $accounts['read_error'] ?? '' );

		// A failed read is incomplete too; it gets its own sentence below.
		if ( '' === $error && isset( $accounts['complete'] ) && ! $accounts['complete'] ) {
			WP_CLI::warning( sprintf( 'The count reached its %d-second budget with %d of %d sites examined; administrator-level accounts of the other sites are not counted.', Census\CENSUS_CLI_SECONDS, (int) $accounts['sites_examined'], (int) $accounts['sites_total'] ) );
		}

		if ( '' !== $error ) {
			// Not "only N of N": the read failed and the list stops where it did (V4-04).
			$failed = 'network' === ( $accounts['scope'] ?? 'site' )
				? sprintf( 'The network\'s administrator-level accounts could not be read in full (%d of %d sites examined); the list is incomplete', (int) $accounts['sites_examined'], (int) $accounts['sites_total'] )
				: 'This site\'s administrator-level accounts could not be read; the list is incomplete';

			WP_CLI::warning( 'permanent' === $error ? $failed . ': the user meta table has no index named meta_key.' : $failed . '. Run the command again.' );
		} elseif ( ! empty( $accounts['more'] ) ) {
			// A network count that stopped at its cap: how many more exist is not counted.
			WP_CLI::warning( sprintf( 'More administrator-level accounts may exist than the %d that were examined.', count( $accounts['ids'] ) ) );
		}

		if ( 'count' === $format ) {
			WP_CLI::line( (string) count( $matching ) );
			return;
		}

		if ( 'ids' === $format ) {
			WP_CLI::line( implode( ' ', $matching ) );
			return;
		}

		$shown = array_slice( $matching, 0, (int) $limit );

		if ( function_exists( 'cache_users' ) ) {
			cache_users( $shown );
		}

		$items = array();

		foreach ( $shown as $id ) {
			$row     = $overview[ $id ];
			$items[] = array( 'ID' => $id ) + array_map(
				'WPVIP\SSO\Preflight\terminal_safe',
				array(
					'roles'         => $this->roles_label( $id ),
					'status'        => $row['status'],
					'source'        => '' === $row['source'] ? '-' : $row['source'],
					'bound_at'      => $row['at'] > 0 ? gmdate( 'Y-m-d\TH:i:s\Z', $row['at'] ) : '-',
					'pending_until' => $row['pending_until'] > 0 ? gmdate( 'Y-m-d\TH:i:s\Z', $row['pending_until'] ) : '-',
					'idp'           => '' === $row['idp'] ? '-' : $this->idp_column( $row['idp'] ),
					'entity_id'     => '' === $row['idp'] ? '-' : $this->idp_label( $row['idp'] ),
					'cert'          => '' === $row['cert'] ? '-' : substr( $row['cert'], 0, Identity\CERT_SHORT_LENGTH ) . ( $row['cert_count'] > 1 ? ' (+' . ( $row['cert_count'] - 1 ) . ')' : '' ),
				)
			);
		}

		WP_CLI\Utils\format_items( $format, $items, array( 'ID', 'roles', 'status', 'source', 'bound_at', 'pending_until', 'idp', 'entity_id', 'cert' ) );

		if ( 'table' === $format ) {
			WP_CLI::log(
				sprintf(
					'%d account(s) match; showing %d. %s%d administrator-level account(s) in all.',
					count( $matching ),
					count( $shown ),
					empty( $accounts['more'] ) ? '' : 'At least ',
					$accounts['total']
				)
			);
		}
	}

	/**
	 * The `idp` column of `bindings`: the key --idp filters by, for the entity
	 * ID a binding recorded.
	 *
	 * @param string $idp entityId.
	 * @return string The key, or `removed:<key>` when no loaded identity provider has it (`removed` when the key
	 *                is not remembered). `primary` for an entity ID nobody claims only while the primary's own entity ID is
	 *                unknown (a filter supplies its metadata), never for a remembered removed one (Identity\loaded_idp_key()).
	 */
	private function idp_column( $idp ) {
		$key = Identity\loaded_idp_key( $idp );

		if ( '' !== $key ) {
			return Preflight\terminal_safe( $key );
		}

		$removed = Identity\removed_idp_key( $idp );

		return '' === $removed ? 'removed' : 'removed:' . Preflight\terminal_safe( $removed );
	}

	/**
	 * The identity provider key a command names with --idp, validated against
	 * the registry; `primary` when it is not given. Ends the command on one
	 * that is not loaded here, naming the keys that are.
	 *
	 * @param array $assoc_args Options.
	 * @return string
	 */
	private function idp_key( array $assoc_args ) {
		if ( ! array_key_exists( 'idp', $assoc_args ) ) {
			return Idps\PRIMARY;
		}

		$key = $assoc_args['idp'];
		$all = Idps\all();

		if ( ! is_string( $key ) || 1 !== preg_match( Idps\KEY_PATTERN, $key ) || ! isset( $all[ $key ] ) ) {
			WP_CLI::error( sprintf( 'Invalid --idp. Use one of: %s.', implode( ', ', array_map( 'strval', array_keys( $all ) ) ) ) );
		}

		return $key;
	}

	/**
	 * Run a callback with an identity provider answering as the active one
	 * (its NameID Format, attributes and the rest of its own settings).
	 *
	 * @param string   $key Key from idp_key().
	 * @param callable $callback Callback.
	 * @return mixed
	 */
	private function as_idp( $key, callable $callback ) {
		return Idps\PRIMARY === $key ? $callback() : Idps\with_idp( $key, $callback );
	}

	/**
	 * An IdP entityId as the commands print it: userinfo, query and fragment
	 * redacted (Preflight\redact_userinfo(), as `wp vip-sso status` shows the
	 * configured one) and made safe for the terminal.
	 *
	 * @param string $idp entityId.
	 * @return string
	 */
	private function idp_label( $idp ) {
		return Preflight\terminal_safe( Preflight\redact_userinfo( (string) $idp ) );
	}

	/**
	 * Whether a binding_overview() row belongs under a --status filter.
	 *
	 * @param array  $row    Overview row.
	 * @param string $status unbound, bound, legacy, pending, or all.
	 * @return bool
	 */
	private function status_matches( array $row, $status ) {
		if ( 'all' === $status ) {
			return true;
		}

		if ( 'pending' === $status ) {
			return $row['pending_until'] > 0;
		}

		return $row['status'] === $status;
	}

	/**
	 * The roles column for an account: its roles on this site, and Super Admin
	 * on multisite. Role slugs are site-controlled text, so the caller escapes
	 * them for the terminal.
	 *
	 * @param int $id Account ID.
	 * @return string
	 */
	private function roles_label( $id ) {
		$user  = get_userdata( $id );
		$roles = $user instanceof \WP_User ? array_map( 'strval', (array) $user->roles ) : array();

		if ( is_multisite() && is_super_admin( $id ) ) {
			$roles[] = 'super-admin';
		}

		return $roles ? implode( ', ', $roles ) : '-';
	}

	/**
	 * The callable that creates the tables; null is the store's own
	 * installer. A test subclass supplies a double.
	 *
	 * @return callable|null
	 */
	protected function store_installer() {
		return null;
	}

	/**
	 * A boolean flag as WP-CLI hands it over: present, or given a true value.
	 *
	 * @param array  $assoc_args Options.
	 * @param string $name       Flag name.
	 * @return bool
	 */
	private function flag( array $assoc_args, $name ) {
		$value = $assoc_args[ $name ] ?? false;

		return true === $value || 1 === $value || in_array( $value, array( '1', 'true' ), true );
	}

	/**
	 * The user an argument names: an ID, an email address or a login, as
	 * `wp user get` resolves it.
	 *
	 * @param string $arg Argument.
	 * @return \WP_User|false
	 */
	private function find_user( $arg ) {
		$arg = trim( $arg );

		if ( '' === $arg ) {
			return false;
		}

		if ( ctype_digit( $arg ) ) {
			$user = get_user_by( 'ID', (int) $arg );

			if ( $user instanceof \WP_User ) {
				return $user;
			}
		}

		if ( false !== strpos( $arg, '@' ) ) {
			$user = get_user_by( 'email', $arg );

			if ( $user instanceof \WP_User ) {
				return $user;
			}
		}

		$user = get_user_by( 'login', $arg );

		return $user instanceof \WP_User ? $user : false;
	}

	/**
	 * The NameID Format `bind --name-id` hashes with: --format, else
	 * VIP_SAML_NAMEID_FORMAT, else emailAddress. `none` is the empty Format
	 * (an assertion without the attribute). Ends the command on a value that
	 * cannot be bound.
	 *
	 * @param array $assoc_args Options.
	 * @return string The Format to hash with; '' for none.
	 */
	private function bind_format( array $assoc_args ) {
		if ( array_key_exists( 'format', $assoc_args ) ) {
			$format = $assoc_args['format'];
		} else {
			$format = env( 'VIP_SAML_NAMEID_FORMAT' );
			$format = ( is_string( $format ) && '' !== trim( $format ) ) ? trim( $format ) : 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
		}

		if ( ! is_string( $format ) ) {
			$this->invalid_format();
		}

		if ( 'none' === $format ) {
			return '';
		}

		if ( 1 !== preg_match( '/^[A-Za-z][A-Za-z0-9+.-]*:/', $format ) || 1 === preg_match( '/[\x00-\x1F\x7F]/', $format ) || strlen( $format ) > 1024 ) {
			$this->invalid_format();
		}

		if ( Identity\is_transient_format( $format ) ) {
			WP_CLI::error( 'A transient NameID format cannot be bound: its value changes every sign-in. Have the identity provider send a persistent or emailAddress NameID.' );
		}

		return $format;
	}

	/**
	 * The attribute Name `bind --subject-attribute` binds under. It must be one
	 * a sign-in reads as a subject (Identity\subject_attribute_names()), or the
	 * binding could never match. Ends the command on one that is not.
	 *
	 * @param mixed $value The option value.
	 * @return string
	 */
	private function subject_attribute( $value ) {
		if ( ! is_string( $value ) || '' === $value || strlen( $value ) > Identity\SUBJECT_NAME_MAX || 1 === preg_match( '/[\x00-\x1F\x7F]/', $value ) ) {
			WP_CLI::error( 'Invalid --subject-attribute. Give the attribute Name exactly as the assertion carries it.' );
		}

		if ( ! in_array( $value, Identity\subject_attribute_names(), true ) ) {
			WP_CLI::error( 'That attribute is not one VIP SSO reads as a sign-in subject here: it is not in the built-in list, or VIP_SAML_SUBJECT_ATTRIBUTE names another. A binding to it would never match. Nothing was changed.' );
		}

		return $value;
	}

	/**
	 * End the command: the --format value is not a URI.
	 */
	private function invalid_format() {
		WP_CLI::error( 'Invalid --format. Use a URI such as urn:oasis:names:tc:SAML:2.0:nameid-format:persistent, or none when the assertion has no Format.' );
	}

	/**
	 * Whether a NameID given on the command line can be a binding: 1 to 1024
	 * bytes of UTF-8 with no control character. Whitespace is part of it.
	 *
	 * @param mixed $value Candidate.
	 * @return bool
	 */
	private function valid_name_id( $value ) {
		return is_string( $value )
			&& strlen( $value ) >= 1
			&& strlen( $value ) <= 1024
			&& 1 !== preg_match( '/[\x00-\x1F\x7F]/', $value )
			&& 1 === preg_match( '//u', $value );
	}

	/**
	 * Standard input, for `--name-id=-`: one trailing line break (what echo
	 * adds) is dropped; nothing else is trimmed.
	 *
	 * @return string
	 */
	private function read_stdin() {
		$text = (string) stream_get_contents( $this->stdin_stream() );

		if ( str_ends_with( $text, "\r\n" ) ) {
			return substr( $text, 0, -2 );
		}

		return str_ends_with( $text, "\n" ) ? substr( $text, 0, -1 ) : $text;
	}

	/**
	 * Whether standard input is a terminal a person can answer at. A method
	 * so a test can say it is or is not.
	 *
	 * @return bool
	 */
	protected function stdin_is_tty() {
		return function_exists( 'stream_isatty' ) && stream_isatty( STDIN );
	}

	/**
	 * The stream `--name-id=-` reads. A method so a test can supply one.
	 *
	 * @return resource
	 */
	protected function stdin_stream() {
		return STDIN;
	}
}
