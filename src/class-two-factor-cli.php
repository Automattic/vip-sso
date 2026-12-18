<?php
/**
 * WP-CLI: `wp vip-sso two-factor` (0.17.0), the commands for the opt-in
 * WordPress two-factor requirement after SSO sign-in. A separate file from
 * class-cli.php: one object structure per file.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO;

use WP_CLI;

/**
 * `wp vip-sso two-factor`: the opt-in WordPress two-factor requirement after
 * SSO sign-in (0.17.0). Read the state, list users who would be refused, and
 * grant or revoke a setup pass. Like the binding commands these act on the
 * environment's own authority, so they work while forced SSO has locked every
 * administrator out. Output is user IDs, roles and dates, never a login, an
 * email address or a code.
 */
class Two_Factor_CLI {

	/**
	 * Show the two-factor requirement for the current site.
	 *
	 * Setting, who decides it (the environment or the settings screen), scope,
	 * the mode for users without two-factor, whether Two Factor is available,
	 * and the provider types that count as a factor.
	 *
	 * The vip_sso_two_factor_accepted_providers filter decides per user, so
	 * the types that count for one user are shown with --user: that list is
	 * the one the challenge accepts, filter applied.
	 *
	 * ## OPTIONS
	 *
	 * [--user=<user>]
	 * : User ID, email address or login. Shows the provider types that count as a factor for this user, with the vip_sso_two_factor_accepted_providers filter applied.
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso two-factor status
	 *     wp vip-sso two-factor status --user=12
	 *
	 * @param array $args       Unused.
	 * @param array $assoc_args Options.
	 */
	public function status( $args = array(), $assoc_args = array() ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found -- WP-CLI always passes both.
		$user = null;

		if ( array_key_exists( 'user', (array) $assoc_args ) ) {
			$given = $assoc_args['user'];
			$user  = ( is_string( $given ) || is_int( $given ) ) ? $this->find_user( (string) $given ) : false;

			if ( ! $user ) {
				WP_CLI::error( 'No user matches that ID, email address or login.' );
			}
		}

		$rows = array(
			array(
				'key'   => 'require_2fa',
				'value' => TwoFactor\required() ? 'on' : 'off',
			),
			array(
				'key'   => 'require_2fa_source',
				'value' => null !== env_flag( 'VIP_SAML_REQUIRE_2FA', false ) ? 'configuration (constant, config or environment)' : 'settings screen',
			),
			array(
				'key'   => 'scope',
				'value' => TwoFactor\scope() . ( null !== env( 'VIP_SAML_2FA_SCOPE' ) ? ' (configuration)' : '' ),
			),
			array(
				'key'   => 'unenrolled_mode',
				'value' => TwoFactor\unenrolled_mode() . ( null !== env( 'VIP_SAML_2FA_UNENROLLED' ) ? ' (configuration)' : '' ),
			),
			array(
				'key'   => 'two_factor_available',
				'value' => TwoFactor\available() ? 'yes' : 'NO (sign-in is refused while the requirement is on)',
			),
			array(
				'key'   => 'provider_types_counted',
				'value' => $user ? $this->accepted_provider_types( $user ) : $this->counted_provider_types(),
			),
			array(
				'key'   => 'setup_pass_hours',
				'value' => (string) TwoFactorSetup\pass_hours(),
			),
		);

		WP_CLI\Utils\format_items( 'table', $rows, array( 'key', 'value' ) );

		if ( ! TwoFactor\required() ) {
			WP_CLI::log( 'The requirement is off: SSO sign-in does not ask for a second factor.' );
		}
	}

	/**
	 * List users on this site who have no accepted second factor.
	 *
	 * Only users the scope puts under the requirement are listed: the ones who
	 * would be refused (or sent to setup) on their next SSO sign-in. Users are
	 * read in pages. Prints IDs, roles and the setup pass state.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format: table, json, csv, ids or count.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - ids
	 *   - count
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso two-factor unenrolled
	 *     wp vip-sso two-factor unenrolled --format=ids
	 *
	 * @param array $args       Unused.
	 * @param array $assoc_args Options.
	 */
	public function unenrolled( $args, $assoc_args ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found -- WP-CLI always passes both.
		$format = isset( $assoc_args['format'] ) ? (string) $assoc_args['format'] : 'table';

		if ( ! in_array( $format, array( 'table', 'json', 'csv', 'ids', 'count' ), true ) ) {
			WP_CLI::error( 'Invalid --format. Use table, json, csv, ids or count.' );
		}

		if ( ! TwoFactor\available() ) {
			WP_CLI::error( 'Two Factor is not available on this site, so no user has an accepted factor.' );
		}

		$rows     = array();
		$site     = (int) get_current_blog_id();
		$page     = 1;
		$per_page = 200;

		do {
			$query = new \WP_User_Query(
				array(
					'fields'      => 'ID',
					'orderby'     => 'ID',
					'number'      => $per_page,
					'paged'       => $page,
					'count_total' => false,
				)
			);
			$ids   = array_map( 'intval', (array) $query->get_results() );
			$found = count( $ids );

			if ( $ids ) {
				// One cache fill per page, so the per-user reads below hit memory.
				if ( function_exists( 'cache_users' ) ) {
					cache_users( $ids );
				}

				update_meta_cache( 'user', $ids );
			}

			foreach ( $ids as $id ) {
				$user = get_userdata( $id );

				if ( ! $user || TwoFactor\challenge_providers( $user ) || ! TwoFactor\user_in_scope( $user ) ) {
					continue;
				}

				$pass   = TwoFactorSetup\get_pass( $id );
				$rows[] = array(
					'user_id' => $id,
					'roles'   => implode( ',', array_map( 'strval', (array) $user->roles ) ),
					'pass'    => ( TwoFactorSetup\pass_active( $id, $site ) && $pass ) ? gmdate( 'Y-m-d H:i:s', $pass['until'] ) . ' UTC' : 'none',
				);
			}

			++$page;
		} while ( $found === $per_page );

		if ( 'count' === $format ) {
			WP_CLI::line( (string) count( $rows ) );

			return;
		}

		if ( 'ids' === $format ) {
			WP_CLI::line( implode( ' ', array_column( $rows, 'user_id' ) ) );

			return;
		}

		WP_CLI\Utils\format_items( $format, $rows, array( 'user_id', 'roles', 'pass' ) );
	}

	/**
	 * Allow a user to sign in once to set up two-factor authentication.
	 *
	 * Grants a setup pass: honored only on this site, spent by the user's next
	 * SSO sign-in (which gets a one hour setup session, not a full one), and
	 * gone after the hours given. Needed only in the default `refuse` mode.
	 *
	 * ## OPTIONS
	 *
	 * <user>
	 * : User ID, email address or login.
	 *
	 * [--hours=<hours>]
	 * : How long the pass lasts, 1 to 168. Default 72 (the vip_sso_two_factor_setup_pass_hours filter).
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso two-factor allow-setup 12
	 *     wp vip-sso two-factor allow-setup 12 --hours=24
	 *
	 * @subcommand allow-setup
	 *
	 * @param array $args       Positional arguments: the user.
	 * @param array $assoc_args Options.
	 */
	public function allow_setup( $args, $assoc_args ) {
		if ( 1 !== count( $args ) ) {
			WP_CLI::error( 'Give exactly one user: allow-setup <user>.' );
		}

		$hours = null;

		if ( array_key_exists( 'hours', $assoc_args ) ) {
			$given = $assoc_args['hours'];
			$given = ( is_string( $given ) || is_int( $given ) ) ? (string) $given : '';

			if ( ! ctype_digit( $given ) || (int) $given < TwoFactorSetup\MIN_PASS_HOURS || (int) $given > TwoFactorSetup\MAX_PASS_HOURS ) {
				WP_CLI::error( sprintf( 'Invalid --hours. Use a whole number from %d to %d.', TwoFactorSetup\MIN_PASS_HOURS, TwoFactorSetup\MAX_PASS_HOURS ) );
			}

			$hours = (int) $given;
		}

		$user = $this->find_user( (string) $args[0] );

		if ( ! $user ) {
			WP_CLI::error( 'No user matches that ID, email address or login.' );
		}

		$hours = TwoFactorSetup\pass_hours( $hours );

		if ( ! TwoFactorSetup\grant_pass( (int) $user->ID, (int) get_current_blog_id(), $hours, 0 ) ) {
			WP_CLI::error( 'The pass was not granted.' );
		}

		if ( ! TwoFactor\required() ) {
			WP_CLI::warning( 'The two-factor requirement is off on this site: the pass is stored but nothing asks for it.' );
		}

		if ( 'enroll' === TwoFactor\unenrolled_mode() ) {
			WP_CLI::warning( 'Mode is enroll: users without two-factor can already sign in to set it up, so the pass changes nothing.' );
		}

		WP_CLI::success( sprintf( 'User %d may sign in once to set up two-factor authentication on this site for the next %d hours.', (int) $user->ID, $hours ) );
	}

	/**
	 * Take back a user's setup pass.
	 *
	 * ## OPTIONS
	 *
	 * <user>
	 * : User ID, email address or login.
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso two-factor revoke-setup 12
	 *
	 * @subcommand revoke-setup
	 *
	 * @param array $args Positional arguments: the user.
	 */
	public function revoke_setup( $args ) {
		if ( 1 !== count( $args ) ) {
			WP_CLI::error( 'Give exactly one user: revoke-setup <user>.' );
		}

		$user = $this->find_user( (string) $args[0] );

		if ( ! $user ) {
			WP_CLI::error( 'No user matches that ID, email address or login.' );
		}

		if ( ! TwoFactorSetup\revoke_pass( (int) $user->ID ) ) {
			WP_CLI::error( sprintf( 'User %d has no setup pass.', (int) $user->ID ) );
		}

		WP_CLI::success( sprintf( 'Setup pass for user %d revoked.', (int) $user->ID ) );
	}

	/**
	 * The provider types that count as a factor, from Two Factor's list when it
	 * has one, less Email and Dummy.
	 *
	 * @return string
	 */
	private function counted_provider_types() {
		if ( ! TwoFactor\available() || ! method_exists( 'Two_Factor_Core', 'get_providers' ) ) {
			return 'n/a';
		}

		$keys = array_diff( array_map( 'strval', array_keys( (array) \Two_Factor_Core::get_providers() ) ), TwoFactor\EXCLUDED_PROVIDERS );

		$text = $keys ? implode( ', ', $keys ) : 'none';

		// The filter works per user, so this list is the starting point it
		// receives. Say so, so the operator does not read it as the final answer.
		if ( has_filter( 'vip_sso_two_factor_accepted_providers' ) ) {
			$text .= ' (a vip_sso_two_factor_accepted_providers filter is registered and can change this per user; run status --user=<user> for the list that user is held to)';
		}

		return $text;
	}

	/**
	 * The provider types that count as a factor for one user: exactly what the
	 * this site's challenge counts, through TwoFactor\challenge_providers(): the
	 * vip_sso_two_factor_accepted_providers filter is applied, and on a network in
	 * per-site mode so is the trust rule (factors this site does not count are
	 * listed apart).
	 *
	 * @param \WP_User $user The user.
	 * @return string
	 */
	private function accepted_provider_types( $user ) {
		if ( ! TwoFactor\available() ) {
			return 'n/a';
		}

		$keys  = TwoFactor\challenge_providers( $user );
		$other = array_values( array_diff( TwoFactor\accepted_providers( $user ), $keys ) );
		$text  = $keys ? implode( ', ', $keys ) : 'none';

		if ( $other ) {
			$text .= ' (per-site mode: set up on another site of this network, not counted here until the user confirms it with a setup pass: ' . implode( ', ', $other ) . ')';
		}

		return $text;
	}

	/**
	 * The user an argument names: an ID, an email address or a login.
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
}
