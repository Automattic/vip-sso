<?php
/**
 * WP-CLI: `wp vip-sso idp list`, the identity providers this site or network
 * trusts (plan 0.17.0 section 5).
 *
 * Its own class, registered as `vip-sso idp`, so the account-binding commands
 * in src/class-cli.php stay a separate block. Read-only; prints keys, labels,
 * entity IDs (user:pass@ redacted), email domains, offered sites and why an
 * entry did not load. Never a certificate, a URL with credentials, or a
 * mapping's contents. Each certificate shows its SHA-256 fingerprint and expiry date.
 */

namespace WPVIP\SSO;

use WP_CLI;

class CLI_Idp {

	/**
	 * List the identity providers this site trusts.
	 *
	 * The primary comes first (today's settings, constants or metadata), then
	 * each additional one in the order it is listed. An entry that is not
	 * loaded shows why: a duplicate key, entity ID or email domain, an invalid
	 * value, the cap, or identity binding being off. `wp vip-sso preflight`
	 * grades the loaded ones.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format: table, json, csv or yaml. Default table.
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso idp list
	 *     wp vip-sso idp list --format=json
	 *
	 * @subcommand list
	 *
	 * @param array $args       Positional arguments (none).
	 * @param array $assoc_args Options.
	 */
	public function list_( $args, $assoc_args ) {
		$format = (string) ( $assoc_args['format'] ?? 'table' );

		if ( ! in_array( $format, array( 'table', 'json', 'csv', 'yaml' ), true ) ) {
			WP_CLI::error( sprintf( 'Invalid format "%s". Use table, json, csv or yaml.', $format ) );
		}

		$rows = self::rows( (string) ( Preflight\build_config()['config']['idp']['entityId'] ?? '' ) );

		if ( 'json' !== $format && 'yaml' !== $format ) {
			// A flat cell: "FINGERPRINT (expires DATE)", one per certificate.
			$rows = array_map(
				static function ( $row ) {
					$row['certificates'] = implode( '; ', array_map( static fn( $c ) => is_array( $c ) ? sprintf( '%s (expires %s)', $c['fingerprint_sha256'], $c['expires_on'] ) : $c, $row['certificates'] ) );

					return $row;
				},
				$rows
			);
		}

		if ( 'table' === $format ) {
			// Messages carry admin-controlled text; strip terminal controls.
			$rows = array_map( static fn( $row ) => array_map( __NAMESPACE__ . '\\Preflight\\terminal_safe', $row ), $rows );
		}

		WP_CLI\Utils\format_items( $format, $rows, array( 'key', 'label', 'entity_id', 'status', 'offered', 'email_domains', 'sites', 'role_map', 'certificates' ) );
	}

	/**
	 * One row per identity provider, then one per entry that did not load.
	 *
	 * @param string $primary_entity_id The primary's entity ID from the built config ('' when none).
	 * @return array[] Rows of strings.
	 */
	private static function rows( $primary_entity_id ) {
		$loaded   = Idps\all();
		$offered  = Idps\offered();
		$rejected = Idps\rejected();
		$rows     = array();

		foreach ( $loaded as $key => $entry ) {
			$primary = Idps\PRIMARY === $key;
			$map     = $primary ? Users\effective_role_map() : (array) ( $entry['role_map'] ?? array() );

			$rows[] = array(
				'key'           => (string) $key,
				'label'         => (string) $entry['label'],
				'entity_id'     => Abilities\redacted_url( $primary ? $primary_entity_id : $entry['entity_id'] ),
				'status'        => 'loaded',
				'offered'       => in_array( $key, $offered, true ) ? 'yes' : 'no',
				'email_domains' => implode( ',', $entry['email_domains'] ),
				'sites'         => array() === $entry['sites'] ? 'all' : implode( ',', $entry['sites'] ),
				'role_map'      => array() === $map ? 'default role only' : sprintf( '%d group(s)', count( $map ) ),
				'certificates'  => $primary ? array() : self::certificates( $entry ),
			);
		}

		foreach ( Idps\stored() as $entry ) {
			if ( isset( $loaded[ $entry['key'] ] ) ) {
				continue;
			}

			$why = $rejected[ $entry['key'] ] ?? ( empty( $entry['enabled'] ) ? 'disabled' : '' );

			$rows[] = array(
				'key'           => $entry['key'],
				'label'         => (string) $entry['label'],
				'entity_id'     => Abilities\redacted_url( $entry['entity_id'] ),
				'status'        => 'not loaded: ' . $why,
				'offered'       => 'no',
				'email_domains' => implode( ',', $entry['email_domains'] ),
				'sites'         => array() === $entry['sites'] ? 'all' : implode( ',', $entry['sites'] ),
				'role_map'      => array() === $entry['role_map'] ? 'default role only' : sprintf( '%d group(s)', count( $entry['role_map'] ) ),
				'certificates'  => self::certificates( $entry ),
			);
		}

		// Entries that never validated have no key worth printing: a position and the reason.
		$printed = array_column( $rows, 'key' );

		foreach ( $rejected as $name => $reason ) {
			if ( in_array( (string) $name, $printed, true ) ) {
				continue;
			}

			$rows[] = array(
				'key'           => (string) $name,
				'label'         => '',
				'entity_id'     => '',
				'status'        => 'not loaded: ' . $reason,
				'offered'       => 'no',
				'email_domains' => '',
				'sites'         => '',
				'role_map'      => '',
				'certificates'  => 'certs' === $reason ? array( 'unreadable' ) : array(),
			);
		}

		return $rows;
	}

	/**
	 * An entry's certificates as public facts: fingerprint and expiry, or
	 * "unreadable" for one that does not parse.
	 *
	 * @param array $entry A registry entry.
	 * @return array<int,array|string>
	 */
	private static function certificates( array $entry ) {
		return array_map(
			static function ( $cert ) {
				$details = Idps\cert_details( $cert );

				return null === $details ? 'unreadable' : array(
					'fingerprint_sha256' => $details['fingerprint'],
					'expires_on'         => $details['expires_on'],
				);
			},
			array_values( (array) ( $entry['certs'] ?? array() ) )
		);
	}
}
