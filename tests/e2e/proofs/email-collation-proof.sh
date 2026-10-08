#!/usr/bin/env bash
#
# PA-vip-sso-025: record what the real database matches.
#
# Evidence, not a spec. Against the e2e stack's MariaDB, create one throwaway
# administrator with WP-CLI, ask get_user_by( 'email', ... ) about a case
# variant, a surrounding-space variant, an accent variant, and an address that
# is not a variant at all, and print what matches. For each it also prints what
# VIP SSO's check (WPVIP\SSO\Identity\normalize_email(), src/identity.php)
# decides: the sign-in goes on only when the two normalized addresses are equal.
#
# Expected on MySQL 9.7.1 (the reviewer's run) and, to be confirmed here on
# MariaDB: the case and accent variants find the administrator's row (the
# database collation folds them), "someone.else" finds nothing, and the check
# says "refuse" for the accent variant and "proceed" for the case and space
# variants.
#
# Every address is a literal string. The administrator is removed at the end,
# also when a step fails. Local stack only.
#
# Usage, from the repository root, with the e2e stack up (`tests/e2e/run.sh
# --no-tests` leaves it up; one stack at a time, see ~/bin/testenv-check):
#
#   tests/e2e/proofs/email-collation-proof.sh [compose-service]
#
# compose-service is the WP-CLI container of a single-site WordPress with
# vip-sso active; default `cli`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
E2E_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SERVICE="${1:-cli}"
LOGIN="pa025-collation-proof"

wpcli() {
	( cd "$E2E_DIR" && docker compose exec -T "$SERVICE" wp --path=/var/www/html --allow-root "$@" )
}

cleanup() {
	wpcli user delete "$LOGIN" --yes >/dev/null 2>&1 || true
}
trap cleanup EXIT

cleanup
wpcli user create "$LOGIN" admin@pa025.example --role=administrator --user_pass="$(openssl rand -hex 16)" --porcelain >/dev/null

wpcli eval '
global $wpdb;
echo "database: " . $wpdb->get_var( "SELECT VERSION()" ) . "\n";
echo "user_email collation: " . $wpdb->get_var( "SELECT COLLATION_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = \"" . $wpdb->users . "\" AND COLUMN_NAME = \"user_email\"" ) . "\n\n";

$stored = "admin@pa025.example";
$cases  = [
	"identical"                => "admin@pa025.example",
	"case variant"             => "Admin@PA025.Example",
	"surrounding spaces"       => "  admin@pa025.example  ",
	"accent variant (i-acute)" => "adm\u{00ED}n@pa025.example",
	"accent variant (e-acute)" => "admin@pa025.\u{00E9}xample",
	"not a variant"            => "someone.else@pa025.example",
];

printf( "%-26s %-12s %s\n", "asserted", "db match", "VIP SSO check" );
foreach ( $cases as $label => $asserted ) {
	$user  = get_user_by( "email", $asserted );
	$check = "n/a (no account matched)";
	if ( $user ) {
		$same  = \WPVIP\SSO\Identity\normalize_email( $asserted ) === \WPVIP\SSO\Identity\normalize_email( $user->user_email );
		$check = $same ? "proceed" : "refuse";
	}
	printf( "%-26s %-12s %s\n", $label, $user ? "user " . $user->ID : "none", $check );
}
'
