#!/usr/bin/env bash
# Pin the WooCommerce release the shop instance (port 8108) runs.
#
# NEEDS NETWORK, ONCE, and is run by a person: it downloads the release zip from
# downloads.wordpress.org, computes its SHA-256 and writes woocommerce.pin. Compare the
# printed digest with the release page before you commit it. Nothing else in the e2e stack
# reads this script; run.sh later checks the zip it fetches against the committed digest, so
# a later stack build cannot silently pick up a different file. Same shape as
# lookalike/pin-simplesamlphp.sh.
#
# Usage: bash tests/e2e/woocommerce/pin-woocommerce.sh [version]   (default: the version in woocommerce.pin)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
. "$HERE/woocommerce.pin"
VERSION="${1:-$WC_VERSION}"
case "$VERSION" in
	*[!0-9.]* | '') echo "version must look like 10.3.0" >&2; exit 2 ;;
esac
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
URL="https://downloads.wordpress.org/plugin/woocommerce.${VERSION}.zip"
echo "downloading $URL"
curl -fsSL -o "$WORK/woocommerce.zip" "$URL"
python3 -m zipfile -l "$WORK/woocommerce.zip" | grep -q 'woocommerce/woocommerce.php' \
	|| { echo "the zip has no woocommerce/woocommerce.php" >&2; exit 1; }
SUM="$(shasum -a 256 "$WORK/woocommerce.zip" | cut -d' ' -f1)"
echo "SHA-256: $SUM"
{
	grep -v -e '^WC_VERSION=' -e '^WC_SHA256=' "$HERE/woocommerce.pin"
	echo "WC_VERSION=${VERSION}"
	echo "WC_SHA256=${SUM}"
} > "$WORK/woocommerce.pin.new"
mv "$WORK/woocommerce.pin.new" "$HERE/woocommerce.pin"
echo "wrote $HERE/woocommerce.pin; compare the digest with the release page, then commit it"
