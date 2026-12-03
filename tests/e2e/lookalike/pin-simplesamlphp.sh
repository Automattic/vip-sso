#!/usr/bin/env bash
# Pin the SimpleSAMLphp release for the look-alike IdP image (PA-vip-sso-186).
#
# NEEDS NETWORK, ONCE, and is run by a person: it downloads the official release
# tarball from GitHub, computes its SHA-256 and writes ssp.pin. Compare the printed
# digest with the one on the release page before you commit it. Nothing else in the
# e2e stack reads this script; the image build then checks the tarball against the
# committed digest, so a later build cannot silently pick up a different file.
#
# Usage: bash tests/e2e/lookalike/pin-simplesamlphp.sh [version]   (default: the version in ssp.pin)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
. "$HERE/ssp.pin"
VERSION="${1:-$SSP_VERSION}"
case "$VERSION" in
	*[!0-9.]* | '') echo "version must look like 2.2.1" >&2; exit 2 ;;
esac
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
URL="https://github.com/simplesamlphp/simplesamlphp/releases/download/v${VERSION}/simplesamlphp-${VERSION}-full.tar.gz"
echo "downloading $URL"
curl -fsSL -o "$WORK/ssp.tgz" "$URL"
tar -tzf "$WORK/ssp.tgz" >/dev/null
SUM="$(shasum -a 256 "$WORK/ssp.tgz" | cut -d' ' -f1)"
echo "SHA-256: $SUM"
{
	sed -n '1,/^SSP_VERSION=/{/^SSP_VERSION=/!p}' "$HERE/ssp.pin"
	echo "SSP_VERSION=${VERSION}"
	echo "SSP_SHA256=${SUM}"
} > "$WORK/ssp.pin.new"
mv "$WORK/ssp.pin.new" "$HERE/ssp.pin"
echo "wrote $HERE/ssp.pin; compare the digest with the release page, then commit it"
