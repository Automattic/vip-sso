#!/usr/bin/env bash
# Builds a shippable, ready-to-install zip of this plugin, so someone who
# doesn't want to touch git or Composer can get a working copy: a clean
# `composer install --no-dev --optimize-autoloader` into a scratch copy
# (the working tree's own vendor/ is never touched), dev/CI-only files
# stripped, zipped as dist/vip-simple-saml-<version>.zip.
#
# Run: composer run build   (or: bash bin/build.sh)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

echo "--- checking plugin header and composer.json agree on version ---"
PLUGIN_VERSION=$(sed -n 's/^ \* Version: *//p' vip-simple-saml.php | tr -d '[:space:]')
COMPOSER_VERSION=$(php -r '
	$c = json_decode( file_get_contents( "composer.json" ), true );
	echo $c["version"] ?? "";
')
if [ -z "$PLUGIN_VERSION" ]; then
	echo "could not read a Version: line from vip-simple-saml.php" >&2
	exit 1
fi
if [ -z "$COMPOSER_VERSION" ]; then
	echo "composer.json has no top-level \"version\" key" >&2
	exit 1
fi
if [ "$PLUGIN_VERSION" != "$COMPOSER_VERSION" ]; then
	echo "version mismatch: vip-simple-saml.php says ${PLUGIN_VERSION}, composer.json says ${COMPOSER_VERSION}" >&2
	echo "bump both together before building." >&2
	exit 1
fi
echo "version ${PLUGIN_VERSION} (plugin header and composer.json agree)"

PKG_NAME="vip-simple-saml"
DIST_DIR="$ROOT/dist"
ZIP_NAME="${PKG_NAME}-${PLUGIN_VERSION}.zip"
SCRATCH=$(mktemp -d)
BUILD_DIR="$SCRATCH/$PKG_NAME"
cleanup() { rm -rf "$SCRATCH"; }
trap cleanup EXIT

echo "--- copying tracked files into scratch build dir ---"
# `git ls-files` is the source of truth for what belongs in a released copy:
# it already excludes vendor/, node_modules/, .vip-mu-plugins/, test output,
# and anything else covered by .gitignore, without hand-maintaining a second
# exclude list here. Copies working-tree content, not the last commit, so a
# build can be produced before committing.
mkdir -p "$BUILD_DIR"
git ls-files -z | rsync -a --files-from=- --from0 "$ROOT/" "$BUILD_DIR/"

echo "--- stripping dev/CI-only paths from the build copy ---"
# tests/, .github/, phpunit.xml.dist, .gitignore: no use to an installed
# plugin, and tests/e2e/ alone (a live Keycloak + six WordPress containers)
# would otherwise ship megabytes of fixtures nobody installing the plugin
# needs. demo/: this session's recording, not plugin code. bin/: the build
# and contract-check scripts are dev tooling; check-upstream-contract.php
# also assumes a repo checkout (argv path, dirname(__DIR__)), not a deployed
# plugin. composer.lock is kept (see below).
rm -rf \
	"$BUILD_DIR/tests" \
	"$BUILD_DIR/.github" \
	"$BUILD_DIR/demo" \
	"$BUILD_DIR/bin" \
	"$BUILD_DIR/phpunit.xml.dist" \
	"$BUILD_DIR/.gitignore"

echo "--- composer install --no-dev --optimize-autoloader (scratch copy only) ---"
composer install \
	--no-dev \
	--optimize-autoloader \
	--no-interaction \
	--working-dir="$BUILD_DIR"

echo "--- zipping ---"
mkdir -p "$DIST_DIR"
rm -f "$DIST_DIR/$ZIP_NAME"
( cd "$SCRATCH" && zip -rq "$DIST_DIR/$ZIP_NAME" "$PKG_NAME" -x '*/.DS_Store' )

echo "--- done: $DIST_DIR/$ZIP_NAME ---"
unzip -l "$DIST_DIR/$ZIP_NAME" | tail -5
