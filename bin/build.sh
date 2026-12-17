#!/usr/bin/env bash
# Builds a shippable, ready-to-install zip of this plugin, so someone who
# doesn't want to touch git or Composer can get a working copy: a clean
# `composer install --no-dev --optimize-autoloader` into a scratch copy
# (the working tree's own vendor/ is never touched), dev/CI-only files
# stripped, zipped as dist/vip-sso-<version>.zip.
#
# Run: composer run build   (or: bash bin/build.sh)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

echo "--- checking plugin header and composer.json agree on version ---"
PLUGIN_VERSION=$(sed -n 's/^ \* Version: *//p' vip-sso.php | tr -d '[:space:]')
COMPOSER_VERSION=$(php -r '
	$c = json_decode( file_get_contents( "composer.json" ), true );
	echo $c["version"] ?? "";
')
if [ -z "$PLUGIN_VERSION" ]; then
	echo "could not read a Version: line from vip-sso.php" >&2
	exit 1
fi
if [ -z "$COMPOSER_VERSION" ]; then
	echo "composer.json has no top-level \"version\" key" >&2
	exit 1
fi
if [ "$PLUGIN_VERSION" != "$COMPOSER_VERSION" ]; then
	echo "version mismatch: vip-sso.php says ${PLUGIN_VERSION}, composer.json says ${COMPOSER_VERSION}" >&2
	echo "bump both together before building." >&2
	exit 1
fi
CONST_VERSION=$(sed -n "s/^const VERSION *= *'\\([^']*\\)';.*/\\1/p" vip-sso.php)
if [ "$PLUGIN_VERSION" != "$CONST_VERSION" ]; then
	# The constant is what the plugin reports (telemetry
	# plugin_version); 0.2.0 shipped with it still at 0.1.0.
	echo "version mismatch: vip-sso.php header says ${PLUGIN_VERSION}, its VERSION constant says ${CONST_VERSION}" >&2
	exit 1
fi
echo "version ${PLUGIN_VERSION} (plugin header, VERSION constant and composer.json agree)"

PKG_NAME="vip-sso"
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
# tests/, .github/, phpunit.xml.dist, .phpcs.xml.dist, .gitignore: no use to an installed
# plugin, and tests/e2e/ alone (a live Keycloak + six WordPress containers)
# would otherwise ship megabytes of fixtures nobody installing the plugin
# needs. demo/: this session's recording, not plugin code. bin/: the build
# and contract-check scripts are dev tooling; check-upstream-contract.php
# also assumes a repo checkout (argv path, dirname(__DIR__)), not a deployed
# plugin. .gitattributes only tells git archive to skip tests/, which this
# strip already does. composer.lock is kept (see below).
rm -rf \
	"$BUILD_DIR/tests" \
	"$BUILD_DIR/.github" \
	"$BUILD_DIR/demo" \
	"$BUILD_DIR/bin" \
	"$BUILD_DIR/phpunit.xml.dist" \
	"$BUILD_DIR/.phpcs.xml.dist" \
	"$BUILD_DIR/.gitattributes" \
	"$BUILD_DIR/.gitignore"

echo "--- composer install --no-dev --optimize-autoloader (scratch copy only) ---"
composer install \
	--no-dev \
	--optimize-autoloader \
	--no-interaction \
	--working-dir="$BUILD_DIR"

echo "--- stripping upstream's nested vendor/ from the build copy ---"
# wp-simple-saml 0.5.5 ships its own php-saml 3.0.2 and xmlseclibs 3.0.0
# (CVE-2019-3465) under its own vendor/. It is dead code: upstream's
# plugin.php requires that autoloader only when \OneLogin\Saml2\Auth is
# missing, and vip-sso.php loads the root autoloader first. It still trips
# scanners, so it does not ship. Only the scratch copy is touched.
rm -rf "$BUILD_DIR/vendor/humanmade/wp-simple-saml/vendor"
if [ -e "$BUILD_DIR/vendor/humanmade/wp-simple-saml/vendor" ]; then
	echo "could not strip vendor/humanmade/wp-simple-saml/vendor from the build copy" >&2
	exit 1
fi

echo "--- zipping ---"
mkdir -p "$DIST_DIR"
rm -f "$DIST_DIR/$ZIP_NAME"
( cd "$SCRATCH" && zip -rq "$DIST_DIR/$ZIP_NAME" "$PKG_NAME" -x '*/.DS_Store' )

echo "--- checking the zip has no nested upstream vendor/ ---"
ZIP_LISTING=$(unzip -Z1 "$DIST_DIR/$ZIP_NAME")
if printf '%s\n' "$ZIP_LISTING" | grep -q "^${PKG_NAME}/vendor/humanmade/wp-simple-saml/vendor/"; then
	echo "the zip still contains ${PKG_NAME}/vendor/humanmade/wp-simple-saml/vendor/" >&2
	exit 1
fi

echo "--- checking the zip ships the table installer and uninstaller ---"
# src/store.php creates the replay and NameID claim tables; uninstall.php drops
# them when the plugin is deleted from wp-admin. Both are tracked files, so the
# copy above ships them; this fails the build if a future strip rule loses one.
# src/sp-metadata.php (0.12.1), src/covering-signature.php and src/sp-key.php (0.15.0) and src/sp-signing-key.php (0.15.1) are required by vip-sso.php, like every src file.
for REQUIRED in uninstall.php src/store.php src/legacy-cleanup.php src/idps.php src/sp-metadata.php src/covering-signature.php src/sp-key.php src/sp-signing-key.php; do
	if ! printf '%s\n' "$ZIP_LISTING" | grep -qx "${PKG_NAME}/${REQUIRED}"; then
		echo "the zip is missing ${PKG_NAME}/${REQUIRED}" >&2
		exit 1
	fi
done

echo "--- done: $DIST_DIR/$ZIP_NAME ---"
unzip -l "$DIST_DIR/$ZIP_NAME" | tail -5
