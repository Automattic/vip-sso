#!/usr/bin/env bash
# Test-only keypairs: the harness IdP's signing key (minter/) and the SP's
# cert and key (S2, encrypted assertions). Kept in tests/load/.keys
# (gitignored), created once.
set -euo pipefail
K="$(cd "$(dirname "$0")/.." && pwd)/.keys"
mkdir -p "$K"
for who in idp sp; do
	[ -f "$K/$who.key" ] && continue
	openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
		-keyout "$K/$who.key" -out "$K/$who.crt" -subj "/CN=vip-sso-load-$who" >/dev/null 2>&1
	echo "generated $who keypair"
done
chmod 644 "$K"/*
