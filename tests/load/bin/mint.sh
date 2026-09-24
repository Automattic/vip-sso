#!/usr/bin/env bash
# Mint a pool of signed SAML messages with the harness IdP (minter/mint.php).
# Arguments pass straight through; paths are inside the container (/pools).
#   bin/mint.sh --kind=login --site=single --out=/pools/s1.txt --count=15000 --users=10000
set -euo pipefail
cd "$(dirname "$0")/../stack"
exec docker compose exec -T php php /minter/mint.php "$@"
