#!/usr/bin/env bash
# Fill OKTA_ORG_HOST and OKTA_API_TOKEN from Bitwarden Secrets (bw-secret) for
# the opt-in Okta e2e suite (PA-vip-sso-140). Values already set in the
# environment win. Nothing is printed, traced or written to disk.
#
#   source tests/e2e-okta/bin/env.sh && node tests/e2e-okta/bin/okta.mjs setup
#   tests/e2e-okta/bin/env.sh node tests/e2e-okta/bin/okta.mjs status
#
# Not part of composer test, tests/e2e/run.sh or CI.

_okta_env_read() {
	# $1 = secret name. Prints the value on stdout; callers capture it.
	bw-secret value "$1" 2>/dev/null
}

_okta_env_fill() {
	local v
	if [ -z "${OKTA_ORG_HOST:-}" ]; then
		v="$(_okta_env_read OKTA_ORG_HOST)" || v=""
		if [ -z "$v" ]; then
			echo "env.sh: OKTA_ORG_HOST is not set and bw-secret returned nothing" >&2
			return 1
		fi
		export OKTA_ORG_HOST="$v"
	fi
	# Accept a pasted URL: drop the scheme, any path, and an -admin suffix,
	# so https://dev-1-admin.okta.com/ becomes dev-1.okta.com.
	OKTA_ORG_HOST="${OKTA_ORG_HOST#*://}"
	OKTA_ORG_HOST="${OKTA_ORG_HOST%%/*}"
	OKTA_ORG_HOST="${OKTA_ORG_HOST/-admin./.}"
	export OKTA_ORG_HOST
	if [ -z "${OKTA_API_TOKEN:-}" ]; then
		v="$(_okta_env_read OKTA_API_TOKEN)" || v=""
		if [ -z "$v" ]; then
			echo "env.sh: OKTA_API_TOKEN is not set and bw-secret returned nothing" >&2
			return 1
		fi
		export OKTA_API_TOKEN="$v"
	fi
	return 0
}

if (return 0 2>/dev/null); then
	# Sourced.
	_okta_env_fill
else
	# Executed: fill, then run the given command with the values in its env.
	_okta_env_fill || exit 1
	if [ "$#" -gt 0 ]; then
		exec "$@"
	fi
fi
