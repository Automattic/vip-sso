# Okta e2e suite: contract with PA-vip-sso-140 (PA-vip-sso-141)

Opt-in. Not part of `composer test`, `tests/e2e/run.sh` or CI. Docs are PA-142.

## Run

    source tests/e2e-okta/bin/env.sh        # OKTA_ORG_HOST, OKTA_API_TOKEN
    node tests/e2e-okta/bin/okta.mjs setup  # writes .state/okta.json
    tests/e2e-okta/run.sh --gen-sp          # optional: SP keypair for the encryption case
    tests/e2e-okta/run.sh [--keep | --no-tests]

Without `OKTA_API_TOKEN`, the cases that change Okta objects (group moves, key rotation) skip with a reason.

## Instances (compose project `e2e-okta`)

| App       | Base URL                   | Service            |
|-----------|----------------------------|--------------------|
| single    | http://localhost:8190      | wordpress-single   |
| network   | http://localhost:8194      | wordpress-network  |
| site-a    | http://localhost:8200      | wordpress-persite  |
| site-b    | http://sub.localhost:8200  | wordpress-persite  |

SP entity ID `<base>/`, ACS `<base>/sso/verify/`, SLO `<base>/sso/sls`.

## State file fields the specs read

`orgHost`; `groups.{admin,editor,super}.{id,name}`; `users.{admin,editor,super}.{id,login,password}`;
`apps.<key>.{issuer, ssoUrl, ssoUrlRedirect, sloUrl, cert, certs, certNew, certOld, spEntityId, spAcs}`.
Every user is assigned to every app. Passwords are only passed to the sign-in form.

## Not provisioned by okta.mjs, handled here

- Moving a user between groups: `lib/okta-api.js` (PUT/DELETE `/api/v1/groups/{gid}/users/{uid}`).
- Okta assertion encryption: by hand (upload `.state/sp.crt` to the `single` app); the case runs only with `OKTA_ENCRYPTION_ON=1`.
