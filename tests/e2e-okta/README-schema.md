# Okta e2e suite: contract with PA-vip-sso-140 (PA-vip-sso-141)

Opt-in. Not part of `composer test`, `tests/e2e/run.sh` or CI. Docs are PA-142.

## Run

    source tests/e2e-okta/bin/env.sh        # OKTA_ORG_HOST, OKTA_API_TOKEN
    tests/e2e-okta/run.sh --gen-sp          # SP keypair first: setup sends sp.crt to every app (SLO)
    node tests/e2e-okta/bin/okta.mjs setup  # writes .state/okta.json
    tests/e2e-okta/run.sh [--keep | --no-tests]

Without `OKTA_API_TOKEN`, the cases that change Okta objects (group moves, key rotation) skip with a reason.

## Instances (compose project `e2e-okta`)

| App       | Base URL                   | Service            |
|-----------|----------------------------|--------------------|
| single    | http://localhost:8190      | wordpress-single   |
| network   | http://localhost:8194      | wordpress-network  |
| site-a    | http://localhost:8200      | wordpress-persite  |
| site-b    | http://sub.localhost:8200  | wordpress-persite  |

SP entity ID `<base>/`, ACS `<base>/sso/verify` (no trailing slash; `okta.mjs acs <app> slash` or `setup --acs-slash` registers `<base>/sso/verify/`), SLO `<base>/sso/sls`. `lib/sites.js` holds the same map for the specs.

## State file fields the specs read

`orgHost`; `groups.{admin,editor,super}.{id,name}`; `users.{admin,editor,super}.{id,login,password}`;
`apps.<key>.{issuer, ssoUrl, ssoUrlRedirect, sloUrl, cert, certs, certNew, certOld, spEntityId, spAcs, launchUrl, spCertificate, assertionEncryption, nameAttributes, acsSlash}`
(`launchUrl` is `_links.appLinks[0].href`; `spCertificate`, `assertionEncryption`, `nameAttributes` (the firstName and lastName statements are on) and `acsSlash` (the ACS is registered with a trailing slash) are what Okta reported after setup or refresh).
`users.unassigned` is in no group and assigned to no app. Every other user is assigned to every app.
Passwords are only passed to the sign-in form.

## Not provisioned by okta.mjs, handled here

- Moving a user between groups: `lib/okta-api.js` (PUT/DELETE `/api/v1/groups/{gid}/users/{uid}`).
- Changing a user's first and last name: `lib/okta-api.js` (GET and POST `/api/v1/users/{id}`, `profile.firstName`, `profile.lastName`; the name-sync spec restores them).
- Okta assertion encryption: `setup` asks for it on `single` (best effort); if the state file says it is off, upload `.state/sp.crt` by hand and run `okta.mjs refresh`, or set `OKTA_ENCRYPTION_ON=1`.
