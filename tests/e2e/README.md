# End-to-end tests

A real SP-initiated SAML login round trip against a real IdP - not stubs. `docker compose up` brings up MySQL, a live Keycloak realm (`keycloak/realm-export.json`), and a live WordPress instance with this plugin mounted and active. Playwright drives a real browser through the actual login flow, and the actual vendored `php-saml` library verifies a real signed assertion from Keycloak.

## Run it

```bash
bash tests/e2e/run.sh
```

From a clean start, this: starts MySQL + Keycloak, waits for Keycloak, extracts its SAML signing cert + SSO URL live (Keycloak regenerates the cert on every realm import - there is no static cert to bake in, by design, so this step isn't optional), starts WordPress with those values wired in as `VIP_SAML_*` constants, installs WP core + activates the plugin via WP-CLI, then runs the Playwright suite. Tears everything down after. Pass `--keep` to leave the containers running (useful for debugging - WordPress is then reachable at `http://localhost:8090`, Keycloak's admin console at `http://localhost:8091` with `admin`/`admin`).

Or, against an already-running stack (e.g. `bash tests/e2e/run.sh --keep` from a prior run):

```bash
composer run test:e2e
```

`composer run test` runs both `test:unit` (fast, no infra, what CI's main `test` job runs) and `test:e2e` (needs the stack up first - CI's separate `e2e` job runs `run.sh` directly, which brings its own stack up).

## What it actually proves, not just "login works"

- `specs/sso-login.spec.js` test 1: a fresh user, JIT-provisioned via SSO, gets the role their IdP group maps to (asserted by checking which admin menu items they actually see, not just that a session exists).
- test 2: **role re-sync** (this repo's core fix beyond what upstream provides) - the same account, logged in twice, with its Keycloak group membership changed via Keycloak's admin API in between. Asserts the second login reflects the new role, on the same account. This is the one thing a unit test alone can't prove, since it requires a real second authentication against a real IdP session, not a mocked filter call.
- `specs/settings-ui.spec.js`: the actual point-and-click settings screen (`src/admin.php`), not env-var config. `tests/bootstrap.php` can't load `admin.php` at all - a hand-shimmed WP layer can't render or POST to a real Settings API screen - so this is the only place that code runs under test. Logs in as a normal WP admin (not via SSO), drives the real form: confirms env-locked fields (`role_map`, since `VIP_SAML_ROLE_MAP` is set) render disabled with the correct "managed by environment" note and don't offer an add-row control that has nothing to do; confirms unlocked fields (`role_attribute`, no matching env var) stay editable; saves real values through the real Settings API and reloads the page to confirm they persisted (not just survived in browser form state); confirms `hide_login_link` actually changes what `wp-login.php` renders, not just that a database row changed.

## Fixtures

`keycloak/realm-export.json` defines three test users (`editor-user`, `reviewer-flow-user`, `network-admin-user`) and three groups (`CMS-Editors` -> `editor`, `CMS-Reviewers` -> `subscriber`, `CMS-Super` -> network `superadmin` on the multisite instance only, wired via the per-instance `VIP_SAML_ROLE_MAP` values in `run.sh`). Add users/groups here for new test scenarios; keep each test's user distinct from other tests' so runs don't interfere with each other's state.
