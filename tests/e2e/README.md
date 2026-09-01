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

Twelve spec files, six WordPress instances (config is compile-time PHP constants, so each mode is its own container), one Keycloak realm.

| Spec | Instance | Proves |
|---|---|---|
| `sso-login` | 8090 default | JIT provisioning with the mapped role; **role re-sync** on a second login after the IdP group changes (same account, not re-provisioned) |
| `settings-ui` | 8090 | The real `src/admin.php` screen: env-locked vs editable fields, real Settings API save + reload, `hide_login_link` changes `wp-login.php` |
| `malformed-response` | 8090 | A captured real Keycloak response with a flipped signature byte is rejected; garbage input renders a handled `wp_die()` page; a consumed response cannot be replayed |
| `kill-switch` | 8093 | No SSO link, `/sso/login` does not redirect, local login still works, admin banner renders |
| `force-mode` | 8092 | `wp-login.php` redirects to the IdP with no local form; a real login completes; a direct credential POST never lands |
| `multisite` | 8094 network | Real network install: `CMS-Super` grants super admin on first login, `CMS-Editors` gets editor network-wide, leaving the group revokes super admin on the next login on the same account |
| `ui-configured-idp` | 8095 (no env) | Pasting IdP metadata into upstream's settings screen makes SSO work end to end - the paste-box path, not env config |
| `sp-signed-requests` | 8096 | AuthnRequests carry a Signature, and a signed login completes against a Keycloak client that requires one |
| `logout` | 8090 | Logout ends the WP session and lands on the home page, not the IdP |
| `cli-and-abilities` | 8090/8093/8095 | `wp vip-saml status` on a valid, a kill-switched, and a WP_Error config; the `vip-simple-saml/status` ability is registered in core and executes; anonymous REST access is refused |
| `telemetry` | 8090 | `user_provisioned` and `login` events fire with the documented PII-free properties (via `fixtures/mu-telemetry-stub.php`) |
| `2fa-interplay` | 8090 | Platform 2FA enforcement still challenges an SSO user; `wpcom_vip_is_two_factor_forced => false` lifts it (via `fixtures/mu-2fa-stub.php`, a model of the documented mechanism, not VIP's real mu-plugin) |

Building these found real plugin bugs, each fixed in the same commit as the spec that caught it: `wp vip-saml status` fataled on a WP_Error config; the ability was registered on the feature plugin's hook name, never core's, so it had never been registered on real WordPress; and neither the login audit line nor the login telemetry event had ever fired for an SSO login, because upstream's sign-on never fires `wp_login` (both now hook `set_logged_in_cookie`).

Specs are idempotent against an already-running stack (`run.sh --keep`, then `composer test:e2e` repeatedly): each one pins the Keycloak group membership and WordPress state it depends on rather than assuming a pristine realm.

Not covered: cross-site delegation between network sites (needs a second subsite and the SAMLResponse-forwarding form flow), and certificate rotation at the IdP (a unit test covers `x509certMulti` in `build_idp_metadata_xml()`; Keycloak's single active signing key makes a live rotation impractical here).

## Fixtures

`keycloak/realm-export.json` defines four test users (`editor-user`, `reviewer-flow-user`, `network-admin-user`, `telemetry-user`) and three groups (`CMS-Editors` -> `editor`, `CMS-Reviewers` -> `subscriber`, `CMS-Super` -> network `superadmin` on the multisite instance only, wired via the per-instance `VIP_SAML_ROLE_MAP` values in `run.sh`). Add users/groups here for new test scenarios; keep each test's user distinct from other tests' so runs don't interfere with each other's state.

`fixtures/` holds the mu-plugin stand-ins mounted into specific instances: a Telemetry library stub, a 2FA-enforcement model, and a multisite port shim that works around `localhost:8094` being a port-suffixed site domain (upstream's cross-site check parses the host without the port; real VIP hostnames never carry one). Test fixtures only - never deployed.
