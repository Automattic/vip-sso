# End-to-end tests

A real SP-initiated SAML login round trip against a real IdP - not stubs. `docker compose up` brings up MySQL, a live Keycloak realm (`keycloak/realm-export.json`), and a live WordPress instance with this plugin mounted and active. Playwright drives a real browser through the actual login flow, and the actual vendored `php-saml` library verifies a real signed assertion from Keycloak.

## Run it

```bash
bash tests/e2e/run.sh
```

From a clean start, this: starts MySQL + Keycloak, waits for Keycloak, stages a second realm signing key for the rotation scenario, reads the active and staged signing certs from the admin API and the SSO URL from the descriptor (Keycloak regenerates keys on every realm import, so nothing is baked in), starts all WordPress instances with those values wired in as `VIP_SAML_*` constants, installs WP core + activates the plugin on every instance in parallel via WP-CLI, then runs the Playwright suite. Tears everything down after. Pass `--keep` to leave the containers running (useful for debugging - WordPress is then reachable at `http://localhost:8090`, Keycloak's admin console at `http://localhost:8091` with `admin`/`admin`; each WordPress instance's local administrator is `e2e-admin`/`e2e-admin-pass`, because VIP's platform code refuses logins for the username `admin`).

Or, against an already-running stack (e.g. `bash tests/e2e/run.sh --keep` from a prior run):

```bash
composer run test:e2e
```

`composer run test` runs both `test:unit` (fast, no infra, what CI's main `test` job runs) and `test:e2e` (needs the stack up first - CI's separate `e2e` job runs `run.sh` directly, which brings its own stack up).

## What it actually proves, not just "login works"

Eighteen spec files, six WordPress instances (config is compile-time PHP constants, so each mode is its own container), one Keycloak realm.

| Spec | Instance | Proves |
|---|---|---|
| `sso-login` | 8090 default | JIT provisioning with the mapped role; **role re-sync** on a second login after the IdP group changes (same account, not re-provisioned) |
| `settings-ui` | 8090 | The real `src/admin.php` screen: env-locked vs editable fields, real Settings API save + reload, `hide_login_link` changes `wp-login.php` |
| `malformed-response` | 8090 | A captured real Keycloak response with a flipped signature byte is refused for its signature (asserted on the reason, posted to the exact ACS URL); garbage input renders a handled `wp_die()` page; a consumed response replayed to the exact ACS URL is refused with 403 by the plugin's own assertion-ID tracking (php-saml and upstream have none) |
| `kill-switch` | 8093 | No SSO link, `/sso/login` does not redirect, local login still works, admin banner renders |
| `force-mode` | 8092 | `wp-login.php` redirects to the IdP with no local form; a real login completes; a direct credential POST never lands |
| `multisite` | 8094 network | Real network install: `CMS-Super` grants super admin on first login, `CMS-Editors` gets editor network-wide, leaving the group revokes super admin on the next login on the same account |
| `cross-site-delegation` | 8094 network + `sub.localhost:8094` | A login started on a subsite is verified at the main-site ACS (the network's only SP) and forwarded to the subsite by upstream's auto-submitting form; the user lands signed in on the subsite; a forwarding target outside `VIP_SAML_ALLOWED_HOSTS` is refused |
| `idp-initiated` | 8090 | IdP-initiated SSO: an unsolicited response (no `InResponseTo`, no `RelayState`) from Keycloak's IdP-initiated URL signs the user in and lands on wp-admin |
| `cert-rotation` | 8090 + 8092 | Live IdP key rotation: `run.sh` stages a second realm key and wires its cert in as `VIP_SAML_IDP_CERT_NEW` on 8090 only; the spec promotes it to active at Keycloak, 8090 keeps accepting logins, 8092 (active cert only) rejects the rotated signature, then the realm is restored |
| `ui-configured-idp` | 8095 (no env) | Pasting IdP metadata into upstream's settings screen makes SSO work end to end - the paste-box path, not env config |
| `sp-signed-requests` | 8096 | AuthnRequests carry a Signature, and a signed login completes against a Keycloak client that requires one |
| `logout` | 8090 | SP-initiated single logout: logging out of WordPress sends the IdP a LogoutRequest, the IdP answers at `/sso/sls`, the user lands on home, and the IdP session is gone (SSO asks for credentials again) |
| `slo-idp-initiated` | 8090 + 8092 | IdP-initiated single logout: an unsigned LogoutRequest to `/sso/sls` is refused with 400 and ends nothing; a logout at another SP makes Keycloak front-channel a signed LogoutRequest here and the session ends |
| `slo-backchannel` | 8096 | SOAP back-channel logout against Keycloak's real SOAP client (front-channel off, a SOAP logout URL pointed at the `wordpress-signed` container): an administrator ending a session via Keycloak's admin API (no browser) ends the WordPress session; a forged unsigned SOAP request is refused with a SOAP fault and ends nothing |
| `encrypted-assertions` | 8096 | The IdP encrypts assertions to the SP certificate: login works, the response carries no plaintext identity; with `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` a plaintext assertion from the same client is refused |
| `cli-and-abilities` | 8090/8093/8095 | `wp vip-saml status` on a valid, a kill-switched, and a WP_Error config; the `vip-simple-saml/status` ability is registered in core and executes; anonymous REST access is refused |
| `telemetry` | 8090 | The real VIP Telemetry library accepts both events (Tracks validation, user identity derived) and the captured HTTP batch to Tracks carries the documented PII-free properties (`fixtures/client-mu-telemetry-capture.php` intercepts the request) |
| `2fa-interplay` | 8090 + 8093 | VIP's real forced-2FA code: a SAML administrator keeps full access, a password administrator on the same site is downgraded with the platform notice, the kill switch leaves enforcement to the platform, and the documented off-switch lifts it (`fixtures/client-mu-2fa-switch.php` only turns the platform's local-testing filter on) |

Attack specs must post to the exact URL the IdP posted to (captured live), not a hand-written one: php-saml refuses any other `Destination`, so a test posting to `/sso/verify/` with a trailing slash "passes" without exercising the check it claims to. That is how the replay test hid the absence of replay protection until the rejection reason was asserted.

Building these found real plugin bugs, each fixed in the same commit as the spec that caught it: `wp vip-saml status` fataled on a WP_Error config; the ability was registered on the feature plugin's hook name, never core's, so it had never been registered on real WordPress; and neither the login audit line nor the login telemetry event had ever fired for an SSO login, because upstream's sign-on never fires `wp_login` (both now hook `set_logged_in_cookie`); and no replay protection existed at any layer (now `Security\reject_replayed_assertion()`). Building single logout found that upstream advertises `/sso/sls` in SP metadata with no handler behind it (now `Security\action_sls()`), and that php-saml's own signature validation silently does not apply to the SOAP/POST bindings at all (an embedded `<ds:Signature>`, unlike the HTTP-Redirect binding's detached query-string one, is never checked by `LogoutRequest::isValid()`); a unit test signing with the wrong key also caught a real bug of my own in the same area - the SOAP embedded-signature check's boolean return value was being ignored, checking only for a thrown exception, which would have accepted a request signed with any key at all. Running the real mu-plugins found two more: the platform exempts the whole site from forced 2FA once upstream has a config (now narrowed to SAML sessions), the real Tracks layer rejected every telemetry event for lack of a user identity (now `Telemetry\record_as_user()`), and a custom `is_multisite` event property fataled inside Tracks' typed event DTO, which reserves that name (renamed `multisite`).

Specs are idempotent against an already-running stack (`run.sh --keep`, then `composer test:e2e` repeatedly): each one pins the Keycloak group membership and WordPress state it depends on rather than assuming a pristine realm.

Not covered: the SAML artifact binding (php-saml does not support it).

## Fixtures

`keycloak/realm-export.json` defines four test users (`editor-user`, `reviewer-flow-user`, `network-admin-user`, `telemetry-user`) and three groups (`CMS-Editors` -> `editor`, `CMS-Reviewers` -> `subscriber`, `CMS-Super` -> network `superadmin` on the multisite instance only, wired via the per-instance `VIP_SAML_ROLE_MAP` values in `run.sh`). Add users/groups here for new test scenarios; keep each test's user distinct from other tests' so runs don't interfere with each other's state.

Every instance mounts **VIP's real mu-plugins** (`Automattic/vip-go-mu-plugins-built`, pinned in `run.sh`, cloned to `tests/e2e/.vip-mu-plugins/`) at `wp-content/mu-plugins`, with `VIP_GO_APP_ENVIRONMENT=local` and Jetpack skipped, so the plugin meets the platform code it will run under: forced 2FA, Telemetry, the security helpers. `fixtures/` holds client-mu-plugins (loaded by the platform's own loader) mounted into specific instances: a Telemetry HTTP capture, the 2FA local-testing switch, and a multisite port shim that retries bare-host site lookups with `:8094` appended (upstream's cross-site check parses the redirect host without its port; real VIP hostnames never carry one). The multisite instance is a subdomain install so cross-site delegation has a real second host (`sub.localhost:8094`, created by `run.sh`). Test fixtures only - never deployed.
