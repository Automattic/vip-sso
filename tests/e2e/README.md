# End-to-end tests

A real SP-initiated SAML login round trip against a real IdP - not stubs. `docker compose up` brings up MySQL, a live Keycloak realm (`keycloak/realm-export.json`), and a live WordPress instance with this plugin mounted and active. Playwright drives a real browser through the actual login flow, and the actual vendored `php-saml` library verifies a real signed assertion from Keycloak.

## Run it

```bash
bash tests/e2e/run.sh
```

From a clean start, this: starts MySQL + Keycloak, waits for Keycloak, stages a second realm signing key for the rotation scenario, reads the active and staged signing certs from the admin API and the SSO URL from the descriptor (Keycloak regenerates keys on every realm import, so nothing is baked in), starts all WordPress instances with those values wired in as `VIP_SAML_*` constants, installs WP core + activates the plugin on every instance in parallel via WP-CLI, then runs the Playwright suite. Tears everything down after. Pass `--keep` to leave the containers running (useful for debugging - WordPress is then reachable at `http://localhost:8090` (and the other instances on 8092-8098), Keycloak's admin console at `http://localhost:8091` with `admin`/`admin`; each WordPress instance's local administrator is `e2e-admin`/`e2e-admin-pass`, because VIP's platform code refuses logins for the username `admin`).

`bash tests/e2e/run.sh --no-tests` brings the same stack up and stops before the suite, leaving it running. The docs screenshot script uses it (`composer docs:screenshots:stack`; see `docs/guides/images/README.md`).

Or, against an already-running stack (e.g. `bash tests/e2e/run.sh --keep` from a prior run):

```bash
composer run test:e2e
```

`composer run test` runs both `test:unit` (fast, no infra, what CI's main `test` job runs) and `test:e2e` (needs the stack up first - CI's separate `e2e` job runs `run.sh` directly, which brings its own stack up).

## What it actually proves, not just "login works"

Thirty-one spec files, eight WordPress instances (config is compile-time PHP constants, so each mode is its own container), one Keycloak realm, and one mock of the VIP Public API.

| Spec | Instance | Proves |
|---|---|---|
| `sso-login` | 8090 default | JIT provisioning with the mapped role; **role re-sync** on a second login after the IdP group changes (same account, not re-provisioned) |
| `settings-ui` | 8090 | The real `src/admin.php` screen: env-locked vs editable fields (a locked role map disables its Remove and Add mapping buttons too), the section description names SSO Configuration where it renders, real Settings API save + reload, `hide_login_link` changes `wp-login.php` |
| `malformed-response` | 8090 | A captured real Keycloak response with a flipped signature byte is refused for its signature (asserted on the reason, posted to the exact ACS URL); garbage input renders a handled `wp_die()` page; a consumed response replayed to the exact ACS URL is refused with 403 by the plugin's own assertion-ID tracking (php-saml and upstream have none) |
| `replay-race` | 8090 | One genuine Keycloak response, captured unused, posted 8 times at once from separate contexts: exactly one signs in and the other 7 are refused as replays (the atomic replay store) |
| `kill-switch` | 8093 | No SSO link, `/sso/login` does not redirect, local login still works, admin banner renders |
| `force-mode` | 8092 | `wp-login.php` redirects to the IdP with no local form; a real login completes; a direct credential POST never lands |
| `dashboard-env-vars` | 8092 | VIP Dashboard environment variables through the real `vip_get_env_var()` (the `e2e-dashboard-env` fixture defines `VIP_ENV_VAR_*` constants from a request header, as the platform does): `WPVIP_SSO_KILL_SWITCH=true` turns forced SSO off without a deploy; `WPVIP_SSO_FORCE=false` does not outrank a `VIP_SAML_FORCE` constant |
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
| `cli-and-abilities` | 8090/8093/8095 | `wp vip-sso status` on a valid, a kill-switched, and a WP_Error config; the `vip-sso/status` ability is registered in core and executes; anonymous REST access is refused |
| `telemetry` | 8090 | The real VIP Telemetry library accepts both events (Tracks validation, user identity derived) and the captured HTTP batch to Tracks carries the documented PII-free properties (`fixtures/client-mu-telemetry-capture.php` intercepts the request) |
| `2fa-interplay` | 8090 + 8093 | VIP's real forced-2FA code: a SAML administrator keeps full access, a password administrator on the same site is downgraded with the platform notice, the kill switch leaves enforcement to the platform, and the documented off-switch lifts it (`fixtures/client-mu-2fa-switch.php` only turns the platform's local-testing filter on) |
| `forced-alt-auth` | 8092 + 8090 | Forced SSO cannot be sidestepped: an application password does not authenticate to REST and XML-RPC is off on the forced instance, while the same application password still works on the optional one |
| `support-access` | 8092 + 8090 | A VIP Support account made by the real `wp vipsupport create-user` signs in with a password under forced SSO through the (simulated) Automattic proxy; an ordinary account with the right password is refused; unproxied requests and the setting switched off still go to the IdP; the proxy does not reopen application passwords; the settings checkbox defaults on and saves |
| `forged-logout-response` | 8090 | A forged, unsigned LogoutResponse sent to `/sso/sls` with a signed-in user's cookies does not end that session |
| `open-redirect` | 8094 network | Cross-site delegation refuses every open-redirect evasion tried (userinfo confusion, lookalike hosts, schemes, encodings) and still forwards to the one allowlisted host |
| `role-escalation` | 8095 | `sanitize_settings()`, run against the live site's real roles, drops a `superadmin` role-map value and default role and keeps the legitimate row |
| `status-ability-idor` | 8094 network + `sub.localhost:8094` | The `vip-sso/status` ability refuses a subsite-only administrator the network-tier config, still serves a network super admin, and refuses anonymous REST access |
| `xxe-soap-sls` | 8096 | Hostile SOAP logout envelopes (an entity bomb, a `file://` external entity) are refused quickly without expanding entities or leaking file content, and the endpoint keeps working |
| `signature-transform-dos` | 8090 | A SOAP logout and a sign-in response, each signed with an XPath filter transform over a 20,000-element body, are refused with 400 in under 3 s, before the transform runs: the SOAP logout with the uniform SOAP fault (`The logout request was refused. ...`), the sign-in with `The sign-in response could not be accepted.` |
| `dashboard-config-source` | 8097 (no IdP config) + `dashboard-mock` | `src/dashboard.php` against a mock VIP Public API: `wp vip-sso sync` refuses with `not_configured` and `kill_switch`, refuses a redirecting API as `api_redirected` without the token ever reaching the redirect target, then succeeds (named read-only queries, bearer token, paged role query) and the snapshot alone supplies the IdP; `wp vip-sso status` `dashboard_*` rows; Dashboard SSO enforcement toggles forced SSO; the settings screen's "VIP Dashboard" row; real Keycloak logins through the synced IdP with the role source in fallback (group map wins) and authoritative (Dashboard wins, and fallback restores on the next login) modes, application roles scoped to this site's app, and the default role for users the Dashboard does not know; an API outage fails the sync (`http_500`), keeps the snapshot, and does not affect logins |
| `vip-sso-config` | 8098 | `VIP_SSO_CONFIG` on a real instance: the array beats the individual `VIP_SAML_*` constants key by key, keys it lacks (or carries empty) fall through to the constants; a real login (username NameID) takes its email, first and last name from the array's `attribute_map` and its role from the array's `role_map`, and an unmapped user gets the array's default role |
| `network-settings` | 8094 network | Network Admin -> Settings: the VIP SSO fields save through the `siteoptions` path (`Admin\save_network_settings()`) as a network option, persist across a reload, and revert; a POST without the nonce saves nothing |
| `role-map-help-text` | 8097 | The Role mapping help text says roles apply on every SSO sign-in, and says mappings are not applied when `VIP_SAML_MANAGE_ROLES` (flipped per request by the env-override fixture) turns role management off |
| `ui-role-mapping` | 8095 | The role-mapping table driven for real ("Add mapping", "Remove", save, reload) plus the default role; new and cloned rows start on "Select a role", not Administrator, and a group saved without a role is reported, not mapped; with JavaScript off a mapping is added through the spare blank row and removed by clearing its group; real Keycloak logins land on the mapped role and, for a user matching no row, on the default role |
| `accessibility` | 8090-8098 + `sub.localhost:8094` | WCAG 2.2 AA: `@axe-core/playwright` (tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22aa`) finds nothing from plugin UI on every settings variant (locked, editable, kill switch, Dashboard, `VIP_SSO_CONFIG`, Network Settings), `wp-login.php`, the plugin's error pages including the replay 403, and the cross-site delegation page; the two documented false positives (core admin bar, the local-only A8C Debug badge) are excluded by rule and node. Beyond axe: accessible names equal the visible labels for VIP SSO and upstream fields, per-row role-map names, focus after Add and Remove, and save errors (an unassignable role, unusable IdP metadata, on Network Settings too) instead of a bare "Settings saved." |
| `ui-force-redirect` | 8095 | "Force Redirect" chosen in upstream's SSO Status field forces SSO (`wp-login.php` goes to the IdP, a real login completes), and switching back restores the login form |
| `audit-log` | 8090 + 8092 + 8094 | The `vip-sso audit` lines as they land in the container logs: `user_provisioned` then `login` on a first SSO login, `login` only on the next, `forced_sso: true` on the forced instance, and `superadmin_granted` / `superadmin_revoked` as a network user joins and leaves the super admin group; no SAML attributes in any line |

SOAP logout signature wrapping (a captured IdP-signed assertion wrapped into a forged LogoutRequest, 0.4.3) has no e2e spec. Its attack coverage is unit-level, on the real vendored php-saml and xmlseclibs: `tests/SoapLogoutWrappingTest.php`. `slo-backchannel` is the end-to-end check that a genuine Keycloak SOAP logout, signed on the LogoutRequest root, is still accepted.

Attack specs must post to the exact URL the IdP posted to (captured live), not a hand-written one: php-saml refuses any other `Destination`, so a test posting to `/sso/verify/` with a trailing slash "passes" without exercising the check it claims to. That is how the replay test hid the absence of replay protection until the rejection reason was asserted.

Building these found real plugin bugs, each fixed in the same commit as the spec that caught it: `wp vip-sso status` fataled on a WP_Error config; the ability was registered on the feature plugin's hook name, never core's, so it had never been registered on real WordPress; and neither the login audit line nor the login telemetry event had ever fired for an SSO login, because upstream's sign-on never fires `wp_login` (both now hook `set_logged_in_cookie`); and no replay protection existed at any layer (now `Security\reject_replayed_assertion()`). Building single logout found that upstream advertises `/sso/sls` in SP metadata with no handler behind it (now `Security\action_sls()`), and that php-saml's own signature validation silently does not apply to the SOAP/POST bindings at all (an embedded `<ds:Signature>`, unlike the HTTP-Redirect binding's detached query-string one, is never checked by `LogoutRequest::isValid()`); a unit test signing with the wrong key also caught a real bug of my own in the same area - the SOAP embedded-signature check's boolean return value was being ignored, checking only for a thrown exception, which would have accepted a request signed with any key at all. Running the real mu-plugins found two more: the platform exempts the whole site from forced 2FA once upstream has a config (now narrowed to SAML sessions), the real Tracks layer rejected every telemetry event for lack of a user identity (now `Telemetry\record_as_user()`), and a custom `is_multisite` event property fataled inside Tracks' typed event DTO, which reserves that name (renamed `multisite`). Closing the remaining coverage gaps found two more: the settings screen's first-ever save of the role-mapping table stored an empty map, because WordPress runs an option's sanitizer twice when the option does not exist yet (`update_option()` hands the sanitized value to `add_option()`, which sanitizes it again) and the second pass discarded the already-converted map (`sanitize_settings()` now re-validates that shape); and the usual way a network user loses super admin (leaving the granting group) left no audit line, since only the rarer "groups sent, nothing mapped" path logged `superadmin_revoked` (both grant and revoke on that path are now audited).

Specs are idempotent against an already-running stack (`run.sh --keep`, then `composer test:e2e` repeatedly): each one pins the Keycloak group membership and WordPress state it depends on rather than assuming a pristine realm.

Not covered: the SAML artifact binding (php-saml does not support it).

## Fixtures

`keycloak/realm-export.json` defines one SAML client per instance (8090, 8092, 8094, 8095, 8096, 8097, 8098; the 8098 client sends a username NameID and the attributes as `mail`/`givenName`/`surname`), four groups, and fifteen test users, all with the password `editor-pass`:

| Group | Mapped to (per-instance `VIP_SAML_ROLE_MAP` in `run.sh` / compose, or the UI) |
|---|---|
| `CMS-Editors` | `editor` (8090, 8094, 8097, 8098's constant), `author` (8098's `VIP_SSO_CONFIG`), `editor` (8095, set by `ui-role-mapping`) |
| `CMS-Reviewers` | `subscriber` (8090, 8098's constant), `author` (8095, set by `ui-role-mapping`) |
| `CMS-Super` | network `superadmin` (8094 only) |
| `CMS-Admins` | `administrator` (8090 only) |

| User | Realm groups | Used by |
|---|---|---|
| `editor-user` | CMS-Editors | most login specs |
| `reviewer-flow-user` | CMS-Editors | `sso-login` (role re-sync) |
| `network-admin-user` | CMS-Super | `multisite` |
| `telemetry-user` | CMS-Editors | `telemetry` |
| `admin-sso-user` | CMS-Admins | `2fa-interplay` |
| `dash-grouped-user` | CMS-Editors | `dashboard-config-source` (Dashboard: `org:admin`) |
| `dash-member-user` | none | `dashboard-config-source` (Dashboard: `org:member`) |
| `dash-app-user` | none | `dashboard-config-source` (Dashboard: `org:viewer`, `app:write` on app 77, `app:admin` on app 99) |
| `dash-nobody-user` | none | `dashboard-config-source` (unknown to the Dashboard) |
| `cfg-mapped-user` | CMS-Editors | `vip-sso-config` |
| `cfg-unmapped-user` | none | `vip-sso-config` |
| `ui-mapped-user` | CMS-Reviewers | `ui-role-mapping` |
| `ui-unmapped-user` | none | `ui-role-mapping`, `ui-force-redirect` |
| `audit-user` | CMS-Editors | `audit-log` |
| `audit-super-user` | CMS-Super | `audit-log` |

Add users/groups here for new test scenarios; keep each test's user distinct from other tests' so runs don't interfere with each other's state.

`fixtures/dashboard-mock.php` is the VIP Public API stand-in (PHP's built-in server in the `dashboard-mock` service, reachable from WordPress at `http://dashboard-mock:8080/graphql` and from specs at `http://localhost:8099`). It answers the two named queries with the live realm's IdP (passed in by `run.sh`) and a two-page member list, records every request it receives with its headers, and has `/__control/` endpoints to switch it to a 500, a 302, or an SSO-enforcing organization. The Dashboard instance takes its `VIP_SAML_DASHBOARD_*` settings as container environment variables; `fixtures/client-mu-env-override.php` lets a spec override one of them per request (an option, applied with `putenv()` before the plugin loads) so the plugin's ordinary `getenv()` path sees it.

Every instance mounts **VIP's real mu-plugins** (`Automattic/vip-go-mu-plugins-built`, pinned in `run.sh`, cloned to `tests/e2e/.vip-mu-plugins/`) at `wp-content/mu-plugins`, with `VIP_GO_APP_ENVIRONMENT=local` and Jetpack skipped, so the plugin meets the platform code it will run under: forced 2FA, Telemetry, the security helpers. `fixtures/` holds client-mu-plugins (loaded by the platform's own loader) mounted into specific instances: a Telemetry HTTP capture, the 2FA local-testing switch, and a multisite port shim that retries bare-host site lookups with `:8094` appended (upstream's cross-site check parses the redirect host without its port; real VIP hostnames never carry one). `fixtures/client-mu-dashboard-env.php` (the `X-E2E-Dashboard-Env` header) acts only when `VIP_SSO_E2E` is defined, which `run.sh` sets for every instance, because the header can switch security settings off. The multisite instance is a subdomain install so cross-site delegation has a real second host (`sub.localhost:8094`, created by `run.sh`). Test fixtures only - never deployed.
