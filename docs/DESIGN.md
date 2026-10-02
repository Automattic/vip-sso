# Design: VIP SSO

## Problem

Native SAML SSO for wp-admin is a seven-year-old customer ask (P2s from 2019 and 2026). A PubSec customer (identity intentionally not named here; ask the FDE team) had a security incident rooted in a third-party SAML plugin and then ran a competitor's SSO tooling on our platform as a workaround. The Solutions Engineering "Well-Walked Path" guides prove the demand pre-sale (a PubSec RFP), but there is no first-party, supported artifact to hand a customer. Public sector treats this as table stakes, and expects to configure it from a settings screen, not a YAML file.

## Approach

Wrap, do not fork. `humanmade/wp-simple-saml` is the de facto standard on VIP already (it ships VIP-aware code like the `rri_flush_rules` call), it is GPL, actively maintained (0.5.5, Jan 2026), ships its own point-and-click admin UI, and every behavior we need is exposed through public filters.

```
vip-sso.php          entry: load vendor autoloader, upstream plugin, VIP layer
src/namespace.php            bootstrap + env/setting helpers + network mode
src/config.php               config pipeline (see below)
src/security.php             force SSO, kill switch, allowed hosts, audit logging
src/users.php                attribute mapping + role mapping (UI or env driven)
src/admin.php                VIP SSO settings section (role map table, etc.)
src/dashboard.php            VIP Dashboard config source (org IdP + role sync)
src/class-cli.php            wp vip-sso status / sync diagnostics
bin/check-upstream-contract.php   CI gate for upstream bumps
vendor/humanmade/wp-simple-saml   pinned upstream, NEVER edited
```

## Configuration model

Three surfaces, strict precedence: **kill switch > env vars / constants > VIP Dashboard > settings screens > defaults.** The Dashboard tier is inert unless `src/dashboard.php` is configured, so a site that does not use it sees the original two surfaces and the original order.

- The settings screens are the primary surface. Upstream already provides IdP metadata paste, SSO status (disabled / login link / forced), role management toggle, delegation hosts, and a validation panel. The VIP SSO section adds what upstream has no UI for: the role mapping table, profile attribute fields, default role, multisite auto-add, login-link visibility.
- Env vars/constants pin any value for config-as-code organizations. Pinned fields render disabled in the UI with a lock note, and an "Environment overrides" row lists everything pinned, so the screen never lies about what the site will do.
- Secrets (SP private key) have no UI on purpose. Keys do not belong in the database of the system they protect.

## Filter topology (why every priority is what it is)

Upstream's admin layer registers `wpsimplesaml_config`, `wpsimplesaml_force`, and `wpsimplesaml_manage_roles` callbacks at priority 10 that REPLACE the incoming value (they rebuild from the UI options and ignore what earlier filters returned). Any layer that wants to override the UI must therefore run at priority > 10. The v0.1 prototype ran at priority 5 and would have been silently clobbered on every site with the admin UI active; a regression test now pins the correct ordering.

The VIP layer attaches:

- `wpsimplesaml_idp_metadata_xml_path` @10: env metadata file path wins; upstream's UI then shows "Managed via code" in the paste box (upstream's own behavior).
- `wpsimplesaml_idp_metadata` @10: explicit env IdP values override parsed metadata. Runs inside upstream's builder, so the UI validation panel reflects it.
- `wpsimplesaml_config` @20 (`Config\finalize`): after upstream's builder. Falls back to a fully env-built config when the UI is empty or its metadata failed to parse; hardens everything (strict mode on, debug off, SP certs merged); returns `[]` when the kill switch is on. `Config\enforce_kill_switch` @`PHP_INT_MAX`, registered after `observe_final()`, returns `[]` again whatever a filter at a lower priority supplied. Best effort: a filter at `PHP_INT_MAX` added after VIP SSO bootstraps runs after it and keeps its config; the request-level refusal under "The kill switch is absolute" is the control.
- `wpsimplesaml_config` @`PHP_INT_MIN` (`Config\open_build`) and @`PHP_INT_MAX` (`Config\observe_final`): change nothing. `finalize()` records what it decided into the build `open_build()` opened; `observe_final()` compares the final config with that record and writes `assertion_signing_disabled` or `strict_mode_disabled` (name `wpsimplesaml_config_late`) when a later filter turned signing or strict mode off. A stack of builds keeps a filter that builds the config again from overwriting the outer record. Best effort against mistakes, not hostile code: `remove_filter()`, a later `PHP_INT_MAX` callback, or settings built outside the chain bypass it.
- `wpsimplesaml_force`, `wpsimplesaml_log_in_link`, `wpsimplesaml_manage_roles`, `wpsimplesaml_map_role`, `wpsimplesaml_attribute_mapping`, `wpsimplesaml_add_users_to_site`, `wpsimplesaml_allowed_hosts` @20: env wins when set, otherwise the UI value passes through untouched.
- `wpsimplesaml_network_activated` @10: upstream detects network activation via the plugins table, which is always false for mu-plugins; we default multisite to network mode (one IdP, one settings screen, cross-site delegation) with `VIP_SAML_NETWORK_MODE=false` as the escape hatch.
- `wpsimplesaml_idp_metadata_xml` @10 (`Config\idp_metadata_xml`): synthesizes IdP metadata XML from env values. Upstream's response verification validates with the `instance()` Auth object, which is built through the `wpsimplesaml_config` chain, so `harden()`, `finalize()`, and every later filter govern sign-in. It also calls `Admin\get_config()` directly, only to refuse on a `WP_Error` (`invalid-config`) and to take the host it checks the response's `Destination` against from upstream's `sso_sp_base` option, not from the chain. That direct call parses the IdP XML unconditionally, so an env-only deployment needs this carrier or every verify fails with `invalid-config` after a successful redirect.
- `wpsimplesaml_match_user` @5 (`Security\reject_replayed_assertion`): assertion replay protection. php-saml validates signature, audience, destination and time window but records nothing about assertions it has accepted, and upstream adds nothing, so a captured response replayed to the exact ACS URL inside its validity window opens a second session. Each accepted assertion ID is claimed with `add_option()` in the main site's options table (autoload off, kept until its `NotOnOrAfter`, at least a minute and at most a day) and a repeat dies with 403 before any matching, creation, or sign-in. The claim is the insert itself: the unique index on `option_name` lets exactly one of several concurrent copies win, and a database row is not evicted the way an object-cache entry is. Expired rows are laid out as a database transient pair and removed hourly by core's `delete_expired_transients( true )`.
- `wpsimplesaml_match_user` @20 (`Users\reapply_roles_on_login`): pass-through used for its side effect - re-applying role mapping to an existing account on every login. On multisite, network-wide roles are applied inline for a time budget, the rest on cron from a recorded cursor, and skipped when the user's roles, the network's sites, and any outside role change are all unchanged since the last complete fan-out (`Users\apply_network_roles()`, load test S3). Honours a `$user` an earlier callback already resolved.
- `wpsimplesaml_user_created` @10 (`Users\on_user_created`): replaces upstream's own `map_user_roles()` binding (removed at `plugins_loaded`) so account creation and later logins apply roles through one implementation.
- `wpsimplesaml_match_user` @1 (`Security\note_saml_authentication`), `attach_session_information` (`Security\attach_saml_session_flag`), `wpcom_vip_use_custom_sso` (`Security\custom_sso_for_platform_2fa`): platform 2FA interplay. VIP exempts a whole site from forced 2FA once upstream has a config; these narrow the exemption to sessions that came through SAML. See `docs/2FA-INTERPLAY.md`.
- `wpsimplesaml_action_sls` (`Security\action_sls`), `login_form_logout` (`Security\remember_saml_session_for_logout`), `wp_logout` @5 (`Security\single_logout_at_idp`), `set_logged_in_cookie` (`Security\index_name_id`): single logout at `/sso/sls`, both directions, both bindings - HTTP-Redirect (the browser front channel; upstream advertises this URL in SP metadata and registers nothing for it) and SOAP (the back channel: a server-to-server call with no browser, Keycloak's default for a SAML client). Unsigned messages are refused before php-saml/the plugin acts on them - a detached `?Signature=` query parameter on the redirect binding, an embedded `<ds:Signature>` on the SOAP binding (upstream's own validation only ever checks the former). `index_name_id()` maintains a persistent NameID-to-account index so a back-channel request, which carries no session to fall back on, can still find the right account.
- `set_logged_in_cookie` @10/@20 (`Security\audit_login`, `Telemetry\track_login`): the login audit line and telemetry event. Not `wp_login`, which upstream's SSO sign-on never fires. Cookie refreshes for the already-signed-in user are skipped.
- `wp_abilities_api_categories_init` / `wp_abilities_api_init` (`Abilities\*`): core's Abilities API hook names (WP 6.9+).

## Distribution: standalone plugin

This ships as a standalone WordPress plugin (`composer.json` type `wordpress-plugin`; install as a regular plugin or a client mu-plugin, per `docs/INSTALL.md`). It is not distributed through the Integrations Center. Two artifacts from an earlier IC-bound plan are kept because they still do useful work, and no more than that:

- `integration.json` is the internal config-key reference (key -> constant -> type -> secret flag); `tests/IntegrationContractTest.php` asserts it, `src/`, and `platform/class-vip-sso-integration.php` agree about every constant, so a key cannot drift between the three.
- `VIP_SSO_CONFIG` (`src/namespace.php`, `config_value()`) lets a host deliver every setting as one PHP array constant, ahead of per-key constants and env vars; empty values fall through. Harmless when unset.

`src/telemetry.php` uses the mu-plugins `Automattic\VIP\Telemetry\Telemetry` library when present (prefix `vip_simple_saml_`), guarded by `class_exists` so standalone deployments and unit tests no-op; two events, both PII-free (`login`, `user_provisioned`). `src/abilities.php` registers two read-only abilities on core's `wp_abilities_api_init` (WP 6.9+): `vip-sso/status`, the twin of `wp vip-sso status`, and `vip-sso/preflight`, which returns `Preflight\run()`'s report exactly as `wp vip-sso preflight --format=json` prints it. Both are secret-free and share one gate, `can_read_sso_diagnostics()` (`manage_options`, or `manage_network_options` in network mode); deliberately no mutating abilities, which `tests/StaticGuardsTest.php` (R15) holds to exactly these two. `VIP_SAML_KILL_SWITCH` is never delivered through any config array or constant: it stays env-var-only so it is flippable when delivered config is itself the failure.

## The VIP Dashboard as a config source

`Organization.identityProviders` in the VIP Public API is the same object this plugin configures by hand: `entryPoint`, `issuer`, `certificate`, and `secondaryCertificate`. The Dashboard stores its own SAML validation settings in Parker's database and exposes them only through the `setIdentityProviderValidations` mutation, which this plugin never calls, so the plugin cannot read them (checked against `Automattic/vip-go-api` at `230ee9e`, 2026-10-01). `Organization.enforceSSOAccess` is `VIP_SAML_FORCE`. An organization that has configured SSO for the Dashboard has therefore already told VIP everything this plugin needs, and asking a customer to type it a second time into wp-admin is a source of drift, not a feature.

The Dashboard is a **service provider**, not an identity provider: it consumes SAML from the customer's IdP and issues no assertions, and the schema exposes no relying-party OAuth/OIDC endpoint. So nothing here federates to the Dashboard. WordPress and the Dashboard become two SPs of one trust root, which is ordinary SAML, and this module is the thing that stops the customer configuring that root twice.

`src/dashboard.php` therefore contributes **configuration**, never authentication. Three constraints follow, each with a test that fails if it stops holding:

1. **Authentication must not depend on the Public API.** `config_source()` and `mapped_roles()` are the only functions on a login path and both read a stored snapshot; `refresh()` is the only function that opens a socket, and it runs on cron or from `wp vip-sso sync`. A Dashboard incident degrades authorization to last-known-good and leaves logins untouched. The snapshot is an option rather than a transient on purpose: an expiring cache takes SSO config down the first time a refresh fails.
2. **Read-only.** The schema offers `setUserOrganizationRole`, `setUserApplicationRoles`, and `saveIdentityProvider`; calling any of them from a site would make WordPress a writer to the organization's identity records and turn a mapping bug into a permissions incident. `graphql()` refuses a mutation document, and `DashboardTest::test_module_contains_no_mutations()` reads the file with comments stripped to prove none appears in executable code.
3. **Below env, above the UI.** Values arrive through `vip_simple_saml_config_source`, a filter `env()` consults only after constants and environment variables have produced nothing, and before the caller's default (which is usually the settings-screen value). `VIP_SAML_KILL_SWITCH` is excluded at both ends: `env()` refuses to source it, and the module's `sourced_keys()` does not list it. A remote system that could assert a kill switch could also fail to.

Roles are the genuinely new capability, and the deliberate choice there is that **absence is not evidence**. A user with no VIP role assignment contributes nothing and keeps whatever the IdP group mapping gave them. The alternative - treating an empty result as "demote" - would make every stale or truncated sync a lockout, which is the same reasoning that governs `revoke_superadmin_on_explicit_empty()` in `src/users.php`.

Membership is paged and indexed at sync time rather than looked up per login, because a per-login lookup is exactly the thing constraint 1 forbids. Very large organizations are truncated at `USER_PAGE_LIMIT` pages and the snapshot records that, so `wp vip-sso status` reports a partial index instead of silently under-provisioning people.

This is Phase 3 arriving early in a smaller form: the rollout plan below describes graduating to org-level config delivered by GOOP metas, and the `IdentityProvider` record is that org-level config, read directly. When the integration does graduate, this module is what the GOOP path replaces or feeds.

## The update-safety contract

The base must be updatable without breaking the VIP layer:

1. **Pinning.** Upstream is a composer dependency locked to a tag. No copy-paste vendoring, no drift.
2. **Hooks-only coupling.** The VIP layer references upstream exclusively through public hooks plus two structural facts (the `sso` rewrite endpoint, the bootstrap/instance functions). No upstream internals, no overrides.
3. **Contract check.** `bin/check-upstream-contract.php` scans the vendored upstream for the 12 hooks and 4 structural features in use; CI fails if any disappear.
4. **Canary.** CI runs the contract check against upstream `main` (non-blocking) so breakage is visible before it is ever pinned.
5. **Escape valve.** Missing behavior becomes an upstream PR, at worst a temporary runtime shim in `src/`. Patching `vendor/` is prohibited.

## Security decisions

- **`strict => true` always**, forced in `harden()` regardless of source. Non-negotiable in php-saml; rejects unsigned/misaddressed responses. Debug likewise forced off.
- **No in-band break-glass.** No token or query-string bypass around forced SSO. Recovery is flipping `VIP_SAML_KILL_SWITCH` or `VIP_SAML_FORCE` via VIP Dashboard env vars, which authenticate independently of WordPress. This is the lesson of a prior third-party SAML plugin security incident on VIP (customer identity intentionally not named here; ask the FDE team for context): the SSO layer itself must not carry a second, weaker door. A red admin banner shows whenever the kill switch is on.
- **VIP Support is not a break-glass.** Under forced SSO, `src/support.php` lets active, verified VIP Support accounts (created by the platform's own `wp vipsupport create-user`) sign in with a password, and only on requests VIP's edge marks as Automattic-proxied (`A8C_PROXIED_REQUEST`). Nothing a client sends can turn it on, the platform already treats the proxy as those accounts' second factor, every other account is refused, and application passwords stay closed. The customer controls it: the VIP Support access checkbox (default on) or `VIP_SAML_ALLOW_VIP_SUPPORT=false`. The reverse path is shut unconditionally: SAML can never sign in to a support account.
- **The kill switch is absolute.** One lever, total. While it is on, `Security\block_sso_request_when_killed()` refuses every `/sso/` request at `parse_request` (`PHP_INT_MIN`), before upstream's endpoint at `template_redirect` 9 builds a config: 503, one fixed text, and a `kill_switch_blocked` audit line naming the action only. The same refusal runs first on each `wpsimplesaml_action_*` hook, forced SSO's `wp_authenticate` redirect is unhooked so a late `wpsimplesaml_force` filter cannot reach the IdP, no SP-initiated logout request is sent, and `Config\enforce_kill_switch` returns `[]` at `PHP_INT_MAX`. That last step is best effort: a site filter at `PHP_INT_MAX` added after VIP SSO bootstraps runs after it and keeps its config, which upstream's `instance()` can then build, and every SSO request still refuses it. VIP SSO's own readers therefore check the switch directly: `Security\saml_auth()` is false, `Preflight\build_config()` builds no config, so `wp vip-sso status` and the status ability report none, and `Security\custom_sso_for_platform_2fa()` answers `false` for every session, so an SSO session that started before the switch was flipped loses the platform 2FA exemption. Password login is untouched. Code that calls php-saml itself, outside WP Simple SAML's endpoints, is not covered; any code on the site can already do that.
- **Secrets in env only.** SP private key never in repo or DB. IdP metadata XML is public info and may be committed or pasted.
- **Audit lines** for logins and JIT provisioning, structured, PII-minimal (no SAML attributes logged), landing in VIP Logstash. Logins hook `set_logged_in_cookie`, not `wp_login`: upstream's SSO sign-on never fires `wp_login`, so a `wp_login` hook silently recorded only local password logins (found by the e2e telemetry spec).
- **SSO endpoints send no-cache headers** before upstream handles them.

## Known limitations (documented, not hidden)

- ~~Role mapping applies at user creation only~~ **Fixed, self-contained.** `Users\reapply_roles_on_login()` rides the existing `wpsimplesaml_match_user` filter (fires on every authentication, already carries the SAML attributes) to re-apply role mapping on every login. No upstream change needed. An upstream `wpsimplesaml_user_login` hook would let the ported role-application code retire; not pursued.
- ~~No Single Logout (SLO). Upstream registers an `sls` endpoint URL in SP metadata but logout ends the WP session only.~~ **Fixed.** See the next item.
- ~~No single logout~~ **Fixed.** IdP-initiated (`/sso/sls`, signed LogoutRequests only, ends every session of the named user) and SP-initiated (LogoutRequest sent on `wp_logout` for SAML sessions when the IdP advertises an SLO URL). Encrypted assertions are decrypted automatically once an SP key exists; `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` enforces them.
- ~~Two Factor interplay~~ **Fixed and documented.** `docs/2FA-INTERPLAY.md`, grounded in the platform's `two-factor.php` and proven by the e2e suite running VIP's real mu-plugins: the platform exempts the whole site once upstream has a config; `Security\custom_sso_for_platform_2fa()` narrows that to SAML sessions.
- ~~No e2e IdP round-trip in CI yet~~ **Fixed.** `tests/e2e/` - a real Keycloak realm and a real WordPress instance, not stubs. Runs in CI (`.github/workflows/ci.yml`, `e2e` job) and locally (`bash tests/e2e/run.sh`, or `composer test:e2e` against an already-running stack). Building this surfaced a real bug this same session, now also fixed: upstream's response-verification path (`process_response()`) validates with the chain-built `instance()`, but also calls `Admin\get_config()` directly as an error gate, and that direct call parses the IdP XML unconditionally - an env-only deployment (no UI-pasted metadata) could redirect to the IdP fine and then fail every verify with `invalid-config`. See `src/config.php`'s `idp_metadata_xml()`.
- The role-map UI stores one role per group; multi-role and network/sites syntax remain env/filter territory (rendered read-only in the table when present).
- When `finalize()` declines because nothing is configured, a `wpsimplesaml_config` filter after priority 20 that returns its own full config is used unhardened, with no audit line, and preflight reports `signature_policy: skip`. Documented in `docs/guides/audit-log.md` Limitations. A possible later step: log a literal `config_supplied_after_finalize` when the frame is empty and the final config is a non-empty array. ~~The kill switch had the same gap (008-R2-3, QA-050-1).~~ **Fixed in 0.5.0:** see "The kill switch is absolute" above.

## Rollout plan

1. **Phase 0 (done):** working layer with UI-first configuration, env override layer, contract-gated upstream pinning, unit tests, docs (INSTALL / CONFIGURATION / USER-GUIDE).
2. **Phase 1 (next):** ping smithjw1 / IC owners per Integrations Center strategy before positioning as official. `tests/e2e/` already validates against a containerized IdP (Keycloak) locally and in CI; pilot as a `client-mu-plugins` deployment with one design partner still needs `vip dev-env` specifically. The leading pilot candidate (identity intentionally not named here; ask the FDE team) already migrated off a compromised third-party SAML plugin and is motivated to adopt a VIP-owned one. Okta and Entra ID first.
3. **Phase 2:** hardening. ~~E2e CI against a real IdP container~~ done (`tests/e2e/`). ~~2FA guidance~~ done (`docs/2FA-INTERPLAY.md`). A self-review is done (`docs/SECURITY-REVIEW.md`); the formal mandatory-before-PubSec-positioning review it is not a substitute for is still outstanding.
4. **Phase 3:** graduate to a VIP Integration (mu-plugins layer, GOOP-activated, org-level config) per IC strategy, at which point this stops being a per-customer install and becomes a checkbox. The settings screens carry over unchanged; GOOP-delivered config replaces the env layer as the code-side override. Scoped in [PHASE-3.md](PHASE-3.md), which also records the finding that the `org` config section carries `status` and no `config` payload today - the one thing standing between the rollout line above and the mechanism that would implement it.

## Alternatives rejected

- **Fork wp-simple-saml.** Every upstream security fix becomes a manual merge; the exact failure mode this design exists to avoid.
- **Custom settings screen replacing upstream's.** Duplicates a working UI, doubles the surface to maintain, and drifts from upstream's validation panel. Extending the same page keeps one screen of truth.
- **miniOrange / paid plugins.** Mixed track record on VIP (field reports), license-expiry and auth-bypass incidents (Feb 2026 and Aug 2026), opaque code, per-site fees.
- **Build from scratch on php-saml.** Months of work to re-derive what upstream already solved (multisite delegation, JIT provisioning, admin UI, WP-CLI tooling), for a component where bugs are security incidents.
