# Design: VIP Simple SAML

## Problem

Native SAML SSO for wp-admin is a seven-year-old customer ask (P2s from 2019 and 2026). A PubSec customer (identity intentionally not named here; ask the FDE team) had a security incident rooted in a third-party SAML plugin and then ran a competitor's SSO tooling on our platform as a workaround. The Solutions Engineering "Well-Walked Path" guides prove the demand pre-sale (a PubSec RFP), but there is no first-party, supported artifact to hand a customer. Public sector treats this as table stakes, and expects to configure it from a settings screen, not a YAML file.

## Approach

Wrap, do not fork. `humanmade/wp-simple-saml` is the de facto standard on VIP already (Capgemini migrated to it; it ships VIP-aware code like the `rri_flush_rules` call), it is GPL, actively maintained (0.5.5, Jan 2026), ships its own point-and-click admin UI, and every behavior we need is exposed through public filters.

```
vip-simple-saml.php          entry: load vendor autoloader, upstream plugin, VIP layer
src/namespace.php            bootstrap + env/setting helpers + network mode
src/config.php               config pipeline (see below)
src/security.php             force SSO, kill switch, allowed hosts, audit logging
src/users.php                attribute mapping + role mapping (UI or env driven)
src/admin.php                VIP SSO settings section (role map table, etc.)
src/class-cli.php            wp vip-saml status diagnostics
bin/check-upstream-contract.php   CI gate for upstream bumps
vendor/humanmade/wp-simple-saml   pinned upstream, NEVER edited
```

## Configuration model

Two surfaces, strict precedence: **kill switch > env vars / constants > settings screens > defaults.**

- The settings screens are the primary surface. Upstream already provides IdP metadata paste, SSO status (disabled / login link / forced), role management toggle, delegation hosts, and a validation panel. The VIP SSO section adds what upstream has no UI for: the role mapping table, profile attribute fields, default role, multisite auto-add, login-link visibility.
- Env vars/constants pin any value for config-as-code organizations. Pinned fields render disabled in the UI with a lock note, and an "Environment overrides" row lists everything pinned, so the screen never lies about what the site will do.
- Secrets (SP private key) have no UI on purpose. Keys do not belong in the database of the system they protect.

## Filter topology (why every priority is what it is)

Upstream's admin layer registers `wpsimplesaml_config`, `wpsimplesaml_force`, and `wpsimplesaml_manage_roles` callbacks at priority 10 that REPLACE the incoming value (they rebuild from the UI options and ignore what earlier filters returned). Any layer that wants to override the UI must therefore run at priority > 10. The v0.1 prototype ran at priority 5 and would have been silently clobbered on every site with the admin UI active; a regression test now pins the correct ordering.

The VIP layer attaches:

- `wpsimplesaml_idp_metadata_xml_path` @10: env metadata file path wins; upstream's UI then shows "Managed via code" in the paste box (upstream's own behavior).
- `wpsimplesaml_idp_metadata` @10: explicit env IdP values override parsed metadata. Runs inside upstream's builder, so the UI validation panel reflects it.
- `wpsimplesaml_config` @20 (`Config\finalize`): after upstream's builder. Falls back to a fully env-built config when the UI is empty or its metadata failed to parse; hardens everything (strict mode on, debug off, SP certs merged); applies the kill switch by returning `[]`, which makes every upstream code path no-op.
- `wpsimplesaml_force`, `wpsimplesaml_log_in_link`, `wpsimplesaml_manage_roles`, `wpsimplesaml_map_role`, `wpsimplesaml_attribute_mapping`, `wpsimplesaml_add_users_to_site`, `wpsimplesaml_allowed_hosts` @20: env wins when set, otherwise the UI value passes through untouched.
- `wpsimplesaml_network_activated` @10: upstream detects network activation via the plugins table, which is always false for mu-plugins; we default multisite to network mode (one IdP, one settings screen, cross-site delegation) with `VIP_SAML_NETWORK_MODE=false` as the escape hatch.

## Integrations Center conformance

Built against the IC Strategy (vipproductp2, 2026-06-23) and the Integration Authoring Specification PRD v1 (smithjw1/pandah3, Patisserie). The v1 spec and its `validate` checker are still being drafted; this repo tracks the PRD's published requirements and the patterns already shipped in vip-go-mu-plugins (SafePublishIntegration is the reference), and will be aligned to the final spec when it lands.

How the IC model maps onto this package:

- **Single declared config source.** The IC contract requires one declared configuration surface. Ours is the `VIP_SAML_*` constants. The platform delivers GOOP config (`vip_integration_vip-simple-saml_config_*` metas -> K8s ConfigMap -> `get_env_config()` / `get_network_site_config()`) by defining those constants in the platform class's `configure()`, exactly like Safe Publish defines `SAFE_PUBLISH_*`. Because the plugin's `env()` helper checks constants before env vars, IC-delivered config is authoritative over dashboard env vars and the settings UI with zero plugin changes. Full precedence: kill switch > constants (IC) > env vars > settings screens > defaults.
- **Platform class as handoff artifact.** `platform/class-vip-simple-saml-integration.php` is the ready-to-copy vip-go-mu-plugins class: detection via `VIP_SIMPLE_SAML_LOADED`, versioned loading from `vip-integrations/vip-simple-saml-<version>/`, env + network-site config merge, Pendo tracking enabled. It is not loaded by the plugin.
- **Handoff manifest.** `integration.json` declares slug, entry file, detection constant, the full config schema (key -> constant -> type -> secret flag -> scope), telemetry events, abilities, endpoints, and docs, per PRD Feature 3. A test asserts the manifest, the plugin source, and the platform class agree about every constant.
- **Version pinning.** Per the PRD discussion, VIP selects the shipped version in MU Plugins; the platform class supports a `version` config key with `latest` fallback, matching existing integrations.
- **Telemetry (contract requirement).** `src/telemetry.php` uses the mu-plugins `Automattic\VIP\Telemetry\Telemetry` library (prefix `vip_simple_saml_`), guarded by `class_exists` so standalone deployments and unit tests no-op. Two events, both PII-free: `login` (forced vs optional) and `user_provisioned` (count only). No SAML attributes, emails, or identifiers are ever recorded; third parties must not collect customer data (per PRD comments).
- **Abilities API / MCP (P0 for first-party).** `src/abilities.php` registers `vip-simple-saml/status`: read-only, `manage_options`-gated, secret-free, `show_in_rest`. VIP's MCP layer surfaces it to agents. Deliberately no mutating abilities: an agent that can flip authentication settings is the security incident this repo exists to prevent, with extra steps.
- **Kill switch is NOT IC-mapped.** `VIP_SAML_KILL_SWITCH` stays env-var-only on purpose. Constants cannot be unset at runtime, and the kill switch must remain flippable when GOOP-delivered config is itself the failure. A test enforces the exclusion.
- **Open-repo expectation.** IC integrations land in an open (if obscure) repo. Customer references in this DESIGN doc must move to a P2 before that transfer.
- **Pending spec items** (blocked on Patisserie shipping them): final manifest schema, the `validate` conformance checker in CI, PHPCS-VIP/Psalm alignment with the evolved Starter Kit, and the summary-usage-data question for OEM vendors (not applicable to first-party).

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
- **Kill switch = empty config.** One lever, verifiably total.
- **Secrets in env only.** SP private key never in repo or DB. IdP metadata XML is public info and may be committed or pasted.
- **Audit lines** for logins and JIT provisioning, structured, PII-minimal (no SAML attributes logged), landing in VIP Logstash.
- **SSO endpoints send no-cache headers** before upstream handles them.

## Known limitations (documented, not hidden)

- ~~Role mapping applies at user creation only~~ **Fixed, self-contained.** `Users\reapply_roles_on_login()` rides the existing `wpsimplesaml_match_user` filter (fires on every authentication, already carries the SAML attributes) to re-apply role mapping on every login, not just creation. No upstream change needed - see the file header in `src/users.php`. A separate patch to `humanmade/wp-simple-saml` adding a purpose-built `wpsimplesaml_user_login` hook is still drafted in `docs/upstream-pr/` as a cleaner long-term contribution, but it's optional now, not a blocker: nothing here depends on it merging.
- No Single Logout (SLO). Upstream registers an `sls` endpoint URL in SP metadata but logout ends the WP session only.
- ~~Two Factor interplay~~ **Documented.** `docs/2FA-INTERPLAY.md`, grounded in VIP's own docs (`wpcom_vip_is_two_factor_forced`), not guessed.
- ~~No e2e IdP round-trip in CI yet~~ **Fixed.** `tests/e2e/` - a real Keycloak realm and a real WordPress instance, not stubs. Runs in CI (`.github/workflows/ci.yml`, `e2e` job) and locally (`bash tests/e2e/run.sh`, or `composer test:e2e` against an already-running stack). Building this surfaced a real bug this same session, now also fixed: upstream's response-verification path (`process_response()`) calls `Admin\get_config()` directly, bypassing the `wpsimplesaml_config` filter chain our env-based config relies on - an env-only deployment (no UI-pasted metadata) could redirect to the IdP fine and then fail to ever complete login. See `src/config.php`'s `idp_metadata_xml()`.
- No Single Logout (SLO). Upstream registers an `sls` endpoint URL in SP metadata but logout ends the WP session only.
- The role-map UI stores one role per group; multi-role and network/sites syntax remain env/filter territory (rendered read-only in the table when present).

## Rollout plan

1. **Phase 0 (done):** working layer with UI-first configuration, env override layer, contract-gated upstream pinning, unit tests, docs (INSTALL / CONFIGURATION / USER-GUIDE).
2. **Phase 1 (next):** ping smithjw1 / IC owners per Integrations Center strategy before positioning as official. `tests/e2e/` already validates against a containerized IdP (Keycloak) locally and in CI; pilot as a `client-mu-plugins` deployment with one design partner still needs `vip dev-env` specifically. The leading pilot candidate (identity intentionally not named here; ask the FDE team) already migrated off a compromised third-party SAML plugin and is motivated to adopt a VIP-owned one. Okta and Entra ID first.
3. **Phase 2:** hardening. ~~E2e CI against a real IdP container~~ done (`tests/e2e/`). ~~2FA guidance~~ done (`docs/2FA-INTERPLAY.md`). The optional upstream role-resync PR (see `docs/upstream-pr/`, not blocking - the gap itself is closed). A self-review is done (`docs/SECURITY-REVIEW.md`); the formal mandatory-before-PubSec-positioning review it is not a substitute for is still outstanding.
4. **Phase 3:** graduate to a VIP Integration (mu-plugins layer, GOOP-activated, org-level config) per IC strategy, at which point this stops being a per-customer install and becomes a checkbox. The settings screens carry over unchanged; GOOP metas replace the env layer as the code-side override.

## Alternatives rejected

- **Fork wp-simple-saml.** Every upstream security fix becomes a manual merge; the exact failure mode this design exists to avoid.
- **Custom settings screen replacing upstream's.** Duplicates a working UI, doubles the surface to maintain, and drifts from upstream's validation panel. Extending the same page keeps one screen of truth.
- **miniOrange / paid plugins.** Mixed track record on VIP (field reports), license-expiry and auth-bypass incidents (Feb 2026 and Aug 2026), opaque code, per-site fees.
- **Build from scratch on php-saml.** Months of work to re-derive what upstream already solved (multisite delegation, JIT provisioning, admin UI, WP-CLI tooling), for a component where bugs are security incidents.
