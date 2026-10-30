# Phase 3: graduate to a VIP Integration

**Owner:** Chris Dixon (FDE)
**Status:** scoping. Not started. Gated on one decision (§4) that needs the Integrations Center and VIP Platform teams.
**Prerequisite:** the formal security review named in `docs/DESIGN.md` Phase 2. Phase 3 design work can proceed in parallel; nothing customer-facing ships before it.

Phase 3 is the point where this stops being a plugin a customer installs into their repo and becomes a checkbox in the VIP Dashboard. The settings screens carry over unchanged. GOOP-delivered config replaces the environment-variable layer as the code-side override.

## 1. What already exists

Phase 3 was designed for from the start, so a good deal of it is already written and tested. Inventory, so nobody rebuilds it:

| Artifact | State |
|---|---|
| `platform/class-vip-sso-integration.php` | Written as a handoff copy, not a sketch. `is_loaded()`, `configure()`, `load()`, `get_versions()`, `get_merged_config()`, `define_config_constant()`. Never loaded by the plugin. |
| `integration.json` | 33 declared keys (32 constants + `version`), 1 deliberately unmapped (`kill_switch`), secret flags set. |
| `VIP_SSO_LOADED` | Detection constant, defined in the entry file. Prevents double-load when the customer already has the package in their own repo. |
| `VIP_SSO_CONFIG` | Single-array config delivery, ahead of per-key constants. |
| `tests/IntegrationContractTest.php` | Asserts the manifest, the platform class, `config_key_map()`, and `src/` all agree on every key. Four surfaces, one source of truth. |
| `src/telemetry.php` | Telemetry contract satisfied, `class_exists`-guarded. |
| `src/abilities.php` | Read-only status ability, MCP-surfaced. IC strategy P0. |

What does **not** exist: the GOOP config schema registration, the `vip-go-mu-plugins` PR, and an answer to §4.

## 2. How GOOP config actually arrives

Confirmed by reading `vip-go-mu-plugins-built/integrations/` rather than assuming:

- Config is a **PHP file on disk**, not runtime metas: `{WPVIP_INTEGRATIONS_CONFIG_DIR}/vip-sso-config.php`, defaulting to `ABSPATH . 'config/integrations-config/'`. It is delivered by a Kubernetes ConfigMap — `IntegrationVipConfig::get_vip_config_from_file()` does symlink-aware `clearstatcache()` work that only makes sense for a ConfigMap mount.
- The file has three sections: **`org`**, **`env`**, **`network_sites`**.
- **`org` carries `status` only. It has no `config` payload.** `Integration` exposes `get_env_config()` and `get_network_site_config()` and no org-config accessor, because there is nothing to accessor. This is the single most consequential fact in this document — see §4.
- `configure()` runs before `load()`; constants defined there are in place before the plugin boots and are read first by `WPVIP\SSO\env()`.

## 3. Workstreams

### 3.1 GOOP config schema registration
The 32 keys in `integration.json` need registering on whatever surface the IC uses to define an integration's config schema. This is the one workstream with no existing artifact. `integration.json` is the input; it was written against the Integration Authoring Specification PRD and will need aligning to the final published schema.

### 3.2 The `vip-go-mu-plugins` PR
Copy `platform/class-vip-sso-integration.php` into `integrations/`, register it in `integrations.php`, and publish versioned plugin folders to `vip-integrations/vip-sso-<version>/`. `get_available_versions()` handles selection; the pattern is `safe-publish.php` verbatim.

### 3.3 Secret delivery
`sp_key` is the only secret. It must arrive through the credentials path and never be persisted by the plugin — the plugin already never writes it, and there is deliberately no UI for it. Confirm the IC credentials endpoint is the delivery mechanism and that the value lands as a constant like any other.

### 3.4 Org-level identity provider delivery
See §4. This is the interesting one.

## 4. The gating decision: how do the site's SAML app details reach the site?

VIP SSO 0.12.0 removed the VIP Dashboard sync, which copied the organization's identity provider record from the VIP Public API into the site (see [SECURITY-REVIEW.md](SECURITY-REVIEW.md#removal-of-vip-dashboard-sync-0120)). The Dashboard's record is the wrong thing to deliver: Okta gives each SAML app its own issuer and sign-in URL, usually with its own certificate, and Microsoft Entra ID gives each app its own signing certificate. As far as we know, delivery of an organization-wide record to a new SAML app was not tested with Okta or Entra. Whatever the platform delivers has to be the site's own SAML app details, and that is a VIP Platform question.

Two options remain, and the org-has-no-config-payload finding in §2 rules the tidiest one out today.

**Option A: org-level config payload (best, needs IC work).**
Add a `config` payload to the `org` section alongside `status`, and an accessor on `Integration`. Values common to every app and environment are delivered once and inherited. Cost: an IC platform change, benefiting every future integration with org-scoped settings, not just this one.

**Option B: fan out into env config (works today, no IC change).**
The platform writes the site's own SAML app values into each environment's `env` config when generating the ConfigMap. No mu-plugins change at all; the existing `get_merged_config()` picks it up unmodified. Cost: N copies of one record, and a rotation touches all of them. Acceptable, slightly grubby.

**Recommendation: pursue A, ship B if A is not on the IC roadmap this cycle.** A standalone deployment, a customer running this from their own repo without the Integration, keeps using constants, `VIP_SSO_CONFIG`, VIP Dashboard environment variables, and the settings screens.

The seam makes this cheap. `env()` consults `vip_simple_saml_config_source` only after constants and environment variables produce nothing, so a GOOP-delivered constant silently outranks the filter with no code change.

## 5. Constraints discovered while scoping

Each of these is a real edge someone will otherwise hit in review:

1. **Booleans must survive delivery.** `SafePublishIntegration::define_config_constant()` refuses anything that is not a non-empty string, which would silently drop every boolean key. Our copy already accepts `string` and `bool` (`platform/class-vip-sso-integration.php`, `define_config_constant()`). Do not "align it with the SafePublish pattern" in review: that is a regression, and `force`, `manage_roles`, `network_mode`, `sign_requests`, `want_assertions_*`, and the other boolean keys all depend on it. Delivering booleans as the strings `"true"` / `"false"` also works, since `env_bool()` parses both; pick one and write it down.
2. **The kill switch stays environment-only, forever.** It is excluded from `config_key_map()`, and from the platform class, and `env()` refuses to source it. Under GOOP this matters more, not less: constants cannot be unset at runtime, and the ConfigMap is exactly the thing that might be broken. `tests/IntegrationContractTest.php` fails if anyone maps it.
3. **Constants win, first definition wins.** `define_config_constant()` checks `defined()` first. A customer with the package in their own repo and `vip-config.php` constants will beat GOOP delivery. That is the correct precedence, but it should be stated in the docs rather than discovered during an incident.
4. **Multisite scope.** `get_merged_config()` merges `env` then `network_sites`, so per-site config overrides environment config. The plugin defaults to network mode (one IdP, one settings screen). Per-site IdP config is possible through this path and is almost certainly not what anyone wants — decide whether to support it or document it as unsupported.
5. **Forced SSO delivered as a constant cannot be turned off from wp-admin.** By design, but it makes a platform-delivered forced-SSO value a one-way door for site administrators. Worth an explicit product decision, not an accident.

## 6. Sequencing

1. Security review completes (blocks everything customer-facing, blocks nothing below).
2. Pilot as a `client-mu-plugins` install with the design partner, with plain env config. Proves the plugin, not the delivery.
3. Take §4 to the IC and VIP Platform owners. Get A scheduled or B agreed.
4. GOOP schema registration (3.1) and the mu-plugins PR (3.2) together — the PR is not reviewable without the schema.
5. Ship as an Integration for one org.

## 7. Open questions, with who owns them

| Question | Owner |
|---|---|
| Can the `org` config section carry a `config` payload, and on what timeline? | Integrations Center |
| If not, will ConfigMap generation fan the site's SAML app values into per-environment config? | Integrations Center / VIP Platform |
| Is `sp_key` delivered through the credentials endpoint as a constant? | Integrations Center |
| Boolean encoding in GOOP config: native `bool` or `"true"`/`"false"` strings? | Integrations Center |
| Is per-site (network_sites) IdP config supported or explicitly unsupported? | This repo — product decision |

## 8. Out of scope

- Any change to the SAML protocol layer. Phase 3 is a delivery change, not an authentication change. `src/security.php` is not touched.
- Calling the VIP Public API from a site. The plugin makes no such call since 0.12.0, and nothing in Phase 3 adds one.
- Replacing the settings screens. They carry over unchanged; GOOP-delivered values render locked, using the same mechanism that already locks env-delivered ones.
