# Changelog

## Unreleased

**VIP Dashboard config source (`src/dashboard.php`)**

An organization that has already configured SAML SSO for the VIP Dashboard has a working
identity provider on record. This module reads that record from the VIP Public API so a
WordPress site becomes a second service provider of the same trust root, instead of a
second, separately configured one. The customer configures Okta once.

- IdP entity ID, SSO URL, and signing certificates (primary and rotation secondary) sourced
  from the organization's `IdentityProvider`; `Organization.enforceSSOAccess` mirrored onto
  forced SSO for wp-admin.
- VIP organization roles (`admin`/`member`/`viewer`) and application roles
  (`admin`/`write`/`read`) mapped to WordPress roles, scoped to this site's app.
  `VIP_SAML_DASHBOARD_ROLE_SOURCE` chooses whether they defer to the IdP group map
  (`fallback`, the default) or replace it (`authoritative`).
- `wp vip-sso sync` refreshes on demand; an hourly cron event does it unattended. Dashboard
  state is reported by `wp vip-sso status` and the status ability.

Three constraints the module is built around, each with tests that fail if it stops holding:

- **Authentication never depends on the Public API.** Every read on a login path uses a
  stored snapshot; the only code that opens a socket runs on cron or from WP-CLI. A Dashboard
  outage degrades authorization to last-known-good and leaves logins working. The snapshot is
  an option, not a transient, so it goes stale rather than evaporating.
- **Read-only.** Queries only, never mutations. WordPress is not a writer to an organization's
  identity records.
- **Below env, above the UI.** Precedence is now
  `kill switch > env/constants > VIP Dashboard > settings screens > defaults`.

A user with no VIP role assignment contributes nothing and keeps whatever the IdP mapping
gave them: an absent record is not evidence that somebody should be demoted, and a stale sync
must never be the reason an account loses access.

Requires `VIP_SAML_DASHBOARD_SYNC`, `VIP_SAML_DASHBOARD_TOKEN`, and
`VIP_SAML_DASHBOARD_ORG_ID`. Entirely inert without them.

## 0.1.0 — 2026-09-02

First release. Standalone WordPress plugin (not Integration Center bound), wrapping
`humanmade/wp-simple-saml` (vendored, pinned, never forked) with a VIP-hardening layer.

**Core SSO**
- SP-initiated login via the real `humanmade/wp-simple-saml` flow, config delivered through
  `VIP_SSO_CONFIG` (or per-key `VIP_SAML_*` constants), the wp-admin settings screen, or
  pasted IdP metadata, in that precedence order, kill switch aside.
- Role mapping from IdP group attributes to WordPress roles, including multisite network/per-site
  syntax and network superadmin grant/revoke.
- **Role re-sync on every login**, not just account creation — a group change at the IdP takes
  effect the next time the user signs in, without waiting for a new account to be provisioned. An
  explicit empty mapping (the group attribute was sent, nothing matched) revokes superadmin; a
  missing attribute revokes nothing, to avoid a lockout from an IdP misconfiguration.
- Kill switch (`VIP_SAML_KILL_SWITCH`) with no in-band bypass — recovery is an environment variable
  set outside WordPress, not a WordPress-side toggle.

**Security hardening**
- Assertion replay protection: every accepted assertion ID is recorded until its `NotOnOrAfter`; a
  repeat is refused with 403. Neither php-saml nor upstream tracks this on their own.
- Single logout, both directions and both bindings: HTTP-Redirect (the browser front channel) and
  SOAP (the server-to-server back channel Keycloak defaults to, and how an administrator ending a
  session from the IdP console reaches the SP). Upstream advertises the SLO endpoint in SP metadata
  but never implements it; this plugin does. A persistent NameID-to-account index backs the
  back-channel case, which carries no browser session to read a NameID from.
- Encrypted assertions: decrypted automatically once an SP key is configured; enforcement is
  opt-in via `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED`.
- Platform 2FA interplay: VIP's own forced-2FA code exempts an entire site from enforcement once
  this plugin has a working config. This plugin narrows that exemption to sessions that actually
  authenticated through SAML; password sessions on the same site are enforced exactly as they would
  be without this plugin.

**Diagnostics**
- `wp vip-sso status` WP-CLI command and a matching read-only Abilities API ability, both
  secret-free.
- Structured audit logging (login, provisioning, kill-switch state, replay/SLO rejections) and VIP
  Telemetry events, PII-free.

**Testing**
- 91 PHPUnit tests.
- 42 Playwright end-to-end specs against a real Keycloak IdP and six real WordPress instances,
  running VIP's actual platform mu-plugins (`Automattic/vip-go-mu-plugins-built`), not a stand-in
  for them — covering login, role re-sync, kill switch, force mode, multisite, replay, cross-site
  delegation, IdP-initiated login, live certificate rotation, encrypted assertions, single logout
  in both directions, real forced-2FA interplay, telemetry, and CLI/Abilities diagnostics.

**Packaging**
- `composer run build` produces a ready-to-install zip (`dist/vip-sso-<version>.zip`) for
  installing without git or Composer.

**Not covered:** the SAML artifact binding (neither php-saml nor this plugin supports it). A formal
VIP security review is still outstanding before positioning for Public Sector customers.
