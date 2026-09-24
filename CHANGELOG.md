# Changelog

## Unreleased

**VIP Support access under forced SSO (`src/support.php`, `src/admin.php`)**

Forced SSO sent every `wp-login.php` request to the customer's IdP, which locked VIP Support out: support accounts are created by the platform (`wp vipsupport create-user`, the vip-support mu-plugin) and sign in with a password through the Automattic proxy, and the IdP has never heard of them. A new **VIP Support access** checkbox on the settings screen (default on; `VIP_SAML_ALLOW_VIP_SUPPORT` overrides it) lets exactly that path through:

- only on requests VIP's edge marks as Automattic-proxied (`A8C_PROXIED_REQUEST`); anything else still goes to the IdP;
- only for active, verified VIP Support accounts, judged by the vip-support mu-plugin itself; any other account with a correct password gets "password sign-in is only available to VIP Support";
- application passwords and XML-RPC stay closed under forced SSO, proxied or not;
- every support sign-in and refusal is written to the audit log (`vip_support_login`, `vip_support_login_refused`).

Also closes the reverse direction: a SAML assertion can no longer be matched (by email) to a VIP Support account, active or not, so an IdP cannot hand out a support account's access (`saml_into_support_refused`, 403).

**Settings screen fixes (`src/admin.php`)**

- A role map locked by `VIP_SAML_ROLE_MAP` now disables its Remove buttons and Add mapping button along with the inputs. Remove kept its red delete-link styling while disabled, and Add mapping was hidden, so the locked table did not read as locked.
- The Role mapping help text said users get the mapped role "on their first login". Roles are applied on every SSO sign-in while role management is on. The text now says so, shows for a locked table too, and says the mappings are not applied when `VIP_SAML_MANAGE_ROLES` turns role management off.
- The VIP SSO section description pointed at the SSO Configuration section "above". It renders below, on Settings > General and on Network Settings.

## 0.2.0 — 2026-09-11

**Project renamed: VIP Simple SAML → VIP SSO**

Plugin slug (`vip-simple-saml` → `vip-sso`), PHP namespace (`WPVIP\SimpleSaml` →
`WPVIP\SSO`), composer package (`wpvip/vip-simple-saml` → `wpvip/vip-sso`), WP-CLI
command (`wp vip-saml` → `wp vip-sso`). Anyone on 0.1.0 needs to update deployment
paths and any scripted `wp vip-saml` calls. Deliberately **not** renamed: the entire
`VIP_SAML_*` env var/constant family (a config-format break, not a project-identity
one) and upstream's own `HumanMade\SimpleSaml` namespace, which isn't ours to rename.

**Single logout URL setting (`src/admin.php`, `src/config.php`)**

`VIP_SAML_IDP_SLO_URL` and pasted IdP metadata both had a path to configure single
logout, but a UI-configured IdP with no pasted metadata had no way to set one. Adds
a "Single logout URL" field to the settings screen, using the same env-then-option
fallback as every other UI-backed field, and applied in both the fully-env-configured
IdP path and the pasted-metadata overlay path.

**The wp-login.php SSO link now follows the site's own styling (`src/login.php`)**

Upstream renders the link as `<div style="padding:8px; background: #fff;
text-align: center;"><a id="login-via-sso">`. On a stock login screen that is
unremarkable. On a site that has themed its login page it is a white slab with
an unstyled hyperlink in it, and because the background is an inline style it
beats anything the site enqueues on `login_enqueue_scripts` without
`!important`. Reported against a dark-themed login screen, where it is exactly
as conspicuous as it sounds.

Upstream exposes filters for whether the link shows and what it says, and none
for its markup, so this replaces the callback rather than filtering it. Same
`plugins_loaded` priority 20 and the same reason as the existing
`map_user_roles()` displacement: upstream's `bootstrap()` has to have run first.

- The link now carries core's `button button-large` classes plus a
  `vip-sso-login-button` hook class, and **no colour of its own**. It inherits
  core's button styling on a stock install and the theme's on a themed one,
  which is what "follows the local scheme" has to mean for a plugin that
  deploys to many sites.
- The only CSS added is geometry (full width, spacing), attached to core's
  `login` handle so a theme enqueued afterwards can still override it.
- `vip_sso_login_button_classes` lets a site promote the link to the primary
  action without fighting specificity by ID.
- `wpsimplesaml_log_in_link` and `wpsimplesaml_log_in_text` are both still
  honoured. Dropping the first while swapping renderers would have turned the
  link back on for every site that had hidden it, which is a security-posture
  regression wearing a styling fix's clothes.
- `id="login-via-sso"` is unchanged: it is upstream's published hook and sites
  target it.

One latent upstream bug fixed on the way past: `login_message` is a **filter**,
and upstream's callback echoes the link and returns nothing, so
`echo apply_filters( 'login_message', $message )` discarded whatever earlier
callbacks had put there. Core's own "check your email" notice was among the
casualties. This renderer appends and returns.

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
  (`fallback`, the default) or replace it (`authoritative`). Fixed before release: with
  no `VIP_SAML_DASHBOARD_APP_ID` configured, application roles from every app the user
  can reach in the org are now excluded entirely rather than passed through unscoped -
  an unrelated app's `admin` role could otherwise grant WordPress Administrator here.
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
