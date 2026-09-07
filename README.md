# VIP SSO

A WordPress VIP integration layer for [WP Simple SAML](https://github.com/humanmade/wp-simple-saml) (Human Made). SAML 2.0 single sign-on for wp-admin, configured point-and-click from the WordPress settings screens, with an optional environment-variable override layer for organizations that require configuration in code. Zero modifications to the upstream plugin.

## Documentation

| Doc | Audience |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | Developers: adding the package to a VIP repo |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Site/network administrators: IdP setup, role mapping, forcing SSO, emergencies |
| [docs/USER-GUIDE.md](docs/USER-GUIDE.md) | Editors and authors: logging in, roles, troubleshooting |
| [docs/DESIGN.md](docs/DESIGN.md) | Engineers: architecture, update-safety contract, security decisions |
| [docs/PHASE-3.md](docs/PHASE-3.md) | Engineers: scope for graduating to a VIP Integration (GOOP-delivered, org-level config) |
| [CHANGELOG.md](CHANGELOG.md) | Everyone: what shipped in each version |

## How configuration works

Two surfaces, one precedence rule:

1. **Settings screens (default).** Upstream's SSO Configuration section (IdP metadata paste, SSO status, validation panel) plus this package's VIP SSO section (role mapping table, profile attributes, multisite behavior) on the same page: Settings -> General, or Network Settings on multisite.
2. **Environment variables / constants (optional).** Any value can be pinned from the VIP Dashboard or `vip-config.php`. Pinned values render locked in the UI with a "managed by environment" note. Secrets (SP private key) are env-only by design.

Precedence, highest first: **kill switch > env/constants > VIP Dashboard > settings screens > defaults.**

`VIP_SAML_KILL_SWITCH=true` (set in the VIP Dashboard, which authenticates independently of WordPress) disables all SSO behavior and restores local login. That is the break-glass path; there is deliberately no in-band bypass token.

## Why wrap instead of fork

- Upstream is vendored via Composer, pinned in `composer.lock`, and never edited. All VIP behavior attaches through upstream's public `wpsimplesaml_*` filters, after upstream's own admin callbacks so the UI keeps working.
- `bin/check-upstream-contract.php` fails CI if an upstream bump removes any hook this layer uses; a canary job watches upstream `main`.
- Upstream security fixes land as a one-line version bump gated by CI, not a merge festival.

## Distribution

This ships as a standalone WordPress plugin, installed via `docs/INSTALL.md` or the zip from `composer run build` (see Deployment below) — it is not distributed through the Integrations Center. Two artifacts from an earlier IC-bound plan are kept because they still do useful work, and no more than that: `integration.json`, the internal config-key reference that `tests/IntegrationContractTest.php` checks against `src/` and `platform/class-vip-sso-integration.php` so a key can't drift between the three, and the `VIP_SSO_CONFIG` single-array config constant. Neither implies Integrations Center packaging. Full reasoning in [docs/DESIGN.md](docs/DESIGN.md).

## What the VIP layer adds

- VIP SSO settings section: point-and-click role mapping (IdP group -> WP role), profile attribute mapping, default role, multisite auto-add, login-link visibility, live env-override status
- Kill switch + forced-SSO env overrides with an admin banner
- Env/constant pinning for every setting, secrets included
- No-cache headers on `/sso/*` ahead of the VIP edge cache
- Structured audit logging (logins, JIT provisioning) into VIP logs
- Network-mode default on multisite (one IdP, one settings screen)
- Optional VIP Dashboard config source: follow the organization's own SAML identity provider and VIP org/app role assignments instead of configuring the same IdP twice (`docs/CONFIGURATION.md`)
- `wp vip-sso status` / `wp vip-sso sync` diagnostics, secret-free
- Hardened defaults: php-saml strict mode always on, debug always off, signed requests when SP certs exist

## Deployment

Two ways to get a working copy onto a site:

- **VIP repo, git-deployed (developers).** [docs/INSTALL.md](docs/INSTALL.md) covers the git + Composer path: clone this repo into `plugins/` or `client-mu-plugins/` on the site's VIP repo, then `composer install --no-dev`. `vendor/` is gitignored on this development branch since `composer.lock` pins everything; on the actual deploy branch, either commit the `composer install --no-dev` output to `vendor/` or produce it in the VIP build step.
- **Shippable zip (no git, no Composer).** `composer run build` (`bin/build.sh`) produces `dist/vip-sso-<version>.zip`, version read from the plugin header: a clean `composer install --no-dev --optimize-autoloader` in a scratch copy (the working tree's own `vendor/` is never touched), with dev/CI-only paths stripped (`tests/`, `.github/`, `demo/`, `bin/`, `phpunit.xml.dist`, `.gitignore`) and `vendor/` already inside. Upload the zip through wp-admin's Plugins -> Add New -> Upload Plugin, or unzip it into `wp-content/plugins/` directly. `dist/` is gitignored; every run produces a fresh zip.

## Development

```bash
composer install
composer lint       # php -l over the layer
composer contract   # upstream hook contract check
composer test:unit  # phpunit (fast, no infrastructure)
composer test:e2e   # Playwright against a running stack (see tests/e2e/README.md)
composer test       # both
composer run build  # dist/vip-sso-<version>.zip, ready to install without git or Composer
```

CI runs lint, contract, and unit tests across PHP 8.2/8.3/8.4/8.5, the e2e suite on PHP 8.2 against a real Keycloak IdP and real WordPress instances, plus the upstream-main canary. See [docs/DESIGN.md](docs/DESIGN.md) for the full update-safety story and roadmap.
