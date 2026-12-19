# VIP SSO

A WordPress VIP integration layer for [WP Simple SAML](https://github.com/humanmade/wp-simple-saml) (Human Made). SAML 2.0 single sign-on for wp-admin, configured point-and-click from the WordPress settings screens, with an optional environment-variable override layer for organizations that require configuration in code. Zero modifications to the upstream plugin.

## Documentation

| Doc | Audience |
|---|---|
| [docs/guides/](docs/guides/README.md) | Overview of the user and administrator guides, written to WordPress VIP documentation standards |
| [docs/guides/sign-in-with-sso.md](docs/guides/sign-in-with-sso.md), [roles-and-access.md](docs/guides/roles-and-access.md), [troubleshoot-sign-in.md](docs/guides/troubleshoot-sign-in.md) | Editors and authors: signing in, roles, troubleshooting |
| [docs/guides/install.md](docs/guides/install.md) | Developers: adding the plugin to a VIP repository |
| [docs/guides/migrate-from-wp-simple-saml.md](docs/guides/migrate-from-wp-simple-saml.md) | Developers and administrators: moving a site from the standalone WP Simple SAML plugin to VIP SSO |
| [docs/guides/hooks.md](docs/guides/hooks.md) | Developers: every filter VIP SSO adds, and how VIP SSO treats each WP Simple SAML hook |
| [docs/guides/test-locally.md](docs/guides/test-locally.md) | Developers: running VIP SSO against a local identity provider, with the Keycloak test stack or any SAML IdP |
| [docs/guides/two-factor.md](docs/guides/two-factor.md) | Administrators: identity provider MFA first, then the optional WordPress second factor after SSO sign-in |
| [docs/guides/multiple-idps.md](docs/guides/multiple-idps.md) | Administrators: adding identity providers next to the primary one, per-identity-provider email domains and role maps, the chooser, and what removing one does |
| [docs/guides/configure-identity-provider.md](docs/guides/configure-identity-provider.md) and the other administrator pages listed in [docs/guides/](docs/guides/README.md) | Site and network administrators: identity provider setup, role mapping, forced SSO, kill switch, configuration reference, WP-CLI, troubleshooting |
| [docs/INSTALL.md](docs/INSTALL.md) | Developers: original install notes, including local development |
| [docs/DESIGN.md](docs/DESIGN.md) | Engineers: architecture, update-safety contract, security decisions |
| [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md), [docs/CVE-RESPONSE-PLAYBOOK.md](docs/CVE-RESPONSE-PLAYBOOK.md), [docs/2FA-INTERPLAY.md](docs/2FA-INTERPLAY.md) | Engineers: security model and accepted risks, the CVE response process, and two-factor interplay |
| [CHANGELOG.md](CHANGELOG.md) | Everyone: what shipped in each version |

`docs/USER-GUIDE.md` and `docs/CONFIGURATION.md` now point to the pages in `docs/guides/`.

## Getting started

1. **Install.** Add the plugin to the site's repository and run `composer install --no-dev` in its directory, or use the zip from `composer run build`. Read [docs/guides/install.md](docs/guides/install.md).
2. **Activate.** Activate the plugin from WP Admin or with `wp plugin activate vip-sso` (add `--network` on a multisite network), or load it as a client MU plugin, which needs no activation.
3. **Configure.** Open **Settings** > **General** (**Network Settings** on a multisite network). In the **SSO Configuration** section, paste the identity provider's metadata XML into **SSO IdP Metadata** and set **SSO Status** to **Display log-in link**. Or set the identity provider in code, as in the next section. Read [docs/guides/configure-identity-provider.md](docs/guides/configure-identity-provider.md).
4. **Send the service provider metadata to the identity provider.** The SP metadata URL is the site's `/sso/metadata/` path, for example `https://example.com/sso/metadata/`, and the settings screen lists it and the ACS URL (`https://example.com/sso/verify`) too. The metadata is available before you save any identity provider settings, so the identity provider can import it first. If the identity provider cannot read the metadata, give its administrator the entity ID, ACS URL, and single logout URL by hand, as listed in the configure guide.

Then test a sign-in, run `wp vip-sso preflight`, and follow [docs/guides/roll-out.md](docs/guides/roll-out.md) to take the site to forced SSO. To try it on your own computer first, read [docs/guides/test-locally.md](docs/guides/test-locally.md).

## Configuration in code

Every setting can be pinned in code instead of the settings screen. On VIP, use a `VIP_SSO_CONFIG` array (or the individual `VIP_SAML_*` constants) in `vip-config/vip-config.php`. Do not commit a secret. This is a minimal working configuration:

```php
define( 'VIP_SSO_CONFIG', [
	'idp_entity_id' => 'https://idp.example.com/metadata',
	'idp_sso_url'   => 'https://idp.example.com/sso',
	'idp_cert'      => 'MIIC...',
	'attribute_map' => [
		'user_login' => 'uid',
		'user_email' => 'email',
	],
	'role_map'      => [
		'CMS-Editors' => 'editor',
	],
] );
```

Every key is listed in [docs/guides/configuration-reference.md](docs/guides/configuration-reference.md).

WP Simple SAML configures the same things with filters, and VIP SSO keeps them working. The minimal example from the WP Simple SAML README, with a path to the identity provider's metadata file and an attribute mapping, is honored by VIP SSO in a client MU plugin:

```php
add_filter( 'wpsimplesaml_idp_metadata_xml_path', function () {
	return __DIR__ . '/idp-metadata.xml';
} );

add_filter( 'wpsimplesaml_attribute_mapping', function ( array $map ) {
	return array_merge( $map, [
		'user_login' => 'uid',
		'user_email' => 'email',
	] );
} );
```

VIP SSO prefers the constants and `VIP_SSO_CONFIG`. VIP SSO reads them itself and gives them precedence over the settings screen, the settings screen shows a pinned field as locked with its source, and a VIP Dashboard environment variable can supply the same value without a deploy. A filter at a higher priority number than VIP SSO's own callback decides the final value, and some filters are constrained: VIP SSO's `wpsimplesaml_attribute_mapping` callback, at priority 20, applies the **Profile attributes** fields and `VIP_SAML_ATTRIBUTE_MAP` over the mapping a lower-priority filter returns. [docs/guides/hooks.md](docs/guides/hooks.md) lists every VIP SSO filter and how VIP SSO treats each WP Simple SAML hook.

## How configuration works

Two surfaces, one precedence rule:

1. **Settings screens (default).** Upstream's SSO Configuration section (IdP metadata paste, SSO status, validation panel) plus this package's VIP SSO section (role mapping table, profile attributes, multisite behavior) on the same page: Settings -> General, or Network Settings on multisite.
2. **Constants / environment variables (optional).** Any value can be pinned with a `VIP_SAML_*` constant in `vip-config.php`, the `VIP_SSO_CONFIG` array, or a server environment variable. VIP Dashboard environment variables are read with `vip_get_env_var()` and cannot use the reserved `VIP_` prefix, so each setting also answers to a `WPVIP_SSO_*` name (`VIP_SAML_KILL_SWITCH` -> `WPVIP_SSO_KILL_SWITCH`; see [docs/guides/configuration-reference.md](docs/guides/configuration-reference.md)). Pinned values render locked in the UI with a "managed by environment" note. Secrets (SP private key) never come from the settings screen: set them in code, as an environment variable, or in the VIP Dashboard's encrypted secret field.

Precedence, highest first: **kill switch > `VIP_SSO_CONFIG` > constants > server env vars > settings screens > defaults.**

The kill switch (the `VIP_SAML_KILL_SWITCH` constant, the `WPVIP_SSO_KILL_SWITCH` VIP Dashboard environment variable, or a `VIP_SAML_KILL_SWITCH` server environment variable, set to `true`; see [docs/guides/kill-switch.md](docs/guides/kill-switch.md)) disables all SSO behavior and restores local login. It is on when any source is on: a constant defined `false` never turns off the Dashboard variable. That is the break-glass path; there is deliberately no in-band bypass: no token, query string, header, or cookie a client sends turns forced SSO off, and a `wpsimplesaml_force` callback that runs before VIP SSO's own (priority 20) cannot remove forcing; a callback that runs after it is site code and decides the final value (see [docs/guides/force-sso.md](docs/guides/force-sso.md)). The one password sign-in under forced SSO is a VIP Support account through the Automattic network, which a site can turn off ([docs/guides/force-sso.md](docs/guides/force-sso.md#vip-support-access)).

## Why wrap instead of fork

- Upstream is vendored via Composer, pinned in `composer.lock`, and never edited. All VIP behavior attaches through upstream's public `wpsimplesaml_*` filters, after upstream's own admin callbacks so the UI keeps working.
- `bin/check-upstream-contract.php` fails CI if an upstream bump removes any hook this layer uses; a canary job watches upstream `main`. The same check (`bin/check-e2e-check-ids.php`) fails when an e2e spec's copy of the preflight check ids no longer matches `CHECK_IDS` in `src/preflight.php`.
- Upstream security fixes land as a one-line version bump gated by CI, not a merge festival.

## Distribution

VIP SSO installs two ways. As a standalone plugin, from `docs/INSTALL.md` or the zip from `composer run build` (see Deployment below). Or on the VIP Platform as an integration: `vip-manifest.yaml` (handoff manifest version 2, slug `sso`) tells the platform's generic loader where the plugin is and which settings the VIP Dashboard form shows, and the Dashboard delivers them in `VIP_SSO_CONFIG` ([docs/guides/vip-dashboard.md](docs/guides/vip-dashboard.md)). The slug derives `VIP_SSO_CONFIG` and `VIP_SSO_LOADED`, the names the plugin already used, so a copy in a site's repository is detected and never loaded twice. `integration.json` and `platform/class-vip-sso-integration.php` are from the earlier Integrations Center design; the generic loader uses neither, and they will be removed in a later release.

## What the VIP layer adds

- VIP SSO settings section: point-and-click role mapping (IdP group -> WP role), profile attribute mapping, default role, multisite auto-add, login-link visibility, live env-override status
- Kill switch + forced-SSO env overrides with an admin banner; the kill switch refuses every `/sso/` request, even when site code supplies its own config
- Env/constant pinning for every setting, secrets included
- No-cache headers on `/sso/*` ahead of the VIP edge cache
- Structured audit logging (logins, JIT provisioning) into VIP logs
- Network-mode default on multisite (one IdP, one settings screen)
- Account binding: each account is tied to the SHA-256 of the NameID of its first SSO sign-in, and a different NameID is refused. `VIP_SAML_IDENTITY_BINDING` is `strict` by default: an existing administrator-level account must be bound by an operator (`wp vip-sso bind`) before it can sign in with SSO ([docs/guides/configure-identity-provider.md](docs/guides/configure-identity-provider.md#bind-accounts-to-the-identity-provider))
- Opt-in refusal of sign-in responses the site did not ask for: `VIP_SAML_REJECT_UNSOLICITED` accepts a response only when it answers a sign-in the same browser started, which stops login cross-site request forgery and turns off identity provider-initiated sign-in ([docs/guides/configure-identity-provider.md](docs/guides/configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for))
- Unbound administrator census: a cron job counts the administrator-level accounts that are not bound, on every site of a network and including direct capability grants, and the settings screen and the `vip-sso/preflight` ability read the stored count; `wp vip-sso preflight` and `bindings` count live ([docs/guides/settings.md](docs/guides/settings.md#unbound-administrator-warning)). With `VIP_SAML_REJECT_UNSOLICITED` on, a flood of sign-in starts past 6,000 a minute is bound by a signed cookie, so nobody is refused
- One-way config sources: a `vip_simple_saml_config_source` filter can choose the strict assertion signature mode, force SSO, and turn the unsolicited-response refusal on, never off ([docs/guides/configuration-reference.md](docs/guides/configuration-reference.md))
- Replay protection and one-NameID-one-account claims on two plugin-owned, network-wide tables with unique keys (`src/store.php`, the plugin's only database access); `wp vip-sso install-tables` creates them where activation never runs, and a missing table refuses sign-ins rather than accept them unprotected
- More than one identity provider on a site (since 0.18.0): up to 9 additional identity providers next to the primary one, each with its own certificates, email domains and role map, listed on the **SSO identity providers** screen or in `VIP_SAML_IDPS`. A response is judged by the one identity provider its `Issuer` names, an identity provider signs in only the email domains it serves, and accounts stay bound to the identity provider that verified them ([docs/guides/multiple-idps.md](docs/guides/multiple-idps.md))
- Opt-in WordPress two-factor after SSO sign-in (`VIP_SAML_REQUIRE_2FA`, off by default, since 0.17.0): no session exists until the user passes a Two Factor code, users without a factor are refused until an administrator allows a one-time setup, and `wp vip-sso two-factor` lists and recovers them. Identity provider MFA comes first ([docs/guides/two-factor.md](docs/guides/two-factor.md))
- `wp vip-sso status` and `preflight` diagnostics, `install-tables`, `sp-key` for the managed encryption key, plus `bind`, `unbind`, and `bindings` for account binding, secret-free; `wp vip-sso preflight` grades SSO readiness check by check and exits 1 on a failure, so a deploy pipeline can gate on it
- `vip-sso/status` and `vip-sso/preflight` read-only abilities (WordPress 6.9+)
- Hardened defaults: php-saml strict mode always on, debug always off, a verified identity provider signature that covers the one assertion required on every site (the assertion itself in the strict `assertion` mode), signed requests when SP certs exist
- Every accepted assertion must name this site as its audience and carry a bearer recipient equal to the ACS URL (one trailing slash is also accepted); php-saml checks them only when present, and its recipient test is a substring match. `VIP_SAML_ALLOW_MISSING_AUDIENCE` is an audited, env-only escape hatch ([docs/guides/configure-identity-provider.md](docs/guides/configure-identity-provider.md#audience-and-recipient))

## Deployment

Two ways to get a working copy onto a site:

- **VIP repo, git-deployed (developers).** [docs/INSTALL.md](docs/INSTALL.md) covers the git + Composer path: clone this repo into `plugins/` or `client-mu-plugins/` on the site's VIP repo, then `composer install --no-dev`. `vendor/` is gitignored on this development branch since `composer.lock` pins everything; on the actual deploy branch, either commit the `composer install --no-dev` output to `vendor/` or produce it in the VIP build step.
- **Shippable zip (no git, no Composer).** `composer run build` (`bin/build.sh`) produces `dist/vip-sso-<version>.zip`, version read from the plugin header: a clean `composer install --no-dev --optimize-autoloader` in a scratch copy (the working tree's own `vendor/` is never touched), with dev/CI-only paths stripped (`tests/`, `.github/`, `demo/`, `bin/`, `phpunit.xml.dist`, `.phpcs.xml.dist`, `.gitattributes`, `.gitignore`) and `vendor/` already inside. Upload the zip through wp-admin's Plugins -> Add New -> Upload Plugin, or unzip it into `wp-content/plugins/` directly. `dist/` is gitignored; every run produces a fresh zip.

## Development

```bash
composer install
composer lint       # php -l over the layer, then PHPCS (WordPress-VIP-Go + WordPress-Extra, .phpcs.xml.dist)
composer cs-fix     # phpcbf: apply PHPCS's automatic fixes
composer contract   # upstream hook contract check
composer drift      # upstream drift: php-saml allows xmlseclibs ^4, new wp-simple-saml tag (network)
composer test:unit  # phpunit (fast, no infrastructure)
composer test:e2e   # Playwright against a running stack (see tests/e2e/README.md)
composer test       # both
composer run build  # dist/vip-sso-<version>.zip, ready to install without git or Composer
```

CI runs lint, contract, and unit tests across PHP 8.2/8.3/8.4/8.5, the e2e suite on PHP 8.2 against a real Keycloak IdP and real WordPress instances, plus the upstream-main canary. A separate weekly workflow (`upstream-drift.yml`) fails when php-saml starts allowing xmlseclibs 4 or humanmade tags a new release; see "Upstream drift" in [docs/CVE-RESPONSE-PLAYBOOK.md](docs/CVE-RESPONSE-PLAYBOOK.md). See [docs/DESIGN.md](docs/DESIGN.md) for the full update-safety story and roadmap.
