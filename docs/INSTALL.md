# Installation

VIP SSO installs once, by a developer, into the site's VIP repository. After that, all day-to-day configuration is point-and-click in wp-admin (see [Configure the identity provider](guides/configure-identity-provider.md)).

## Requirements

- WordPress VIP site (single site or multisite)
- PHP 8.2+ and WordPress 6.9+ (the plugin header declares both)
- Access to the site's wpcomvip GitHub repository
- Composer available locally or in your CI build

## 1. Add the package

This is a standalone WordPress plugin (`composer.json` type `wordpress-plugin`). Either path works; pick one, not both.

**As a regular plugin** (what the e2e suite exercises):

```bash
cd plugins
git clone https://github.com/<org>/vip-sso.git vip-sso
cd vip-sso
composer install --no-dev
```

Then activate it (network-activate on multisite) from wp-admin or `wp plugin activate vip-sso`. Activation creates the plugin's two database tables (replay protection and NameID claims).

**As a client mu-plugin** (always-on, no activation step):

```bash
cd client-mu-plugins
git clone https://github.com/<org>/vip-sso.git vip-sso
cd vip-sso
composer install --no-dev
```

`composer install` vendors the upstream plugin (humanmade/wp-simple-saml, pinned in `composer.lock`) and the php-saml library.

## 2. Create the loader (mu-plugin path only)

VIP loads PHP files at the top level of `client-mu-plugins/` only, so add a loader file at `client-mu-plugins/000-vip-sso.php`:

```php
<?php
require_once __DIR__ . '/vip-sso/vip-sso.php';
```

The `000-` prefix loads it early relative to other client mu-plugins. Do not also install wp-simple-saml as a regular plugin; the package vendors its own copy.

## 3. Handle the vendor directory

VIP deploys what is committed to the branch. Choose one:

- **Commit vendor (simplest).** On the deploy branch, remove `/vendor/` from this package's `.gitignore` and commit the result of `composer install --no-dev`.
- **Build step.** If the repo uses a CI build to produce the deployed branch, add `composer install --no-dev --working-dir=client-mu-plugins/vip-sso` to it.

When committing the plugin into a repository, do not commit its `tests/` directory: it holds test fixtures that are not meant to run on a site.

## 4. Deploy and verify

Deploy to a non-production environment first. Then verify the endpoints respond:

```bash
vip cli @<app>.<env> -- wp vip-sso status
curl -s https://<site>/sso/metadata/ | head -5
```

For a client mu-plugin install, which is never activated, create the database tables once per environment (the main site's cron also does it within a cron cycle; until then SSO sign-ins are refused):

```bash
vip cli @<app>.<env> -- wp vip-sso install-tables
```

`wp vip-sso status` should show `config_present: no` at this point; that is expected before configuration. The metadata URL returning the SP metadata XML confirms the SSO endpoint is routed. It does so before an identity provider is configured.

If `/sso/metadata/` returns a 404, rewrite rules have not flushed. Run:

```bash
vip cli @<app>.<env> -- wp rewrite flush
```

## 5. Configure

Hand off to [Configure the identity provider](guides/configure-identity-provider.md). The person configuring needs administrator access to wp-admin (or network admin on multisite) and the cooperation of whoever runs the identity provider (Okta, Entra ID, AD FS, etc.).

If the site runs Jetpack with its **Log in with WordPress.com** module, a WordPress.com account can sign in without the identity provider, and by default Jetpack matches it to a user by email address. For a site that uses SSO, turn email matching off (`add_filter( 'jetpack_sso_match_by_email', '__return_false' );`), and either turn the module off or return `true` from the `vip_sso_refuse_jetpack_sso` filter to refuse that sign-in. VIP SSO refuses it already while SSO is forced. `wp vip-sso preflight` reports this in its `jetpack_sso` check.

## Local development

Use `vip dev-env`. For a test IdP, run a SimpleSAMLphp or Keycloak container next to the dev environment and configure it through the settings screen like a customer would. Upstream also ships `wp simple-saml` WP-CLI commands; VIP SSO removes its `response` command, which parsed pasted SAML responses unsafely (read more in [Related commands](guides/wp-cli.md#related-commands)). Use `wp vip-sso preflight` to check a test configuration.

## Removing

Deleting the plugin from **Plugins** in WP Admin (a `plugins/` install) drops its two tables and its schema and self-test options, and clears its scheduled events and, since 0.14.0, the administrator census (the `vip_sso_census`, `vip_sso_census_progress` and `vip_sso_census_generation` options) and the 0.13.x cached count (the `vip_sso_unbound_admins` transient): on every site of a multisite network, 200 sites per page and at most 50 pages (10,000 sites). A `client-mu-plugins` copy is never deleted that way, so removing it from the repository leaves the data in place. When a second copy of the plugin is loaded during the delete, nothing is removed, because the data belongs to the copy that is still running. Read more in [Remove VIP SSO](guides/install.md#remove-vip-sso).

## Updating

- **This package:** `git pull` in `client-mu-plugins/vip-sso`, redeploy.
- **The upstream base:** bump the `humanmade/wp-simple-saml` version in `composer.json`, run `composer update humanmade/wp-simple-saml`, and let CI run the contract check and tests. Never edit files under `vendor/`. See docs/DESIGN.md for why this is safe by construction.
