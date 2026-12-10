# Install VIP SSO

VIP SSO, the Security Assertion Markup Language (SAML) single sign-on (SSO) plugin, is installed by a developer into the site's wpcomvip GitHub repository and deployed like any other code change. VIP SSO is a standalone WordPress plugin. It is not activated from the Integrations Center.

> **Prerequisites**
> - The site runs PHP 8.2 or later and WordPress 6.9 or later.
> - The developer has write access to the site's wpcomvip GitHub repository.
> - Composer is available locally or in the repository's build step, unless the prebuilt plugin zip is used.
> - To activate the plugin, a user must have at minimum the WordPress Administrator role on a single site, or the Super Admin role on a multisite network.

## Limitations

- VIP SSO bundles its own copy of the WP Simple SAML plugin and the php-saml library. Do not install WP Simple SAML separately on the same site. Two copies register the same functions and the site fails to load.
- The `vendor/` directory must be deployed with the plugin. Without it, the plugin writes a message that starts with `vip-sso: upstream plugin missing` to the PHP error log and does nothing else.
- When committing the plugin into a repository, do not commit its `tests/` directory. It holds test fixtures that are not meant to run on a site.
- If the site runs Jetpack with its **Log in with WordPress.com** module, Jetpack matches a WordPress.com account to a user by email address by default. Turn that off with `add_filter( 'jetpack_sso_match_by_email', '__return_false' );`. `wp vip-sso preflight` reports this in its `jetpack_sso` check. Read more in [Refuse Jetpack's WordPress.com sign-in without forcing SSO](force-sso.md#refuse-jetpacks-wordpresscom-sign-in-without-forcing-sso).

## Add the plugin as a regular plugin

Install VIP SSO in the [`plugins/` directory](https://docs.wpvip.com/wordpress-skeleton/plugins-directory/) to activate it from WP Admin or WP-CLI.

1. In a local copy of the site's repository, clone VIP SSO into `plugins/vip-sso/`, then install its dependencies:

   ```
   cd plugins
   git clone <vip-sso-repository-url> vip-sso
   cd vip-sso
   composer install --no-dev
   ```

2. Commit the plugin, including the `vendor/` directory, or add `composer install --no-dev --working-dir=plugins/vip-sso` to the repository's build step.
3. Deploy the change to a non-production environment first.
4. Activate the plugin. On a multisite network, activate it for the network. Activation creates the two database tables VIP SSO keeps replay protection and NameID claims in (`vip_sso_replay` and `vip_sso_name_id`, with the network's base prefix). The `/sso/metadata`, `/sso/verify` and `/sso/sls` routes work from the first request after activation; you do not need to save **Settings** > **Permalinks**. A site whose stored rewrite rules lack the `sso` rule is flushed once per plugin version on its own next request. If a cache outside WordPress still serves the old rules, run `vip @example-app.develop -- wp rewrite flush` once.

![The Plugins screen in WP Admin with the active VIP SSO plugin row, which shows a Deactivate link, marked as step 4.](images/install-1-plugins-screen.png)

*Example screenshot of the Plugins screen with VIP SSO active.*

For demonstration purposes, the `<app-name>` value `example-app` and the `<env>` value `develop` are used in the VIP-CLI command examples below. Read more about [how to target environments in VIP-CLI commands](https://docs.wpvip.com/vip-cli/target-environments/).

```
vip @example-app.develop -- wp plugin activate vip-sso
```

On a multisite network:

```
vip @example-app.develop -- wp plugin activate vip-sso --network
```

## Add the plugin as a client MU plugin

Install VIP SSO in the [`client-mu-plugins/` directory](https://docs.wpvip.com/wordpress-skeleton/client-mu-plugins-directory/) to load it on every request with no activation step.

1. Clone VIP SSO into `client-mu-plugins/vip-sso/` and run `composer install --no-dev` in that directory, as in the steps for a regular plugin.
2. Add a loader file at the top level of the `client-mu-plugins/` directory. The VIP Platform loads only the PHP files at the top level of that directory.

   client-mu-plugins/000-vip-sso.php

   ```php
   <?php
   declare( strict_types = 1 );

   require_once __DIR__ . '/vip-sso/vip-sso.php';
   ```

   The `000-` prefix loads VIP SSO before other client MU plugins.
3. Commit the plugin, including the `vendor/` directory, or add `composer install --no-dev --working-dir=client-mu-plugins/vip-sso` to the repository's build step.
4. Deploy the change to a non-production environment first.
5. Create the database tables. A client MU plugin is never activated, so the activation step that creates them does not run. Run the command once per environment:

   ```
   vip @example-app.develop -- wp vip-sso install-tables
   ```

   Without it, the first request to the main site schedules the `vip_sso_install_tables` cron event, which creates the tables within a cron cycle. Until the tables exist, every SSO sign-in and logout request is refused rather than accepted without replay protection. Read more in [`wp vip-sso install-tables`](wp-cli.md#wp-vip-sso-install-tables).

## Install from the plugin zip

A prebuilt zip contains the plugin with its `vendor/` directory and no development files. Build it from the VIP SSO repository with `composer run build`, which writes `dist/vip-sso-<version>.zip`. Unzip it into the `plugins/` directory of the site's repository, commit, and deploy. On a non-VIP test site, the zip can also be uploaded from **Plugins** > **Add New Plugin** > **Upload Plugin** in WP Admin.

## Verify the installation

After deployment, confirm that the plugin loaded and that the SSO endpoints respond.

```
vip @example-app.develop -- wp vip-sso status
```

Before any configuration, the output includes `config_present` with the value `no`. That is expected.

Confirm that the tables exist: the `replay_store` check of `wp vip-sso preflight` passes once they do.

```
vip @example-app.develop -- wp vip-sso preflight
```

Open the site's `/sso/metadata` path in a browser, for example `https://example.com/sso/metadata`. The page returns the site's SP metadata XML, with the entity ID, ACS URL and single logout URL, before you save any identity provider settings, which confirms that the endpoint is routed. After configuration, the same page also lists the identity provider's data. A sign-in or sign-in response before an identity provider is configured shows `Invalid SSO settings. Contact your administrator.`

If `/sso/metadata` returns a 404 error instead, the site's rewrite rules have not been updated. Flush them:

```
vip @example-app.develop -- wp rewrite flush
```

Next, [configure the identity provider](configure-identity-provider.md).

## Remove VIP SSO

Deleting VIP SSO from **Plugins** in WP Admin (a `plugins/` install) drops its two tables, the schema option `vip_sso_db_version` and the self-test option `vip_sso_store_self_test`. Since 0.12.1 it also clears the plugin's scheduled events, and since 0.14.0 the administrator census behind the unbound administrators notice (the `vip_sso_census`, `vip_sso_census_progress` and `vip_sso_census_generation` options, and the `vip_sso_census` scheduled event): the options of the site the delete runs on, the network's site options on a multisite network, and the options of every other site the events are cleared on. The delete also removes the `vip_sso_unbound_admins` transient that 0.13.x wrote (a transient that expires after five minutes on its own). On a multisite network it clears them on every site of the network, 200 sites at a time and at most 50 times, so on the first 10,000 sites; on a larger network the other sites keep events that do nothing when they run, because the plugin is gone. Since 0.15.3 it also removes `vip_sso_rewrite_healed`, the per-site option that 0.15.2 and later write on a site whose rewrite rules lacked the `sso` rule, on every site the delete walks (the same sites, in the same pages, as the census options). A 0.15.2 delete left that option in place; it holds only the plugin version and does nothing, so it can be removed by hand with `wp option delete vip_sso_rewrite_healed`. On a multisite network the delete also removes the network option `vip_sso_main_default_role` (since 0.15.3), the copy of the main site's **New User Default Role** that role mapping reads. Removing a client MU plugin copy from the repository leaves all of it in place.

If a second copy of VIP SSO is loaded when the plugin is deleted, for example a client MU plugin copy beside the `plugins/` copy, the delete removes nothing: the tables, options and scheduled events belong to the copy that is still running. Before 0.12.1 that delete stopped with a PHP fatal error. Read more in [Roll back to WP Simple SAML](migrate-from-wp-simple-saml.md#roll-back-to-wp-simple-saml).

## Update VIP SSO

To update VIP SSO, pull the new version into the plugin directory, run `composer install --no-dev`, and deploy. Do not edit files in the plugin's `vendor/` directory. Changes there are lost on the next update.

Read the Upgrading notes of the new version in the changelog before you deploy. An update from VIP SSO 0.6.0 or earlier to 0.6.1 or later changes two behaviors: forced SSO set on the settings screen no longer has a proxied or debug cookie exemption, and an existing administrator-level account that has never signed in with SSO cannot sign in with SSO until an operator binds it. Read more in [Bind existing administrators before enabling SSO](roll-out.md#bind-existing-administrators-before-enabling-sso).
