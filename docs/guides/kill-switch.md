# Kill switch

The VIP SSO **kill switch** turns off all single sign-on (SSO) behavior on an environment and restores the standard WordPress login form. It is controlled from outside WordPress, so it works when nobody can sign in to WP Admin, for example after an identity provider (IdP) outage or a certificate change under forced SSO. VIP SSO deliberately has no bypass link or token inside WordPress.

> **Prerequisites**
> - To install the kill switch connection described on this page, a user must be able to deploy code to the site's wpcomvip GitHub repository.
> - To turn the kill switch on or off, a user must have at minimum an [Org admin role or an App admin role](https://docs.wpvip.com/manage-user-access/vip-dashboard/org-roles/) for the application, to manage its [environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/).

## Limitations

- VIP SSO reads the kill switch only from the `VIP_SAML_KILL_SWITCH` PHP constant or a server environment variable of that name. It is never read from the settings screen, the `VIP_SSO_CONFIG` array, or [VIP Dashboard sync](vip-dashboard-sync.md), so a broken configuration cannot block it.
- VIP Dashboard environment variables are not server environment variables. They are read in PHP with `vip_get_env_var()`, and the `VIP_` prefix is reserved, so an environment variable named `VIP_SAML_KILL_SWITCH` cannot be created in the VIP Dashboard. To control the kill switch from the VIP Dashboard, the site needs the connection in `vip-config.php` described below, deployed in advance.
- The kill switch applies to one environment. Each environment needs its own environment variable.
- Turning on the kill switch does not sign out users who are already signed in.

## Connect the kill switch to a VIP Dashboard environment variable

Install this connection before [forcing SSO](force-sso.md). Adding it during an incident requires a code deployment.

1. Add these lines to the [`vip-config/vip-config.php` file](https://docs.wpvip.com/wordpress-skeleton/vip-config-directory/) in the site's repository. The example uses the environment variable name `SSO_KILL_SWITCH`. Any name that does not start with a reserved prefix works.

   vip-config/vip-config.php

   ```php
   if ( function_exists( 'vip_get_env_var' ) ) {
   	$my_sso_kill_switch = (string) vip_get_env_var( 'SSO_KILL_SWITCH', '' );

   	if ( '' !== $my_sso_kill_switch && ! defined( 'VIP_SAML_KILL_SWITCH' ) ) {
   		define( 'VIP_SAML_KILL_SWITCH', $my_sso_kill_switch );
   	}
   }
   ```

   The lines are added to the existing file, so they do not repeat its opening `<?php` tag or add a `declare( strict_types = 1 );` statement, which must be the first statement in a file.
2. Deploy the change to each environment that uses VIP SSO.

## Turn on the kill switch

For demonstration purposes, the `<app-name>` value `example-app` and the `<env>` value `production` are used in the VIP-CLI command examples below, because recovery usually targets production. Read more about [how to target environments in VIP-CLI commands](https://docs.wpvip.com/vip-cli/target-environments/).

1. In the [VIP Dashboard](https://dashboard.wpvip.com/), set the `SSO_KILL_SWITCH` environment variable to `true` for the affected environment, and choose to make the change available immediately. If the change is not made available immediately, it takes effect at the next code deployment. Read more about how to [manage environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/).

   The variable can also be set with VIP-CLI. Enter `true` at the prompt:

   ```
   vip @example-app.production config envvar set SSO_KILL_SWITCH
   ```

2. Confirm the state:

   ```
   vip @example-app.production -- wp vip-sso status
   ```

   The `kill_switch` row shows `ON (SSO disabled)`, followed by `Warning: Kill switch is on: SSO is fully disabled and local login is active.`

A value of `true`, `1`, `yes`, or `on` turns on the kill switch. Any other value leaves it off.

If the connection is not installed, define the constant directly in `vip-config/vip-config.php` with `define( 'VIP_SAML_KILL_SWITCH', true );` and deploy.

## What the kill switch changes

While the kill switch is on:

- The SSO configuration is treated as empty. The `/sso/` endpoints show `Invalid SSO settings. Contact your administrator.`
- SSO is not forced, the SSO button is hidden, and the WordPress login form is shown.
- Application passwords and XML-RPC are no longer closed by VIP SSO.
- VIP Dashboard sync stops, and `wp vip-sso sync` fails with `kill_switch`.
- The VIP Platform's [two-factor authentication](https://docs.wpvip.com/security-controls/wordpress/enforce-2fa/) enforcement applies to administrators again. Read more in [SSO and two-factor authentication](two-factor.md).
- Every WP Admin screen shows the notice **VIP SSO kill switch is ON.** to users with the `manage_options` capability.

![A red notice at the top of the WP Admin dashboard reads: VIP SSO kill switch is ON. All SAML SSO behavior is disabled and local login is active.](images/kill-switch-1-banner.png)

*Example screenshot of the kill switch notice in WP Admin.*

![The WordPress login screen with only the Username or Email Address and Password fields, and no SSO Login button.](images/kill-switch-2-login-form.png)

*Example screenshot of the WordPress login form while SSO is turned off by the kill switch.*

> **Note**
> Accounts created by SSO have a random WordPress password that nobody knows. To sign in with the login form while the kill switch is on, use a local administrator account, or send a password reset email to an account: `vip @example-app.production -- wp user reset-password exampleuser`

## Turn off the kill switch

1. Fix the cause of the outage, for example by updating the identity provider certificate.
2. Set `SSO_KILL_SWITCH` to `false`, or remove the environment variable, and apply the change immediately.
3. Run `wp vip-sso status` and confirm that `kill_switch` shows `off` and `config_valid` shows `yes`.
