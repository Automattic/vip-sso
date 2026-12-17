# Kill switch

The VIP SSO **kill switch** turns off all single sign-on (SSO) behavior on an environment and restores the standard WordPress login form. It is controlled from outside WordPress, so it works when nobody can sign in to WP Admin, for example after an identity provider (IdP) outage or a certificate change under forced SSO. VIP SSO deliberately has no bypass link or token inside WordPress.

> **Prerequisites**
> - To turn the kill switch on or off, a user must have at minimum an [Org admin role or an App admin role](https://docs.wpvip.com/manage-user-access/vip-dashboard/org-roles/) for the application, to manage its [environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/).

## Limitations

- VIP SSO reads the kill switch from the `WPVIP_SSO_KILL_SWITCH` VIP Dashboard environment variable, or from the `VIP_SAML_KILL_SWITCH` PHP constant. It is never read from the settings screen or the `VIP_SSO_CONFIG` array, so a broken configuration cannot block it.
- The kill switch is on when any source turns it on: the `VIP_SAML_KILL_SWITCH` constant, the `WPVIP_SSO_KILL_SWITCH` variable, or a plain `VIP_SAML_KILL_SWITCH` server environment variable. A constant defined as `false` or empty does not hide the Dashboard variable, so flipping the variable during an incident always works. The reverse also holds: to turn the kill switch off, every source must be off or unset, including a constant in code. `wp vip-sso preflight`, the settings screen and the WP Admin notice name the source that turned it on.
- The kill switch applies to one environment. Each environment needs its own environment variable.
- Turning on the kill switch does not sign out users who are already signed in. Their SSO sessions lose the platform's two-factor exemption, so an administrator who signed in with SSO and has not set up a second factor is restricted until the kill switch is off or a second factor is set up.

## Turn on the kill switch

For demonstration purposes, the `<app-name>` value `example-app` and the `<env>` value `production` are used in the VIP-CLI command examples below, because recovery usually targets production. Read more about [how to target environments in VIP-CLI commands](https://docs.wpvip.com/vip-cli/target-environments/).

1. In the [VIP Dashboard](https://dashboard.wpvip.com/), set the `WPVIP_SSO_KILL_SWITCH` environment variable to `true` for the affected environment, and choose to make the change available immediately. If the change is not made available immediately, it takes effect at the next code deployment. Read more about how to [manage environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/).

   The variable can also be set with VIP-CLI. Enter `true` at the prompt:

   ```
   vip @example-app.production config envvar set WPVIP_SSO_KILL_SWITCH
   ```

2. Confirm the state:

   ```
   vip @example-app.production -- wp vip-sso status
   ```

   The `kill_switch` row shows `ON (SSO disabled)`, the `config_present` and `config_valid` rows show `no`, and the table is followed by `Warning: Kill switch is on: SSO is fully disabled and local login is active.`

A value of `true`, `1`, `yes`, or `on` turns on the kill switch. Any other value leaves it off.

No code deployment is needed. To pin the kill switch in code instead, define `define( 'VIP_SAML_KILL_SWITCH', true );` in `vip-config/vip-config.php` and deploy.

VIP SSO 0.3.0 and earlier did not read VIP Dashboard environment variables. A site that added a `vip-config.php` connection for an `SSO_KILL_SWITCH` variable keeps working, because that connection defines the constant. It can be removed after upgrading.

## What the kill switch changes

While the kill switch is on:

- Every SSO request is refused before any SSO configuration is built: starting a sign-in (`/sso/login/`), a sign-in response from the identity provider, including one the identity provider started (`/sso/verify/`), single logout over any of its three bindings, HTTP-Redirect, HTTP-POST and SOAP (`/sso/sls/`), the SP metadata (`/sso/metadata`), and any other path under `/sso/`. The two-factor challenge page is refused the same way, with its action named `two_factor`. Each answers with status `503` and the text `Single sign-on is turned off on this site.`, and writes a [`kill_switch_blocked`](audit-log.md#audit-events) audit line that names the action. Since 0.13.1, for a request with no signed-in user the line is written at most once an hour for each site and action, so a flood of anonymous requests to `/sso/login` does not fill the log; the refusal itself is the same.
- VIP SSO empties the SSO configuration, including one that code on the site supplies through a `wpsimplesaml_config` filter at a lower priority than VIP SSO's last filter (`PHP_INT_MAX`). This is best effort: a filter that the site adds at `PHP_INT_MAX` after VIP SSO loads, for example from a theme or an `init` callback, runs after VIP SSO's and keeps its configuration. That configuration is still never used, because every SSO request is refused, and `wp vip-sso status` and the [status ability](status-ability.md) report no configuration.
- SSO is not forced, the SSO button is hidden, and the WordPress login form is shown. A filter that tries to force SSO does not send the login form to the identity provider.
- Signing out does not send a logout request to the identity provider. The WordPress session still ends.
- Application passwords and XML-RPC are no longer closed by VIP SSO.
- The VIP Platform's [two-factor authentication](https://docs.wpvip.com/security-controls/wordpress/enforce-2fa/) enforcement applies to administrators again, on every session, including SSO sessions that started before the kill switch was turned on. Read more in [SSO and two-factor authentication](two-factor.md). The kill switch is also a way out of a [two-factor lockout](two-factor.md#recover-from-a-lockout): while it is on, the challenge page of two-factor after SSO answers `503` and SSO sign-in does not run.
- Every WP Admin screen shows the notice **VIP SSO kill switch is ON.** to users with the `manage_options` capability.

![A red notice at the top of the WP Admin dashboard reads: VIP SSO kill switch is ON. All SAML SSO behavior is disabled and local login is active.](images/kill-switch-1-banner.png)

*Example screenshot of the kill switch notice in WP Admin.*

![The WordPress login screen with only the Username or Email Address and Password fields, and no SSO Login button.](images/kill-switch-2-login-form.png)

*Example screenshot of the WordPress login form while SSO is turned off by the kill switch.*

> **Note**
> Accounts created by SSO have a random WordPress password that nobody knows. To sign in with the login form while the kill switch is on, use a local administrator account, or send a password reset email to an account: `vip @example-app.production -- wp user reset-password exampleuser`

## Turn off the kill switch

1. Fix the cause of the outage, for example by updating the identity provider certificate.
2. Set `WPVIP_SSO_KILL_SWITCH` to `false`, or remove the environment variable, and apply the change immediately. If the `VIP_SAML_KILL_SWITCH` constant is defined as `true` in code, or a server `VIP_SAML_KILL_SWITCH` variable is on, remove it too: the kill switch stays on while any source turns it on.
3. Run `wp vip-sso status` and confirm that `kill_switch` shows `off` and `config_valid` shows `yes`.
