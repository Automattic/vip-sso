# Force SSO

**Forced single sign-on (SSO)** requires every sign-in to a site to go through the identity provider (IdP). The WordPress login form is replaced by a redirect to the identity provider, and VIP SSO closes the sign-in methods that do not reach the identity provider: application passwords and XML-RPC.

> **Prerequisites**
> - The identity provider is [configured](configure-identity-provider.md), and a pilot group has signed in successfully with **Display log-in link**.
> - A recovery path is in place before forced SSO is turned on. Read more about the [kill switch](kill-switch.md).
> - To change **SSO Status**, a user must have at minimum the WordPress Administrator role on a single site, or the Super Admin role on a multisite network.

## Limitations

- Forced SSO applies to the WordPress login screen, application passwords, and XML-RPC. It does not end sessions that are already signed in.
- Accounts that do not exist in the identity provider cannot sign in while SSO is forced, including local administrator accounts.
- Application passwords and XML-RPC are closed for every user, including integrations and scripts that use them.
- If the identity provider is unavailable, or its certificate or settings no longer match the site's configuration, nobody can sign in to WP Admin while SSO is forced until SSO is turned off from outside WordPress. Only when the site's own SSO configuration cannot be built at all does the WordPress login form appear instead of the redirect.

## Enable forced SSO

1. Open the settings screen. Read more about [how to access the settings](settings.md#access).
2. In the **SSO Configuration** section, select **Force Redirect** for **SSO Status**.
3. Select **Save Changes**.

From the next request, any visit to the WordPress login screen, including an unauthenticated visit to `/wp-admin/`, redirects to the identity provider.

![The SSO Status field in the SSO Configuration section set to Force Redirect and marked as step 2.](images/force-sso-1-sso-status.png)

*Example screenshot of the SSO Status field set to Force Redirect.*

![The browser address, which is marked, shows the identity provider after a visit to WP Admin, and the identity provider sign-in page is shown.](images/force-sso-2-redirect.png)

*Example screenshot of the redirect to an example identity provider while SSO is forced.*

To force SSO in code instead, set `VIP_SAML_FORCE` to `true`. `VIP_SAML_FORCE` takes precedence over **SSO Status** in both directions: `true` forces SSO whatever the screen says, and `false` prevents it. When [VIP Dashboard sync](vip-dashboard-sync.md) is on and the organization enforces SSO in the VIP Dashboard, SSO is also forced unless `VIP_SAML_FORCE` is `false`.

> **Caution**
> If **SSO Debug via Cookies** is checked in the **SSO Configuration** section, a browser that sends a debug cookie can skip a forced redirect set from the settings screen. Leave it unchecked, or force SSO with `VIP_SAML_FORCE`.

## What forced SSO closes

While SSO is forced:

- **The WordPress login form** is not shown. Visits to the login screen redirect to the identity provider.
- **Application passwords** are unavailable. The **Application Passwords** section is removed from user profiles, and requests that authenticate with an existing application password, including WordPress REST API requests with Basic authentication, are refused. Existing application passwords are kept and work again when SSO is no longer forced.
- **XML-RPC** is turned off.

These methods reopen automatically when the [kill switch](kill-switch.md) is on or SSO is no longer forced.

## Allow application passwords and XML-RPC under forced SSO

A site with a reviewed need, such as a publishing integration that cannot use SSO, can keep application passwords and XML-RPC open while SSO is forced. Return `true` from the `vip_sso_allow_alt_auth_when_forced` filter in a file in the [`client-mu-plugins/` directory](https://docs.wpvip.com/wordpress-skeleton/client-mu-plugins-directory/).

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_allow_alt_auth_when_forced( bool $allow ): bool {
	return true;
}
add_filter( 'vip_sso_allow_alt_auth_when_forced', 'my_allow_alt_auth_when_forced' );
```

Parameters:

- `$allow` (bool): Whether to keep application passwords and XML-RPC open while SSO is forced. Default `false`.

> **Caution**
> Returning `true` reopens application passwords and XML-RPC for every user on the site. An application password keeps working after the user's identity provider account is disabled, and neither method is covered by the identity provider's multi-factor authentication (MFA). Revoke application passwords when users leave the organization.

## Disable forced SSO

1. Open the settings screen.
2. In the **SSO Configuration** section, select **Display log-in link** for **SSO Status**.
3. Select **Save Changes**.

If SSO is forced by `VIP_SAML_FORCE` or by VIP Dashboard sync, change that setting instead. If nobody can sign in to change the setting, use the recovery steps in [Troubleshoot VIP SSO](troubleshooting.md#locked-out-under-forced-sso).
