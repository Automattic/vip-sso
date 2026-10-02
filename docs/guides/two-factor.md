# SSO and two-factor authentication

The WordPress VIP Platform [enforces two-factor authentication](https://docs.wpvip.com/security-controls/wordpress/enforce-2fa/) for users with administrator capabilities. When a site is configured for single sign-on (SSO), the platform treats **SSO sessions** as authenticated by the identity provider (IdP) instead, which is where multi-factor authentication (MFA) belongs for SSO users. VIP SSO limits that exemption to sessions that actually signed in through SSO, so users who sign in with a WordPress password are still held to the platform's two-factor requirement.

## Limitations

- VIP SSO does not check whether the identity provider enforces MFA. Confirm that with the identity provider administrator.
- The two-factor behavior on this page applies only on the VIP Platform, where the platform's two-factor enforcement runs.

## How two-factor enforcement works on the VIP Platform

- The Two Factor plugin is loaded on every VIP site. Enforcement applies to users who have the capability named by the `wpcom_vip_two_factor_enforcement_cap` filter, which is `manage_options` by default: Administrators and Super Admins. The `wpcom_vip_is_two_factor_forced` filter can extend enforcement to every user.
- A user who must use two-factor authentication but has not set it up is restricted, not blocked. The user can read content and edit their own profile, and WP Admin shows the notice **Your account requires two-factor authentication** until a second factor is set up.

![The notice Your account requires two-factor authentication to be enabled, with Enable Two-factor Authentication and Learn More buttons.](images/two-factor-1-notice.png)

*Example screenshot of the platform's two-factor notice for an administrator who signed in with a password.*

## How VIP SSO changes it

The platform exempts a site from two-factor enforcement when it detects a working SSO configuration. On its own, that exemption would cover every session on the site, including password sign-ins while SSO is optional. VIP SSO answers the platform's `wpcom_vip_use_custom_sso` filter for each session instead:

- A session that signed in through SSO is exempt. The identity provider authenticated it.
- Any other session, such as a password sign-in or an application password request, is not exempt. The platform's enforcement applies as it would on a site without SSO.

The SSO flag is stored in the WordPress session when the user signs in, so it lasts for the life of that session and a password sign-in cannot claim it.

While the [kill switch](kill-switch.md) is on, VIP SSO answers that no session is exempt, so the platform enforces two-factor authentication on every session. That includes an SSO session that started before the kill switch was turned on, and a site that restores the site-wide exemption as described below. The session is not signed out: an administrator without a second factor is restricted until the kill switch is off or a second factor is set up.

## What users experience

- **Force Redirect**: Every session signs in through SSO, so the platform does not ask anyone for a second factor. MFA is the identity provider's responsibility.
- **Display log-in link**: SSO users are exempt. Administrators who sign in with a password are restricted until they set up a second factor, as on any VIP site.
- **Users who set up two-factor authentication before SSO**: They are not asked for a second factor when they sign in with SSO. The Two Factor plugin's sign-in check runs on the `wp_login` hook, which an SSO sign-in does not fire.

## Restore the site-wide exemption

A site that needs the platform's original behavior, which exempts every session once SSO is configured, can return `true` from `wpcom_vip_use_custom_sso` at a priority lower than `10`. VIP SSO keeps a value that an earlier callback already set, except while the kill switch is on, when it answers that no session is exempt.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_exempt_all_sessions_from_2fa(): bool {
	return true;
}
add_filter( 'wpcom_vip_use_custom_sso', 'my_exempt_all_sessions_from_2fa', 5 );
```

> **Caution**
> Restoring the site-wide exemption removes the two-factor requirement from password sign-ins, application passwords, and XML-RPC on the site. Compensate elsewhere, for example by [forcing SSO](force-sso.md), which closes those methods, or by turning off XML-RPC.
