# Force SSO

**Forced single sign-on (SSO)** requires every sign-in to a site to go through the identity provider (IdP). The WordPress login form is replaced by a redirect to the identity provider, and VIP SSO closes application passwords, XML-RPC, Jetpack's WordPress.com sign-in, and the Jetpack requests that WordPress.com signs for a user's linked WordPress.com account. Requests that WordPress.com signs for the site itself stay open. Read more in [Jetpack connection requests](#jetpack-connection-requests).

> **Prerequisites**
> - The identity provider is [configured](configure-identity-provider.md), and a pilot group has signed in successfully with **Display log-in link**.
> - A recovery path is in place before forced SSO is turned on. Read more about the [kill switch](kill-switch.md).
> - To change **SSO Status**, a user must have at minimum the WordPress Administrator role on a single site, or the Super Admin role on a multisite network.

## Limitations

- Forced SSO applies to the WordPress login screen, password sign-in through WordPress's `wp_authenticate()` function, application passwords, XML-RPC, and Jetpack requests signed for a user's linked WordPress.com account. It does not end sessions that are already signed in.
- Forced SSO does not apply to requests that WordPress.com signs with the site's Jetpack connection. VIP connects Jetpack on every site through a VIP-owned administrator account, and WordPress.com uses that connection to act on the site. Treat it as part of the VIP platform, like VIP Support access. Read more in [Jetpack connection requests](#jetpack-connection-requests).
- The refusal of Jetpack requests signed for a user's linked WordPress.com account starts when VIP SSO loads. If code that runs earlier, such as another mu-plugin or, when VIP SSO is loaded by the Integrations Center, a plugin that runs code as it is included, looks up the current user on a Jetpack request (`?_for=jetpack`), Jetpack has already accepted the user's token for that request and VIP SSO does not refuse it. Read more in [Jetpack connection requests](#jetpack-connection-requests).
- Forced SSO closes the sign-in methods WordPress and VIP SSO control. It does not stop another plugin from signing a user in by calling WordPress's `wp_set_auth_cookie()` function, which creates a session without the identity provider or its multi-factor authentication. A magic-link, one-time-code, or commerce checkout login plugin can do this. VIP SSO does not refuse that session on a single site or in network mode, because the [session rule](#sessions-on-a-forced-site-in-per-site-mode) applies only in per-site mode. Each such sign-in is still recorded in the [audit log](audit-log.md) as `login` with `forced_sso` set to `true`. Review every plugin that signs users in before forcing SSO, and turn off its login method.
- Accounts that do not exist in the identity provider cannot sign in while SSO is forced, including local administrator accounts. The only exception is [VIP Support access](#vip-support-access).
- Under the default binding mode, an existing administrator-level account that an operator has not [bound](configure-identity-provider.md#bind-accounts-to-the-identity-provider) is refused at the SSO sign-in. With SSO forced, it has no other way in. Bind every administrator before forcing SSO, as described in [Bind existing administrators before enabling SSO](roll-out.md#bind-existing-administrators-before-enabling-sso). `wp vip-sso bind` still works while SSO is forced, because WP-CLI does not use the WordPress sign-in.
- Application passwords and XML-RPC are closed for every user, including integrations and scripts that use them.
- With `VIP_SAML_REJECT_UNSOLICITED` on, the forced SSO redirect still signs users in, and sign-in started from the identity provider's portal is refused. Read more in [Refuse sign-in responses the site did not ask for](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for).
- The [kill switch](kill-switch.md) overrides forced SSO, including a `wpsimplesaml_force` filter in the site's own code. While it is on, the login form signs in with a password and never sends the user to the identity provider.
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

To force SSO in code instead, set `VIP_SAML_FORCE` to `true`. `VIP_SAML_FORCE` takes precedence over **SSO Status** in both directions: `true` forces SSO whatever the screen says, and `false` prevents it.

> **Note**
> An organization that used VIP Dashboard sync and relied on the VIP Dashboard's enforce-SSO setting to force SSO stops being forced at the next sign-in after the upgrade to 0.12.0, because VIP SSO no longer reads that setting. Before you upgrade, force SSO yourself: set `VIP_SAML_FORCE` to `true` (or `WPVIP_SSO_FORCE` as a VIP Dashboard environment variable), or choose **Force Redirect** in **SSO Status**.

Forced SSO set from the settings screen holds for every request. A request through the Automattic network does not skip the redirect, and neither does a request that sends a debug cookie. A request can only add forcing, never remove it: a `wpsimplesaml_force` callback that runs after WP Simple SAML's own and returns `true` keeps SSO forced, and no request, cookie, or callback that runs before VIP SSO's own (priority 20) turns forcing off. Only `VIP_SAML_FORCE` set to `false` (or `0`, `no`, `off`), or the [kill switch](kill-switch.md), does. That `false` has to come from a constant, `VIP_SSO_CONFIG`, or an environment variable (`WPVIP_SSO_FORCE` on VIP): a `vip_simple_saml_config_source` filter can force SSO but never turn forcing off, so a value from it other than `true`, `1`, `yes`, or `on` is ignored and recorded as `config_value_refused` in the [audit log](audit-log.md). The same filter cannot supply `VIP_SAML_NETWORK_MODE` either: on a multisite that forces SSO from Network Settings, a sourced `false` would move every read to the per-site options and lift forcing, so it is ignored and recorded the same way. An empty `VIP_SAML_FORCE`, or one that is not a recognized boolean (a typo such as `enabled`), is ignored as if it were not set, so it cannot turn forcing off; it is recorded as `config_value_ignored` and the `force_sso` preflight check warns. A callback that runs after priority 20 is site code and decides the final value. The only password sign-in that can follow a forced SSO redirect is [VIP Support access](#vip-support-access).

> **Note**
> The **SSO Debug via Cookies** option in the **SSO Configuration** section is ignored by VIP SSO. It is shown disabled, saving the settings clears it, and `wp vip-sso preflight` warns while it is on.

## What forced SSO closes

While SSO is forced:

- **The WordPress login form** is not shown. Visits to the login screen redirect to the identity provider.
- **Application passwords** are unavailable. The **Application Passwords** section is removed from user profiles, and requests that authenticate with an existing application password, including WordPress REST API requests with Basic authentication, are refused. Existing application passwords are kept and work again when SSO is no longer forced.
- **XML-RPC** is turned off.
- **Password sign-in through code** is refused. A plugin that signs users in by calling WordPress's `wp_authenticate()` function with a username and password, such as a JWT or headless authentication plugin, gets the error `vip_sso_forced` for every attempt, whatever the password and whether or not the account exists. Each refusal is recorded in the [audit log](audit-log.md) as `password_auth_refused`, with the account's ID when one matched. A VIP Support account signing in through the Automattic network is not refused (read [VIP Support access](#vip-support-access)).
- **Sign-in with WordPress.com through Jetpack** is refused, so a user with a linked WordPress.com account cannot sign in without the identity provider. The refusal is recorded in the [audit log](audit-log.md) as `jetpack_sso_refused`. A site that is not forced can refuse it too. Read more in [Refuse Jetpack's WordPress.com sign-in without forcing SSO](#refuse-jetpacks-wordpresscom-sign-in-without-forcing-sso).
- **Requests that WordPress.com signs for a user's linked WordPress.com account through Jetpack** are refused, so a user who linked a WordPress.com account cannot edit the site from WordPress.com or the Jetpack app without the identity provider. The refusal is recorded in the [audit log](audit-log.md) as `jetpack_token_refused`. Requests signed for the site itself, and for the VIP account that owns the Jetpack connection, are not affected: that is how VIP runs Jetpack Stats, Activity Log, and Akismet. Read more in [Jetpack connection requests](#jetpack-connection-requests).

These methods reopen automatically when the [kill switch](kill-switch.md) is on or SSO is no longer forced.

## Sessions on a forced site in per-site mode

On a multisite with `VIP_SAML_NETWORK_MODE` set to `false`, each site decides for itself whether SSO is forced, and WordPress shares the sign-in cookie between sites that share a cookie domain (always on a subdirectory network, and on a subdomain network with the default cookie domain). A password sign-in on a site that is not forced would otherwise open the forced site as well, without its identity provider or its multi-factor authentication.

Since 0.9.1, a forced site accepts a session only when a SAML sign-in on that same site started it. Any other session, a password session from a sibling site or a SAML session from a sibling site's identity provider, is treated as signed out on the forced site: the visitor is sent to sign in through that site's identity provider, and the session keeps working on the sites that do not force SSO. Nothing is ended network-wide. Each refusal is recorded in the [audit log](audit-log.md) as `session_refused` with reason `not_saml_on_forced_site`.

The rule does not apply in network mode (forcing is network-wide), on a single site, on a site that is not forced, when the [kill switch](kill-switch.md) is on, when `vip_sso_allow_alt_auth_when_forced` returns `true`, to [VIP Support access](#vip-support-access), or to WP-CLI and cron, which carry no sign-in cookie. Sessions that existed before the upgrade carry no site and are refused once; the user signs in through the identity provider again.

Network sites on different domains with their own cookie domains do not share a cookie, so they never reach each other's sessions.

### Requests that resolve the user early

The rule judges a session when WordPress works out who the current user is, whenever the current user is set again, and on every WP Admin page. Since 0.10.0, if code that runs before VIP SSO hooks in, such as another mu-plugin, already looked up the current user, the rule judges that request once at the start of `init`, so a password session from a sibling site is refused on the forced site for the REST API, `admin-ajax.php`, `admin-post.php`, and front end requests too. Until `init`, code that runs earlier acts as that user. In 0.9.5 and earlier that request was not judged. The rule judges the cookie WordPress accepted for that request: the authentication cookie first, which WordPress accepts on any request, then the logged-in cookie, so a request that sends only the authentication cookie is refused too. Only sessions that a WordPress sign-in cookie started are judged. Any other authentication is not: a token plugin, a JWT or headless authentication plugin, or other code that sets the current user through `determine_current_user`, at any priority, is trusted code, and the rule does not judge the user it sets. Application passwords, password sign-in through `wp_authenticate()` and Jetpack tokens are closed by the rules above and below, not by this one. On a network where such a plugin is active on every site, a token it issued on a site that is not forced can authenticate requests to a forced site without its identity provider. Review a token plugin as you would any code that can act as a user. Network mode, single sites, and sites that do not force SSO are unchanged. The check reads data WordPress has already loaded and adds no database query.

## VIP Support access

WordPress VIP Support engineers sign in to a site with temporary VIP Support accounts. VIP creates these accounts when support needs access and removes them after a single shift. The accounts do not exist in the identity provider, so by default VIP SSO lets them sign in with a password while SSO is forced. All of these conditions apply:

- The request comes through the Automattic network. VIP's infrastructure marks these requests, and a browser cannot mark a request itself. Every other visit to the login screen redirects to the identity provider. A request through the Automattic network is not otherwise exempt from forced SSO: with VIP Support access turned off, it redirects to the identity provider too.
- The account is an active VIP Support account with a verified Automattic email address. Any other account is refused, and the error `This site requires single sign-on. Password sign-in is only available to VIP Support.` is shown. The error is the same whether the password is right or wrong and whether or not the account exists, so it does not show which passwords are valid. A VIP Support account with a wrong password gets WordPress's own incorrect password error.
- Application passwords and XML-RPC stay closed for VIP Support accounts too.

Every VIP Support sign-in is recorded in the [audit log](audit-log.md) as `vip_support_login`, and every password sign-in refused on that path (a request through the Automattic network) as `vip_support_login_refused`. A password sign-in refused anywhere else is `password_auth_refused`. The refused line names the account when one matched, and carries `user_id` `0` when none did. It never carries a login. What was typed is never logged.

To require the identity provider for every sign-in, including VIP Support:

1. Open the settings screen.
2. In the **VIP SSO** section, uncheck **Allow WordPress VIP Support to sign in while SSO is forced** in **VIP Support access**.
3. Select **Save Changes**.

To set this in code instead, set `VIP_SAML_ALLOW_VIP_SUPPORT` to `false`. The constant takes precedence over the setting. An empty or unrecognized value, such as a typo, also keeps VIP Support out: unlike the other boolean settings it does not fall back to the checkbox, the field shows locked and unchecked with a warning, and `wp vip-sso preflight` warns in `config_sources`.

> **Caution**
> With VIP Support access turned off, VIP Support cannot reach WP Admin on the site while SSO is forced. Support requests that need WP Admin access wait until an administrator turns the setting back on or turns off forced SSO.

Separately, and whatever this setting says, the identity provider can never sign in to a VIP Support account. A sign-in response for a VIP Support account's email address is refused with an HTTP 403 status and recorded as `saml_into_support_refused`.

## Allow application passwords and XML-RPC under forced SSO

A site with a reviewed need, such as a publishing integration that cannot use SSO, can keep application passwords, XML-RPC, and password sign-in through `wp_authenticate()` open while SSO is forced. Return `true` from the `vip_sso_allow_alt_auth_when_forced` filter in a file in the [`client-mu-plugins/` directory](https://docs.wpvip.com/wordpress-skeleton/client-mu-plugins-directory/). The same filter also reopens Jetpack's WordPress.com sign-in and the Jetpack requests signed for users' linked WordPress.com accounts, which forced SSO otherwise refuses.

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

- `$allow` (bool): Whether to keep application passwords, XML-RPC, Jetpack's WordPress.com sign-in, and Jetpack requests signed for users' linked WordPress.com accounts open while SSO is forced. Default `false`.

> **Caution**
> Returning `true` reopens application passwords, XML-RPC, Jetpack's WordPress.com sign-in, and Jetpack requests signed for linked WordPress.com accounts for every user on the site. An application password keeps working after the user's identity provider account is disabled, and neither method is covered by the identity provider's multi-factor authentication (MFA). Revoke application passwords when users leave the organization.

## Jetpack connection requests

VIP connects Jetpack on every site. WordPress.com then signs requests to the site with one of two kinds of Jetpack token:

- **The site's own token**, used by WordPress.com and VIP for Jetpack Stats, Activity Log, Akismet, and keeping the connection healthy.
- **A user's token**, created when a user links a WordPress.com account to their account on the site. A request signed with it acts as that user on the WordPress REST API and Jetpack's XML-RPC methods. It never reaches the identity provider or its multi-factor authentication (MFA), and it keeps working after the identity provider has disabled the account, for as long as the link exists.

While SSO is forced, VIP SSO refuses every request signed with a user's token, except for the account that owns the Jetpack connection, which on VIP is a VIP-owned administrator account. It also refuses a request signed with the site's token that asks Jetpack to act as one of those users through the WordPress.com REST API. Each refusal is recorded in the [audit log](audit-log.md) as `jetpack_token_refused`. Users with a linked WordPress.com account can no longer edit the site from WordPress.com or the Jetpack app while SSO is forced, and WordPress.com features that act on the site as such a user, such as moderating comments from notifications, stop working for them. The refusal lifts with the [kill switch](kill-switch.md) and with the `vip_sso_allow_alt_auth_when_forced` filter.

Requests signed with the site's own token or with the connection owner's token are part of the VIP platform and are not refused. They include WordPress.com's ability to link a user on the site to a WordPress.com account. To remove a user's link, run `wp jetpack disconnect user <ID>`.

The `jetpack_connection` check of [`wp vip-sso preflight`](wp-cli.md#wp-vip-sso-preflight) lists, by user ID, the users whose linked WordPress.com account is not refused, and warns when the connection is not owned by the VIP connection owner account. Run it before forcing SSO, and disconnect users who do not need the link.

When an administrator leaves, removing the account from the identity provider does not end an administrator's hold on the Jetpack connection. A site administrator can move the connection to their own linked WordPress.com account, and the owner is not refused. Before removing an administrator, check who owns the Jetpack connection (the `jetpack_connection` check shows `owner_login`) and, if it is that administrator, ask VIP Support to move it to the VIP connection owner. Read more in [Offboard an administrator](roll-out.md#offboard-an-administrator).

The refusal starts when VIP SSO loads, ahead of Jetpack's first signature check in every install mode. It does not cover a Jetpack request on which code that runs before VIP SSO, such as another mu-plugin, already looked up the current user: Jetpack accepts the user's token at that lookup, and the user stays signed in for that request.

To keep a specific user's linked WordPress.com account working while SSO is forced, return `true` for that user from the `vip_sso_allow_jetpack_user_token` filter in a file in the [`client-mu-plugins/` directory](https://docs.wpvip.com/wordpress-skeleton/client-mu-plugins-directory/). Jetpack checks a request's signature before themes load, so the filter must be added from a client-mu-plugin or a plugin, not a theme. The same applies to `vip_sso_allow_alt_auth_when_forced`.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_allow_jetpack_user_token( bool $allow, int $user_id ): bool {
	return 42 === $user_id ? true : $allow;
}
add_filter( 'vip_sso_allow_jetpack_user_token', 'my_allow_jetpack_user_token', 10, 2 );
```

Parameters:

- `$allow` (bool): Whether to keep Jetpack requests signed for this user's linked WordPress.com account while SSO is forced. Default `false`.
- `$user_id` (int): The ID of the user on the site that the request acts as.

> **Caution**
> A user kept with this filter can act on the site through WordPress.com without the identity provider and without its MFA, including after the identity provider has disabled the account. Disconnect the user with `wp jetpack disconnect user <ID>` when they leave the organization.

## Refuse Jetpack's WordPress.com sign-in without forcing SSO

On a site that is not forced, Jetpack's **Log in with WordPress.com** module lets a user sign in with a linked WordPress.com account, without the identity provider. By default Jetpack also links a WordPress.com account to the user who has the same email address. Turn that off with the `jetpack_sso_match_by_email` filter or the `WPCC_MATCH_BY_EMAIL` constant, as the `jetpack_sso` check in `wp vip-sso preflight` recommends. To refuse the sign-in altogether, return `true` from the `vip_sso_refuse_jetpack_sso` filter in a file in the [`client-mu-plugins/` directory](https://docs.wpvip.com/wordpress-skeleton/client-mu-plugins-directory/). The refusal is recorded in the [audit log](audit-log.md) as `jetpack_sso_refused`. The filter does nothing while the [kill switch](kill-switch.md) is on.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

add_filter( 'vip_sso_refuse_jetpack_sso', '__return_true' );
```

Parameters:

- `$refuse` (bool): Whether to refuse Jetpack's WordPress.com sign-in while SSO is not forced. Default `false`.

While SSO is forced, the sign-in is refused without this filter, unless `vip_sso_allow_alt_auth_when_forced` returns `true`, which reopens it with application passwords and XML-RPC. This filter refuses it in that case too.

## Refuse Jetpack user tokens without forcing SSO

A site that uses link mode, with SSO not forced, can still refuse the Jetpack requests that WordPress.com signs for users' linked WordPress.com accounts. Set `VIP_SAML_REFUSE_JETPACK_USER_TOKENS` to `true` (environment variable `WPVIP_SSO_REFUSE_JETPACK_USER_TOKENS` on VIP, or `refuse_jetpack_user_tokens` in `VIP_SSO_CONFIG`). The refusal is the same as under forced SSO: every user except the Jetpack connection owner is refused, a `jetpack.jsonAPI` call that acts as one of them is refused, and each refusal is recorded in the [audit log](audit-log.md) as `jetpack_token_refused`. Requests signed for the site itself and for the connection owner are not affected. The default is off, which changes nothing. While SSO is forced the refusal is already on.

The [kill switch](kill-switch.md) lifts it, and so does the `vip_sso_allow_jetpack_user_token` filter for the users it names. The `vip_sso_allow_alt_auth_when_forced` filter does not, because it applies only while SSO is forced. A `vip_simple_saml_config_source` filter can turn the setting on but never off, so a value from it other than `true`, `1`, `yes`, or `on` is ignored and recorded as `config_value_refused`. Like the filters, the setting is read before themes load. The `jetpack_connection` check of [`wp vip-sso preflight`](wp-cli.md#wp-vip-sso-preflight) reports `opt_in` while the setting is on.

## Disable forced SSO

1. Open the settings screen.
2. In the **SSO Configuration** section, select **Display log-in link** for **SSO Status**.
3. Select **Save Changes**.

If SSO is forced by `VIP_SAML_FORCE`, change that setting instead. If nobody can sign in to change the setting, use the recovery steps in [Troubleshoot VIP SSO](troubleshooting.md#locked-out-under-forced-sso).
