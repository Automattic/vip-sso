# VIP SSO

The **VIP SSO** plugin adds Security Assertion Markup Language (SAML) 2.0 single sign-on (SSO) to the WordPress Admin dashboard (WP Admin) of a WordPress site. Users sign in with the account their organization already manages in its identity provider (IdP), such as Okta, Microsoft Entra ID, or Active Directory Federation Services (AD FS), instead of a separate WordPress password.

VIP SSO runs on WordPress only, on single sites and on [WordPress multisite](https://docs.wpvip.com/wordpress-on-vip/multisites/) networks. It is built on the open source WP Simple SAML plugin by Human Made, which it bundles and configures without modifying. A developer installs the plugin in the site's wpcomvip GitHub repository. A WordPress Administrator then configures it from the settings screens in WP Admin, optionally with settings pinned in code.

![The WordPress login screen with the SSO Login button outlined above the username and password form.](images/readme-1-sso-login.png)

*Example screenshot of the WordPress login screen with the SSO Login button added by VIP SSO.*

## Features

| Feature | Purpose |
|---|---|
| Sign in with SSO | Users sign in through the identity provider from a button on the WordPress login screen, or are redirected there automatically. |
| Automatic account creation | A WordPress account is created the first time a user signs in with SSO. |
| Account binding | An account is tied to the identity provider identity (the NameID) of its first sign-in, and a different identity is refused. Existing administrator-level accounts need an operator to bind them first. |
| Role mapping | Identity provider groups set each user's WordPress role on every sign-in. |
| Multiple identity providers | Since 0.18.0, a site trusts up to 9 additional identity providers next to the primary one, each with its own certificates, email domains and role map, and the person chooses one on the login screen or the chooser page. |
| Forced SSO | The WordPress login form, application passwords, and XML-RPC are closed so that every sign-in goes through the identity provider. |
| Single logout | Signing out of WordPress also ends the identity provider session, and the identity provider can end WordPress sessions. |
| Kill switch | A setting outside WordPress turns off all SSO behavior and restores the WordPress login form. |
| Diagnostics | WP-CLI commands, status and preflight abilities, audit log lines, and Tracks events report the state and readiness of SSO without exposing secrets. |

## How VIP SSO works

VIP SSO makes the WordPress site a SAML service provider (SP) for the organization's identity provider. The two sides exchange metadata once. After that, a sign-in follows these steps:

1. The user starts a sign-in on the WordPress site.
2. The site sends the user's browser to the identity provider with a signed or unsigned authentication request.
3. The user signs in at the identity provider, including any multi-factor authentication (MFA) the identity provider requires.
4. The identity provider sends a signed response back to the site's assertion consumer service (ACS) URL.
5. VIP SSO validates the response, finds or creates the matching WordPress account, applies roles, and signs the user in.

The site serves its SSO endpoints under the `/sso/` path: `/sso/login/`, `/sso/verify`, `/sso/metadata`, and `/sso/sls`. The site accepts `/sso/verify` with or without a trailing slash at sign-in, and every address it prints or advertises is `/sso/verify`. These endpoints are never served from the [page cache](https://docs.wpvip.com/caching/page-cache/).

## Roles and permissions

- To sign in with SSO, a user needs an account in the organization's identity provider with access to the WordPress application. No WordPress account is needed in advance.
- To configure VIP SSO on a single site, a user must have the WordPress Administrator role (the `manage_options` capability).
- To configure VIP SSO on a multisite network, a user must have the Super Admin role (the `manage_network_options` capability).
- To install VIP SSO, pin settings in code, or use the kill switch, a user must be able to deploy code to the site's wpcomvip GitHub repository or manage [environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/) for the environment.

## Guides for users

- [Sign in with SSO](sign-in-with-sso.md): Where the SSO button is, what happens on the first sign-in, how to choose when a site has more than one identity provider, and how signing out works.
- [SSO roles and access](roles-and-access.md): How roles are assigned, how access works on a multisite network, and what forced SSO means for application passwords and XML-RPC.
- [Troubleshoot SSO sign-in](troubleshoot-sign-in.md): Error messages users can see, what they mean, and who can fix them.

## Guides for administrators

- [Roll out VIP SSO](roll-out.md): Take a site from installation to forced SSO: who does what, configuration, the preflight check, binding existing administrators, a test plan, a kill switch drill, the production cutover, rollback, and moving from another SAML plugin.
- [Migrate from WP Simple SAML](migrate-from-wp-simple-saml.md): Move a site from the standalone WP Simple SAML plugin: what to record first, what carries over, what behaves differently, the order of the deployment, how to roll back, and what to check in the site's own code.
- [Install VIP SSO](install.md): Add the plugin to the site's repository and activate it.
- [Configure the identity provider](configure-identity-provider.md): Exchange metadata with the identity provider, choose the NameID, bind accounts to their identity, change the identity provider, and test the first sign-in.
- [Set up Okta as the identity provider](okta.md): Create the Okta SAML app, send groups, set up single logout, paste the metadata, and check the audit log and Okta System Log.
- [Identity provider compatibility and setup](identity-provider-compatibility.md): A matrix of every SAML identity provider on the MiniOrange list, with how each was tested, what you change on the identity provider (nothing, where that holds), and a setup section for each.
- [VIP SSO settings](settings.md): Every field in the **SSO Configuration** and **VIP SSO** sections of the settings screen, and the **SSO identity providers** screen.
- [Use more than one identity provider](multiple-idps.md): When to add identity providers, how to add and remove one, per-identity-provider email domains and role maps, the chooser and the `vip_sso_idp` start argument, account binding, per-site mode, and troubleshooting.
- [Map identity provider groups to roles](role-mapping.md): Role mapping, the default role, and profile attribute mapping.
- [VIP SSO on multisite](multisite.md): Network mode, cross-site sign-in, and adding users to network sites.
- [Force SSO](force-sso.md): Require SSO for every sign-in, and what that closes.
- [Signing, encryption, and certificate rotation](certificates.md): Service provider certificates, the managed encryption key, signature policy, encrypted assertions, and rotating the identity provider certificate.
- [Kill switch](kill-switch.md): Turn off SSO from outside WordPress.
- [Configure VIP SSO from the VIP Dashboard](vip-dashboard.md): Turn VIP SSO on and set it up from the VIP Dashboard, with nothing committed to the repository.
- [Configuration reference](configuration-reference.md): Every configuration constant, the `VIP_SSO_CONFIG` array, and the order in which settings are applied.
- [VIP SSO WP-CLI commands](wp-cli.md): `wp vip-sso status`, `wp vip-sso preflight`, `wp vip-sso idp list`, `wp vip-sso install-tables`, `wp vip-sso sp-key`, and `wp vip-sso two-factor`, and `wp vip-sso bind`, `unbind`, and `bindings` for account binding.
- [VIP SSO status ability](status-ability.md): The read-only `vip-sso/status` ability.
- [VIP SSO preflight ability](preflight-ability.md): The read-only `vip-sso/preflight` ability, the readiness checks of `wp vip-sso preflight` for agents.
- [Style the SSO login button](login-button.md): Classes and filters for the button on the login screen.
- [VIP SSO audit log and Tracks events](audit-log.md): The log lines and events the plugin records.
- [SSO and two-factor authentication](two-factor.md): Start with your identity provider's MFA, the optional WordPress two-factor step after SSO sign-in (since 0.17.0), recovery from a lockout, and how VIP SSO works with the VIP Platform's two-factor enforcement.
- [Troubleshoot VIP SSO](troubleshooting.md): Recovery from a lockout and fixes for common configuration errors.

## Guides for developers

- [VIP SSO hooks reference](hooks.md): Every filter and action VIP SSO adds, with its signature, default, and security notes, and how VIP SSO treats each WP Simple SAML hook.
- [Test VIP SSO locally](test-locally.md): Run VIP SSO against the repository's Keycloak test stack or any local SAML identity provider, and run `wp vip-sso preflight` against it.
