# VIP SSO on multisite

On a [WordPress multisite](https://docs.wpvip.com/wordpress-on-vip/multisites/) network, the VIP SSO single sign-on (SSO) plugin runs in **network mode** by default: one identity provider (IdP) configuration and one settings screen cover every site in the network. The main site is the network's only service provider (SP). Sign-ins that start on other network sites are completed at the main site and forwarded to the network site where they started. During the forward the browser briefly shows a **Continuing sign-in** page. When JavaScript is off in the browser, that page shows a **Continue** button to select instead.

> **Prerequisites**
> - VIP SSO is activated for the network, or loaded from the `client-mu-plugins/` directory.
> - To configure VIP SSO in network mode, a user must have the Super Admin role.

## Limitations

- The identity provider knows one assertion consumer service (ACS) URL, on the main site's domain. Every network site's sign-in passes through that URL.
- A sign-in response is forwarded only to hosts in the delegation allowlist. Sign-ins that start on a network site whose host is not listed fail with "The sign-in response could not be accepted." and a `sign_in_response_refused` audit line with `error` set to `cross_site_host_refused`.
- An account's binding to its identity provider NameID is stored once for the whole network and checked on the network site that completes the sign-in. An account that is an administrator on any network site, and every Super Admin, is administrator-level for the binding and needs an operator to bind it, and the unbound-administrator count in the settings screen warning and in `wp vip-sso preflight` counts the same accounts: in network mode, administrator-level accounts of any network site plus Super Admins, whichever site you run it on. `wp vip-sso bindings` lists the same accounts, so in network mode it is network-wide too. On **Network Settings** the warning says so: "N administrator-level accounts across this network cannot sign in with SSO until an operator binds them." The count reads every site of the network, whatever its size: 200 sites at a time, the main site first, and at most 20,000 role rows (one for each site an account is an administrator of). It also counts an account that is administrator-level only through a capability granted to that user directly. A cron job keeps the count as a snapshot and the settings screen reads it without counting; on a network of thousands of sites the job needs several runs, and the warning adds "N of M sites examined so far." until it is complete. `wp vip-sso preflight` and `wp vip-sso bindings` count live, for at most 120 seconds. Read more in [Unbound administrator warning](settings.md#unbound-administrator-warning). With `VIP_SAML_NETWORK_MODE` set to `false`, each site trusts its own identity provider, and the binding also records which one: the entity ID of the identity provider configured on the site where the account was bound. A sign-in or a single logout request that another site's identity provider sends for that account is refused or ends no session, even with the same NameID, which is always the case with the default email address NameID (with `VIP_SAML_IDENTITY_BINDING` set to `off`, no binding is checked at sign-in and the recorded identity provider follows each sign-in, so it limits only which identity provider's logout request reaches the account). An account signs in through one identity provider; to move it to another, run `wp vip-sso bind <user> --replace --next-sign-in` with `--url` set to the site whose identity provider it should use. Read more in [Bind accounts to the identity provider](configure-identity-provider.md#bind-accounts-to-the-identity-provider).
- Replay protection and the NameID claims that keep one identity on one account use two tables with the network's base prefix, such as `wp_vip_sso_replay` and `wp_vip_sso_name_id`, one copy for the whole network in both modes. In per-site mode a NameID claim is keyed by the identity provider of the site that bound it. Activating the plugin for the network creates them; a client MU plugin install creates them through the main site's `vip_sso_install_tables` cron event, or [`wp vip-sso install-tables`](wp-cli.md#wp-vip-sso-install-tables).
- The hourly purge of expired replay claims runs from the main site's cron. VIP SSO must load on the main site (network activation or a client MU plugin install). A network that activates VIP SSO only on some network sites, not the main site, never runs the purge, and the replay table grows until `wp vip-sso preflight` warns in its `replay_store` check.
- WordPress sign-in cookies are per domain. Network sites on different domains each need their own SSO sign-in, which usually completes without a credentials prompt while the identity provider session is active.
- Since 0.12.0, in network mode, signing out of an SSO session on any network site, when the identity provider has a single logout URL, ends every session of that user on the network before the browser goes to the identity provider, including the user's sessions on network sites on other domains, as a sign-out started by the identity provider does. Through 0.11.0 a sign-out on the main site left the user's session on a network site on another domain signed in.
- In per-site mode, a site that forces SSO accepts only a session that a SAML sign-in on that site started, even when the cookie is shared with a site that does not force SSO, except for a request whose current user was resolved before VIP SSO loaded. The rule judges WordPress sign-in cookies only: authentication by a token or JWT plugin through `determine_current_user`, at any priority, is trusted code and is not judged by it, so on a network where such a plugin is active on every site, review it with the forced sites in mind. Read more in [Sessions on a forced site in per-site mode](force-sso.md#sessions-on-a-forced-site-in-per-site-mode).
- Whether `/sso/sls` accepts a SOAP (back-channel) single logout request follows the identity provider metadata in effect: each site's own metadata in per-site mode, the network's metadata in network mode. A site or network whose metadata does not list a SOAP `SingleLogoutService`, or whose identity provider is set only by individual `VIP_SAML_IDP_*` settings, refuses SOAP requests before parsing them. HTTP-Redirect single logout is unaffected.
- In per-site mode, a single logout request from a site's identity provider ends every session of an account bound under that identity provider. For any other account, such as one bound under no identity provider or a Super Admin who signs in only with a password, it ends only the sessions that a SAML sign-in on that site started (since 0.9.2). Password sessions and sessions from other sites are left alone, and the [audit log](audit-log.md) line `slo_sessions_ended` carries `scope` `site` and `count`. Since 0.12.0 the same rule applies when the user signs out on the site and the site sends its identity provider a sign-out request. To sign such an account out everywhere, run `wp user session destroy <user> --all`.

## Network mode

In network mode:

- The **SSO Configuration** and **VIP SSO** sections appear on the Network Admin **Settings** screen, not on each site's **General** settings.
- Settings are stored network-wide.
- The SP entity ID and ACS URL use the main site's home URL.
- The `vip-sso/status` ability and SSO settings require the `manage_network_options` capability. Site administrators of individual network sites cannot see or change them.

To configure each network site with its own identity provider instead, set `VIP_SAML_NETWORK_MODE` to `false`. Each network site then shows the settings on its own **Settings** > **General** screen and acts as its own service provider. Per-site configuration is uncommon. Read more in the [configuration reference](configuration-reference.md).

If the network moved from WP Simple SAML activated for each site, the settings are saved on the sites and network mode reads the empty network settings, so every sign-in answers "Invalid SSO settings. Contact your administrator." `wp vip-sso preflight` warns in its `config_sources` check when the site it runs on has its own `sso_idp_metadata` and the network has none, and the audit log records a `sign_in_response_refused` line with reason `network_settings_empty_site_settings_present`. Set `VIP_SAML_NETWORK_MODE` to `false`, or move the settings to Network Settings. Read more in [Migrate from WP Simple SAML](migrate-from-wp-simple-saml.md#settings-that-carry-over).

## Sessions on a forced site in per-site mode

Since 0.9.1, in per-site mode (`VIP_SAML_NETWORK_MODE` set to `false`) a site that forces SSO refuses a session that no SAML sign-in on that site started. A password session from a sibling site that does not force SSO, and a SAML session from a sibling site's identity provider, are treated as signed out on the forced site and the visitor goes to its identity provider. The session is not ended and keeps working on the other sites. After upgrading, existing sessions on a forced site are refused once. Since 0.10.0 the rule also judges a request whose current user was resolved before VIP SSO loaded (REST API, `admin-ajax.php`, `admin-post.php`, and front end requests), at the start of `init`; in 0.9.5 and earlier only WP Admin pages were protected there. Read more in [Requests that resolve the user early](force-sso.md#requests-that-resolve-the-user-early) and [Sessions on a forced site in per-site mode](force-sso.md#sessions-on-a-forced-site-in-per-site-mode).

## Identity provider trust in per-site mode

Users and sign-in cookies are shared by every site in the network, so the identity provider a site trusts, and the attribute it matches accounts by, decide who can sign in to accounts that other sites use too. In per-site mode (`VIP_SAML_NETWORK_MODE` set to `false`), only a user with the `manage_network_options` capability, a Super Admin by default, can change a network site's identity provider. That covers the **SSO IdP Metadata** field, the **SSO Base URL** field, the identity provider fields of the **VIP SSO** section, such as **Single logout URL**, and **Email attribute**, because VIP SSO finds the account to sign in to by the email address in that attribute, across the whole network. The **First name attribute** and **Last name attribute** fields are guarded the same way since 0.12.1. Since 0.12.1 a sign-in also updates the first name, last name and, while it is still a default, the display name of an existing account, and WordPress stores those profile fields once for the whole network. A site administrator who repointed a name attribute, for example at the email or a department attribute, would rewrite the names shown for accounts on every network site, so the name attributes are network administrator settings in per-site mode. Site administrators can still change the role settings (**Group attribute**, **Role mapping**, **Default role**), which in per-site mode set roles on that site only and never grant or remove Super Admin.

The **SSO Base URL** field is guarded the same way (since 0.9.1). It sets the SP entity ID and ACS URL, so it decides which sign-in responses the site accepts. A site that never saved it uses its home URL, which the field shows, and a save of **Settings** > **General** that leaves the field alone is not a change and writes nothing. A site administrator who is not a Super Admin cannot change it, blank it, or set it back to the default; the field is read-only for them. A Super Admin changes it on the same screen, or with `wp option update sso_sp_base <URL> --url=<site URL>`. A stored empty value (left by 0.8.0) is read as the default, so the site works, and `wp vip-sso preflight` warns about it; clear it with a blank save or `wp option delete sso_sp_base --url=<site URL>`.

- For a site administrator who is not a Super Admin, those fields, the name attributes included, are read-only on the site's **Settings** > **General** screen, with a note that names who can change them. **Email attribute** and the two name attributes are one settings field, so they share one note: "Only a network administrator can change the identity provider, account-matching or name attribute settings for this site. A network administrator can change it on this screen, with WP-CLI, or in code (VIP_SSO_CONFIG, constants, or environment variables)." A change submitted anyway is not saved, the screen shows "Only a network administrator can change the identity provider for this site." (or "...the identity provider or account-matching settings for this site." when a refused field is **Email attribute**, "...the identity provider or name attribute settings for this site." when one is a name attribute, and "...the identity provider, account-matching or name attribute settings for this site." when both are), and an [`idp_trust_change_refused`](audit-log.md) audit line is written. The audit line names the refused fields, never their values. Other settings in the same save are saved. A save that leaves the name attributes unchanged writes nothing. A blank **Email attribute** and `email` are the same setting (a blank one uses `email`), so saving one over the other is not a change.
- A Super Admin changes them on the same **Settings** > **General** screen of that site. Each change writes an `idp_trust_changed` audit line.
- WP-CLI is not restricted. For example, `wp option update sso_idp_metadata --url=<site URL> < metadata.xml` sets a network site's pasted metadata.
- Identity provider values set in code (`VIP_SSO_CONFIG`, `VIP_SAML_IDP_*` constants, or environment variables) take precedence over the settings screen, as on any site.
- Site administrators can still change **SSO Status** and **SSO Role Management** for their own site, including turning forced SSO off there. To force SSO on every network site whatever a site administrator chooses, set `VIP_SAML_FORCE` as a constant or the `WPVIP_SSO_FORCE` environment variable, which applies to every site in the environment. The settings screen then disables **SSO Status** on every site.

**Making a user an administrator on a site.** In per-site mode, a site administrator can make any existing network user an administrator on that site. An administrator of any network site is administrator-level for identity binding, so if that user is not bound, the user is refused at the first SSO sign-in on every network site (`identity_refused` with reason `unbound_privileged`) until an operator binds them with [`wp vip-sso bind`](wp-cli.md#wp-vip-sso-bind). The refusal fails closed: nobody gains access. Bind such accounts before forcing SSO, and run the preflight to see the count.

In network mode, and on a site that is not part of a multisite network, nothing changes: the settings are already limited to the top administrator.

## Allow sign-ins on network sites

List the host of every network site that users sign in to in the delegation allowlist. On a subdirectory network, where every network site shares the main site's host, list the main site's host.

1. In the Network Admin dashboard, select **Settings** from the sidebar navigation.
2. In the **SSO Configuration** section, enter the hosts in **SSO delegation whitelisted hosts**, separated by commas. Enter host names only, for example `example.com, news.example.com`.
3. Select **Save Changes**.

![The Network Admin sidebar with Settings marked as step 1, next to the Network Settings screen.](images/multisite-1-network-settings-menu.png)

*Example screenshot of the Settings menu in the Network Admin dashboard.*

![The SSO Configuration section in Network Settings with the SSO delegation whitelisted hosts field marked as step 2.](images/multisite-2-delegation-hosts.png)

*Example screenshot of the SSO delegation whitelisted hosts field in Network Admin.*

To set the hosts in code, set `VIP_SAML_ALLOWED_HOSTS` to a comma-separated list. Those hosts are added to the hosts on the settings screen. A full URL in `VIP_SAML_ALLOWED_HOSTS` is reduced to its host.

Hosts ending in `.local` are no exception. Outside a local development environment, a `.local` host has to be listed like any other host before a sign-in is forwarded to it. Otherwise the sign-in fails with "The sign-in response could not be accepted." `.local` names are resolved by multicast DNS on the local network, so an unlisted one could be answered by any device on that network.

In per-site mode (`VIP_SAML_NETWORK_MODE` set to `false`), nothing is forwarded at all. Each site is its own service provider, so a sign-in response addressed to a site is never handed to another host or site, whatever the delegation allowlist says. A response that would be forwarded gets "The sign-in response could not be accepted." and a `sign_in_response_refused` audit line with reason `forward_in_per_site_mode`. A sign-in that returns to the same site is unaffected, and so are network mode and single sites.

Every host in the delegation allowlist receives sign-in responses that it can use to sign the user in, by design: that is how a sign-in reaches the network site where it started. List only hosts that run sites on this network. Sign-in responses are forwarded only from the ACS URL, `/sso/verify/`. A sign-in response posted to `/sso/login/` is refused with "The sign-in response could not be accepted." and is never forwarded, whatever host it names.

## Add users to network sites

When a user completes an SSO sign-in on a network site they do not belong to, VIP SSO adds them to that site with that site's WordPress **New User Default Role**. To manage site membership explicitly instead:

1. In the Network Admin dashboard, select **Settings** from the sidebar navigation.
2. In the **VIP SSO** section, uncheck **Automatically add SSO users to network sites they visit, using the default role** under **Multisite access**.
3. Select **Save Changes**.

![The Multisite access row with a checked option to automatically add SSO users to network sites they visit, marked as step 2.](images/multisite-3-multisite-access.png)

*Example screenshot of the Multisite access option in the VIP SSO section.*

A network administrator must then add each user to the sites they need. `VIP_SAML_ADD_USERS_TO_SITE` overrides this setting.

> **Caution**
> This setting overrides a `sites` [role mapping](role-mapping.md#multisite-role-mapping) when a user signs in on a site the mapping leaves out. VIP SSO removes the user from the sites the mapping does not list, and then, while the setting is on (the default), adds them back to the site they sign in on with that site's WordPress **New User Default Role**. On a site whose default role is Administrator, that is an administrator account. To keep the mapping in control of site membership, uncheck **Automatically add SSO users to network sites they visit, using the default role** or set `VIP_SAML_ADD_USERS_TO_SITE` to `false`, and keep each site's **New User Default Role** at the least access that site needs.

> **Note**
> With role management on, a mapped role that applies to the whole network is set on every network site, which adds the user to every site regardless of this setting. Use `sites` mappings to limit access to specific network sites. Read more about [multisite role mapping](role-mapping.md#multisite-role-mapping).

### Site membership in network mode

With role management on, a plain role mapping row and the default role apply to every site in the network, and add the user to every site whatever the **Automatically add SSO users to network sites they visit, using the default role** checkbox says. The checkbox only controls sites where no role is mapped to the user. To scope roles to specific sites, use a `sites` mapping in `VIP_SAML_ROLE_MAP`. Read more about [multisite role mapping](role-mapping.md#multisite-role-mapping).
