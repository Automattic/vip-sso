# VIP Dashboard sync

**VIP Dashboard sync** lets a site follow the Security Assertion Markup Language (SAML) identity provider (IdP) that an organization already uses to [sign in to the VIP Dashboard](https://docs.wpvip.com/manage-user-access/vip-dashboard/sso/), and the VIP roles its members hold, for single sign-on (SSO) instead of configuring the same identity provider a second time. The site copies the identity provider's details and the organization's role assignments from the VIP Public API into a stored snapshot, and uses that snapshot at sign-in.

The VIP Dashboard is not an identity provider, and users do not sign in to WordPress through it. The VIP Dashboard and the WordPress site are both service providers of the organization's own identity provider. VIP Dashboard sync only copies settings.

> **Prerequisites**
> - The organization has an active SAML identity provider configured for the VIP Dashboard.
> - A VIP Public API token that can read the organization, its identity providers, and its members' roles.
> - The organization ID, and optionally the application ID of the site's application.
> - A user who can deploy code to the site's wpcomvip GitHub repository and manage the environment's [environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/).

> **Note**
> VIP Dashboard sync is a different feature from VIP Dashboard environment variables. Environment variables are one way to deliver configuration values, such as the API token this feature needs. VIP Dashboard sync is the feature that reads the organization's identity provider and roles from the VIP Public API. Read more about [environment variables and VIP SSO](configuration-reference.md#set-values-from-vip-dashboard-environment-variables).

## Limitations

- The sync reads at most 5,000 organization members: 50 pages of 100 members. Members beyond that limit fall back to the site's other role sources, and the snapshot is marked as truncated.
- VIP roles are applied only while role management is on. Turning on the sync does not turn on role management. Set **SSO Role Management** to an enabled option, add a role mapping, or set `VIP_SAML_MANAGE_ROLES` to `true`.
- VIP roles are matched to WordPress accounts by email address, including an account that a first sign-in creates. The identity provider must not let users choose the email address it asserts (for example through an editable profile field or an unverified email address). A user who can assert the address of an organization administrator who has no account on the site yet gets a new account with that administrator's role. The VIP Dashboard trusts the same identity provider, so the protection is the identity provider's control of the email address. `wp vip-sso preflight` repeats this in a note on the `role_map` check while the sync is on.
- Without `VIP_SAML_DASHBOARD_APP_ID`, only organization roles are read. Application roles for every application are ignored.
- If the organization has more than one active identity provider, `VIP_SAML_DASHBOARD_IDP_ID` must choose one, or the sync fails.
- Turning off the sync stops the hourly refresh and stops VIP roles from applying at the next sign-in. It does not remove the stored data. The site keeps using the identity provider settings and forced SSO from the last snapshot until the snapshot is deleted. The snapshot is kept on purpose: an expired token would otherwise remove the identity provider's certificate from a site where SSO is forced. The stored role index is not applied while the sync is off, and `wp vip-sso preflight` warns until it is deleted. Read more in [Name the snapshot as the source](#name-the-snapshot-as-the-source) and [Disable VIP Dashboard sync](#disable-vip-dashboard-sync).
- The organization's identity provider must sign assertions. VIP SSO requires a signed assertion on every site, so if the identity provider signs only the response, every sign-in through VIP Dashboard sync is refused.

## How the sync behaves

- **It never blocks a sign-in.** Sign-ins read only the stored snapshot. If the VIP Public API is unreachable or the token has expired, sign-ins continue on the last snapshot that synced successfully. The snapshot does not expire. It goes stale, and `wp vip-sso status` and the settings screen report its age.
- **It never writes to the VIP Dashboard.** The sync sends read-only GraphQL queries. It does not change roles, identity providers, or membership in the VIP organization.
- **It never overrides code.** A value set in `VIP_SSO_CONFIG`, a `VIP_SAML_*` constant, or a server environment variable takes precedence over the snapshot. Read more about the [order of precedence](configuration-reference.md#order-of-precedence).
- **It never overrides the kill switch.** While the [kill switch](kill-switch.md) is on, the snapshot is not used and the sync does not run.
- **It does not follow redirects.** The API request carries the token, so a redirect from the API address fails the sync instead.

## Enable VIP Dashboard sync

1. Store the VIP Public API token in an environment variable, for example `SSO_DASHBOARD_TOKEN`, and connect it to `VIP_SAML_DASHBOARD_TOKEN` in `vip-config.php`. Read more about [setting values from environment variables](configuration-reference.md#set-values-from-vip-dashboard-environment-variables). Do not commit the token to the repository.
2. Define the other values in `vip-config/vip-config.php`:

   vip-config/vip-config.php

   ```php
   define( 'VIP_SAML_DASHBOARD_SYNC', true );
   define( 'VIP_SAML_DASHBOARD_ORG_ID', 1234 );
   define( 'VIP_SAML_DASHBOARD_APP_ID', 8886 );
   ```

3. Deploy the change.
4. Run the first sync. For demonstration purposes, the `<app-name>` value `example-app` and the `<env>` value `develop` are used in the VIP-CLI command examples below. Read more about [how to target environments in VIP-CLI commands](https://docs.wpvip.com/vip-cli/target-environments/).

   ```
   vip @example-app.develop -- wp vip-sso sync
   ```

   A successful sync returns output similar to:

   ```
   Success: Synced organization 1234: identity provider "Example IdP", 42 member(s) indexed.
   ```

5. Turn on role management if VIP roles should be applied. Read more in [Map identity provider groups to roles](role-mapping.md).
6. Give the identity provider administrator the site's service provider details. The site is a new SAML application in the same identity provider. Read more in [Configure the identity provider](configure-identity-provider.md#give-the-service-provider-details-to-the-identity-provider-administrator).

After the first request that finds the sync turned on, WordPress cron refreshes the snapshot every hour. On the VIP Platform, cron runs through [Cron Control](https://docs.wpvip.com/wordpress-on-vip/cron-control/).

## Available options

| Constant | Required | Purpose |
|---|---|---|
| `VIP_SAML_DASHBOARD_SYNC` | Yes | `true` turns on the sync. |
| `VIP_SAML_DASHBOARD_TOKEN` | Yes | VIP Public API token. |
| `VIP_SAML_DASHBOARD_ORG_ID` | Yes | VIP organization ID. |
| `VIP_SAML_DASHBOARD_APP_ID` | No | VIP application ID. Required to read application roles. |
| `VIP_SAML_DASHBOARD_IDP_ID` | When the organization has several active identity providers | Identity provider ID or slug. |
| `VIP_SAML_DASHBOARD_ROLE_MAP` | No | JSON that overrides entries in the default role map. |
| `VIP_SAML_DASHBOARD_ROLE_SOURCE` | No | `fallback` (default) or `authoritative`. |
| `VIP_SAML_DASHBOARD_API_URL` | No | Defaults to `https://api.wpvip.com/graphql`. |

The sync is on only when `VIP_SAML_DASHBOARD_SYNC` is on and both `VIP_SAML_DASHBOARD_ORG_ID` and `VIP_SAML_DASHBOARD_TOKEN` have a value.

## What the sync copies

From the organization's active identity provider:

- The entity ID, sign-in URL, signing certificate, and secondary certificate. These supply `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, `VIP_SAML_IDP_CERT`, and `VIP_SAML_IDP_CERT_NEW` when those are not set in code.
- Whether the organization enforces SSO for the VIP Dashboard. When it does, SSO is forced on the site unless `VIP_SAML_FORCE` is `false`. When it does not, the sync leaves the site's **SSO Status** setting in control.

From the organization's members: each member's organization role, and their application role for `VIP_SAML_DASHBOARD_APP_ID`, indexed by email address. Members with no role are not indexed.

## Default role map

| VIP role | Key | WordPress role |
|---|---|---|
| Org admin role | `org:admin` | `administrator` |
| Org member role | `org:member` | `editor` |
| Org role with the API role ID `viewer` | `org:viewer` | `subscriber` |
| App admin role | `app:admin` | `administrator` |
| App write role | `app:write` | `editor` |
| App read role | `app:read` | `subscriber` |

Each key is `org:` or `app:` followed by the role ID that the VIP Public API returns. A VIP role whose key is not in the map grants no WordPress role.

Override any entry with `VIP_SAML_DASHBOARD_ROLE_MAP`, for example `{"org:member":"contributor","app:read":"contributor"}`. The keys start with `org:` or `app:` because both scopes have an `admin` role with different meanings. A member with several VIP roles receives every mapped WordPress role.

## Role source

- **`fallback`** (default): VIP roles are used only when the identity provider group mapping matched nothing. Existing group mappings keep working unchanged.
- **`authoritative`**: VIP roles replace the group mapping for every member who has a VIP role. Use this when the VIP Dashboard is where access is decided.

In both modes, a user with no VIP role is left to the other role sources: the group mapping, then the default role. The sync itself never removes a role because a member is missing from the snapshot. The default role still applies, as it does without the sync.

VIP roles apply only while the sync is on: `VIP_SAML_DASHBOARD_SYNC` is on and both `VIP_SAML_DASHBOARD_ORG_ID` and `VIP_SAML_DASHBOARD_TOKEN` have a value. While the sync is off, sign-ins use the other role sources, even though the role index from the last sync is still stored. A sign-in that the stored index would have changed writes a `dashboard_roles_ignored` line to the [audit log](audit-log.md). Removing the token turns off the sync, so it also stops VIP roles.

## Check the sync

- **Settings screen**: While the sync is on, the **VIP SSO** section shows a **VIP Dashboard** row with **Identity provider**, **Organization enforces SSO**, **Members indexed**, **Last sync**, and **Next sync**. It warns when the snapshot is over a day old, and when the organization has more members than one sync reads.
- **WP-CLI**: `wp vip-sso status` shows the `dashboard_*` rows and the same warnings. Read more in [VIP SSO WP-CLI commands](wp-cli.md).
- **Ability**: The `dashboard` object of the [`vip-sso/status` ability](status-ability.md).
- **Logs**: Each sync writes a `dashboard_sync` or `dashboard_sync_failed` line to the [audit log](audit-log.md).

![The VIP Dashboard row lists the identity provider, whether the organization enforces SSO, members indexed, last sync, and next sync.](images/vip-dashboard-sync-1-dashboard-row.png)

*Example screenshot of the VIP Dashboard row after a successful sync.*

## Name the snapshot as the source

A value that comes from the stored snapshot is not set in code or in an environment variable, so the settings screen names the snapshot instead of a setting:

- **Environment overrides**: The row for each snapshot value reads, for example, `VIP_SAML_IDP_CERT (VIP Dashboard snapshot)`.
- **SSO IdP Metadata**: While the snapshot supplies the identity provider, the field says it is managed via the VIP Dashboard. Metadata pasted there is ignored, although the field stays editable.
- **Sync is off**: Each of these also says that the sync is off and the snapshot is no longer refreshed. Run `wp vip-sso preflight`: its `config_sources` check warns and lists the settings in `detail.dashboard_snapshot`. Read more in [VIP SSO WP-CLI commands](wp-cli.md#wp-vip-sso-preflight).

## Disable VIP Dashboard sync

The sync stores two options: `vip_simple_saml_dashboard_snapshot` holds the identity provider settings and forced SSO, and `vip_simple_saml_dashboard_roles` holds the role index, each member's VIP roles by email address.

1. Set `VIP_SAML_DASHBOARD_SYNC` to `false`, or remove it, and deploy. The hourly refresh is unscheduled on the next request, and VIP roles stop applying at the next sign-in.
2. Delete both options. On a single site:

   ```
   vip @example-app.develop -- wp option delete vip_simple_saml_dashboard_snapshot
   vip @example-app.develop -- wp option delete vip_simple_saml_dashboard_roles
   ```

   On a multisite network in network mode:

   ```
   vip @example-app.develop -- wp site option delete vip_simple_saml_dashboard_snapshot
   vip @example-app.develop -- wp site option delete vip_simple_saml_dashboard_roles
   ```

Before deleting the snapshot, confirm that the site has another identity provider configuration, such as pasted metadata. Without one, SSO stops working. Deleting the role index never affects sign-in.

Until the role index is deleted, the `dashboard_sync` check of `wp vip-sso preflight` warns that it is still stored. Read more in [VIP SSO WP-CLI commands](wp-cli.md#wp-vip-sso-preflight).
