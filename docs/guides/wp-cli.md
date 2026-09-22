# VIP SSO WP-CLI commands

VIP SSO adds the **`wp vip-sso`** WP-CLI command, with two subcommands: `status` reports the Security Assertion Markup Language (SAML) single sign-on (SSO) configuration of a site, and `sync` refreshes the [VIP Dashboard sync](vip-dashboard-sync.md) snapshot. Neither subcommand prints secrets.

On the VIP Platform, run WP-CLI commands [through VIP-CLI](https://docs.wpvip.com/vip-cli/wp-cli-with-vip-cli/). For demonstration purposes, the `<app-name>` value `example-app` and the `<env>` value `develop` are used in the VIP-CLI command examples below. Read more about [how to target environments in VIP-CLI commands](https://docs.wpvip.com/vip-cli/target-environments/).

## wp vip-sso status

Show the SSO configuration state of a site.

### Usage

```
wp vip-sso status
```

### Examples

```
- Show the SSO status of a site.
$ vip @example-app.develop -- wp vip-sso status
```

On a multisite network, add `--url=<site-url>` to report the `metadata_url` of a specific network site.

### Output

A table of `key` and `value` rows:

| Key | Value |
|---|---|
| `kill_switch` | `ON (SSO disabled)` or `off`. |
| `config_present` | `yes` when an SSO configuration was built, otherwise `no`. |
| `config_valid` | `yes`, `no`, or `NO: ` followed by the reason the configuration is not valid, such as `Invalid IdP XML metadata`. |
| `force_sso` | `yes` when SSO is forced, otherwise `no`. |
| `sp_entity_id` | The service provider (SP) entity ID, or `-`. |
| `acs_url` | The assertion consumer service (ACS) URL, or `-`. |
| `idp_entity_id` | The identity provider (IdP) entity ID, or `-`. |
| `idp_sso_url` | The identity provider sign-in URL, or `-`. |
| `sp_cert_configured` | `yes` when an SP certificate is set, otherwise `no`. |
| `role_map_entries` | The number of entries in `VIP_SAML_ROLE_MAP`. Rows in the **Role mapping** table on the settings screen are not counted, so this shows `0` for a site that maps roles only on the settings screen. |
| `metadata_url` | The site's SP metadata URL. |
| `dashboard_sync` | `on` or `off`. |

When VIP Dashboard sync is on, or has synced at least once, these rows follow:

| Key | Value |
|---|---|
| `dashboard_org_id` | The VIP organization ID, or `-` when none is set. |
| `dashboard_app_id` | The VIP application ID, or `-` when none is set. |
| `dashboard_idp` | The synced identity provider's name, or `-`. |
| `dashboard_enforce_sso` | `yes` when the organization enforces SSO, otherwise `no`. |
| `dashboard_users_indexed` | The number of members with a VIP role in the snapshot. |
| `dashboard_last_sync` | The time of the last successful sync in ISO 8601 format, UTC, or `never`. |
| `dashboard_next_sync` | The time of the next scheduled sync in ISO 8601 format, UTC, or `-`. |

After the table, the command prints one of these messages:

- `Success: SAML configuration is structurally valid.`
- `Warning: Kill switch is on: SSO is fully disabled and local login is active.`
- `Warning: SSO is not active on this site.`

It can also print these warnings. The second appears when the sync is on and the snapshot is more than 24 hours old.

```
Warning: Dashboard role index is truncated: the organization has more members than the sync will page through. Users beyond the cap fall back to the default role.
Warning: Dashboard snapshot is <hours> hours old; roles may be stale. Run `wp vip-sso sync`.
```

A `config_valid` value of `yes` means the configuration is complete and well formed. It does not test a sign-in with the identity provider.

## wp vip-sso sync

Refresh the VIP Dashboard sync snapshot: the organization's identity provider and its members' role assignments. The command sends read-only queries to the VIP Public API. On failure, the previous snapshot stays in place.

### Usage

```
wp vip-sso sync
```

### Examples

```
- Refresh the VIP Dashboard snapshot.
$ vip @example-app.develop -- wp vip-sso sync
```

A successful sync returns output similar to:

```
Success: Synced organization 1234: identity provider "Example IdP", 42 member(s) indexed.
```

When the organization has more than 5,000 members, the message ends with `Membership was truncated at the page cap.`

### Errors

A failed sync prints `Error: <message> (<code>)` and exits with a non-zero status.

| Code | Message | Fix |
|---|---|---|
| `kill_switch` | Kill switch is on; refusing to sync. | Turn off the [kill switch](kill-switch.md). |
| `not_configured` | VIP Dashboard sync is not configured on this site. | Set `VIP_SAML_DASHBOARD_SYNC`, `VIP_SAML_DASHBOARD_ORG_ID`, and `VIP_SAML_DASHBOARD_TOKEN`. |
| `no_token` | No VIP Dashboard API token is configured. | Set `VIP_SAML_DASHBOARD_TOKEN`. |
| `request_failed` | VIP Public API request failed. | Check network access to the API address. The request times out after 10 seconds. |
| `api_redirected` | VIP Public API answered with a redirect (HTTP <status>). It was not followed, because the request carries the Dashboard token. Check VIP_SAML_DASHBOARD_API_URL. | Correct or remove `VIP_SAML_DASHBOARD_API_URL`. |
| `http_<status>` | VIP Public API returned HTTP <status>. | A `401` or `403` status usually means the token is expired or lacks access. |
| `bad_response` | VIP Public API returned an unreadable response. | Check `VIP_SAML_DASHBOARD_API_URL`. |
| `graphql_error` | VIP Public API error: <message> | Read the API's message. |
| `no_data` | VIP Public API returned no data. | Check the token's access. |
| `org_not_found` | Organization not found, or the token cannot read it. | Check `VIP_SAML_DASHBOARD_ORG_ID` and the token's access. |
| `no_identity_provider` | The organization has no active identity provider matching this configuration. | Activate an identity provider in the VIP Dashboard, or correct `VIP_SAML_DASHBOARD_IDP_ID`. |
| `ambiguous_identity_provider` | The organization has more than one active identity provider; set VIP_SAML_DASHBOARD_IDP_ID to choose. | Set `VIP_SAML_DASHBOARD_IDP_ID` to the ID or slug of one identity provider. |
| `users_unreadable` | Organization membership could not be read with this token. | Grant the token access to organization members. |
| `read_only` | This module issues named queries only. | Internal safeguard. Contact the plugin maintainers. |

The hourly sync writes the same codes to the [audit log](audit-log.md) as `dashboard_sync_failed` lines.

## Related commands

The bundled WP Simple SAML plugin also registers the `wp simple-saml` command, which can parse a test SAML response during development.
