# VIP SSO status ability

VIP SSO registers the **`vip-sso/status` ability** with the WordPress Abilities API. The ability returns a read-only, secret-free report on the site's Security Assertion Markup Language (SAML) single sign-on (SSO) configuration, the same information as `wp vip-sso status`, for AI agents and other tools that discover abilities, such as through a Model Context Protocol (MCP) server.

> **Prerequisites**
> - WordPress 6.9 or later, which includes the Abilities API.
> - To run the ability on a single site, or on a multisite network with `VIP_SAML_NETWORK_MODE` set to `false`, a user must have the `manage_options` capability.
> - To run the ability on a multisite network in network mode, a user must have the `manage_network_options` capability. Administrators of individual network sites cannot run it.

## Limitations

- The ability only reports. VIP SSO registers no ability that changes SSO settings, turns SSO on or off, or returns secrets.
- The ability reads the stored VIP Dashboard sync snapshot. It never calls the VIP Public API.
- The ability does not include the `identity_binding` row that `wp vip-sso status` shows. The [`vip-sso/preflight` ability](preflight-ability.md) reports the account binding mode and the administrator-level accounts that are not bound, in its `identity_binding` check.
- While SSO is forced, application passwords are turned off, so an external tool cannot authenticate to the REST API with an application password to run the ability. Read more in [Force SSO](force-sso.md).

## Ability details

| Property | Value |
|---|---|
| Name | `vip-sso/status` |
| Label | SAML SSO status |
| Category | `vip-sso` (VIP SSO: SAML single sign-on diagnostics.) |
| Input | None. An empty object. A call with no input at all, such as a REST run with no request body, is the same as an empty object. |
| REST | Available through the Abilities API REST endpoints in the `wp-abilities/v1` namespace. |

## Output

| Field | Type | Description |
|---|---|---|
| `configured` | Boolean | An SSO configuration was built. Always `false` while the kill switch is on. |
| `valid` | Boolean | The configuration is complete and well formed. Always `false` while the kill switch is on. |
| `forced` | Boolean | SSO is forced. |
| `kill_switch` | Boolean | The kill switch is on. |
| `idp_entity_id` | String | The identity provider (IdP) entity ID. |
| `sp_entity_id` | String | The service provider (SP) entity ID. |
| `acs_url` | String | The assertion consumer service (ACS) URL. |
| `metadata_url` | String | The site's SP metadata URL. An empty string while the kill switch is on, because the metadata endpoint is disabled then. |
| `error` | String | Why the configuration is not valid, or an empty string. When `configured` is `false`, an empty string means nothing is configured, and a message means a configuration could not be built: for example, `Invalid IdP XML metadata` when the IdP metadata is missing or unreadable, or `a wpsimplesaml_config filter returned string, not an array.` when custom filter code returns the wrong type. When `configured` is `true`, it is why the configuration was rejected. |
| `dashboard` | Object | The state of [VIP Dashboard sync](vip-dashboard-sync.md). |

`idp_entity_id`, `sp_entity_id`, `acs_url`, and `dashboard.idp_entity_id` follow the same redaction rule as `wp vip-sso preflight`, described under `detail` in [VIP SSO WP-CLI commands](wp-cli.md#wp-vip-sso-preflight): a value with an `@` or an escaped `@` such as `\x40` anywhere, or with a `%`, `&`, or `\` before its first `/`, shows only its scheme and `[redacted]`, and a query string or fragment is shown as `?[redacted]` or `#[redacted]`.

The `dashboard` object contains:

| Field | Type | Description |
|---|---|---|
| `enabled` | Boolean | VIP Dashboard sync is on. |
| `organization_id` | Integer | The VIP organization ID. |
| `application_id` | Integer | The VIP application ID, or `0`. |
| `idp_name` | String | The synced identity provider's name. |
| `idp_entity_id` | String | The synced identity provider's entity ID. |
| `enforce_sso` | Boolean | The organization enforces SSO. |
| `users_indexed` | Integer | Members with a VIP role in the snapshot. |
| `roles_truncated` | Boolean | The organization had more members than one sync reads. |
| `last_sync` | String | Time of the last successful sync in ISO 8601 format, UTC, or an empty string. |
| `age_seconds` | Integer or null | Age of the snapshot in seconds, or `null` when there is none. |
| `next_sync` | String | Time of the next scheduled sync in ISO 8601 format, UTC, or an empty string. |

Example output:

```
{
    "configured": true,
    "valid": true,
    "forced": false,
    "kill_switch": false,
    "idp_entity_id": "https://idp.example.com/metadata",
    "sp_entity_id": "https://example.com/",
    "acs_url": "https://example.com/sso/verify",
    "metadata_url": "https://example.com/sso/metadata/",
    "error": "",
    "dashboard": {
        "enabled": false,
        "organization_id": 0,
        "application_id": 0,
        "idp_name": "",
        "idp_entity_id": "",
        "enforce_sso": false,
        "users_indexed": 0,
        "roles_truncated": false,
        "last_sync": "",
        "age_seconds": null,
        "next_sync": ""
    }
}
```
