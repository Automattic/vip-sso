# VIP SSO status ability

VIP SSO registers the **`vip-sso/status` ability** with the WordPress Abilities API. The ability returns a read-only, secret-free report on the site's Security Assertion Markup Language (SAML) single sign-on (SSO) configuration, the same information as `wp vip-sso status`, for AI agents and other tools that discover abilities, such as through a Model Context Protocol (MCP) server.

> **Prerequisites**
> - WordPress 6.9 or later, which includes the Abilities API.
> - To run the ability on a single site, or on a multisite network with `VIP_SAML_NETWORK_MODE` set to `false`, a user must have the `manage_options` capability.
> - To run the ability on a multisite network in network mode, a user must have the `manage_network_options` capability. Administrators of individual network sites cannot run it.

## Limitations

- The ability only reports. VIP SSO registers no ability that changes SSO settings, turns SSO on or off, or returns secrets.
- The ability reports the account binding mode only. The [`vip-sso/preflight` ability](preflight-ability.md) also lists the administrator-level accounts that are not bound, in its `identity_binding` check.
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
| `metadata_url` | String | The SP metadata URL, `<SSO Base URL>/sso/metadata`. Since 0.12.1 it is built from the **SSO Base URL** like the URL the settings screen prints: with a custom **SSO Base URL** it is that URL, and on a subsite in network mode it is the main site's. An empty string while the kill switch is on, because the metadata endpoint is disabled then. |
| `error` | String | Why the configuration is not valid, or an empty string. When `configured` is `false`, an empty string means nothing is configured, and a message means a configuration could not be built: for example, `Invalid IdP XML metadata` when the IdP metadata is missing or unreadable, or `a wpsimplesaml_config filter returned string, not an array.` when custom filter code returns the wrong type. When `configured` is `true`, it is why the configuration was rejected. |
| `sp_key_source` | String | Where the SP encryption keypair comes from (since 0.15.0): `env` (`VIP_SAML_SP_CERT` or `VIP_SAML_SP_KEY`), `filter` (a `vip_simple_saml_settings` filter), `managed` (made and kept by VIP SSO) or `none`. The source only, never key material. |
| `sp_key_expires` | String | The expiry date (`YYYY-MM-DD`) of the managed SP encryption certificate, or an empty string when the keypair is not managed (since 0.15.0). |
| `identity_binding` | String | The account binding mode, `strict`, `first-login` or `off`, as the `identity_binding` row of `wp vip-sso status` shows it. `(default)` follows the mode when `VIP_SAML_IDENTITY_BINDING` is not set, and `(setting not recognized)` when it is set to a value the plugin does not know. A mode name only, never an identity. |
| `idps` | Array | The identity providers the site trusts (since 0.18.0): the primary first, then each additional one that loaded. Each item has `key`, `label`, `entity_id` (redacted like `idp_entity_id`) and `offered` (Boolean: the site offers it on the login screen and chooser). Never a certificate, a sign-in URL or a role map. |
| `idps_rejected` | Integer | How many additional identity provider entries did not load (a duplicate, an invalid value, the cap of 9, or binding `off`). A count only. `wp vip-sso idp list` and the `idps` preflight check say which entry and why. |
| `require_2fa` | Boolean | WordPress two-factor after SSO sign-in is required (since 0.17.0). `wp vip-sso status` shows the same value, and `wp vip-sso two-factor status` also shows where it comes from. |
| `two_factor_scope` | String | `all` or `admins`: who must have a second factor (since 0.17.0). |
| `two_factor_unenrolled` | String | `refuse` or `enroll`: what happens to a user in scope with no second factor (since 0.17.0). |
| `two_factor_available` | Boolean | The Two Factor plugin, and every method VIP SSO calls on it, is available (since 0.17.0). While `require_2fa` is `true` and this is `false`, every SSO sign-in is refused. |

`idp_entity_id`, `sp_entity_id`, and `acs_url` follow the same redaction rule as `wp vip-sso preflight`, described under `detail` in [VIP SSO WP-CLI commands](wp-cli.md#wp-vip-sso-preflight): a value with an `@` or an escaped `@` such as `\x40` anywhere, or with a `%`, `&`, or `\` before its first `/`, shows only its scheme and `[redacted]`, and a query string or fragment is shown as `?[redacted]` or `#[redacted]`.

The four two-factor fields are in the ability only. `wp vip-sso status` does not print them: use `wp vip-sso two-factor status`.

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
    "metadata_url": "https://example.com/sso/metadata",
    "error": "",
    "identity_binding": "strict (default)",
    "idps": [
        { "key": "primary", "label": "SSO Login", "entity_id": "https://idp.example.com/metadata", "offered": true }
    ],
    "idps_rejected": 0,
    "require_2fa": false,
    "two_factor_scope": "all",
    "two_factor_unenrolled": "refuse",
    "two_factor_available": true
}
```
