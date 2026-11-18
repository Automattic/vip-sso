# VIP SSO preflight ability

VIP SSO registers the **`vip-sso/preflight` ability** with the WordPress Abilities API. The ability checks whether the site's Security Assertion Markup Language (SAML) single sign-on (SSO) configuration is ready, one check at a time, and returns the same report as `wp vip-sso preflight --format=json`. AI agents and other tools that discover abilities, such as through a Model Context Protocol (MCP) server, can use it to find out whether a site is ready for SSO, and why not, without WP-CLI access.

> **Prerequisites**
> - WordPress 6.9 or later, which includes the Abilities API. On earlier versions the ability is not registered, and `wp vip-sso preflight` still works.
> - To run the ability on a single site, or on a multisite network with `VIP_SAML_NETWORK_MODE` set to `false`, a user must have the `manage_options` capability.
> - To run the ability on a multisite network in network mode, a user must have the `manage_network_options` capability. Administrators of individual network sites cannot run it.

## Limitations

- The ability only reports. It changes no setting or option, and VIP SSO registers no ability that changes SSO settings, turns SSO on or off, or returns secrets. It writes nothing at all: when the stored administrator count (the census) is missing or out of date, the `identity_binding` check says so and books no job. Loading the SSO settings screen books the `vip_sso_census` cron job, and so does any change that can alter the count. It never counts the accounts itself.
- The `identity_binding` check reads the stored census instead of counting (since 0.14.0), because a request over HTTP must not page a large network. Its `detail.census_source` is `snapshot` and `detail.computed_at` is the Unix time of the count (`null` before the first count has finished, when the check is `skip`, or `warn` if something else already warns, and says "No count of administrator-level accounts that are not bound is stored yet."). A count that is out of date or still being made warns "The count is out of date; this is the previous one.", and a count that found no unbound account but did not finish, or whose read failed, warns that it could not finish counting and is never a pass. `wp vip-sso preflight` counts live and reports `census_source` `live`; the snapshot detail has the counts but no account IDs. Read more in [`identity_binding`](wp-cli.md#wp-vip-sso-preflight).
- The ability sends no request to the identity provider (IdP).
- Code hooked into the SAML settings filters, such as `vip_simple_saml_settings`, still runs as it does at sign-in, the same as for the command.
- The report is built fresh on every run and is never cached, so it always reflects the current configuration; only the administrator count in `identity_binding` comes from the stored census. Do not cache its result yourself, for example in a `wp_pre_execute_ability` filter: that filter runs before the ability's permission check, so a cached result can reach a user who may not run the ability. The report is administrator data for one site.
- While SSO is forced, application passwords are turned off, so an external tool cannot authenticate to the REST API with an application password to run the ability. Read more in [Force SSO](force-sso.md).

## Ability details

| Property | Value |
|---|---|
| Name | `vip-sso/preflight` |
| Label | SAML SSO preflight |
| Category | `vip-sso` (VIP SSO: SAML single sign-on diagnostics.) |
| Annotations | Read-only, not destructive, idempotent. |
| REST | Available through the Abilities API REST endpoints in the `wp-abilities/v1` namespace. Because the ability is read-only, its run endpoint, `/wp-abilities/v1/abilities/vip-sso/preflight/run`, accepts `GET` only. |

## Input

An object with one optional field. Send an empty object, or no input, to use the default.

| Field | Type | Description |
|---|---|---|
| `expiry_warn_days` | Integer | Warn when a certificate expires within this many days. From `0` to `3650`. Default: `30`. The same as the command's `--expiry-warn-days` option. |

Any other field is refused. A value that is not a whole number, or is outside the range, is refused before any check runs.

Example input:

```
{
    "expiry_warn_days": 60
}
```

Over REST, pass the input in the query string, for example `?input[expiry_warn_days]=60`.

## Output

The output is the report that `wp vip-sso preflight --format=json` prints: `plugin_version`, `site`, `network_mode`, `ready`, `summary`, and `checks`, with one entry per check in the same order, each with an `id`, a `status` of `pass`, `warn`, `fail`, or `skip`, a `message`, and, for most checks, a `detail` object. The fields, every check, and an example are documented under `wp vip-sso preflight` in [VIP SSO WP-CLI commands](wp-cli.md#wp-vip-sso-preflight).

The report holds no secrets. It never includes a certificate or key, a token, or the value of a secret setting, and URL and path settings follow the same redaction rule as the command's output, described under `detail` in [VIP SSO WP-CLI commands](wp-cli.md#wp-vip-sso-preflight): a value with an `@` shows only its scheme and `[redacted]`, and a query string or fragment is shown as `?[redacted]` or `#[redacted]`.

`ready` is `false` when any check fails. A report with `ready: false` is a successful run, not an error: for example, when the kill switch is on, the ability returns a report whose `kill_switch` check fails and whose other checks are skipped. The ability returns an error only when the input is not valid or the user does not have the required capability.
