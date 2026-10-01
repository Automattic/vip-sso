# VIP SSO audit log and Tracks events

VIP SSO, the Security Assertion Markup Language (SAML) single sign-on (SSO) plugin, writes an **audit log** line to the PHP error log for each sign-in, account creation, Super Admin change made by role mapping, single logout, VIP Dashboard sync, and configuration value that is ignored or turns off a signature requirement. On the VIP Platform, these lines appear in the environment's [Runtime Logs](https://docs.wpvip.com/logs/runtime-logs/). The plugin also records two usage events with the VIP Platform's Tracks telemetry.

## Limitations

- Audit lines never include SAML attributes, passwords, tokens, or certificates. They can include a WordPress user ID and username.
- Audit lines are retained for as long as the environment's logs are retained. Export them to long-term storage if a longer audit trail is required.
- Tracks events are recorded only on the VIP Platform, where the Telemetry library is available.

## Audit log format

Each line starts with `vip-sso audit` followed by a JSON object with an `event` field:

```
vip-sso audit {"event":"login","user_id":12,"user_login":"exampleuser","forced_sso":true}
```

Search the Runtime Logs for `vip-sso audit` to find every line.

## Audit events

| Event | Fields | Written when |
|---|---|---|
| `login` | `user_id`, `user_login`, `forced_sso` | A user signs in, with SSO or with a password. A refresh of an existing session is not logged. |
| `user_provisioned` | `user_id`, `user_login` | SSO creates a new WordPress account. |
| `assertion_replayed` | `assertion` (a short hash of the assertion ID) | A sign-in response that was already used is refused. |
| `vip_support_login` | `user_id`, `user_login` | A VIP Support account signs in with a password while SSO is forced. Read more about [VIP Support access](force-sso.md#vip-support-access). |
| `vip_support_login_refused` | `user_id`, `user_login` | A password sign-in through the Automattic network is refused while SSO is forced, because the account is not an active VIP Support account. |
| `saml_into_support_refused` | `user_id` | A sign-in response from the identity provider matches a VIP Support account and is refused. |
| `superadmin_granted` | `user_id`, `reason`: `mapped group grants superadmin` | Role mapping grants Super Admin to a user who did not have it, because the user's groups map to `superadmin`. |
| `superadmin_revoked` | `user_id`, `reason`: `mapped roles no longer grant superadmin` or `group attribute present, nothing mapped` | Role mapping removes Super Admin. `mapped roles no longer grant superadmin` means the user's roles, including the default role, no longer include `superadmin`, most often because the user left the granting group. `group attribute present, nothing mapped` means the identity provider sent groups and none matched. |
| `slo_request_sent` | `user_id` | A sign-out sends the user to the identity provider for single logout. |
| `slo_request_failed` | `error` | The single logout request to the identity provider could not be built. The local sign-out still completes. |
| `slo_request_rejected` | `reason`: `unsigned` or `unsigned_or_invalid_soap_signature` | A sign-out request from the identity provider was refused because it was not signed, or its signature was not valid. |
| `slo_response_rejected` | `reason`: `unsigned` | A sign-out response from the identity provider was refused because it was not signed. |
| `slo_rejected` | `error` or `errors` | A sign-out message from the identity provider failed validation. |
| `slo_sessions_ended` | `user_id` | A sign-out from the identity provider ended every WordPress session of a user. |
| `slo_sessions_ended_via_soap` | None | A back-channel (SOAP) sign-out request from the identity provider was processed. |
| `dashboard_sync` | `org_id`, `idp`, `users`, `truncated` | A VIP Dashboard sync succeeded. |
| `dashboard_sync_failed` | `code` | An hourly VIP Dashboard sync failed. Read more about the [error codes](wp-cli.md#errors). |
| `config_value_ignored` | `name` | A configured value was not understood, so the secure default applies. `name` is the setting, for example `VIP_SAML_WANT_ASSERTIONS_SIGNED`. Written at most once per request per setting. The value is never logged. |
| `assertion_signing_disabled` | `name`: `VIP_SAML_WANT_ASSERTIONS_SIGNED` | An explicit false value for `VIP_SAML_WANT_ASSERTIONS_SIGNED`, from any configuration layer, turned off the requirement that the identity provider sign the assertion. Written at most once per request, on each request that builds the SSO configuration, such as a sign-in or a metadata request. Read more about [signature policy options](certificates.md#signature-policy-options). |

## Other log messages

VIP SSO also writes these messages to the PHP error log. They are not audit lines.

- `vip-sso: <NAME> is not valid JSON, ignoring.`: A JSON configuration value could not be read.
- `vip-sso: role map value is neither a role slug nor a list of them; ignoring.` and `vip-sso: non-string entry in role map value; ignoring that entry.`: A role mapping value in `VIP_SAML_ROLE_MAP` has the wrong shape.
- `vip-sso: role map "sites" value is not a site_id => roles map; ignoring.`: A multisite `sites` mapping has the wrong shape.
- `vip-sso: upstream plugin missing.`: The plugin's `vendor/` directory was not deployed.

## Tracks events

VIP SSO records these events with the prefix `vip_simple_saml_`. Every event includes the `plugin_version` property. Events contain no email addresses, SAML attributes, or identity provider details.

| Event | Properties | Recorded when |
|---|---|---|
| `vip_simple_saml_login` | `forced_sso`, `kill_switch` | A user signs in, with SSO or with a password, while SSO is configured. |
| `vip_simple_saml_user_provisioned` | `multisite` | SSO creates a new WordPress account. |
