# VIP SSO audit log and Tracks events

VIP SSO, the Security Assertion Markup Language (SAML) single sign-on (SSO) plugin, writes an **audit log** line to the PHP error log for each sign-in, account creation, Super Admin change made by role mapping, single logout, VIP Dashboard sync, and configuration value or code that is ignored or turns off a signature requirement or strict mode. On the VIP Platform, these lines appear in the environment's [Runtime Logs](https://docs.wpvip.com/logs/runtime-logs/). The plugin also records two usage events with the VIP Platform's Tracks telemetry.

## Limitations

- Audit lines never include SAML attributes, passwords, tokens, or certificates. They can include a WordPress user ID and username.
- Audit lines are retained for as long as the environment's logs are retained. Export them to long-term storage if a longer audit trail is required.
- Tracks events are recorded only on the VIP Platform, where the Telemetry library is available.
- The configuration events (`config_value_ignored`, `assertion_signing_disabled`, and `strict_mode_disabled`) catch configuration mistakes and ordinary code changes. They are not a defense against a plugin or theme that sets out to hide a change, because any code that runs on the site can already turn SSO off. Such code can avoid the lines, for example by removing VIP SSO's `wpsimplesaml_config` callbacks with `remove_filter()`, by adding its own callback at `PHP_INT_MAX` after VIP SSO's, or by building the SAML library's settings itself.

## Audit log format

Each line starts with `vip-sso audit` followed by a JSON object with an `event` field:

```
vip-sso audit {"event":"login","user_id":12,"user_login":"exampleuser","forced_sso":true}
```

Search the Runtime Logs for `vip-sso audit` to find every line.

On multisite, the configuration events also carry `site_id`, the ID of the site whose configuration was built, and are written at most once per request for each site.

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
| `slo_request_rejected` | `reason`, plus `detail` and `php_warnings` on some lines | A sign-out request from the identity provider was refused. `reason` is `unsigned` for an unsigned HTTP-Redirect request. For a back-channel (SOAP) request, `reason` is one of `no_message`, `encrypted_name_id`, or `unsigned_or_invalid_soap_signature`, and the last always has a `detail`. Read more about [back-channel sign-out refusals](#back-channel-sign-out-refusals). |
| `slo_response_rejected` | `reason`: `unsigned` | A sign-out response from the identity provider was refused because it was not signed. |
| `slo_rejected` | `error`; or `errors` and `reason`; or `reason`: `invalid_signature`. Optional `php_warnings` | A sign-out message from the identity provider failed validation. For a back-channel (SOAP) request, `error` holds the SAML library's validation error, for example an expired request or an unexpected issuer. The error is written only here, never sent back to the caller. |
| `saml_transform_refused` | `binding`: `soap`, optional `php_warnings` | A back-channel (SOAP) sign-out request was refused because its signature uses a transform the site does not accept, or because its message could not be parsed. |
| `slo_sessions_ended` | `user_id` | A sign-out from the identity provider ended every WordPress session of a user. |
| `slo_sessions_ended_via_soap` | `signature`: `root_bound` | A back-channel (SOAP) sign-out request from the identity provider was accepted. `root_bound` means its signature was verified on the `LogoutRequest` element itself. A `slo_sessions_ended` line follows only when the request named a known user. |
| `dashboard_sync` | `org_id`, `idp`, `users`, `truncated` | A VIP Dashboard sync succeeded. |
| `dashboard_sync_failed` | `code` | An hourly VIP Dashboard sync failed. Read more about the [error codes](wp-cli.md#errors). |
| `config_value_ignored` | `name`, plus `site_id` on multisite | A configured value was not understood, so the secure default applies. `name` is the setting, for example `VIP_SAML_WANT_ASSERTIONS_SIGNED`, or `vip_simple_saml_config_source` when code in a `vip_simple_saml_config_source` filter supplied the value. Written at most once per request per setting. The value is never logged. |
| `assertion_signing_disabled` | `name`: `VIP_SAML_WANT_ASSERTIONS_SIGNED`, `vip_simple_saml_config_source`, `wpsimplesaml_config`, `vip_simple_saml_settings`, or `wpsimplesaml_config_late`; plus `site_id` on multisite | The requirement that the identity provider sign the assertion was turned off. The `name` says what turned it off: `VIP_SAML_WANT_ASSERTIONS_SIGNED` means an explicit false value for that setting, from any configuration layer; `vip_simple_saml_config_source` means code in a `vip_simple_saml_config_source` filter supplied that false value; `wpsimplesaml_config` means code in a `wpsimplesaml_config` filter between the WP Simple SAML settings builder (priority 10) and VIP SSO's own (priority 20), that is at priority 11 to 19, returned a configuration with `security.wantAssertionsSigned` set to false (the builder replaces anything an earlier filter returned); `vip_simple_saml_settings` means code in a `vip_simple_saml_settings` filter set it to false; `wpsimplesaml_config_late` means code in a `wpsimplesaml_config` filter that runs after VIP SSO's own (priority above 20) set it to false. The line is written even when a later layer turns the requirement back on. Written at most once per request for each `name`, on each request that builds the SSO configuration, such as a sign-in or a metadata request. Read more about [signature policy options](certificates.md#signature-policy-options). |
| `strict_mode_disabled` | `name`: `vip_simple_saml_settings` or `wpsimplesaml_config_late`; plus `site_id` on multisite | The final SAML settings have strict mode off, so the SAML library does not check signed assertions, the destination, the audience, or the conditions of a sign-in response. `vip_simple_saml_settings` means code in a `vip_simple_saml_settings` filter turned it off; `wpsimplesaml_config_late` means code in a `wpsimplesaml_config` filter that runs after VIP SSO's own did. The `wp saml` response debugging command in WP Simple SAML turns strict mode off on purpose at priority 100, so a `wpsimplesaml_config_late` line from a WP-CLI run of that command is expected. Written at most once per request for each `name`. |
## Back-channel sign-out refusals

The identity provider can send a sign-out request to `/sso/sls` over the SOAP binding, server to server. Every refused request gets the same reply, whatever the cause: HTTP 400 with a SOAP fault, faultcode `soap:Client`, and this faultstring:

```
The logout request was refused. It must be a SAML LogoutRequest carrying a valid identity provider signature.
```

The reply never says why. The reason is in the audit log:

| Audit line | Meaning |
|---|---|
| `slo_request_rejected`, `reason`: `no_message` | The SOAP body contains no message. |
| `saml_transform_refused`, `binding`: `soap` | The signature uses a transform other than enveloped-signature and canonicalization, or the message could not be parsed. |
| `slo_request_rejected`, `reason`: `encrypted_name_id` | The message contains encrypted content, such as an encrypted NameID. Encrypted content is never accepted on a back-channel sign-out request. |
| `slo_request_rejected`, `reason`: `unsigned_or_invalid_soap_signature` | The signature is missing, is not on the `LogoutRequest` element, or is not valid. `detail` says which. |
| `slo_rejected`, `error` | The signature is valid, but the request failed the SAML library's checks, for example its validity time, destination, or issuer. |

`detail` values on `unsigned_or_invalid_soap_signature`:

| `detail` | Meaning |
|---|---|
| `wrong_root` | The message is not a `samlp:LogoutRequest`, or it has no `ID`. |
| `no_root_signature` | No signature is a direct child of the `LogoutRequest` element. A signature elsewhere in the message, for example inside an embedded assertion, does not count. |
| `multiple_root_signatures` | More than one signature is a direct child of the `LogoutRequest` element. |
| `reference_not_root` | The signature does not have exactly one reference, or that reference points at something other than the `LogoutRequest` element's `ID`. An empty reference, meaning the whole message, is accepted. |
| `duplicate_id` | Another element in the message has the same `ID` as the `LogoutRequest` element. |
| `signature_invalid` | The signature does not verify against the identity provider's certificate, or the signed content was changed. |

A refusal line also carries `php_warnings`, a number, when PHP warnings or notices were raised while the request was handled. The warnings themselves are not printed or logged.

Example lines:

```
vip-sso audit {"event":"slo_request_rejected","reason":"unsigned_or_invalid_soap_signature","detail":"no_root_signature"}
vip-sso audit {"event":"slo_request_rejected","reason":"encrypted_name_id"}
vip-sso audit {"event":"slo_sessions_ended_via_soap","signature":"root_bound"}
```

An identity provider that signs its sign-out requests as required does not produce `no_root_signature`, `reference_not_root`, or `duplicate_id` lines, so a burst of them suggests someone is probing the endpoint. `encrypted_name_id` from the identity provider itself means it encrypts the NameID in back-channel sign-out requests. Read more in [Configure the identity provider](configure-identity-provider.md#limitations).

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
