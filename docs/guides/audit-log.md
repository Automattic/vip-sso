# VIP SSO audit log and Tracks events

VIP SSO, the Security Assertion Markup Language (SAML) single sign-on (SSO) plugin, writes an **audit log** line to the PHP error log for each sign-in, refused sign-in, account creation, Super Admin change made by role mapping, network role update that is deferred, superseded, or cancelled, single logout, VIP Dashboard sync, and configuration value or code that is ignored or turns off a signature requirement or strict mode. On the VIP Platform, these lines appear in the environment's [Runtime Logs](https://docs.wpvip.com/logs/runtime-logs/). The plugin also records two usage events with the VIP Platform's Tracks telemetry.

## Limitations

- Audit lines never include SAML attributes, passwords, tokens, or certificates. They can include a WordPress user ID and username.
- Audit lines are retained for as long as the environment's logs are retained. Export them to long-term storage if a longer audit trail is required.
- Tracks events are recorded only on the VIP Platform, where the Telemetry library is available.
- The configuration events (`config_value_ignored`, `assertion_signing_disabled`, `strict_mode_disabled`, and `config_supplied_after_finalize`) catch configuration mistakes and ordinary code changes. They are not a defense against a plugin or theme that sets out to hide a change, because any code that runs on the site can already turn SSO off. Such code can avoid the lines, for example by removing VIP SSO's `wpsimplesaml_config` callbacks with `remove_filter()`, by adding its own callback at `PHP_INT_MAX` after VIP SSO's, or by building the SAML library's settings itself.
- When VIP SSO builds no configuration because nothing is configured, a `wpsimplesaml_config` filter that returns a full configuration of its own after VIP SSO's (priority above 20) is used as written. VIP SSO's hardening, such as required signed assertions and strict mode, does not apply to it. One `config_supplied_after_finalize` line records it, and the preflight `config` check warns that the configuration did not pass VIP SSO's hardening; the signing and strict mode lines are not written for it, because there is no hardened configuration to compare it with. This is how a site using WP Simple SAML directly with its own configuration code behaves. The kill switch is different: while it is on, every SSO request is refused before any configuration is built, so such a configuration is never used. VIP SSO also empties the configuration at the end of its own filters, but that is best effort: a filter the site adds at priority `PHP_INT_MAX` after VIP SSO loads runs later and keeps its configuration. Read more in [What the kill switch changes](kill-switch.md#what-the-kill-switch-changes).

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
| `assertion_unbounded` | `assertion` (a short hash of the assertion ID) | A sign-in response is refused because its assertion has no expiry time (`NotOnOrAfter`), so a used copy could never be told apart from a new one. An `assertion_replayed` line for the same assertion follows, and the browser shows the same message as for a used response. |
| `sign_in_response_refused` | `reason`: `invalid_base64`, `unsafe_signature_transform`, `unsafe_key_transport`, `non_aead_content_encryption`, `unauthenticated_ciphertext`, `decryption_failed`, `validation_failed`, or `upstream_refusal`; plus `detail` with `unauthenticated_ciphertext`: `no_response_signature`, `response_signature_invalid`, `signature_not_root_bound`, `encrypted_data_outside_signature`, or `inner_encryption_not_aead`; plus `error`, a fixed code, and optional `upstream_code`, with `validation_failed` and `upstream_refusal`. `error` is a SAML library error name in lower case (such as `no_signed_assertion`, `wrong_audience`, or `invalid_signature`), `saml_other`, `no_saml_response`, `no_saml_instance`, `invalid_config`, `not_authenticated`, `assertion_replayed`, `saml_into_support_refused`, `identity_refused`, `cross_site_host_refused`, or `other` | A sign-in response from the identity provider was refused. `invalid_base64` means the posted sign-in response is not valid base64 (for example, it holds a stray byte), so it is refused before it is read. Line breaks in the base64, such as the 76-column wrapping many identity providers add, are fine. `unsafe_signature_transform` means a signature uses a transform the site does not accept. `unsafe_key_transport` means an encrypted assertion's key is not encrypted with RSA-OAEP. `non_aead_content_encryption` means the assertion is not encrypted with AES-GCM while `VIP_SAML_REQUIRE_AES_GCM` is on. `unauthenticated_ciphertext` means an encrypted assertion was refused before anything was decrypted, because its encryption was neither covered by a valid identity provider signature on the whole response nor AES-GCM: `no_response_signature` (the response itself is not signed, for example when the identity provider signs only the assertion), `response_signature_invalid` (the response signature does not verify with the identity provider's certificate, which is also what altered ciphertext produces), `signature_not_root_bound` (a response signature exists but does not sign the response element itself), `encrypted_data_outside_signature` (the encrypted data or its key sits where the signature does not cover it), or `inner_encryption_not_aead` (an AES-GCM assertion that is not response-signed carries an encrypted NameID that is not AES-GCM). `decryption_failed` means the encrypted assertion could not be decrypted. For these five, and for `validation_failed`, the browser shows the same message, "The sign-in response could not be accepted.", and the reason is only in this line. `validation_failed` is written for every other refusal while an encrypted sign-in response is processed, whatever refused it: a failed check in the SAML library (such as the audience, issuer, destination, timestamps, or signature), an identity provider status other than success, a network site the response cannot be forwarded to, an account that could not be created, a response that was already used, a VIP Support account, or an email address that is not the matched account's address. `upstream_refusal` is written when a later step refused an unencrypted response without setting its own status; the site answers 400. A used response, a VIP Support account, and an email address that is not the matched account's address also write their own `assertion_replayed`, `saml_into_support_refused`, or `identity_refused` line first, so one refusal can write two lines. `error` is a fixed code for what refused the response, never message text, so it holds no value taken from the response. Read more about [sign-in refusal codes](#sign-in-refusal-codes). |
| `sign_in_response_warning` | `reason`: `unauthenticated_ciphertext_allowed`; `detail`, one of the `unauthenticated_ciphertext` details | An encrypted sign-in response that would have been refused as `unauthenticated_ciphertext` was decrypted anyway, because the escape hatch `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` is on. Written on every such response. The sign-in then continues as before 0.6.0, and the AES-CBC timing risk described in [certificates and encryption](certificates.md) applies. |
| `sign_in_forward_refused` | `host` (at most 253 characters) | On a multisite network, a sign-in response was not forwarded to a network site whose host ends in `.local`, because that host is not in the delegation allowlist. Not written in a local development environment. The browser shows "The sign-in response could not be accepted." Read more about [sign-ins on network sites](multisite.md#allow-sign-ins-on-network-sites). |
| `vip_support_login` | `user_id`, `user_login` | A VIP Support account signs in with a password while SSO is forced. Read more about [VIP Support access](force-sso.md#vip-support-access). |
| `vip_support_login_refused` | `user_id`, `user_login` | A password sign-in through the Automattic network is refused while SSO is forced, because the account is not an active VIP Support account. |
| `saml_into_support_refused` | `user_id` | A sign-in response from the identity provider matches a VIP Support account and is refused. |
| `identity_refused` | `reason`: `email_mismatch`; `user_id` (the account the database matched) | A sign-in response carries an email address that the database matched to an existing account, but that is not the account's address after lowercasing and trimming, so the sign-in was refused with HTTP 400 and nothing was changed on the account. The difference is an accent or another character the database treats as equal, or a non-ASCII address on a site that has not turned on [`vip_sso_allow_non_ascii_email`](configure-identity-provider.md#requirements-for-the-email-address). Neither address is logged. Read more about [matching accounts by email address](configure-identity-provider.md#requirements-for-the-email-address). |
| `kill_switch_blocked` | `action`: `login`, `verify`, `sls`, `metadata`, `other`, `login_redirect`, or `idp_logout` | The kill switch is on, so an SSO action was refused. `login` is a request to start an SSO sign-in, `verify` is a sign-in response from the identity provider (including one the identity provider started), `sls` is a single logout request or response over either binding, `metadata` is a request for the SP metadata, and `other` is any other path under `/sso/`. Each of these answers with status 503 and the text "Single sign-on is turned off on this site." `login_redirect` means a filter asked to force SSO, and the login form signed in with a password instead of sending the user to the identity provider. It is written only when a username and a password were submitted, never when the login form is only viewed. `idp_logout` means a user who signed in with SSO signed out, and no logout request was sent to the identity provider. The request path and its other values are never logged. |
| `jetpack_sso_refused` | None | A sign-in with WordPress.com through Jetpack was refused because SSO is forced. |
| `superadmin_granted` | `user_id`, `reason`: `mapped group grants superadmin` | Role mapping grants Super Admin to a user who did not have it, because the user's groups map to `superadmin`. |
| `superadmin_revoked` | `user_id`, `reason`: `mapped roles no longer grant superadmin` or `group attribute present, nothing mapped` | Role mapping removes Super Admin. `mapped roles no longer grant superadmin` means the user's roles, including the default role, no longer include `superadmin`, most often because the user left the granting group. `group attribute present, nothing mapped` means the identity provider sent groups and none matched. |
| `network_roles_deferred` | `user_id`, `sites_done` | Network-wide roles from role mapping were not applied to every site within the time allowed, so the remaining sites are finished in the background by WordPress cron. `sites_done` is the number of sites updated so far, in site ID order. Read more about [how network-wide roles reach every site](role-mapping.md#how-network-wide-roles-reach-every-site). |
| `network_roles_superseded` | `user_id`, `sites_done` | An update of a user's network-wide roles stopped because a newer sign-in or a cancellation replaced it. The newer roles apply instead. `sites_done` is the number of sites updated before it stopped. |
| `network_roles_cancelled` | `user_id` | A queued update of a user's network-wide roles was dropped, because a later sign-in mapped the user to per-site roles, to no network-wide roles, or to nothing. |
| `slo_request_sent` | `user_id` | A sign-out sends the user to the identity provider for single logout. |
| `slo_request_failed` | `error`, a fixed code | The single logout request to the identity provider could not be built. The local sign-out still completes. `error` is the SAML library's error name in lower case, for example `saml_single_logout_not_supported` (the same names as the [sign-in refusal codes](#sign-in-refusal-codes)), or `other` for any other failure. It is never message text. |
| `slo_request_rejected` | `reason`, plus `detail`, `request`, and `php_warnings` on some lines | A sign-out request from the identity provider was refused. `reason` is `unsigned` for an unsigned HTTP-Redirect request. For a signed HTTP-Redirect request, `reason` is `stale`, `issued_in_future`, `bad_issue_instant`, `no_request_id`, or `replayed`. For a back-channel (SOAP) request, `reason` is one of `no_message`, `malformed_xml`, `encrypted_name_id`, `unsigned_or_invalid_soap_signature`, `processed_bytes_mismatch`, `stale`, `issued_in_future`, `bad_issue_instant`, `no_request_id`, or `replayed`. `unsigned_or_invalid_soap_signature` always has a `detail`, and `replayed` always has a `request`. Read more about [front-channel](#front-channel-sign-out-refusals) and [back-channel](#back-channel-sign-out-refusals) sign-out refusals. |
| `slo_response_rejected` | `reason`: `unsigned`, `no_in_response_to`, `unknown_request`, or `replayed`; plus `request` on the last two | A sign-out response from the identity provider was refused. `unsigned` means it was not signed. The others mean it was signed but does not answer a sign-out request this site sent, or answers one that was already answered. Read more about [front-channel sign-out refusals](#front-channel-sign-out-refusals). |
| `slo_rejected` | `error`; or `errors` and `reason`; or `reason`: `invalid_signature`. Optional `php_warnings` | A sign-out message from the identity provider failed validation. `reason` `invalid_signature` means the HTTP-Redirect message's signature is missing or not valid. Otherwise the signature was valid and the SAML library refused the message. `error`, and `reason` next to `errors`, are a fixed code, never message text, so they hold no value taken from the message: the library's error name in lower case, for example `response_expired`, `wrong_destination`, `wrong_issuer`, or `invalid_xml_format` (the same names as the [sign-in refusal codes](#sign-in-refusal-codes)); `saml_other` when the library refused without recording an error; or `other` for any other failure. `errors` is the library's list of fixed error names, for example `invalid_logout_request` or `logout_not_success`. For a back-channel (SOAP) request, `error` is written only here, never sent back to the caller. |
| `saml_transform_refused` | `binding`: `soap`, optional `php_warnings` | A back-channel (SOAP) sign-out request was refused because its signature uses a transform the site does not accept. |
| `slo_sessions_ended` | `user_id` | A sign-out from the identity provider ended every WordPress session of a user. |
| `slo_sessions_ended_via_soap` | `signature`: `root_bound` | A back-channel (SOAP) sign-out request from the identity provider was accepted. `root_bound` means its signature was verified on the `LogoutRequest` element itself. A `slo_sessions_ended` line follows only when the request named a known user. |
| `name_id_index_complete` | `users_scanned_to` | The index that back-channel logout uses to find accounts is complete, either from the background job or from [`wp vip-sso index-name-ids`](wp-cli.md#wp-vip-sso-index-name-ids). `users_scanned_to` is the highest user ID covered. |
| `dashboard_sync` | `org_id`, `idp`, `users`, `truncated` | A VIP Dashboard sync succeeded. |
| `dashboard_sync_failed` | `code` | An hourly VIP Dashboard sync failed. Read more about the [error codes](wp-cli.md#errors). |
| `config_value_ignored` | `name`, plus `site_id` on multisite | A configured value was not understood, so the secure default applies. `name` is the setting, for example `VIP_SAML_WANT_ASSERTIONS_SIGNED`, `VIP_SAML_IDP_METADATA_XML_PATH` when its value is a URL or stream wrapper instead of a local file path, or `vip_simple_saml_config_source` when code in a `vip_simple_saml_config_source` filter supplied the value. Written at most once per request per setting. The value is never logged. |
| `assertion_signing_disabled` | `name`: `VIP_SAML_WANT_ASSERTIONS_SIGNED`, `vip_simple_saml_config_source`, `wpsimplesaml_config`, `vip_simple_saml_settings`, or `wpsimplesaml_config_late`; plus `site_id` on multisite | The requirement that the identity provider sign the assertion was turned off. The `name` says what turned it off: `VIP_SAML_WANT_ASSERTIONS_SIGNED` means an explicit false value for that setting, from any configuration layer; `vip_simple_saml_config_source` means code in a `vip_simple_saml_config_source` filter supplied that false value; `wpsimplesaml_config` means code in a `wpsimplesaml_config` filter between the WP Simple SAML settings builder (priority 10) and VIP SSO's own (priority 20), that is at priority 11 to 19, returned a configuration with `security.wantAssertionsSigned` set to false (the builder replaces anything an earlier filter returned); `vip_simple_saml_settings` means code in a `vip_simple_saml_settings` filter set it to false; `wpsimplesaml_config_late` means code in a `wpsimplesaml_config` filter that runs after VIP SSO's own (priority above 20) set it to false. The line is written even when a later layer turns the requirement back on. Written at most once per request for each `name`, on each request that builds the SSO configuration, such as a sign-in or a metadata request. Read more about [signature policy options](certificates.md#signature-policy-options). |
| `config_supplied_after_finalize` | `name`: `wpsimplesaml_config_late`; plus `site_id` on multisite | VIP SSO built no configuration, because nothing is configured or the [kill switch](kill-switch.md) is on, and a `wpsimplesaml_config` filter that runs after VIP SSO's own (priority above 20) supplied a configuration of its own. That configuration did not pass VIP SSO's hardening, such as required signed assertions and strict mode. With the kill switch on, every SSO request is still refused; the line shows that site code tried to supply a configuration. The line names the hook only, never a configuration value. Written at most once per request. |
| `strict_mode_disabled` | `name`: `vip_simple_saml_settings` or `wpsimplesaml_config_late`; plus `site_id` on multisite | The final SAML settings have strict mode off, so the SAML library does not check signed assertions, the destination, the audience, or the conditions of a sign-in response. `vip_simple_saml_settings` means code in a `vip_simple_saml_settings` filter turned it off; `wpsimplesaml_config_late` means code in a `wpsimplesaml_config` filter that runs after VIP SSO's own did. The `wp saml` response debugging command in WP Simple SAML turns strict mode off on purpose at priority 100, so a `wpsimplesaml_config_late` line from a WP-CLI run of that command is expected. Written at most once per request for each `name`. |

## Back-channel sign-out refusals

The identity provider can send a sign-out request to `/sso/sls` over the SOAP binding, server to server. Every refused request gets the same reply, whatever the cause: HTTP 400 with a SOAP fault, faultcode `soap:Client`, and this faultstring:

```
The logout request was refused. It must be a SAML LogoutRequest carrying a valid identity provider signature.
```

The reply never says why. The reason is in the audit log:

| Audit line | Meaning |
|---|---|
| `slo_request_rejected`, `reason`: `no_message` | The request body is empty, or the SOAP body contains no message. |
| `slo_request_rejected`, `reason`: `malformed_xml` | The message inside the SOAP body is not well-formed XML on its own, for example because it uses an entity that only the envelope declares. |
| `saml_transform_refused`, `binding`: `soap` | The signature uses a transform other than enveloped-signature and canonicalization. |
| `slo_request_rejected`, `reason`: `encrypted_name_id` | The message contains encrypted content, such as an encrypted NameID. Encrypted content is never accepted on a back-channel sign-out request. |
| `slo_request_rejected`, `reason`: `unsigned_or_invalid_soap_signature` | The signature is missing, is not on the `LogoutRequest` element, or is not valid. `detail` says which. |
| `slo_request_rejected`, `reason`: `processed_bytes_mismatch` | The SAML library would have acted on a different document than the one whose signature was verified. Checked before the SAML library's own checks. A genuine request never produces this. |
| `slo_rejected`, `error` | The signature is valid, but the request failed the SAML library's checks. `error` is the library's error name, for example `response_expired` (its validity time), `wrong_destination`, or `wrong_issuer`, never the library's text. |
| `slo_request_rejected`, `reason`: `stale` | The request has no `NotOnOrAfter` time and its `IssueInstant` is more than 23 hours 56 minutes old. |
| `slo_request_rejected`, `reason`: `issued_in_future` | The request has no `NotOnOrAfter` time and its `IssueInstant` is more than three minutes in the future. Check the identity provider's clock. |
| `slo_request_rejected`, `reason`: `bad_issue_instant` | The request has no `NotOnOrAfter` time and its `IssueInstant` is not a UTC time in the form `2026-10-01T12:00:00Z`. |
| `slo_request_rejected`, `reason`: `no_request_id` | The request has no `ID`, so it cannot be recorded as used. |
| `slo_request_rejected`, `reason`: `replayed`, `request` | A request with this `ID` was already accepted. `request` is the first 12 hexadecimal characters of the MD5 hash of the request `ID`, so repeated attempts can be matched without logging the `ID` itself. |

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
vip-sso audit {"event":"slo_request_rejected","reason":"replayed","request":"3f9a1c0b7d2e"}
vip-sso audit {"event":"slo_sessions_ended_via_soap","signature":"root_bound"}
```

An identity provider that signs its sign-out requests as required does not produce `no_root_signature`, `reference_not_root`, or `duplicate_id` lines, so a burst of them suggests someone is probing the endpoint. `encrypted_name_id` from the identity provider itself means it encrypts the NameID in back-channel sign-out requests. Read more in [Configure the identity provider](configure-identity-provider.md#limitations).

Each back-channel sign-out request `ID` is accepted once. The site records a hash of every accepted `ID` on the main site of the network, until shortly after the request's `NotOnOrAfter` time, or for one day when the request has none. A request without `NotOnOrAfter` is refused as `stale` before that day is up, so a captured request cannot be sent again the next day. A `replayed` line means the same signed request arrived again: either someone captured it and sent it again, or the identity provider retried a request it had already sent. A retry is refused even though the first attempt already ended the user's sessions. Refused requests are never recorded, so a refusal never blocks the identity provider's genuine request with the same `ID`.

## Front-channel sign-out refusals

The identity provider can also send a sign-out request, or answer one the site sent, by redirecting the user's browser to `/sso/sls` (the HTTP-Redirect binding). Every refusal answers HTTP 400 with "Could not process the logout message." The reason is in the audit log:

| Audit line | Meaning |
|---|---|
| `slo_request_rejected`, `reason`: `stale`, `issued_in_future`, or `bad_issue_instant` | The request has no `NotOnOrAfter` time and its `IssueInstant` is too old, too far in the future, or not a UTC time. The limits are the same as for [back-channel requests](#back-channel-sign-out-refusals). |
| `slo_request_rejected`, `reason`: `no_request_id` | The request has no `ID`, so it cannot be recorded as used. |
| `slo_request_rejected`, `reason`: `replayed`, `request` | A request with this `ID` was already accepted. `request` is the first 12 hexadecimal characters of the MD5 hash of the request `ID`. |
| `slo_response_rejected`, `reason`: `no_in_response_to` | The response does not say which request it answers. |
| `slo_response_rejected`, `reason`: `unknown_request`, `request` | The response answers a request this site did not send, or one it sent more than an hour ago. `request` is the first 12 hexadecimal characters of the MD5 hash of the `InResponseTo` value. |
| `slo_response_rejected`, `reason`: `replayed`, `request` | The request this response answers was already answered. A second delivery of the same response URL, including a browser's reload of it, is refused. |

Each front-channel sign-out request `ID` is accepted once, on the same terms as a back-channel request: the site records a hash of the `ID` on the main site of the network until shortly after the request's `NotOnOrAfter` time, or for one day when it has none. A refused message is never recorded.

A sign-out response is accepted only for a sign-out request this site sent. When a user signs out, the site records a hash of the request's `ID` on the main site for one hour. The identity provider's response must name it in `InResponseTo`, and answers it once. The sign-out request is sent after the user's WordPress session has ended, so a refused response does not leave the user signed in; the user sees the refusal instead of the home page.

## Sign-in refusal codes

The `error` field of a `sign_in_response_refused` line is always a fixed code, never the text of the error. The SAML library checks the signature after its other checks, so its error text can hold values the sender chose, such as the audience, the issuer, or the identity provider's status message, which can name a user. None of that text is logged.

- **A SAML library validation error:** the library's error name in lower case, for example `wrong_audience`, `wrong_issuer`, `wrong_destination`, `status_code_is_not_success`, `assertion_expired`, `no_signed_assertion`, or `invalid_signature`. `saml_other` means the library refused the response but recorded no error code.
- **A fixed refusal:** `no_saml_response`, `no_saml_instance`, `invalid_config`, `not_authenticated`, `assertion_replayed`, `saml_into_support_refused`, `identity_refused`, or `cross_site_host_refused`.
- **Anything else:** `other`. This includes these refusals on a site whose language is not English, because their text is translated.

The SAML library error names VIP SSO can log, from php-saml's `ValidationError` class: `unsupported_saml_version`, `missing_id`, `wrong_number_of_assertions`, `missing_status`, `missing_status_code`, `status_code_is_not_success`, `wrong_signed_element`, `id_not_found_in_signed_element`, `duplicated_id_in_signed_elements`, `invalid_signed_element`, `duplicated_reference_in_signed_elements`, `unexpected_signed_elements`, `wrong_number_of_signatures_in_response`, `wrong_number_of_signatures_in_assertion`, `invalid_xml_format`, `wrong_inresponseto`, `no_encrypted_assertion`, `no_encrypted_nameid`, `missing_conditions`, `assertion_too_early`, `assertion_expired`, `wrong_number_of_authstatements`, `no_attributestatement`, `encrypted_attributes`, `wrong_destination`, `empty_destination`, `wrong_audience`, `issuer_multiple_in_response`, `issuer_not_found_in_assertion`, `wrong_issuer`, `session_expired`, `wrong_subjectconfirmation`, `no_signed_message`, `no_signed_assertion`, `no_signature_found`, `keyinfo_not_found_in_encrypted_data`, `children_node_not_found_in_keyinfo`, `unsupported_retrieval_method`, `no_nameid`, `empty_nameid`, `sp_name_qualifier_name_mismatch`, `duplicated_attribute_name_found`, `invalid_signature`, `wrong_number_of_signatures`, `response_expired`, `unexpected_reference`, `not_supported`, `key_algorithm_error`, `missing_encrypted_element`. From its `Error` class: `settings_file_not_found`, `settings_invalid_syntax`, `settings_invalid`, `metadata_sp_invalid`, `sp_certs_not_found`, `redirect_invalid_url`, `public_cert_file_not_found`, `private_key_file_not_found`, `saml_response_not_found`, `saml_logoutmessage_not_found`, `saml_logoutrequest_invalid`, `saml_logoutresponse_invalid`, `saml_single_logout_not_supported`, `private_key_not_found`, `unsupported_settings_object`, `invalid_parameter`. Two `Error` names share one number, so `cert_not_found` is logged as `sp_certs_not_found`.

When the refusal came as a WordPress error object, `upstream_code` holds its error code, at most 40 characters, for example `existing_user_login`.

To read the full error text for a sign-in that keeps failing, reproduce it in a local or non-production environment with assertion encryption turned off. The sign-in page shows the text there. Do not turn off encryption in production to read this text: the uniform message is what protects encrypted sign-ins, and the unencrypted sign-in page shows the error text, including the identity provider's status message, to anyone.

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
