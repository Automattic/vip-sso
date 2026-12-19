# Configuration reference

Every setting of VIP SSO, the Security Assertion Markup Language (SAML) single sign-on (SSO) plugin, can be pinned in code with a **configuration constant** whose name starts with `VIP_SAML_`, or delivered all at once in the `VIP_SSO_CONFIG` array. Pinned values take precedence over the settings screen, and some values, such as the service provider (SP) private key, can be set only this way. This page lists every constant, its default, and the order in which VIP SSO applies each source.

> **Prerequisites**
> - To set constants, a user must be able to deploy code to the site's wpcomvip GitHub repository.
> - To set VIP Dashboard environment variables, a user must have at minimum an [Org admin role or an App admin role](https://docs.wpvip.com/manage-user-access/vip-dashboard/org-roles/) for the application.

## Limitations

- Every setting has two names: the `VIP_SAML_*` name for PHP constants, and a `WPVIP_SSO_*` name for [VIP Dashboard environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/). The Dashboard name swaps the prefix, so `VIP_SAML_FORCE` is `WPVIP_SSO_FORCE`. VIP reserves the `VIP_` prefix for environment variables, so the `VIP_SAML_*` names cannot be created there.
- Constants are defined once per request and cannot be changed from WP Admin. Changing a pinned value takes a change to the code or environment that sets it. Pinning decides which source VIP SSO reads first. It does not stop code that runs later from filtering the result, such as a `wpsimplesaml_force` callback above priority 20 or a `vip_simple_saml_settings` callback. Read more in the [hooks reference](hooks.md#limitations).
- An empty value (`''` or `null`) counts as not set, and the next source in the order is used.
- A JSON value that is not valid JSON is ignored, and VIP SSO writes `vip-sso: <NAME> is not valid JSON, ignoring.` to the PHP error log.

## Order of precedence

For each setting, VIP SSO uses the first source that has a value, in this order:

1. **Kill switch**: When `VIP_SAML_KILL_SWITCH` is on, SSO is off, whatever any other source says.
2. **`VIP_SSO_CONFIG` array**: The matching key in the `VIP_SSO_CONFIG` constant. On the VIP Platform this is also how the VIP Dashboard delivers its settings; read more in [Configure VIP SSO from the VIP Dashboard](vip-dashboard.md).
3. **Individual constant**: A `VIP_SAML_*` PHP constant, usually defined in `vip-config/vip-config.php`.
4. **Environment variable**: A VIP Dashboard environment variable with the `WPVIP_SSO_*` name, read with `vip_get_env_var()`. Outside the VIP Platform and in local development, a server environment variable with the `WPVIP_SSO_*` name, or with the `VIP_SAML_*` name.
5. **Settings screen**: The **SSO Configuration** and **VIP SSO** sections. Read more in [VIP SSO settings](settings.md).
6. **Default**: The default listed in the tables below.

Settings from sources 2 to 4 are listed in the **Environment overrides** row of the settings screen. Fields in the **VIP SSO** section that they control are locked.

For developers: the `vip_simple_saml_config_source` filter, which any plugin can add to, is read after environment variables (source 4) and before the settings screen (source 5). The filter is one-way for twelve settings only. A value from that filter can turn `VIP_SAML_WANT_ASSERTIONS_SIGNED`, `VIP_SAML_FORCE`, `VIP_SAML_REJECT_UNSOLICITED`, `VIP_SAML_REFUSE_JETPACK_USER_TOKENS`, `VIP_SAML_SIGN_REQUESTS`, `VIP_SAML_WANT_MESSAGES_SIGNED`, `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED`, `VIP_SAML_REQUIRE_2FA`, and `VIP_SAML_REQUIRE_AES_GCM` on or keep them on, but never turn them off. It can supply `VIP_SAML_2FA_SCOPE` only as `all` and `VIP_SAML_2FA_UNENROLLED` only as `refuse`, the strict values, and never `admins` or `enroll`. It can turn `VIP_SAML_ALLOW_VIP_SUPPORT` off but never on: a value that would lower protection is ignored and a [`config_value_refused`](audit-log.md) audit line is written, and the setting falls to the settings screen value or the built-in default. The filter hands VIP SSO only the last value its callbacks return, so a later callback that returns the lowering value does not leave an earlier callback's protective value in place: the lowering value is refused, and for a setting that defaults to off, such as `VIP_SAML_REQUIRE_AES_GCM`, the setting ends off with one refusal line. To keep a setting on, set it as a constant, in `VIP_SSO_CONFIG`, or as an environment variable. The `config_sources` check of `wp vip-sso preflight` lists the names in `detail.refused_source`. For any other setting the filter is asked and its value is used as given, with no refusal and no audit line. That includes lowering protection: `VIP_SAML_MANAGE_ROLES` set to `false` turns role mapping off, `VIP_SAML_ALLOWED_HOSTS` adds forward hosts, `VIP_SAML_DEFAULT_ROLE` can raise the default role, and the `VIP_SAML_IDP_*` values swap the identity provider. Treat any plugin that adds this filter as trusted code. The filter is never asked for `VIP_SAML_KILL_SWITCH`, `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`, `VIP_SAML_IDENTITY_BINDING`, `VIP_SAML_ALLOW_SHA1`, or `VIP_SAML_ALLOW_MISSING_AUDIENCE`. It cannot supply `VIP_SAML_NETWORK_MODE` in either direction: a sourced `false` on a multisite would lift forced SSO, the application password and XML-RPC lockdown and the password gate, so the value is ignored, `config_value_refused` is written with the name only, and the `config_sources` check warns. The VIP Dashboard delivers its settings in `VIP_SSO_CONFIG`, not through this filter, and its form has no field for `VIP_SAML_ALLOW_SHA1`, `VIP_SAML_ALLOW_MISSING_AUDIENCE`, `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` or `VIP_SAML_SUBJECT_ATTRIBUTE`, so those stay code or environment variable settings.

## Value formats

- **Boolean**: `true`, `1`, `yes`, or `on` means on, and `false`, `0`, `no`, or `off` means off, in any capitalization, with spaces around the value ignored. In `VIP_SSO_CONFIG` and in constants, a PHP boolean also works. Since 0.12.1 any other value, including an empty one and a typo such as `enabled`, is ignored as if the setting were not set. Read more in [Boolean values that are not recognized](#boolean-values-that-are-not-recognized). `VIP_SAML_WANT_ASSERTIONS_SIGNED`, `VIP_SAML_FORCE`, `VIP_SAML_KILL_SWITCH` and the three escape hatches (`VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`, `VIP_SAML_ALLOW_MISSING_AUDIENCE`, `VIP_SAML_ALLOW_SHA1`) have their own rules, stated in their rows.
- **JSON**: A JSON object in a string. In `VIP_SSO_CONFIG`, a PHP array also works.
- **PEM**: A certificate or key in PEM format. Newlines can be written as the two characters `\n`.


### Boolean values that are not recognized

Twelve settings are read with the Boolean rule above: `VIP_SAML_NETWORK_MODE`, `VIP_SAML_SIGN_REQUESTS`, `VIP_SAML_WANT_MESSAGES_SIGNED`, `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED`, `VIP_SAML_REQUIRE_AES_GCM`, `VIP_SAML_REJECT_UNSOLICITED`, `VIP_SAML_REFUSE_JETPACK_USER_TOKENS`, `VIP_SAML_MANAGE_ROLES`, `VIP_SAML_ADD_USERS_TO_SITE`, `VIP_SAML_HIDE_LOGIN_LINK`, `VIP_SAML_ALLOW_VIP_SUPPORT`, and `VIP_SAML_REQUIRE_2FA` (since 0.17.0).

Since 0.12.1, a value that is blank (spaces only) or not one of the eight recognized spellings is ignored, wherever it comes from (a constant, `VIP_SSO_CONFIG`, or an environment variable). An empty value (`''`) is ignored the same way when it is a constant or a `VIP_SAML_*` server environment variable. An empty value in `VIP_SSO_CONFIG` or in a `WPVIP_SSO_*` Dashboard environment variable is different: it counts as not set, as for every setting (see the rules at the top of this page), so the next source in the order is read, with no audit line and no preflight warning. For each ignored setting:

- The default applies, or the settings screen field where the setting has one. `VIP_SAML_ALLOW_VIP_SUPPORT` is the one exception: its field is not consulted and VIP Support access stays off, which is the safe side.
- One [`config_value_ignored`](audit-log.md#audit-events) audit line names the setting, never the value.
- The `config_sources` check of [`wp vip-sso preflight`](wp-cli.md#wp-vip-sso-preflight) warns and lists the settings in `detail.ignored_values`.
- On the settings screen, a field the setting would lock stays editable and shows "Warning: `<setting>` is empty or not a recognized value (use true or false) and is ignored." The **VIP Support access** field is the exception: it stays locked and unchecked, with the same warning.

Through 0.12.0 every unrecognized value read as off. For four settings that was the less safe side:

| Setting | An unrecognized or empty value, through 0.12.0 | Since 0.12.1 |
|---|---|---|
| `VIP_SAML_NETWORK_MODE` | Read as `false`: every setting moved to the per-site options, which lifted network-wide forced SSO and the lockdown, with no audit line. | Ignored: network mode stays on. |
| `VIP_SAML_SIGN_REQUESTS` | Read as `false`: sign-in and single logout requests were sent unsigned, with no audit line. | Ignored: requests stay signed. |
| `VIP_SAML_MANAGE_ROLES` | Read as `false`: role management was off even with a role mapping, so a sign-in no longer changed roles and a user removed from a group kept the role. | Ignored: a role mapping, then **SSO Role Management**, decide. |
| `VIP_SAML_ADD_USERS_TO_SITE` | Read as `false`, and the **Multisite access** field showed locked and off, whatever was saved. | Ignored: the **Multisite access** field decides. |

For the other settings an unrecognized value changes nothing about what the site does, and 0.12.1 adds the audit line and the preflight warning: `VIP_SAML_WANT_MESSAGES_SIGNED`, `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED`, `VIP_SAML_REQUIRE_AES_GCM`, `VIP_SAML_REJECT_UNSOLICITED` and `VIP_SAML_REFUSE_JETPACK_USER_TOKENS` stay off, their default, and `VIP_SAML_ALLOW_VIP_SUPPORT` stays off as described above. For `VIP_SAML_HIDE_LOGIN_LINK`, the link was shown whatever the **Login screen** field said; since 0.12.1 the field decides. `VIP_SAML_REQUIRE_2FA`, new in 0.17.0, is read this way from the start: an empty or unrecognized value is ignored, the **Two-factor after SSO** checkbox decides, and nothing is required unless the checkbox is on.

## Identity provider

| Constant | `VIP_SSO_CONFIG` key | Format | Default | Description |
|---|---|---|---|---|
| `VIP_SAML_IDP_METADATA_XML_PATH` | `idp_metadata_xml_path` | Path | None | Absolute path to an identity provider metadata XML file in the repository. Used only when the file exists. Replaces the **SSO IdP Metadata** field. A URL or stream wrapper value, in any case (`https://`, `ftp://`, `phar://`, `file://`, `data:`, and any other `name:` prefix), is ignored like a path with no file and logged as [`config_value_ignored`](audit-log.md). So is a value with a control character, a value that starts with a space or an invisible character, and a value that is not valid UTF-8. |
| `VIP_SAML_IDP_ENTITY_ID` | `idp_entity_id` | String | None | Identity provider entity ID. Also, since 0.15.0, the way to choose one identity provider from metadata that describes several: when the pasted document or the metadata file lists more than one identity provider, the document is cut down to the entity with this ID. Without it such a document is refused (a settings error, and a `config_value_ignored` audit line with an `idp_entities` count). Not used to cut a document when `VIP_SAML_IDP_SSO_URL` and `VIP_SAML_IDP_CERT` are set too: then the three values are used and the document is not read. |
| `VIP_SAML_IDP_SSO_URL` | `idp_sso_url` | URL | None | Identity provider sign-in URL, HTTP-Redirect binding. |
| `VIP_SAML_IDP_CERT` | `idp_cert` | PEM | None | Identity provider signing certificate. |
| `VIP_SAML_IDP_CERT_NEW` | `idp_cert_new` | PEM | None | Second identity provider signing certificate, trusted alongside `VIP_SAML_IDP_CERT` during a [certificate rotation](certificates.md#rotate-the-identity-provider-certificate). |
| `VIP_SAML_IDP_SLO_URL` | `idp_slo_url` | URL | **Identity provider single logout URL** field | Identity provider single logout URL, HTTP-Redirect binding, where the site sends its sign-out request. Never the site's own `/sso/sls`: that value is refused on save and ignored, with a preflight warning, when set here. The site accepts the identity provider's messages at `/sso/sls` over HTTP-Redirect, HTTP-POST or SOAP. When the identity provider comes from pasted metadata, a single logout URL in that metadata takes precedence. When it comes from the three `VIP_SAML_IDP_*` values, this value takes precedence. |

`VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, and `VIP_SAML_IDP_CERT` work only as a set. When all three have a value, they replace the identity provider details from pasted metadata, and the site works with no metadata pasted at all. When any of the three is missing, all three and `VIP_SAML_IDP_CERT_NEW` are ignored.

On a multisite in per-site mode (`VIP_SAML_NETWORK_MODE` set to `false`), only a user with `manage_network_options` can change these values, the **First name attribute** and **Last name attribute** fields, and the **SSO IdP Metadata** field on the settings screen. The **SSO Base URL** field is limited the same way. Constants, `VIP_SSO_CONFIG`, environment variables, and WP-CLI are not restricted. Read more in [Identity provider trust in per-site mode](multisite.md#identity-provider-trust-in-per-site-mode).

## Additional identity providers

Since 0.18.0, a site can trust up to 9 additional identity providers next to the primary one that the settings above describe. Read [Use more than one identity provider](multiple-idps.md).

| Constant | `VIP_SSO_CONFIG` key | Format | Default | Description |
|---|---|---|---|---|
| `VIP_SAML_IDPS` | `idps` | JSON string or PHP array | None | The whole list of additional identity providers, as a list of entries ([fields of an entry](multiple-idps.md#fields-of-an-entry)). Up to 262,144 bytes and 50 entries. When it is set, even to an empty list or to a value that cannot be read, it is the whole list (an empty string counts as not set): it is never merged with the stored option and the **SSO identity providers** screen is read-only. Also read from the `WPVIP_SSO_IDPS` VIP Dashboard environment variable and from an environment variable named `VIP_SAML_IDPS`. Never read from a `vip_simple_saml_config_source` filter. |
| `VIP_SAML_IDP_LABEL` | `idp_label` | String | The `wpsimplesaml_log_in_text` value, `SSO Login` | The label of the primary identity provider on the login screen and the chooser. Shown only when more than one identity provider is offered. There is no settings-screen field for it. |
| `VIP_SAML_IDP_EMAIL_DOMAINS` | `idp_email_domains` | Domains, separated by commas or spaces, or an array | `*` | The email domains the primary identity provider serves. `*` means every domain that no additional identity provider lists, and a response with no email address. Takes effect only when an additional identity provider is loaded. There is no settings-screen field for it. A value that is not a valid list of host names (up to 50) is not used. |

With no `VIP_SAML_IDPS` value, the list is the option `vip_sso_idps`, which the **SSO identity providers** screen writes: a network option in network mode, a site option otherwise, not autoloaded, with the shape `{"version":1,"idps":[...]}`.

| Limit | Value |
|---|---|
| Additional identity providers loaded | 9 |
| Entries in a list set in code | 50 |
| Size of a list set in code | 262,144 bytes |
| Label | 64 characters |
| Email domains for one identity provider | 50 |
| Sites for one identity provider | 1,000 |
| Entries in a role map or attribute map | 500 |

An entry that is not valid, or that conflicts with another, is not loaded and writes `config_value_ignored` with a `reason`: `key_duplicate`, `entity_id_duplicate`, `domain_overlap`, `binding_off`, `cap`, or the field that failed (`shape`, `key`, `label`, `entity_id`, `sso_url`, `slo_url`, `certs`, `domains`, `sites`, `field`, `map`). When two entries conflict, both are skipped.

For an additional identity provider, these settings come from its own entry and never fall back to the primary's: `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, `VIP_SAML_IDP_CERT`, `VIP_SAML_IDP_CERT_NEW`, `VIP_SAML_IDP_SLO_URL`, `VIP_SAML_NAMEID_FORMAT`, `VIP_SAML_REQUESTED_AUTHN_CONTEXT`, `VIP_SAML_ATTRIBUTE_MAP`, `VIP_SAML_SUBJECT_ATTRIBUTE`, `VIP_SAML_ROLE_ATTRIBUTE` and `VIP_SAML_ROLE_MAP`. Every other setting is shared by all identity providers: the kill switch, forced SSO, VIP Support access, the SP keys, the signature and encryption settings and escape hatches, the start gates, `VIP_SAML_IDENTITY_BINDING` (while it is `off`, no additional identity provider loads), `VIP_SAML_MANAGE_ROLES` and `VIP_SAML_DEFAULT_ROLE` (without Super Admin for an additional identity provider).

## Service provider

| Constant | `VIP_SSO_CONFIG` key | Format | Default | Description |
|---|---|---|---|---|
| `VIP_SAML_SP_ENTITY_ID` | `sp_entity_id` | String | **SSO Base URL**, which defaults to the site's home URL | SP entity ID. |
| `VIP_SAML_SP_CERT` | `sp_cert` | PEM | None | SP certificate. With `VIP_SAML_SP_KEY`, turns on request signing and assertion decryption. With neither set, VIP SSO makes and manages an encryption key itself (since 0.15.0): read [The managed SP encryption key](certificates.md#the-managed-sp-encryption-key). Setting either one turns the managed key off. |
| `VIP_SAML_SP_KEY` | `sp_key` | PEM | None | SP private key. Set only from a secret store. Never commit it to the repository. |
| `VIP_SAML_NAMEID_FORMAT` | `nameid_format` | URI | `urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified` (`emailAddress` through 0.14.0) | NameID format requested from the identity provider. Unspecified means "your choice", so every identity provider answers with its own default instead of refusing a format it is not set up for (Shibboleth IdP refuses `emailAddress` with `InvalidNameIDPolicy`). The SP metadata advertises the same format. Set a URI to pin a format; the sign-in request, the reuse record and the logout lookup all follow it. |
| `VIP_SAML_REQUESTED_AUTHN_CONTEXT` | `requested_authn_context` | String | `none` | The authentication context the sign-in request asks for (since 0.15.0). `none` (the default) puts no `RequestedAuthnContext` in the request, so the identity provider applies its own sign-in policy, MFA and passkeys included. `default` asks for the SAML library's own, `PasswordProtectedTransport`, which Microsoft Entra does not support. A comma-separated list (or a list in `VIP_SSO_CONFIG`) asks for those class URIs: each an absolute URI with no white space, control character, `<`, `>`, `&` or quote, at most 1,024 characters, and at most 16 entries; `none` and `default` cannot be mixed into a list. A value that is not understood is ignored, `none` applies, and a `config_value_ignored` audit line names the setting. Any source can set it, a `vip_simple_saml_config_source` filter included, because asking for less lowers no protection. |
| `VIP_SAML_SIGN_REQUESTS` | `sign_requests` | Boolean | `true` | Sign sign-in requests and the single logout requests and responses the site sends. With an SP certificate and key they sign, with the algorithm your settings choose; without them, since 0.15.1, the managed SP signing key does, always with RSA-SHA256 (read [The managed SP signing key](certificates.md#the-managed-sp-signing-key)). `false` sends them unsigned, and no managed signing key is made or published. An empty or unrecognized value is ignored and signing stays on (since 0.12.1; before, it turned signing off). |
| `VIP_SAML_WANT_ASSERTIONS_SIGNED` | `want_assertions_signed` | Mode | `covering` | Signature mode, with or without an SP certificate and key. `covering` (the default; also `false`, `0`, `no`, `off`, an empty value, or nothing set) accepts a verified identity provider signature on the response or on the assertion, as long as it covers the one assertion. That is what an identity provider with its default settings sends, so sign-in works with no change on the identity provider. `assertion` (`true`, `1`, `yes`, `on`, or `assertion`) requires the assertion itself to be signed, as every release before 0.15.0 did. Any other value keeps `assertion` and writes a `config_value_ignored` audit line. In both modes VIP SSO checks, on every sign-in, that exactly one assertion is present and that a verified signature covers it, and no setting or filter turns that check off. An `assertion_signing_disabled` audit line is written only when `assertion` was chosen and code leaves the SAML library's `wantAssertionsSigned` off. A `vip_simple_saml_config_source` filter can choose `assertion`, but it never lowers a mode that a constant, `VIP_SSO_CONFIG`, or an environment variable (`WPVIP_SSO_WANT_ASSERTIONS_SIGNED` on VIP) chose: its false value equals the default, so it is accepted with no audit line. Read [why to leave it on](certificates.md#signature-policy-options). |
| `VIP_SAML_WANT_MESSAGES_SIGNED` | `want_messages_signed` | Boolean | `false` | Require the identity provider to sign whole messages: sign-in responses, and single logout requests and responses. For a SOAP single logout request, the signature on the `LogoutRequest` element satisfies it. Applies with or without an SP certificate and key. Once on, it is one-way: a `wpsimplesaml_config` or `vip_simple_saml_settings` callback cannot turn it off ([Customize the final SAML settings](#customize-the-final-saml-settings)). |
| `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` | `want_assertions_encrypted` | Boolean | `false` | Reject assertions that are not encrypted. Applies only with an SP certificate and key; without both, it is not applied and `wp vip-sso preflight` warns in `crypto_posture`. Once on, it is one-way: a `wpsimplesaml_config` or `vip_simple_saml_settings` callback cannot turn it off ([Customize the final SAML settings](#customize-the-final-saml-settings)). |
| `VIP_SAML_REQUIRE_AES_GCM` | `require_aes_gcm` | Boolean | `false` | Refuse encrypted assertions unless the content is encrypted with AES-GCM. Turn on only after the identity provider encrypts with AES-GCM. Wins over `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`: with both on, a CBC assertion is refused, so the escape hatch has no effect, and `wp vip-sso preflight` says so. A `vip_simple_saml_config_source` value can turn it on but never off: an off value is ignored and a `config_value_refused` audit line is written. If several callbacks answer, only the last value counts: an earlier `true` followed by a later `false` ends off, with one refusal line. |
| `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` | `allow_unauthenticated_cbc` | Boolean | `false` | Escape hatch. By default an encrypted assertion is decrypted only when the identity provider signs the whole response or encrypts with AES-GCM; anything else is refused before decrypting. Set to `true` to decrypt such assertions anyway, as before 0.6.0, which brings back the AES-CBC timing risk. Only `true` or `1` turns it on. Every use writes a `sign_in_response_warning` audit line. No settings screen field, and the `vip_simple_saml_config_source` filter cannot set it. Applies only with an SP certificate and key. `wp vip-sso preflight` warns in `crypto_posture` while it is on and reports where it was set (`allow_unauthenticated_cbc_source`). On VIP it can be turned on from the `WPVIP_SSO_ALLOW_UNAUTHENTICATED_CBC` Dashboard environment variable without a deploy, so anyone with access to Dashboard environment variables can lower this protection; limit that access accordingly. Even then, with `VIP_SAML_WANT_ASSERTIONS_SIGNED` off, an unsigned CBC response decrypted under the hatch is still refused afterward, because nothing in it is signed, with the same uniform 400. Read [Encrypted assertions need a signed response or AES-GCM](certificates.md#encrypted-assertions-need-a-signed-response-or-aes-gcm). |
| `VIP_SAML_ALLOW_MISSING_AUDIENCE` | `allow_missing_audience` | Boolean | `false` | Escape hatch. By default a sign-in assertion must carry an `AudienceRestriction` naming the SP entity ID and a `Recipient` on its bearer `SubjectConfirmationData`; one that lacks either is refused as `missing_audience` or `missing_recipient`. Set to `true` to accept such assertions anyway, which lets an assertion the identity provider issued for another service sign in here. Only `true` or `1` turns it on. Every use writes a `sign_in_response_warning` audit line, and `wp vip-sso preflight` warns in `crypto_posture` while it is on. It never accepts an audience restriction that names another service, or a `Recipient` that is present but not equal to the ACS URL (`recipient_mismatch`). No settings screen field, and the `vip_simple_saml_config_source` filter cannot set it. Read [Audience and recipient](configure-identity-provider.md#audience-and-recipient). |
| `VIP_SAML_SUBJECT_ATTRIBUTE` | `subject_attribute` | String | unset | The one assertion attribute (its `Name`) an account is bound to when the NameID is transient or absent, replacing the built-in list: pairwise-id, subject-id, eduPersonTargetedID, then Entra's object ID. A persistent, email or unspecified NameID always wins, so existing bindings never change. eduPersonPrincipalName is not in the list because the eduPerson specification lets an institution reassign it; name it here only if yours never does. A name that cannot be used turns the fallback off and writes `config_value_ignored`. Never read from a `vip_simple_saml_config_source` filter. |
| `VIP_SAML_ALLOW_SHA1` | `allow_sha1` | Boolean | `false` | Escape hatch. By default a sign-in response or sign-out message from the identity provider signed with RSA-SHA1, or with SHA-1 digests, is refused before its signature is checked. Set to `true` to let such messages through to the signature check, as before 0.8.0, while the identity provider is switched to SHA-256. Only `true` or `1` turns it on. Every use writes a `sign_in_response_warning`, `slo_request_warning`, or `slo_response_warning` audit line, and [preflight](wp-cli.md) warns while it is on. Covers SHA-1 only; other weak or unknown algorithms stay refused. No settings screen field, and the `vip_simple_saml_config_source` filter cannot set it. On VIP, the environment variable is `WPVIP_SSO_ALLOW_SHA1`. Read [Weak algorithm refusals](audit-log.md#weak-algorithm-refusals). |

## Defaults that changed in 0.15.0

These defaults changed so that a sign-in works against an identity provider's default settings. Each can be set back.

| Setting | Before | Now | To get the old behavior |
|---|---|---|---|
| `VIP_SAML_WANT_ASSERTIONS_SIGNED` | The assertion itself had to be signed. | `covering`: a verified signature on the response or the assertion that covers the one assertion. | Set it to `true`. |
| `VIP_SAML_NAMEID_FORMAT` | `emailAddress` | `unspecified` | Set it to the `emailAddress` URI. |
| `VIP_SAML_REQUESTED_AUTHN_CONTEXT` | The SAML library's `PasswordProtectedTransport`, with `exact`. | `none`: no `RequestedAuthnContext`. | Set it to `default`. |
| `vip_sso_reuse_sign_in_start` filter | `true`: a second click sent the outstanding request again. | `false`: every click makes a new request. | Return `true`. |
| Login of a new account | The NameID, when no username attribute was named. | The email attribute the response carries, also one you named under `user_email`. | Name a username attribute in `VIP_SAML_ATTRIBUTE_MAP`. |
| Encryption key | None unless you set `VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY`. | A managed key, made on the first SP metadata request. | Set your own keypair, which always wins. |

A site whose identity provider honored the `emailAddress` request is sent a NameID in whatever format the identity provider now chooses, and the binding of an existing account compares the format as well as the value, so its bound accounts can be refused as `identity_mismatch`. VIP SSO assumes a new installation. If you upgrade a site that has bound accounts, pin `VIP_SAML_NAMEID_FORMAT` to the format they were bound with.

## Signature, subject and attribute settings

| Setting | Values and rules |
|---|---|
| `VIP_SAML_WANT_ASSERTIONS_SIGNED` | `covering` (unset, empty, `false`, `0`, `no`, `off`, `covering`) or `assertion` (`true`, `1`, `yes`, `on`, `assertion`). Anything else keeps `assertion` and writes `config_value_ignored`. The assertion is judged on every sign-in in both modes. Read [Signature modes](certificates.md#signature-modes). |
| `VIP_SAML_SUBJECT_ATTRIBUTE` | One attribute `Name`, up to 512 bytes with no control character, replacing the built-in list. Used only when the NameID is transient or absent. Never read from a `vip_simple_saml_config_source` filter. A name that cannot be used turns the fallback off and writes `config_value_ignored`. Read [Stable subject for a transient NameID](configure-identity-provider.md#stable-subject-for-a-transient-nameid). |
| `VIP_SAML_REQUESTED_AUTHN_CONTEXT` | `none`, `default`, or a list of class URIs, as in the table above. |
| `VIP_SAML_IDP_ENTITY_ID` | Also picks one identity provider out of an aggregate. |
| Managed SP key | No setting. `wp vip-sso sp-key status`, `rotate` and `delete` manage it, in the scope of the site (per-site mode) or the network (network mode). The sealed key is in the option `vip_sso_sp_keypair`, not autoloaded. |
| Group overage | No setting. The [`vip_sso_group_overage_attributes`](hooks.md#vip_sso_group_overage_attributes) filter changes the attribute names that mean overage. |
| Attribute names | `VIP_SAML_ATTRIBUTE_MAP` and the settings screen fields still win. A name you leave unset is chosen from a fixed list: [Attribute names recognized automatically](role-mapping.md#attribute-names-recognized-automatically). |

## Preflight details

`wp vip-sso preflight` and the `vip-sso/preflight` ability report the 0.15.0 state in these places. Values that name an attribute or an identity provider never carry a value from a response.

| Check | Detail |
|---|---|
| `signature_policy` | `signature_mode` (`covering` or `assertion`), `signature_floor` (always `true`), `want_assertions_signed`, `want_messages_signed`, `source`. |
| `sp_endpoints` | `nameid_policy_format` and `nameid_format_source`, `requested_authn_context` and `requested_authn_context_source` (`default` or where it was set), and a warning when `VIP_SAML_REQUESTED_AUTHN_CONTEXT` is not understood. |
| `sp_keypair` | With no operator keypair: `sp_key.source` (`managed`), `fingerprint_sha256`, `created`, `not_after`, `days_left`, `decrypts` (`true`), `signs` (`false`), `previous_until` and `previous_fingerprint_sha256` during an overlap, and `reason` (`record_invalid` or `cannot_be_opened`) when it fails. Skipped until the key exists. |
| `config` | `idp_profile` (`idp`, `label`, `class`, `matched_on`, `auto_detected`, `needs`, `notes`): which kind of identity provider the entity ID or sign-in URL names, what VIP SSO works out on its own, and what the identity provider or the operator still has to do. Hints only: no status changes because of a profile. And `attributes_matched`: the names the last recorded sign-in matched, and where the email came from. A metadata document that describes several identity providers, with nothing to pick one from, fails the check with `metadata_idp_entities` (the count) and `metadata_source` (which source). |
| `idp_certificate` | `extra_signing_certs`, as in [Extra signing certificates in metadata](certificates.md#extra-signing-certificates-in-metadata). |

## Sign-in behavior

| Constant | `VIP_SSO_CONFIG` key | Format | Default | Description |
|---|---|---|---|---|
| `VIP_SAML_KILL_SWITCH` | Not available | Boolean | `false` | Turns off all SSO behavior. Read only from a PHP constant or an environment variable (`WPVIP_SSO_KILL_SWITCH`). On when any of them is on: a constant defined `false` does not turn off the environment variable. Read more about the [kill switch](kill-switch.md). |
| `VIP_SAML_FORCE` | `force` | Boolean | **SSO Status** field | `true`, `1`, `yes`, or `on` forces SSO and `false`, `0`, `no`, or `off` prevents it, whatever **SSO Status** says. An empty value or one that is not recognized (a typo such as `enabled`) is ignored as if the setting were not set, so **SSO Status** decides, and a `config_value_ignored` audit line names the setting. Only a constant, `VIP_SSO_CONFIG`, or an environment variable (`WPVIP_SSO_FORCE` on VIP) can set it to `false`. A `vip_simple_saml_config_source` filter can force SSO but never turn forcing off: a value from that filter other than `true`, `1`, `yes`, or `on` is ignored, **SSO Status** decides, and a `config_value_refused` audit line is written. While a recognized value decides, the **SSO Status** field on the settings screen is disabled and saving does not change it. Read more in [Force SSO](force-sso.md) and [Settings](settings.md). |
| `VIP_SAML_HIDE_LOGIN_LINK` | `hide_login_link` | Boolean | **Login screen** field, which defaults to unchecked | Hide the SSO button on the WordPress login screen. An empty or unrecognized value is ignored: the **Login screen** field decides, stays editable, and shows a warning that names the setting (since 0.12.1). |
| `VIP_SAML_ALLOW_VIP_SUPPORT` | `allow_vip_support` | Boolean | **VIP Support access** field, which defaults to checked | `false` stops VIP Support from signing in while SSO is forced. An empty or unrecognized value does not hand the decision to the field: VIP Support access stays off, which is the safe side, the field stays locked and unchecked with a warning, and `wp vip-sso preflight` says so. Read more in [Force SSO](force-sso.md#vip-support-access). |
| `VIP_SAML_ALLOWED_HOSTS` | `allowed_hosts` | Comma-separated string (a list in `VIP_SSO_CONFIG`) | None | Hosts added to **SSO delegation whitelisted hosts** for multisite sign-in forwarding. |
| `VIP_SAML_NETWORK_MODE` | `network_mode` | Boolean | `true` on multisite | On multisite, `false` gives each network site its own configuration. Only a user with `manage_network_options` can then change a network site's identity provider, **Email attribute**, **First name attribute** and **Last name attribute** on its settings screen. The recognized spellings are `true`, `1`, `yes`, `on`, `false`, `0`, `no` and `off`. Any other value, including an empty constant and a typo such as `enabled`, is ignored as if the setting were not set: network mode stays on, a `config_value_ignored` audit line names the setting, and `wp vip-sso preflight` warns. Through 0.12.0 an unrecognized value read as `false` and silently moved every setting to the per-site options, which lifted network-wide forced SSO. Ignored on a single site. Read more in [Identity provider trust in per-site mode](multisite.md#identity-provider-trust-in-per-site-mode). |
| `VIP_SAML_IDENTITY_BINDING` | `identity_binding` | `strict`, `first-login`, or `off` | `strict` | How an account is tied to the identity provider identity (the NameID) that signs in to it. `strict`: an account binds to the NameID of its first sign-in and a later sign-in with a different NameID is refused, except that an administrator-level account cannot sign in with SSO until an operator binds it with [`wp vip-sso bind`](wp-cli.md#wp-vip-sso-bind). `first-login`: every account, administrators included, binds at its first sign-in. `off`: no binding is checked, as in VIP SSO 0.6.0 and earlier; the email address check still applies. Capital letters and surrounding spaces in the value do not matter. An empty value counts as not set. Any other value applies `strict` and writes a `config_value_ignored` audit line with the setting name. While the value is `first-login` or `off`, every sign-in request writes an `identity_binding_relaxed` line. No settings screen field, and the `vip_simple_saml_config_source` filter cannot set it: only a constant, `VIP_SSO_CONFIG`, or a VIP Dashboard environment variable (`WPVIP_SSO_IDENTITY_BINDING`) can weaken it. Read more in [Bind accounts to the identity provider](configure-identity-provider.md#bind-accounts-to-the-identity-provider). |
| `VIP_SAML_REJECT_UNSOLICITED` | `reject_unsolicited` | Boolean | `false` | Refuse a sign-in response unless it answers a sign-in that this browser started on this site (in network mode, on any site of the network on the same host) in the last 10 minutes. On a multisite network set it for the whole network: a site where it is off accepts any valid response. Stops login cross-site request forgery (someone signing a victim's browser in to the attacker's own account) from any other site, a sibling subdomain included. It does not cover a host that can set cookies on this exact host, or an attacker who can read the victim's traffic. **Turning it on turns off identity provider-initiated sign-in** (sign-in from a tile or link in the identity provider's portal), and a browser that blocks the site's sign-in cookie cannot sign in. The `vip_simple_saml_config_source` filter may turn it on, never off: a value from that filter other than `true`, `1`, `yes`, or `on` is ignored and a `config_value_refused` audit line is written. Only a constant, `VIP_SSO_CONFIG`, or an environment variable (`WPVIP_SSO_REJECT_UNSOLICITED`) can turn it off. Read more in [Refuse sign-in responses the site did not ask for](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for). |
| `VIP_SAML_REFUSE_JETPACK_USER_TOKENS` | `refuse_jetpack_user_tokens` | Boolean | `false` | Refuse Jetpack requests that WordPress.com signs for a user's linked WordPress.com account on a site that is **not** forced SSO, exactly as forced SSO does: every user except the Jetpack connection owner, and `jetpack.jsonAPI` calls that act as one of them. Requests signed for the site itself and for the connection owner are not affected. The `vip_sso_allow_jetpack_user_token` filter still keeps named users, and the [kill switch](kill-switch.md) lifts the refusal. While SSO is forced the refusal is already on, so the setting changes nothing. Each refusal writes `jetpack_token_refused`, and the `jetpack_connection` check of [preflight](wp-cli.md) reports `opt_in` while it is on. The `vip_simple_saml_config_source` filter may turn it on, never off: a value other than `true`, `1`, `yes`, or `on` is ignored and a `config_value_refused` audit line is written. Only a constant, `VIP_SSO_CONFIG`, or an environment variable (`WPVIP_SSO_REFUSE_JETPACK_USER_TOKENS`) can turn it off. Read more in [Refuse Jetpack user tokens without forcing SSO](force-sso.md#refuse-jetpack-user-tokens-without-forcing-sso). |

## Users and roles

| Constant | `VIP_SSO_CONFIG` key | Format | Default | Description |
|---|---|---|---|---|
| `VIP_SAML_MANAGE_ROLES` | `manage_roles` | Boolean | On when a role mapping exists, otherwise **SSO Role Management** field | Turn role management on or off, overriding both the field and the automatic behavior. An empty or unrecognized value is ignored: a role mapping, then the field, decide as if the setting were not set, and the **Role mapping** help text on the settings screen says so (since 0.12.1; before, it turned role management off). |
| `VIP_SAML_ROLE_ATTRIBUTE` | `role_attribute` | String | **Group attribute** field, which defaults to `groups` | SAML attribute that carries group names. |
| `VIP_SAML_ROLE_MAP` | `role_map` | JSON | **Role mapping** table | Group name to role slug or list of role slugs, including multisite `network` and `sites` syntax. Replaces the table when set. |
| `VIP_SAML_DEFAULT_ROLE` | `default_role` | Role slug | **Default role** field, then the WordPress **New User Default Role** | Role for users whose groups match nothing. |
| `VIP_SAML_ATTRIBUTE_MAP` | `attribute_map` | JSON | `{"user_login":"email","user_email":"email","first_name":"firstName","last_name":"lastName"}`, with **Profile attributes** fields on top | Profile field to SAML attribute name. Keys: `user_login`, `user_email`, `first_name`, `last_name`. Since 0.15.0, unless `user_login` is named, a new account's login is the email attribute the response carries, also one named under `user_email`, not the NameID. |
| `VIP_SAML_ADD_USERS_TO_SITE` | `add_users_to_site` | Boolean | **Multisite access** field, which defaults to checked | Add SSO users to network sites they sign in to. An empty or unrecognized value is ignored: the **Multisite access** field decides, stays editable, and shows a warning that names the setting (since 0.12.1; before, it turned the behavior off and locked the field). |

Read more in [Map identity provider groups to roles](role-mapping.md).

## Two-factor after SSO

Settings for the opt-in WordPress two-factor step after an SSO sign-in (since 0.17.0). With `VIP_SAML_REQUIRE_2FA` off, which is the default, none of them does anything and sign-in is as in 0.16.0. Read more in [SSO and two-factor authentication](two-factor.md#two-factor-after-sso).

| Constant | `VIP_SSO_CONFIG` key | Format | Default | Description |
|---|---|---|---|---|
| `VIP_SAML_REQUIRE_2FA` (`WPVIP_SSO_REQUIRE_2FA`) | `require_2fa` | Boolean | **Two-factor after SSO** checkbox, which defaults to unchecked | `true`, `1`, `yes`, or `on` requires a WordPress second factor after every SSO sign-in, and `false`, `0`, `no`, or `off` turns the requirement off, whatever the checkbox says. A recognized value decides either way and locks the checkbox, so `WPVIP_SSO_REQUIRE_2FA` set to `false` turns it off from the VIP Dashboard. An empty or unrecognized value is ignored: the checkbox decides, stays editable, and shows a warning that names the setting, and a `config_value_ignored` audit line and the `config_sources` preflight warning say so. The `vip_simple_saml_config_source` filter may turn it on, never off: a value from that filter other than `true`, `1`, `yes`, or `on` is ignored and a `config_value_refused` audit line is written. A `VIP_SSO_CONFIG` key and a `VIP_SAML_REQUIRE_2FA` constant come before the environment variable, so turn it off in the one that sets it. Read more in [Recover from a lockout](two-factor.md#recover-from-a-lockout). |
| `VIP_SAML_2FA_SCOPE` (`WPVIP_SSO_2FA_SCOPE`) | `two_factor_scope` | `all` or `admins` | **Who must have two-factor** field, which defaults to `all` | Who must have a second factor. `all`: everyone who signs in with SSO. `admins`: users who have the platform's two-factor enforcement capability on the site, `manage_options` by default. A user who already has a second factor is always asked for it. Capital letters and surrounding spaces do not matter. Any other non-empty value, an empty constant included, is ignored and writes a `config_value_ignored` audit line with the setting name; the field decides. The `vip_simple_saml_config_source` filter may supply `all` only: any other value is ignored and a `config_value_refused` audit line is written. |
| `VIP_SAML_2FA_UNENROLLED` (`WPVIP_SSO_2FA_UNENROLLED`) | `two_factor_unenrolled` | `refuse` or `enroll` | **Users without two-factor** field, which defaults to `refuse` | What happens to a user in scope who has no second factor. `refuse`: sign-in is refused until an administrator allows setup with a setup pass. `enroll`: the user signs in to a one-hour setup session with no pass, which is trust on first use. Other values are ignored as for `VIP_SAML_2FA_SCOPE`. The `vip_simple_saml_config_source` filter may supply `refuse` only. |

An empty value in `VIP_SSO_CONFIG` or in a `WPVIP_SSO_*` environment variable counts as not set for all three, as for every setting.

## Removed settings

VIP SSO 0.12.0 removed VIP Dashboard sync, the token-based organization sync. The `VIP_SAML_DASHBOARD_SYNC`, `VIP_SAML_DASHBOARD_API_URL`, `VIP_SAML_DASHBOARD_TOKEN`, `VIP_SAML_DASHBOARD_ORG_ID`, `VIP_SAML_DASHBOARD_APP_ID`, `VIP_SAML_DASHBOARD_IDP_ID`, `VIP_SAML_DASHBOARD_ROLE_MAP`, and `VIP_SAML_DASHBOARD_ROLE_SOURCE` constants, their `VIP_SSO_CONFIG` keys, and their environment variables are ignored. Delete any that are still set. If a token was set, revoke it in the VIP Dashboard. The `dashboard_sync_removed` check of `wp vip-sso preflight` warns while any of them is set. Read more in [Roll out VIP SSO](roll-out.md#run-the-preflight).

## Set values in vip-config.php

Define constants in the [`vip-config/vip-config.php` file](https://docs.wpvip.com/wordpress-skeleton/vip-config-directory/), which loads before any plugin. Commit only values that are not secret.

vip-config/vip-config.php

```php
define( 'VIP_SAML_FORCE', true );
define( 'VIP_SAML_ROLE_ATTRIBUTE', 'groups' );
define( 'VIP_SAML_ROLE_MAP', '{"CMS-Editors":"editor","CMS-Admins":"administrator"}' );
define( 'VIP_SAML_DEFAULT_ROLE', 'subscriber' );
```

Examples on this page add lines to the existing `vip-config.php` file, so they do not include an opening `<?php` tag or a `declare( strict_types = 1 );` statement.

## Set values from VIP Dashboard environment variables

Secrets, such as the SP private key, and values that must change without a code deployment, such as the kill switch, belong in [environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/). Set each one under its `WPVIP_SSO_*` name. No code is needed.

For demonstration purposes, the `<app-name>` value `example-app` and the `<env>` value `production` are used in the VIP-CLI command examples below.

```
vip @example-app.production config envvar set WPVIP_SSO_SP_KEY --from-file=sp.key
```

- A constant with the `VIP_SAML_*` name, or a `VIP_SSO_CONFIG` key, takes precedence over the environment variable.
- The settings screen shows which source locked each field, including the environment variable name.
- VIP SSO 0.3.0 and earlier did not read VIP Dashboard environment variables. A `vip-config.php` block that reads a custom variable and defines the `VIP_SAML_*` constant keeps working, and can be replaced by the `WPVIP_SSO_*` names after upgrading.

An environment variable value is limited to 4096 bytes, and all of an environment's variables together to 16384 bytes. A PEM value can be stored on one line with `\n` in place of each newline, or set from a file with `vip config envvar set <VARIABLE_NAME> --from-file=<file>`.

## Deliver every setting in one constant

`VIP_SSO_CONFIG` holds any number of settings in one PHP array, keyed by the `VIP_SSO_CONFIG` keys in the tables above. A key in `VIP_SSO_CONFIG` takes precedence over the individual constant of the same setting. A missing or empty key falls through to the next source, so a partial array only pins the keys it contains. `VIP_SAML_KILL_SWITCH` cannot be set in `VIP_SSO_CONFIG`.

vip-config/vip-config.php

```php
define( 'VIP_SSO_CONFIG', [
	'idp_entity_id'  => 'https://idp.example.com/metadata',
	'idp_sso_url'    => 'https://idp.example.com/sso',
	'idp_cert'       => 'MIIC...',
	'force'          => true,
	'role_attribute' => 'groups',
	'role_map'       => [
		'CMS-Editors' => 'editor',
		'CMS-Admins'  => 'administrator',
	],
	'default_role'   => 'subscriber',
] );
```

If `VIP_SSO_CONFIG` is defined but is not an array, it is ignored and every setting falls through to the next source.

## Customize the final SAML settings

The `vip_simple_saml_settings` filter receives the final settings array that VIP SSO passes to the php-saml library, after every source above is applied. Use it only for php-saml options that no constant covers. Changes to `strict` or `debug` in this filter take effect, so do not change them.

Two requirements are one-way. When `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` (with the SP certificate and key) or `VIP_SAML_WANT_MESSAGES_SIGNED` turned on `security.wantAssertionsEncrypted` or `security.wantMessagesSigned`, a `security` key in a `wpsimplesaml_config` filter's configuration or a `vip_simple_saml_settings` callback (or a `wpsimplesaml_config` callback above priority 20) can leave either one on, or turn it on when no setting did, but cannot turn it off or remove it. VIP SSO puts the key back, so the settings php-saml uses keep it true, and writes a [`config_value_refused`](audit-log.md) audit line with the setting `name` and the `layer` (`wpsimplesaml_config`, `vip_simple_saml_settings`, or `wpsimplesaml_config_late`), never a value, at most once per request. `wp vip-sso preflight` names the layer in `crypto_posture` or `signature_policy`. `security.wantAssertionsSigned` is different: a callback can still turn it off, which writes `assertion_signing_disabled` and warns in `signature_policy`.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_vip_sso_saml_settings( array $settings ): array {
	$settings['security']['requestedAuthnContext'] = false;

	return $settings;
}
add_filter( 'vip_simple_saml_settings', 'my_vip_sso_saml_settings' );
```

Parameters:

- `$settings` (array): The php-saml settings array. Return the modified array.
