# VIP SSO WP-CLI commands

VIP SSO adds the **`wp vip-sso`** WP-CLI command. Its subcommands include `status`, which reports the Security Assertion Markup Language (SAML) single sign-on (SSO) configuration of a site, `preflight`, which checks whether that configuration is ready for users, `install-tables`, which creates the tables replay protection and first-login bindings need, and `bind`, `unbind`, and `bindings`, which tie accounts to the identity provider identity that signs in to them. The `two-factor` command group (since 0.17.0) has `status`, `unenrolled`, `allow-setup`, and `revoke-setup`, for the optional WordPress two-factor step after SSO sign-in. None of them prints secrets, and the account commands never print a NameID or an email address.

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

On a multisite network with `VIP_SAML_NETWORK_MODE` set to `false`, add `--url=<site-url>` to report the `metadata_url` of a specific network site. In network mode the main site is the service provider for every site, so every site reports the main site's URL.

### Output

A table of `key` and `value` rows:

| Key | Value |
|---|---|
| `kill_switch` | `ON (SSO disabled)` or `off`. |
| `config_present` | `yes` when an SSO configuration was built, otherwise `no`. Always `no` while the kill switch is on. |
| `config_valid` | `yes`, `no`, or `NO: ` followed by the reason the configuration is not valid. With `config_present` set to `no`, a plain `no` means nothing is configured, and a reason means a configuration could not be built: for example, `Invalid IdP XML metadata` when the IdP metadata is missing or unreadable, or `a wpsimplesaml_config filter returned string, not an array.` when custom filter code returns the wrong type. With `config_present` set to `yes`, the reason is why the configuration was rejected. Always `no` while the kill switch is on. |
| `force_sso` | `yes` when SSO is forced, otherwise `no`. |
| `sp_entity_id` | The service provider (SP) entity ID, or `-`. |
| `acs_url` | The assertion consumer service (ACS) URL, or `-`. |
| `idp_entity_id` | The identity provider (IdP) entity ID, or `-`. |
| `idp_sso_url` | The identity provider sign-in URL, or `-`. |
| `sp_cert_configured` | `yes` when an SP certificate is set, otherwise `no`. |
| `sp_key_source` | Where the SP encryption keypair comes from (since 0.15.0): `env`, `filter`, `managed` or `none`. Never key material. |
| `role_map_entries` | The number of entries in `VIP_SAML_ROLE_MAP`. Rows in the **Role mapping** table on the settings screen are not counted, so this shows `0` for a site that maps roles only on the settings screen. |
| `identity_binding` | How accounts are tied to the identity provider identity that signs in to them: `strict (default)` when nothing sets `VIP_SAML_IDENTITY_BINDING`, or `strict`, `first-login`, or `off` when it is set. A value VIP SSO does not understand shows `strict (setting not recognized)`, because strict is what applies. Read more about [`VIP_SAML_IDENTITY_BINDING`](configuration-reference.md#sign-in-behavior). |
| `require_2fa` | Since 0.17.0: `yes` when [two-factor after SSO](two-factor.md#two-factor-after-sso) is required, otherwise `no`. |
| `two_factor_scope` | Since 0.17.0: `all` or `admins`, who must have a second factor. |
| `two_factor_unenrolled` | Since 0.17.0: `refuse` or `enroll`, what happens to a user in scope with no second factor. |
| `two_factor_available` | Since 0.17.0: `yes` when the Two Factor plugin and every method VIP SSO calls on it are available, otherwise `no`. While `require_2fa` is `yes` and this is `no`, every SSO sign-in is refused. |
| `metadata_url` | The SP metadata URL, `<SSO Base URL>/sso/metadata`, or `(answers 503 while the kill switch is on)` while the kill switch is on, because the metadata endpoint is disabled then and a request to the URL gets `503`. Through 0.13.0 the row read `(kill switch on)`. Since 0.12.1 it is built from the **SSO Base URL** like the URL the settings screen prints, not from the home URL of the site the command runs on: with a custom **SSO Base URL** it is that URL, and on a subsite in network mode it is the main site's. A user name or password in the base is redacted like the other URLs. |

The `sp_entity_id`, `acs_url`, `idp_entity_id`, and `idp_sso_url` rows follow the same redaction rule as [`wp vip-sso preflight`](#wp-vip-sso-preflight), described under `detail` there: a user name or password, or any `@`, and a query string or fragment are never shown. As in the preflight table, control characters and terminal escape sequences are removed from every value, and invisible characters are shown as a code point such as `<U+200B>`.

After the table, the command prints one of these messages:

- `Success: SAML configuration is structurally valid.`
- `Warning: Kill switch is on: SSO is fully disabled and local login is active.`
- `Warning: SSO is not active on this site.`

A `config_valid` value of `yes` means the configuration is complete and well formed. It does not test a sign-in with the identity provider.

## wp vip-sso preflight

Check whether a site's SSO configuration is ready, one check at a time, before users rely on it. Each check reports `pass`, `warn`, `fail`, or `skip`. The command is read-only: it changes no setting, option, or scheduled event, and it sends no request to the identity provider (IdP) or the VIP Public API. Code hooked into the SAML settings filters, such as `vip_simple_saml_settings`, still runs as it does at sign-in. Preflight sees the settings as WP-CLI builds them. A filter that behaves differently during a real sign-in, for example one that checks for a SAML response in the request, is not visible to it. Review custom `vip_simple_saml_settings` and `wpsimplesaml_config` code for conditions on the request. It exits with status `1` when any check fails, so it can stop a deploy pipeline. Read more about using it during a rollout in [Roll out VIP SSO](roll-out.md).

### Usage

```
wp vip-sso preflight [--format=<format>] [--expiry-warn-days=<days>]
```

### Options

| Option | Description |
|---|---|
| `--format=<format>` | `table` (default) or `json`. Any other value prints `Error: Invalid format "<format>". Use table or json.` and exits with status `1`. |
| `--expiry-warn-days=<days>` | Warn when a certificate expires within this many days. A whole number, `0` or more. Default: `30`. |

### Examples

```
- Check the site's SSO readiness.
$ vip @example-app.develop -- wp vip-sso preflight

- Print the checks as JSON, for a script or a deploy pipeline.
$ vip @example-app.develop -- wp vip-sso preflight --format=json

- Warn about certificates that expire in the next 60 days.
$ vip @example-app.develop -- wp vip-sso preflight --expiry-warn-days=60
```

On a multisite network in network mode, run the command against the main site. On a network site, `sp_endpoints` reports that the main site is the service provider (SP).

### Exit status

| Status | Meaning |
|---|---|
| `0` | No check failed. Warnings are allowed. |
| `1` | At least one check failed, or an option was not valid. |

### Checks

The checks run in this order. While the kill switch is on, every check after `kill_switch` is `skip` with the message `Kill switch is on.` When no SSO configuration can be built, the checks that need one are `skip`.

| ID | Fails when | Warns when |
|---|---|---|
| `kill_switch` | The [kill switch](kill-switch.md) is on. `detail.source` names every source that turned it on. | Never. |
| `config` | No SSO configuration exists, no identity provider is configured yet, only some of the identity provider values are set (the message names the missing ones), the php-saml library rejects the configuration, or the bundled WP Simple SAML plugin could not build it. The message includes the reason. When `VIP_SAML_IDP_METADATA_XML_PATH` is set and nothing else configures the identity provider, the message says that no readable file exists at that path, or that the value is not a local file path (a URL or stream wrapper such as `https://`, `ftp://`, or `phar://`, or a value with a control character, a leading space or invisible character, or invalid UTF-8), so it is ignored. | `VIP_SAML_IDP_METADATA_XML_PATH` is set but ignored while SSO works from the other identity provider settings: no readable file exists at that path, or the value is not a local file path. `detail.metadata_file` shows the path. Since 0.12.1 it also warns when a metadata document cannot be parsed and was set aside because the `VIP_SAML_IDP_*` settings (`VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL` and `VIP_SAML_IDP_CERT`) are complete, so SSO works from those settings alone: the message names the metadata saved on the settings screen (`sso_idp_metadata`), the file `VIP_SAML_IDP_METADATA_XML_PATH` points at, or, since 0.13.1, the XML a `wpsimplesaml_idp_metadata_xml` filter callback returned (an unreadable or empty value from a callback at priority 12 or higher), never the document or the path, and `detail.metadata_set_aside` lists the names (`sso_idp_metadata`, `VIP_SAML_IDP_METADATA_XML_PATH` or `wpsimplesaml_idp_metadata_xml`). Fix or remove the document, because sign-in would stop if the settings were removed. Preflight never opens a `VIP_SAML_IDP_METADATA_XML_PATH` value that is not a local file path. A `wpsimplesaml_idp_metadata_xml_path` filter in site code that returns a URL is still opened by WP Simple SAML when the configuration is built, at sign-in and during preflight; preflight reports it in this check. Also warns when VIP SSO found no configuration of its own and a `wpsimplesaml_config` filter that runs after VIP SSO's (priority above 20) supplied the whole configuration: it did not pass VIP SSO's hardening, so strict mode and the signature settings are as that filter wrote them. `detail.supplied_by` is `wpsimplesaml_config_late`. |
| `config_sources` | `VIP_SSO_CONFIG` is defined but is not an array, so every setting in it is ignored. | On a VIP Platform environment other than local development, a setting is read from a server environment variable with its `VIP_SAML_*` name instead of the `WPVIP_SSO_*` name. Since 0.17.0 it also warns when `VIP_SAML_2FA_SCOPE` or `VIP_SAML_2FA_UNENROLLED` is set to a word it does not recognize (`all` or `admins`; `refuse` or `enroll`): the value is ignored, the settings screen or the default applies, and `detail.ignored_values` lists the name. Also warns when a `vip_simple_saml_config_source` filter supplies a value that would turn off `VIP_SAML_WANT_ASSERTIONS_SIGNED`, `VIP_SAML_FORCE`, or `VIP_SAML_REJECT_UNSOLICITED`: the value is ignored, because a config source can turn these on but never off. Signed assertions stay required, and forced SSO set on the settings screen stays forced. `detail.refused_source` lists the settings. Also warns, on a multisite in network mode, when the network's SSO IdP metadata is empty, no identity provider is set in code or a path, and the current site has its own `sso_idp_metadata` option (`detail.site_settings` lists it, and `sso_enabled` when that is stored on the site too): a network moved from WP Simple SAML activated per site keeps its settings per site, and network mode reads the empty network settings. Set `VIP_SAML_NETWORK_MODE` to `false` (`WPVIP_SSO_NETWORK_MODE` on VIP), or move the settings to Network Settings. Only the site the command runs on is read, so run it with `--url` for a site other than the main site to check that one. Since 0.12.1 it also warns when a boolean setting is empty or not a recognized value (`VIP_SAML_NETWORK_MODE`, `VIP_SAML_SIGN_REQUESTS`, `VIP_SAML_WANT_MESSAGES_SIGNED`, `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED`, `VIP_SAML_REQUIRE_AES_GCM`, `VIP_SAML_REJECT_UNSOLICITED`, `VIP_SAML_REFUSE_JETPACK_USER_TOKENS`, `VIP_SAML_MANAGE_ROLES`, `VIP_SAML_ADD_USERS_TO_SITE`, `VIP_SAML_HIDE_LOGIN_LINK`, or `VIP_SAML_ALLOW_VIP_SUPPORT`): the value is ignored, the default or the settings screen applies, and a `config_value_ignored` audit line is written. `detail.ignored_values` lists the settings, never the values. For `VIP_SAML_NETWORK_MODE` on a multisite the message adds that network mode stays on, and for `VIP_SAML_ALLOW_VIP_SUPPORT` that VIP Support access stays off whatever the settings screen says. Read more in [Boolean values that are not recognized](configuration-reference.md#boolean-values-that-are-not-recognized). It also warns when a `vip_simple_saml_config_source` filter tries to supply `VIP_SAML_NETWORK_MODE`, which a config source can never set. |
| `idp_certificate` | An identity provider signing certificate does not parse or has expired. Every certificate is checked, including the second certificate of a rotation. With more than one certificate, each message names which one, such as `IdP signing certificate 2 of 2`, counting `VIP_SAML_IDP_CERT` first. | A signing certificate expires within the warning window, or the identity provider is trusted by certificate fingerprint only. Since 0.13.0 it also warns when the identity provider metadata in use lists signing certificates beyond the first that `VIP_SAML_IDP_CERT_NEW` does not name; `detail.extra_signing_certs` is how many, and the key is absent when there are none. To clear it, remove the extra certificates from the metadata, or name the one in use in `VIP_SAML_IDP_CERT_NEW`. Read [Extra signing certificates in metadata](certificates.md#extra-signing-certificates-in-metadata). |
| `idp_endpoints` | The identity provider sign-in URL is missing or does not use `https://`. Plain `http://` is allowed on a local development environment. | No single logout URL is configured, it does not use `https://`, or the configured value is this site's own `/sso/sls` address (ignored). |
| `sp_endpoints` | The ACS URL is empty, or is neither the `/sso/verify` URL this plugin serves nor the ACS URL at a custom **SSO Base URL** (either one with or without one trailing slash, so a slash alone does not fail the check), or the SP entity ID is empty. A custom **SSO Base URL** also fails when it does not use `https://` outside local development, carries a user name or password or any `@`, or is not an absolute URL. | The ACS URL is at a custom `https://` **SSO Base URL** (`detail.custom_sso_base`, host in `detail.custom_sso_base_host`; the message says when that host is not this site's, because assertions issued to it are accepted here), so the identity provider and the URL's routing to this site need confirming, the site's home URL does not use `https://`, outside local development, or the **SSO Base URL** is stored as an empty value (read as the default; save the field blank or run `wp option delete sso_sp_base` to clear it). |
| `sp_keypair` | Only one of `VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY` is set, the certificate or key does not parse, the certificate has expired, or the key does not match the certificate. With neither set: the managed SP encryption keypair or, since 0.15.1, the managed SP signing keypair is unreadable, cannot be opened (the WordPress salts changed), or has expired. `detail.sp_key` describes the encryption keypair and `detail.sp_signing_key` the signing one. | The SP certificate, or a managed certificate, expires within the warning window. |
| `signature_policy` | Strict mode is off in the final settings. The php-saml library checks signed assertions, the destination, the audience, and the conditions of a sign-in response only in strict mode. Also fails when php-saml debug mode is on in the final settings, usually because of a `vip_simple_saml_settings` filter: php-saml then prints its validation errors itself, before VIP SSO can replace them with the uniform sign-in refusal. | `VIP_SAML_WANT_ASSERTIONS_SIGNED` chose the strict `assertion` mode but code left the final settings with `wantAssertionsSigned` off (the default `covering` mode is not a warning: `detail.signature_mode` says which mode applies, and `detail.signature_floor` is always `true`), or code tried to turn off `wantMessagesSigned` while `VIP_SAML_WANT_MESSAGES_SIGNED` is on (VIP SSO kept it on; `want_messages_signed_refused_by` names the layer). |
| `crypto_posture` | Never. | The final settings use SHA-1 for signing or for digests, usually because of a `vip_simple_saml_settings` filter, or the identity provider is trusted by a SHA-1 certificate fingerprint instead of its signing certificate, or php-saml's `rejectUnsolicitedResponsesWithInResponseTo` is on (with WP Simple SAML it refuses every sign-in the site starts), or the escape hatch `VIP_SAML_ALLOW_SHA1` is on, or the escape hatch `VIP_SAML_ALLOW_MISSING_AUDIENCE` is on (sign-in assertions with no audience naming this site, or no recipient, are accepted; configure the identity provider to always send both, then remove the setting), or the escape hatch `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` is on (have the identity provider sign the whole response or encrypt with AES-GCM, then remove the setting; with `VIP_SAML_REQUIRE_AES_GCM` also on it has no effect), or `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` is on but not applied (the warning names the cause: no SP certificate and key, a keypair only a filter supplied, or a filter at `PHP_INT_MAX` that turned it off after VIP SSO), or code tried to turn off `wantAssertionsEncrypted` (`want_assertions_encrypted_refused_by` names the layer), or, since 0.13.1, `VIP_SAML_REJECT_UNSOLICITED` is on and the site has no persistent object cache (the sign-in start cap and the hourly audit line limits count in the object cache and do not apply without one, so every sign-in start writes its option rows and a repeated audit line is written on every request; every VIP Platform environment has a persistent object cache, so this appears on a local or other environment: add one), or, since 0.14.0, on a multisite network `VIP_SAML_REJECT_UNSOLICITED` differs between the main site and another site, which only a `vip_simple_saml_config_source` filter that answers per site can do in one request (the first 100 sites by ID are compared; `detail.reject_unsolicited_differs_on` lists up to 20 that differ, and `reject_unsolicited_sites_examined` and `reject_unsolicited_sites_total` say how many were compared; set the setting for the whole network with the constant, `VIP_SSO_CONFIG` or the environment variable). A setting that has no effect without the SP certificate and key (`VIP_SAML_REQUIRE_AES_GCM`, `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`) is listed in `detail.notes`, without a warning, because nothing is decrypted without the keypair. The escape hatch warns only while the keypair is set. Reports the signature and digest algorithms, whether assertions and NameIDs must be encrypted, whether `VIP_SAML_REQUIRE_AES_GCM` is on, whether php-saml rejects unsolicited responses (`reject_unsolicited_responses`), whether `VIP_SAML_REJECT_UNSOLICITED` is on (`reject_unsolicited_sign_in`), whether `VIP_SAML_ALLOW_MISSING_AUDIENCE` is on (`allow_missing_audience`), whether `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` is on (`allow_unauthenticated_cbc`, with `allow_unauthenticated_cbc_source` naming where it was set), how the identity provider is trusted (`certificate` or `fingerprint`, with `fingerprint_algorithm`), and the weakest algorithm accepted from the identity provider (`inbound_algorithm_floor`: `sha256`, or `sha1` while `VIP_SAML_ALLOW_SHA1` is on). |
| `role_map` | The [role mapping](role-mapping.md) or the default role names a role that does not exist on the site, or `VIP_SAML_ROLE_MAP` is set but is not valid JSON, so it is ignored. | A group, or the default role, maps to an administrator-level role (one with `manage_options`, `edit_users`, `promote_users`, a network management capability, or a plugin or theme capability that runs or changes code: `activate_plugins`, `install_plugins`, `upload_plugins`, `edit_plugins`, `install_themes`, or `edit_themes`, or `edit_files`, `update_core`, `delete_plugins`, `switch_themes`, `edit_theme_options`, `delete_users`, `manage_sites`, or `create_sites`; not `unfiltered_html`, which Editors hold) or to Super Admin, a group is mapped to a value VIP SSO does not recognize (an object with neither a `network` nor a `sites` key, an empty list, an object keyed by bare site IDs, or a non-string entry; the warning names the groups, never the values), a `sites` mapping names a site that is deleted or not on this network (`detail.unavailable_sites`, group to site IDs; since 0.15.3), or a group attribute other than the default `groups` is set while the role mapping is empty. In network mode the default role is the main site's (since 0.15.3). On a sub-site that has no copy of it yet (there is none until the main site's default role changes, or until the first SSO sign-in that applies role mapping, on any site of the network; the warning text names only the main-site sign-in), the check warns that the main site's default role is not known yet, `detail.default_role` is `unknown until the next main-site sign-in` and `detail.default_role_known` is `false`; the key is present only in that state. `detail.default_privileged` is then `false` because nothing is known, not because the role is safe: run preflight on the main site to see it. Since 0.12.1 it also warns, with `VIP_SAML_NETWORK_MODE` set to `false`, when a role map holds a `superadmin` entry, which per-site mode ignores, and when Super Admins exist ("N Super Admins exist; in per-site mode role mapping never revokes Super Admin", a count only). `detail.superadmin_ignored_groups` lists the groups whose `superadmin` entry is ignored, present only when there are any, also on a single site, where Super Admin does not exist. `detail.super_admins` is the number of Super Admins, present on a multisite in per-site mode only, `0` included. |
| `force_sso` | Never. | SSO is forced and [VIP Support access](force-sso.md#vip-support-access) is off, or **SSO Debug via Cookies** is on in the **SSO Configuration** settings. VIP SSO ignores that option. `detail.sso_debug` is `true` while it is on. Also warns when `VIP_SAML_FORCE` is empty or not a recognized value: it is ignored, **SSO Status** decides, and `detail.force_value_ignored` is `true`. |
| `jetpack_sso` | Never. | The Jetpack **Log in with WordPress.com** module is active, Jetpack matches WordPress.com accounts to users by email address, and VIP SSO does not refuse that sign-in because SSO is not forced and the `vip_sso_refuse_jetpack_sso` filter does not return `true`. A WordPress.com account with a user's email address can then sign in as that user without the identity provider. Passes when Jetpack or the module is not active, when email matching is off, or when VIP SSO refuses the sign-in. `detail.module_active`, and when the module is active `detail.match_by_email` and `detail.refused`, show which. |
| `jetpack_connection` | Never. | Jetpack is connected to WordPress.com and one or more users other than the connection owner have linked a WordPress.com account through Jetpack, and VIP SSO does not refuse requests that WordPress.com signs for those accounts: SSO is not forced and `VIP_SAML_REFUSE_JETPACK_USER_TOKENS` is off, the `vip_sso_allow_alt_auth_when_forced` filter returns `true`, or the `vip_sso_allow_jetpack_user_token` filter returns `true` for that user. WordPress.com can then act as each of those users through the REST API and Jetpack's XML-RPC methods without the identity provider. Also warns, whatever the SSO setting, when the connection owner is not a VIP connection owner account (`wpvip-jetpack-connection-owner`, or the legacy `wpcomvip`), and names that account. Passes when Jetpack is not active or not connected (`detail.reason` is `jetpack_inactive`), and when every linked user is refused. `detail` holds `owner_id`, `owner_is_vip`, `refusing`, `linked_users` (users whose link is not refused), `user_ids` (their IDs, at most 50), and `refused_users`, plus `opt_in` (`true`, only while `VIP_SAML_REFUSE_JETPACK_USER_TOKENS` is on) and `owner_login` when the owner is not a VIP account. Other users are listed by ID only. |
| `vip_support` | Never. | Never. Reports whether VIP Support access is on and where that comes from. |
| `two_factor` | Since 0.17.0: [two-factor after SSO](two-factor.md#two-factor-after-sso) is on and the Two Factor plugin, or a method VIP SSO calls on it, is not available, so every SSO sign-in is refused. `detail.missing_api` names what is missing. Restore Two Factor, or turn the requirement off. The message names the recovery that works on your site: the kill switch always does, and `WPVIP_SSO_REQUIRE_2FA` set to `false` does only when no `VIP_SSO_CONFIG` key or `VIP_SAML_REQUIRE_2FA` constant sets the requirement, because those are read first. | A callback other than VIP SSO's own is attached to the platform's `wpcom_vip_use_custom_sso` filter, which can restore the site-wide [two-factor exemption](two-factor.md), or VIP SSO's own callback is missing. With two-factor after SSO on, the message adds its scope and what happens to users who have no second factor. `detail` reports `require_2fa`, `scope`, `unenrolled`, `two_factor_api`, and `missing_api`, and lists the callbacks on the `vip_sso_two_factor_accepted_providers`, `vip_sso_two_factor_user_in_scope`, `wpcom_vip_two_factor_enforcement_cap`, `two_factor_providers`, `two_factor_providers_for_user` and `two_factor_enabled_providers_for_user` filters, which can change who is asked for a code or which factors count, in `detail.site_filters`. On a multisite in per-site mode it also warns when this site requires two-factor in refuse mode and a sibling site has it off or in `enroll` mode: a second factor belongs to the user on every site, so one enrolled on the sibling is held here too. `detail.sibling_sites_weaker` lists the sites and `detail.sibling_sites_examined` how many were read (at most 10 siblings, one blog switch each, and only on a site in refuse mode). Since 0.18.2, in per-site mode with the requirement on, it also warns for each provider that counts as a second factor and has no secret user meta mapped on [`vip_sso_2fa_secret_metas`](hooks.md#vip_sso_2fa_secret_metas), because a replaced secret of that provider keeps its trust; `detail.unmapped_secret_providers` lists them. `vip_sso_2fa_secret_metas` is listed in `detail.site_filters` too. |
| `idps` | One or more additional identity providers were stored or listed in code and did not load: a duplicate key, entity ID or email domain, an invalid value, the cap of 9, or identity binding being `off`. The message names the entry and the reason. | An additional identity provider is loaded while `VIP_SAML_ALLOW_SHA1`, `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` or `VIP_SAML_ALLOW_MISSING_AUDIENCE` is on, because each applies to every identity provider, and when a stored entry, enabled or not, uses the primary identity provider's entity ID (the constant, or an identity provider in its metadata), when `VIP_SAML_REJECT_UNSOLICITED` is off with 2 or more identity providers loaded, and when accounts are bound under an entity ID that is not the primary's now and that no loaded or stored identity provider has (one capped query, not with per-site configs). Skipped when no additional identity provider is stored or listed. `detail` has `source`, `loaded`, `disabled` and `rejected`, and, when the bound-account check ran, `stale_bindings_scanned` and `stale_bindings_truncated` (`true` when more than 5000 bindings exist and only up to 5000 were checked). The count of such accounts stops at 25 (`25 or more`). The check does not run with per-site configs or when the primary's entity ID is not known (metadata from a filter only). |
| `idp_credentials` | A signing certificate of a loaded additional identity provider does not parse or has expired. | A certificate expires within the warning window. Skipped when no additional identity provider is loaded. `detail` has, for each key, `label`, `entity_id`, `sso_url`, `profile`, `certificates`, `expires_on`, `days_left` and `logout` (`local`: sign-out ends the session on the site only). |
| `idp_roles` | The role map of an additional identity provider names a role that does not exist. | A group maps to an administrator-level role or to Super Admin, `superadmin` is mapped outside network mode, a mapped value is not recognized, `VIP_SAML_MANAGE_ROLES` is off while an additional identity provider has a role map, or a group attribute is set with an empty role map. Skipped when no additional identity provider is loaded. `detail` has, for each key, `groups`, `group_attribute`, `missing_roles`, `privileged_groups`, `default_role_only` and `roles_managed` (false when `VIP_SAML_MANAGE_ROLES` is off). |
| `dashboard_sync_removed` | Never. | A setting of the removed VIP Dashboard sync is still set, as a `VIP_SAML_DASHBOARD_*` constant, a `VIP_SSO_CONFIG` key, a `WPVIP_SSO_DASHBOARD_*` VIP Dashboard environment variable, or a `VIP_SAML_DASHBOARD_*` server environment variable. VIP SSO 0.12.0 ignores them. `detail.removed_settings` lists the constant names, never the values. Delete the settings. The message tells you to revoke the token in the VIP Dashboard only when a token setting is left over, and says SSO is no longer forced only when nothing else forces SSO on the site. Passes when none is set. |
| `identity_binding` | Never. | `VIP_SAML_IDENTITY_BINDING` is `off`, so a sign-in whose email matches an account signs in to it whatever identity provider identity it came from. Or one or more administrator-level accounts are not [bound](configure-identity-provider.md#bind-accounts-to-the-identity-provider): with `strict` (the default) they cannot sign in with SSO until an operator binds them, and with `first-login` whoever signs in to one first becomes bound to it. The message prints the count and the first ten user IDs, and names the fix, `wp vip-sso bind <user> --next-sign-in` or `--name-id`. Also warns, unless the setting is `off`, when the service provider requests a transient NameID, which cannot be bound, so administrator-level accounts cannot sign in with SSO (`detail.requested_nameid_transient`), and when the count reached its limit, so more administrator-level accounts may exist than were examined (more than 20,000 on a site; in network mode, more than 20,000 role rows, one for each site an account is an administrator of, in which case `detail.more_accounts` is `true` and the message says more "may exist", because that limit can be reached with every account already read), when the live count ran out of its 120-second budget before the last site of a network ("The count reached its 120-second budget with N of M sites examined, so administrator-level accounts of the other sites are not counted."; `detail.census_complete` is `false`, with `detail.sites_examined` and `detail.sites_total`), and when a read of the accounts failed. A failed read stops the count where it failed, and the message says that the count is incomplete (on a network, with how many sites were examined). It adds "run the check again" only for a failure that can pass, such as a database error; for a missing `meta_key` index on the user meta table it says so and does not suggest running the check again, because that does not clear it. An account with an unexpired `--next-sign-in` approval counts as pending, not as unbound. The check lists accounts that hold a role with an administrator-level capability on the site the command runs on, plus Super Admins on a multisite network. In network mode it also counts the administrators of every other network site, the accounts a sign-in refuses, so one run covers the network. With `VIP_SAML_NETWORK_MODE` set to `false`, each site decides for itself, so run it on each network site. An account that is administrator-level only through a capability granted to that user directly (an administrator-level capability such as `manage_options`, stored as granted in the account's capabilities for the site) is counted and listed since 0.14.0, because a sign-in refuses it until it is bound; a look-alike, such as a text value that merely contains the capability name, is not counted. `skip` when no SSO configuration can be built. `detail` holds `mode`, `total_admin_level` (the true count, except with `more_accounts`, where it is the number read), `examined`, `truncated`, `unbound_count`, `unbound_ids` (at most 1,000), `pending_count`, and `legacy_count`. Since 0.12.1, `scope` is `network` when the accounts of the network's sites were counted (a multisite in network mode) and is absent otherwise. `more_accounts` is `true` when a count stopped at 20,000 role rows and is absent otherwise; whether more accounts exist, and how many, is then not counted. `truncated` is `true` whenever the count may be incomplete: more than 20,000 accounts or role rows, a network the budget did not finish, or a read that failed. Since 0.14.0, `census_source` is `live` for the command (`snapshot` for the [preflight ability](preflight-ability.md), which reads the stored census and has no `unbound_ids`, `examined`, `pending_count` or `legacy_count`) and `computed_at` is the time of the count as a Unix time; `census_complete`, `sites_examined` and `sites_total` appear only when the budget ran out, and `sites_truncated` is gone, because the count has no site limit. The command always counts live, with the census pager and a budget of 120 seconds, and writes nothing: no snapshot and no scheduled event. It never reads the stored count the settings screen shows. On a multisite network of 200 sites a run stays within 28 queries and 20 site switches (27 queries before 0.14.0: the main site's accounts are one statement of their own). Since 0.18.0, when additional identity providers are stored or listed, or an account is still bound to one that is no longer loaded, it also warns about administrator-level accounts bound to an identity provider the site no longer loads: the primary cannot sign in to them, and the message names the fix, `wp vip-sso bind <user> --replace --next-sign-in --idp=<key>`. `detail.idp_unloaded_count` counts them, and `detail.idp_unloaded_keys` lists the keys those identity providers had, also after the list is empty. Passes when every administrator-level account is bound or approved, and when there are none. Read more in [Bind existing administrators before enabling SSO](roll-out.md#bind-existing-administrators-before-enabling-sso). |
| `replay_store` | A table that holds replay protection and first-login NameID claims is missing (`detail.reason` `table_missing`), cannot be queried (`query_failed`), or the last install's self-test failed (`self_test_failed`). Every sign-in response and logout request is refused until it passes, and first sign-ins cannot be bound. Run [`wp vip-sso install-tables`](#wp-vip-sso-install-tables), with `--force` after a failed self-test. | The oldest replay claim expired more than a day ago, so the hourly purge (`vip_sso_purge_replay_records`) is not running. `detail.installed` is whether both tables are usable, `detail.oldest_expires_at` the oldest claim's expiry as a Unix time (`null` when the table is empty), and `detail.reason` empty on a pass. The check runs one query and never creates or changes a table. |
| `back_channel_logout` | Never. | Never. Reports whether `/sso/sls` accepts SOAP (back-channel) logout requests: `enabled` is true only when the identity provider metadata the site uses lists a SOAP single logout service. `reason`: `advertised`, `no_soap_binding`, `settings_only`, `no_metadata` or `unreadable_metadata`; `source` names where the metadata came from, never a path. `skip` without a configuration. |

In `sp_endpoints`, `detail.acs_url` is the ACS URL the configuration advertises and `detail.expected_acs_url` is the URL this plugin serves, `<site>/sso/verify` with no trailing slash (in network mode, on the main site). Give the identity provider `detail.expected_acs_url`, or `detail.acs_url` when a custom **SSO Base URL** is set on purpose. Both values follow the redaction rule described under `detail` below.

`skip` means a check did not apply, for example `sp_keypair` on a site with no SP certificate and key, where no managed keypair has been made yet.

### Output

The `table` format prints one row per check, with the columns `id`, `status`, and `message`, followed by `Success: Ready: <counts>.` or `Error: Not ready: <counts>.` Messages can include text that site administrators control, such as group names, so the table removes control characters and terminal escape sequences from them. The `json` format escapes them instead.

The `json` format prints one JSON object on a single line:

| Field | Type | Description |
|---|---|---|
| `plugin_version` | string | The VIP SSO version. |
| `site` | string | The home URL of the site the command ran on. |
| `network_mode` | boolean | `true` on a multisite network in network mode. |
| `ready` | boolean | `true` when no check failed. |
| `summary` | object | The number of checks with each status: `pass`, `warn`, `fail`, and `skip`. |
| `checks` | array | One object per check, in the order above, with `id`, `status`, `message`, and, for most checks, a `detail` object. |

`detail` holds public facts only: URLs, setting names and where each value comes from, role and group names, and certificate metadata (subject, issuer, serial number, and validity dates in ISO 8601 format, UTC). It never holds a certificate or key, a token, or the value of any secret setting. URL and path settings (the IdP and SP URLs, entity IDs, the custom SSO Base URL, and the IdP metadata path) follow one rule in every message, `detail` field, and table row. If the value contains an `@` anywhere, or something that reads as one (`%40`, the full-width `＠`, the small `﹫`, an encoded `@` such as `%2540`, `&#64;`, `&#x40;`, or `%u0040`, or a backslash escape such as `\x40`, `\x{40}`, `\u0040`, or the octal `\100`), it may hold a user name or password, so only the scheme is shown, when the value starts with `http://` or `https://`, followed by `[redacted]` for the rest: `https://user:password@host/sso` is shown as `https://[redacted]`. That includes an `@` in the path or query, such as `https://idp.example.com/sso?login_hint=me@example.com`, because a password with an unencoded `/`, `?`, `#`, or `\` makes it impossible to tell where the host starts. The same applies when the part of the value between the scheme and the first `/` contains a `%`, `&`, or `\`, such as `https://user:password&commat;host/` or `https://user:password%25%34%30host/`: no host or port needs those characters, but an escaped `@` does. That part runs to the first `/` and does not stop at `?` or `#`, so a query or fragment with no path before it, such as `https://idp.example.com?x=a%20b`, belongs to it, and an escape character there redacts the whole value as `https://[redacted]`. A `%`, `&`, or `\` after the first `/`, in the path or in a query or fragment that follows a path, such as `https://idp.example.com/a%20b`, does not count. Preflight never shows a host name it had to guess, and a custom **SSO Base URL** with an `@` fails `sp_endpoints` without naming any host. Otherwise a query string or fragment, which can hold a token, is shown as `?[redacted]` or `#[redacted]`, and the rest of the value is shown unchanged. To see a redacted value in full, read the setting itself. When a check fails and also found warnings, they are listed in `detail.warnings`. When a setting holds a value a check cannot read, such as a list where a URL belongs, that check fails and says which setting. When a check cannot run at all, it fails with `This check could not run` and the error's class name in `detail.error_class` (never its message), and every other check still runs. The message points at custom SSO filter code, the usual cause, or says the error is internal to VIP SSO when it comes from the plugin's own code. In table output, invisible characters in messages are shown as a code point such as `<U+200B>` instead of being printed: bidirectional-text controls, zero-width characters and joiners, the soft hyphen, Unicode line and paragraph separators, Hangul fillers, and the combining grapheme joiner. So a group name with a hidden character never looks like one without it. The `json` format keeps the exact text.

Example output, formatted here across several lines, with some `detail` fields left out (for example `idp_profile` under `config`):

```json
{
  "plugin_version": "0.15.3",
  "site": "https://example.com",
  "network_mode": false,
  "ready": true,
  "summary": { "pass": 17, "warn": 2, "fail": 0, "skip": 3 },
  "checks": [
    { "id": "kill_switch", "status": "pass", "message": "Kill switch is off." },
    { "id": "config", "status": "pass", "message": "The SSO configuration is structurally valid.",
      "detail": { "idp_entity_id": "https://idp.example.com/metadata", "sp_entity_id": "https://example.com/" } },
    { "id": "config_sources", "status": "pass", "message": "4 setting(s) pinned outside the settings screen.",
      "detail": { "sources": { "VIP_SAML_IDP_SLO_URL": "WPVIP_SSO_IDP_SLO_URL", "VIP_SAML_SP_CERT": "WPVIP_SSO_SP_CERT", "VIP_SAML_SP_KEY": "WPVIP_SSO_SP_KEY", "VIP_SAML_ROLE_MAP": "VIP_SAML_ROLE_MAP" } } },
    { "id": "idp_certificate", "status": "pass", "message": "IdP signing certificate valid until 2028-03-14 (530 days).",
      "detail": { "subject": "CN=idp.example.com", "issuer": "CN=idp.example.com", "serial": "5A3F9C21", "not_before": "2025-03-14T00:00:00Z", "not_after": "2028-03-14T00:00:00Z", "days_left": 530 } },
    { "id": "idp_endpoints", "status": "pass", "message": "The IdP single sign-on and single logout URLs are configured.",
      "detail": { "sso_url": "https://idp.example.com/sso", "slo_url": "https://idp.example.com/slo" } },
    { "id": "sp_endpoints", "status": "pass", "message": "The ACS URL and SP entity ID match this site.",
      "detail": { "acs_url": "https://example.com/sso/verify", "expected_acs_url": "https://example.com/sso/verify", "sp_entity_id": "https://example.com/", "metadata_url": "https://example.com/sso/metadata", "sp_site": "this", "custom_sso_base": "", "nameid_policy_format": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified", "nameid_format_source": "default", "requested_authn_context": "none", "requested_authn_context_source": "default" } },
    { "id": "sp_keypair", "status": "pass", "message": "SP certificate and key match; the certificate is valid until 2027-10-01 (365 days).",
      "detail": { "subject": "CN=example.com", "issuer": "CN=example.com", "serial": "1B07", "not_before": "2026-10-01T00:00:00Z", "not_after": "2027-10-01T00:00:00Z", "days_left": 365, "cert_source": "WPVIP_SSO_SP_CERT", "key_source": "WPVIP_SSO_SP_KEY" } },
    { "id": "signature_policy", "status": "pass", "message": "Signature mode is covering: the identity provider signature on the Response or the Assertion is accepted when it covers the one assertion, and strict mode is on.",
      "detail": { "want_assertions_signed": false, "signature_mode": "covering", "signature_floor": true, "want_messages_signed": false, "source": "default", "strict": true, "debug": false } },
    { "id": "crypto_posture", "status": "pass", "message": "Signature and digest algorithms are SHA-256 or stronger.",
      "detail": { "signature_algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "digest_algorithm": "http://www.w3.org/2001/04/xmlenc#sha256", "want_assertions_encrypted": false, "want_name_id_encrypted": false, "require_aes_gcm": false, "reject_unsolicited_responses": false, "reject_unsolicited_sign_in": false, "allow_missing_audience": false, "allow_unauthenticated_cbc": false, "idp_trust": "certificate", "inbound_algorithm_floor": "sha256" } },
    { "id": "role_map", "status": "warn", "message": "Groups mapped to an administrator-level role (one with manage_options, or a user, network, plugin, or theme management capability) or to Super Admin: CMS-Admins.",
      "detail": { "source": "VIP_SAML_ROLE_MAP", "groups": 2, "default_role": "subscriber", "missing_roles": [], "privileged_groups": [ "CMS-Admins" ], "default_privileged": false } },
    { "id": "force_sso", "status": "pass", "message": "SSO is not forced; the WordPress login form is still available.",
      "detail": { "forced": false, "source": "settings screen" } },
    { "id": "jetpack_sso", "status": "pass", "message": "Jetpack Log in with WordPress.com is not active.",
      "detail": { "module_active": false } },
    { "id": "jetpack_connection", "status": "pass", "message": "Jetpack is not active or not connected to WordPress.com.",
      "detail": { "reason": "jetpack_inactive" } },
    { "id": "vip_support", "status": "pass", "message": "VIP Support access is on.",
      "detail": { "enabled": true, "source": "settings screen" } },
    { "id": "two_factor", "status": "pass", "message": "The platform two-factor exemption applies to SSO sessions only.",
      "detail": { "narrowing_callback": true, "other_callbacks": [], "require_2fa": false, "scope": "all", "unenrolled": "refuse", "two_factor_api": true, "missing_api": [], "site_filters": [] } },
    { "id": "idps", "status": "skip", "message": "No additional identity providers are configured." },
    { "id": "idp_credentials", "status": "skip", "message": "No additional identity providers are loaded." },
    { "id": "idp_roles", "status": "skip", "message": "No additional identity providers are loaded." },
    { "id": "dashboard_sync_removed", "status": "pass", "message": "No settings from the removed VIP Dashboard sync are set." },
    { "id": "identity_binding", "status": "warn", "message": "1 administrator-level account(s) are not bound to an SSO identity and cannot sign in with SSO until an operator binds them: wp vip-sso bind <user> --next-sign-in or --name-id. IDs: 12.",
      "detail": { "mode": "strict", "total_admin_level": 3, "examined": 3, "truncated": false, "unbound_count": 1, "unbound_ids": [ 12 ], "pending_count": 0, "legacy_count": 1 } },
    { "id": "replay_store", "status": "pass", "message": "Replay protection is on: the replay and NameID claim tables are installed.",
      "detail": { "installed": true, "oldest_expires_at": 1793270400, "reason": "" } },
    { "id": "back_channel_logout", "status": "pass", "message": "Back-channel (SOAP) logout is off: the IdP metadata (metadata XML) lists no SOAP single logout service, so /sso/sls refuses SOAP logout requests before parsing them. Front-channel logout is unaffected.",
      "detail": { "enabled": false, "reason": "no_soap_binding", "source": "metadata XML" } }
  ]
}
```

A `config` or `sp_keypair` value of `pass` means the configuration is complete and consistent. Like `status`, `preflight` does not test a sign-in with the identity provider.

## wp vip-sso install-tables

Create the two tables VIP SSO keeps its claims in: `vip_sso_replay` (replay protection for sign-in responses and logout messages, and the per-account binding lock) and `vip_sso_name_id` (which account holds each NameID). Both use the network's base table prefix, so a multisite network has one copy of each. Activating the plugin creates them. Run this command once per environment for a client MU plugin install, which is never activated. On every install, the main site also schedules the `vip_sso_install_tables` cron event while the tables are not recorded as installed, and a sign-in that finds a table missing schedules it again.

### Usage

```
wp vip-sso install-tables [--force]
```

### Options

| Option | Description |
|---|---|
| `--force` | Run the table definitions and the self-test again even when the tables are recorded as installed. Use it after a table was dropped or a self-test failed. On intact tables it changes nothing. |

### Examples

```
- Create the tables on a client MU plugin install.
$ vip @example-app.develop -- wp vip-sso install-tables

- Check the tables again after a failed self-test.
$ vip @example-app.develop -- wp vip-sso install-tables --force
```

The command creates the tables, checks that both exist, makes a test claim that must succeed once and then be refused, and records the schema version on the main site. It prints `Success: Installed the VIP SSO tables (schema 1).` and writes a `store_installed` [audit log](audit-log.md) line. On failure it prints `Error: Could not install the VIP SSO tables (<reason>).` with a hint, where the reason is `create_failed` (check that the database user may create tables) or `self_test_failed` (check that both tables use InnoDB), writes `store_install_failed` and exits with a non-zero status. Without `--force`, a site whose tables are recorded as installed is left alone: the command prints `Success: The VIP SSO tables are already installed (schema 1). Nothing to do; use --force to run the definitions again.` and writes no audit line. `wp vip-sso preflight` reports the result in its `replay_store` check.

## wp vip-sso bind

Tie an account to the identity provider identity that signs in to it, or approve its next sign-in to bind whatever identity arrives. Use it to bind an existing administrator before SSO is switched on, and to change a binding after the identity provider changes. It works with SSO forced and with nobody able to sign in to WP Admin, because WP-CLI does not use the WordPress sign-in. Read more about what a binding is in [Bind accounts to the identity provider](configure-identity-provider.md#bind-accounts-to-the-identity-provider).

Since 0.18.4, a bind from this command (with `--name-id`, or a `--next-sign-in` approval that the sign-in consumes) marks the account as trusted as it is: its sessions, password and every other credential are kept, and the first SSO sign-in does not reset them. Use it only for an account you created yourself. An account you let sign in with SSO instead has what it held before that sign-in ended once, see [Requirements for the email address](configure-identity-provider.md#requirements-for-the-email-address).

### Usage

```
wp vip-sso bind <user> [--name-id=<value>] [--format=<uri>] [--subject-attribute=<name>] [--next-sign-in] [--window=<minutes>] [--replace] [--idp=<key>]
```

`<user>` is a user ID, an email address, or a login name. The command prints the user ID only, never the email address, the login name, or the NameID. Give exactly one of `--name-id` and `--next-sign-in`; giving neither or both is an error. `--format` is allowed only with `--name-id`, and `--window` only with `--next-sign-in`.

### Options

| Option | Description |
|---|---|
| `--name-id=<value>` | The exact NameID the identity provider sends for this person, for example the persistent identifier shown in the identity provider's console. Binds the account now. The value is compared byte for byte at every sign-in, so capital letters and spaces matter. Use `-` to read the value from standard input, which keeps it out of the shell history and the process list. From 1 to 1,024 bytes, with no control characters. It is not trimmed. |
| `--format=<uri>` | With `--name-id`, the NameID format the identity provider sends. Default: the `VIP_SAML_NAMEID_FORMAT` setting when it is set, otherwise `urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified` (`emailAddress` through 0.14.0). Must be a URI such as `urn:oasis:names:tc:SAML:2.0:nameid-format:persistent`, or `none` when the sign-in response carries no format. A transient format is refused with the reason, because a transient NameID changes at every sign-in and cannot be bound. |
| `--subject-attribute=<name>` | With `--name-id`: bind the value as that assertion attribute (its `Name`, for example `urn:oasis:names:tc:SAML:attribute:pairwise-id`) instead of as a NameID, for an identity provider whose NameID is transient. It must be an attribute VIP SSO reads as a subject: the built-in list, or the one `VIP_SAML_SUBJECT_ATTRIBUTE` names. pairwise-id and subject-id values must be `unique@scope`; the scope is not case sensitive. Not with `--format`. |
| `--next-sign-in` | Approve the account's next matching sign-in: the NameID that arrives is bound, whatever it is. The approval ends when it is used, when the window passes, or on `unbind`. Anyone whose sign-in response matches this account can use the approval, so ask the person to sign in right away. |
| `--window=<minutes>` | With `--next-sign-in`, how long the approval lasts. From 1 to 1,440 minutes. Default: `15`. |
| `--replace` | Replace an existing binding. Without it, `bind` refuses to change an account that is already bound, so a mistaken command cannot move a good binding. `bind --next-sign-in --replace` re-binds an account at its next sign-in. It clears the recorded identity provider and signing certificate fingerprint with the old binding, and the next sign-in records them again. |
| `--idp=<key>` | With more than one identity provider on the site or network (since 0.18.0), the one the binding or approval belongs to: `primary` (the default), or the key of an additional identity provider. The NameID format default and the subject attribute are that identity provider's, the binding records its entity ID, only a sign-in verified by it can use a `--next-sign-in` approval, and the success message names it. An unknown key is an error that lists the valid keys. |
| `--url=<url>` | The WP-CLI global option. On a multisite network with `VIP_SAML_NETWORK_MODE` set to `false`, the site whose identity provider the person signs in through: the binding records that site's identity provider, and only a sign-in through it can use a `--next-sign-in` approval. |

### Examples

```
- Approve the next sign-in of user 12, then ask the person to sign in now.
$ vip @example-app.production -- wp vip-sso bind 12 --next-sign-in

- Bind user 12 to the exact NameID the identity provider sends, in the default email format.
$ vip @example-app.production -- wp vip-sso bind 12 --name-id=pat@example.com

- Bind user 12 to a persistent NameID.
$ vip @example-app.production -- wp vip-sso bind 12 --name-id=7f3c9e2a-41d0 --format=urn:oasis:names:tc:SAML:2.0:nameid-format:persistent

- Move user 12 to a new identity after an identity provider change.
$ vip @example-app.production -- wp vip-sso bind 12 --replace --next-sign-in

- Move user 12 to the additional identity provider with the key partner.
$ vip @example-app.production -- wp vip-sso bind 12 --replace --next-sign-in --idp=partner
```

A successful `--name-id` bind prints `Success: Bound user 12. The next sign-in must present this NameID and format exactly, byte for byte. Identity provider: https://idp.example.com/realm.`, naming the entity ID of the identity provider configured on the site, with a query or fragment shown as `?[redacted]` or `#[redacted]`, and an entity ID that carries a user name or password shown as `https://[redacted]`. On a site with no identity provider configured, outside per-site mode, the `Identity provider:` sentence is left out. A successful `--next-sign-in` approval prints `Success: Approved the next sign-in for user 12 until 2026-10-08T14:30:00Z. Ask the person to sign in now; anyone whose assertion matches this account can use the approval.`

### Notes

- With more than one identity provider loaded, an account is bound through one at a time, and a binding that records none counts as the primary's. To move an account to another identity provider, run `bind <user> --replace --next-sign-in --idp=<key>`. The person's email domain must be one of that identity provider's domains. Read [Use more than one identity provider](multiple-idps.md#accounts-and-binding).
- The binding records the identity provider configured on the site the command runs on (`--url`), in the `_vip_saml_name_id_idp` user meta. With `VIP_SAML_NETWORK_MODE` set to `false`, a sign-in or a single logout request through another site's identity provider does not reach the account, and the command refuses to run on a site with no identity provider configured. Read more in [Multisite](configure-identity-provider.md#multisite).
- A VIP Support account and an unknown user are refused. `bind --name-id` also removes an approval left over from an earlier `--next-sign-in`, in the same locked step and after the binding is written, so a stale approval cannot rebind the account at its next sign-in. A command that ran past its lock's deadline stops before it removes the approval: run `bind <user> --replace --name-id=<value>` again to remove it.
- Both forms write an [audit log](audit-log.md) line: `identity_bound` with `source` `operator`, or `identity_bind_approved`. At the sign-in that uses an approval, VIP SSO writes `identity_bound` with `source` `approved`.
- While `VIP_SAML_IDENTITY_BINDING` is `off`, the command still stores the binding and prints a warning that it is not enforced. That lets an operator bind administrators before switching to `strict`.
- With an email-format NameID, the `--name-id` value must have the same capital letters the identity provider sends. A bind that differs only in capitals makes the person's real sign-in fail as `identity_mismatch`. If you are not sure of the exact value, use `--next-sign-in`.
- A person refused within seconds of a `bind` can try again after a minute: on a site with database replicas, a read right after the write can briefly still see the old state.
- VIP SSO changes one account's binding, and its approval, at a time. If a sign-in of that account (or another `bind` or `unbind`) is writing at the same moment, `bind` prints `Busy, retry`, writes nothing and exits with an error: run it again in a few seconds. Since 0.13.0 this holds for `--next-sign-in` too, because the approval is written under the same lock as a binding. A lock left by a request that died clears itself after 30 seconds. A command that runs past its own lock's last five seconds stops writing and answers the same way, and for that command alone the words "Nothing was written" can be wrong: the statements it issued before it stopped stay. That can be part of a binding removed by `unbind`, or a binding that `bind --name-id --replace` removed before it stopped; `bind --name-id` then takes back its own new rows under a fresh lock. A late `bind --next-sign-in` takes its approval back the same way, so what can stay is the approval's identity provider row, or the whole approval (with no `identity_bind_approved` line) when that lock could not be taken. Run the command again, which completes it. A `bind --name-id` that ran late and finds the account bound to the same NameID with a recorded certificate set also answers `Busy, retry`: it has no certificate to offer, so it is not counted as bound. Run it again.
- If another account holds the claim on the NameID and no account's user meta shows the binding, the error names the account that holds the claim. Since 0.13.0 that is the account to inspect: if no sign-in of it is in progress, `wp vip-sso unbind <that user>` frees the NameID at once, and then `bind` can run again.

## wp vip-sso unbind

Remove the binding of one or more accounts, together with the account's logout index entry, its recorded identity provider and certificates, any pending approval, and, since 0.13.0, every NameID claim the account holds. At the next sign-in the account follows the rules for an unbound account: an administrator-level account is refused in `strict` mode until it is bound again, and any other account binds to the identity that signs in.

### Usage

```
wp vip-sso unbind <user>... [--yes]
```

### Options

| Option | Description |
|---|---|
| `<user>...` | One or more user IDs, email addresses, or login names. |
| `--yes` | Skip the confirmation prompt. |

### Examples

```
- Unbind user 12.
$ vip @example-app.production -- wp vip-sso unbind 12 --yes

- List the accounts that have a binding, then unbind them, before an identity provider migration.
$ vip @example-app.production -- wp user list --meta_key=_vip_saml_name_id_hash --field=ID
$ vip @example-app.production -- wp vip-sso unbind 3 5 8 12 --yes
```

On a host where WP-CLI runs directly, the two steps join: `wp user list --meta_key=_vip_saml_name_id_hash --field=ID | xargs wp vip-sso unbind --yes`.

The command prints `Success: Removed the binding of <n> account(s); <m> had none.` and refuses, changing nothing, when an argument matches no user. A claim that a request left behind when it ended between taking the claim and writing the binding refuses that NameID for every other account until it is 300 seconds old; `unbind` frees it at once, for an account that has no binding to remove as well. An account whose binding is being written at that moment (a sign-in, or another `bind`) is left unchanged: the command still unbinds the others, lists the busy accounts in its error message (`busy, retry`) and exits with an error, so run it again for those accounts. `unbind` does not end any session. If a binding may belong to the wrong person, also end that account's sessions with `wp user session destroy`. Each unbound account writes an `identity_unbound` [audit log](audit-log.md) line. Since 0.18.0, once no account is left bound to an identity provider that is no longer loaded, the next sign-in notices it, and binding is no longer kept per identity provider on a site with only the primary.

## wp vip-sso bindings

List administrator-level accounts and whether each one is bound. The list never includes an email address, a login name, or a NameID. It counts live, with the pager that the census job uses, and loads the accounts' meta in chunks, and it is meant for operators, not for reports. The pager reads the role rows of 200 sites at a time through the user meta key index, at most 20,000 rows in all (one for each site an account is an administrator of), for at most 120 seconds, and the time follows the number of accounts on those sites. It writes nothing and does not read the stored count the settings screen shows. Since 0.12.1, on a multisite in network mode, it is network-wide: it lists the accounts that hold an administrator-level role on any network site, however many sites the network has, plus Super Admins, whichever site it runs on. Those are the accounts a sign-in refuses while they are unbound, and the same accounts the `identity_binding` preflight check and the settings screen warning count.

### Usage

```
wp vip-sso bindings [--status=<status>] [--idp=<key>] [--limit=<n>] [--format=<format>]
```

### Options

| Option | Description |
|---|---|
| `--status=<status>` | `unbound` (default), `bound`, `legacy`, `pending`, or `all`. `legacy` lists accounts bound by an earlier version of VIP SSO, before bindings were checked. `pending` lists accounts with an unexpired `--next-sign-in` approval. |
| `--idp=<key>` | Only accounts bound through this identity provider (since 0.18.0): `primary`, or the key of an additional one. An account with no identity provider recorded counts as the primary's. |
| `--limit=<n>` | The most rows to list. From 1 to 1,000. Default: `100`. The `count` and `ids` formats ignore it. |
| `--format=<format>` | `table` (default), `json`, `csv`, `ids`, or `count`. |

The columns are `ID`, `roles`, `status`, `source`, `bound_at`, `pending_until`, `idp`, `entity_id` and `cert`. With `--idp` the filter takes the key of a loaded identity provider. `roles` lists the account's roles on this site, with `super-admin` added on a multisite network. `status` is `unbound` (no binding and no approval), `bound`, `legacy`, or `pending` (no binding, and an unexpired approval). An account that is bound and also has an approval waiting to replace its binding keeps its `bound` or `legacy` status, and shows when the approval ends in `pending_until`, so `--status=pending` lists it too. `source` is `created` (the account was created by an SSO sign-in), `first_login`, `operator`, `approved`, or `legacy`. `idp` is the key of the identity provider the binding was made under (`primary`, or an additional provider's key), `removed:<key>` when that provider is no longer loaded (`removed` when its key is not remembered), never `primary` for an identity provider the primary does not name (one exception: when VIP SSO cannot read the primary's own entity ID, because a `wpsimplesaml_idp_metadata_xml` filter supplies its metadata, the primary is shown as the owner of an entity ID that no loaded identity provider has and the registry does not remember, and `--idp=primary` lists those accounts), or `-` when none is recorded (a binding written before VIP SSO 0.8.0; with `VIP_SAML_NETWORK_MODE` set to `false`, an administrator-level account with none cannot sign in until it is bound again). `entity_id` is the entity ID the binding recorded, with any user name, password, query string or fragment removed, or `-` when none is recorded. `cert` is the first 12 characters of the SHA-256 fingerprint of the identity provider signing certificate the binding was made under, or `-` when none is recorded yet; the person's next sign-in records it. The table ends with a line that gives the number of matching accounts and the number of administrator-level accounts in all, and the command warns when the count is incomplete. When the count stopped at 20,000 role rows the warning reads "More administrator-level accounts may exist than the N that were examined." and the last line says "At least N administrator-level account(s) in all". When the 120-second budget ran out it reads "The count reached its 120-second budget with N of M sites examined; administrator-level accounts of the other sites are not counted." When a read failed it says the list is incomplete ("The network's administrator-level accounts could not be read in full (N of M sites examined); the list is incomplete" on a network, "This site's administrator-level accounts could not be read; the list is incomplete" otherwise), and adds "Run the command again." for an error that can pass or ": the user meta table has no index named meta_key." when that is the cause. Like the preflight check, it lists accounts that hold an administrator-level role on this site, plus Super Admins on a multisite network, and in network mode the administrators of the other network sites too. `roles` still shows this site's roles, so an account that is an administrator only on another site shows `-`, or `super-admin`. An account that is administrator-level only through a capability granted to that user directly is listed since 0.14.0.

### Examples

```
- List the administrator-level accounts that cannot sign in with SSO yet.
$ vip @example-app.production -- wp vip-sso bindings

- Review the bindings an earlier version of VIP SSO recorded.
$ vip @example-app.production -- wp vip-sso bindings --status=legacy
```

An account bound by VIP SSO 0.6.0 or earlier is `legacy`. Those versions replaced a stored identity at every sign-in, so a `legacy` binding may be the identity of the last person who signed in, not of the account's owner. On a site that suspects a look-alike sign-in, unbind or `bind --replace` the administrators this lists.

## wp vip-sso idp list

List the identity providers a site or network trusts (since 0.18.0). Read-only. It never prints a certificate, a URL with credentials, or the contents of a role map.

### Usage

```
wp vip-sso idp list [--format=<format>]
```

### Options

| Option | Description |
|---|---|
| `--format=<format>` | `table` (default), `json`, `csv` or `yaml`. |

### Output

One row for each identity provider. The primary identity provider is first, then each additional one that loaded, then stored entries that are not loaded (`not loaded: disabled` for one that is turned off), then entries that did not validate, under their key when it is valid, or as `#` and their position in the list.

| Column | Value |
|---|---|
| `key` | The key. `primary` for the primary identity provider. |
| `label` | The label shown on the login screen. |
| `entity_id` | The entity ID, with any user name or password redacted. |
| `status` | `loaded`, or `not loaded: ` and the reason, such as `domain_overlap`. |
| `offered` | `yes` when the site offers it on the login screen and the chooser, otherwise `no`. |
| `email_domains` | The email domains it serves. |
| `sites` | `all`, or the site IDs that offer it (network mode). |
| `role_map` | `default role only`, or the number of groups in its role map. |
| `certificates` | Each signing certificate's SHA-256 fingerprint (uppercase hex pairs separated by colons) and expiry date (since 0.18.1). In `json` and `yaml` a list of `fingerprint_sha256` and `expires_on`, in `table` and `csv` one cell, `FINGERPRINT (expires DATE)`, joined by `; `. `unreadable` for a certificate that does not parse. Empty for the primary. |

### Examples

```
- List the identity providers of a site.
$ vip @example-app.production -- wp vip-sso idp list
```

Read [Use more than one identity provider](multiple-idps.md#an-idp-is-not-loaded) for what each reason means.

## wp vip-sso sp-key

Show, rotate or delete the managed SP keypairs: the encryption keypair (since 0.15.0) and the signing keypair (since 0.15.1). With no `VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY` set, VIP SSO makes both, as RSA-3072 keypairs, the first time its SP metadata is requested and keeps each private key sealed in the database. The encryption keypair is published as an encryption key only: it decrypts and never signs. The signing keypair is published as a signing key only: it signs requests and logout responses and never decrypts. With `VIP_SAML_SIGN_REQUESTS` set to `false` no signing keypair is made or used. A keypair set with `VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY` always wins over both.

### Usage

```
wp vip-sso sp-key <status|rotate|delete> [--use=<encryption|signing>] [--overlap-days=<days>] [--yes] [--format=<table|json>]
```

### Options

| Option | Meaning |
|---|---|
| `status` | Prints, for each keypair, the source (`env`, `filter`, `managed` or `none`, and for the signing keypair `disabled` when `VIP_SAML_SIGN_REQUESTS` is `false`), the certificate's SHA-256 fingerprint, its creation and expiry dates, and, during an overlap, the previous keypair's fingerprint and end date. The encryption keypair's rows are named as in 0.15.0 (`source`, `state`, `fingerprint_sha256` and so on); the signing keypair's carry a `signing_` prefix. Never prints a key. |
| `rotate` | Makes a new keypair: the encryption keypair, or with `--use=signing` the signing keypair. The replaced one stays published for `--overlap-days` (1 to 90, default 30), so give the identity provider the new SP metadata within that time. A replaced encryption key still decrypts during the overlap; requests are signed with a new signing key at once. Refused while `VIP_SAML_SP_CERT` or `VIP_SAML_SP_KEY` is set, and with `--use=signing` while `VIP_SAML_SIGN_REQUESTS` is `false`. After the WordPress salts change, the sealed keys no longer open: rotating each is the fix. |
| `delete` | Removes a managed keypair (the encryption one unless `--use=signing`). The next SP metadata request makes a new one. |
| `--use` | With `rotate` and `delete`: `encryption` (the default) or `signing`. |
| `--yes` | Answers the confirmation prompt of `rotate` and `delete`. Without a terminal the command refuses and changes nothing. |

In network mode the keypairs are the network's. With per-site SSO configs on a multisite (`VIP_SAML_NETWORK_MODE=false`) each site has its own: run the command with `--url`.

## wp vip-sso two-factor

Read the optional WordPress two-factor requirement after SSO sign-in, list the users it would refuse, and allow or take back one user's setup. Read more in [SSO and two-factor authentication](two-factor.md#two-factor-after-sso). These commands act on the environment's own authority, like the binding commands, so they work with SSO forced and with nobody able to sign in to WP Admin. Their output is user IDs, roles and dates, never a login name, an email address, or a code. On a multisite network, add `--url=<site-url>` to name the site: the users listed and the setup pass belong to one site.

### Usage

```
wp vip-sso two-factor status [--user=<user>]
wp vip-sso two-factor unenrolled [--format=<format>]
wp vip-sso two-factor allow-setup <user> [--hours=<hours>]
wp vip-sso two-factor revoke-setup <user>
```

`<user>` is a user ID, an email address, or a login name.

### wp vip-sso two-factor status

Shows a table of `key` and `value` rows, then, when the requirement is off, the line `The requirement is off: SSO sign-in does not ask for a second factor.`

| Key | Value |
|---|---|
| `require_2fa` | `on` or `off`. |
| `require_2fa_source` | `settings screen`, or `configuration (constant, config or environment)` when `VIP_SAML_REQUIRE_2FA`, the `VIP_SSO_CONFIG` key `require_2fa`, `WPVIP_SSO_REQUIRE_2FA`, or a `vip_simple_saml_config_source` filter supplies it. |
| `scope` | `all` or `admins`, followed by `(configuration)` when it comes from code, `VIP_SSO_CONFIG`, or an environment variable rather than the settings screen. |
| `unenrolled_mode` | `refuse` or `enroll`, with `(configuration)` in the same way. |
| `two_factor_available` | `yes`, or `NO (sign-in is refused while the requirement is on)` when the Two Factor plugin, or a method VIP SSO calls on it, is missing. |
| `provider_types_counted` | Without `--user`: the Two Factor provider types that can count as a second factor, less Email and Dummy, or `n/a` when Two Factor is not available. When a [`vip_sso_two_factor_accepted_providers`](hooks.md#vip_sso_two_factor_accepted_providers) callback is registered, the value says so, because that filter decides per user. With `--user=<user>` (ID, email address or login): the types the challenge accepts for that user, with the filter applied, or `none`. On a network in per-site mode, factors set up on another site that this site does not count yet follow in parentheses. |
| `setup_pass_hours` | How long a setup pass lasts by default, from 1 to 168, after the [`vip_sso_two_factor_setup_pass_hours`](hooks.md#vip_sso_two_factor_setup_pass_hours) filter. |

```
- Show the two-factor requirement of a site.
$ vip @example-app.production -- wp vip-sso two-factor status
- Show which provider types count for one user, with the filter applied.
$ vip @example-app.production -- wp vip-sso two-factor status --user=12
```

### wp vip-sso two-factor unenrolled

Lists the users of the site who have no second factor that counts and whom the scope puts under the requirement. These are the users who would be refused, or sent to setup in mode `enroll`, at their next SSO sign-in. Run it before you turn the requirement on, and again as people set up. It reads users in pages and the accounts' meta in bulk, and writes nothing.

| Option | Description |
|---|---|
| `--format=<format>` | `table` (default), `json`, `csv`, `ids`, or `count`. `ids` prints the IDs on one line separated by spaces. |

The columns are `user_id`, `roles` (the account's roles on the site, separated by commas), and `pass`: the end of an active setup pass for this site as a date in UTC, or `none`. The command fails with `Two Factor is not available on this site, so no user has an accepted factor.` when Two Factor is missing, and with `Invalid --format. Use table, json, csv, ids or count.` for any other format.

```
- List the users who would be refused.
$ vip @example-app.production -- wp vip-sso two-factor unenrolled

- Count them.
$ vip @example-app.production -- wp vip-sso two-factor unenrolled --format=count
```

### wp vip-sso two-factor allow-setup

Allows a user with no second factor to sign in once, on this site, to set one up. It stores a setup pass, which the user spends by starting a one-hour setup session at the next SSO sign-in, and which ends after the hours given. It is needed only in the default mode, `refuse`. Read more in [Allow setup for one user](two-factor.md#allow-setup-for-one-user).

| Option | Description |
|---|---|
| `--hours=<hours>` | How long the pass lasts: a whole number from 1 to 168. Default: 72, or the value of the [`vip_sso_two_factor_setup_pass_hours`](hooks.md#vip_sso_two_factor_setup_pass_hours) filter. Any other value is refused with `Invalid --hours. Use a whole number from 1 to 168.` |

```
- Allow user 12 to sign in once to set up two-factor authentication, for 72 hours.
$ vip @example-app.production -- wp vip-sso two-factor allow-setup 12

- Allow it for 24 hours.
$ vip @example-app.production -- wp vip-sso two-factor allow-setup 12 --hours=24
```

The command prints `Success: User 12 may sign in once to set up two-factor authentication on this site for the next 24 hours.` and writes a `two_factor_setup_pass_granted` [audit log](audit-log.md) line with `by` set to `0`. It grants a new pass in place of an existing one. It warns, and still stores the pass, when the requirement is off (`The two-factor requirement is off on this site: the pass is stored but nothing asks for it.`) and when the mode is `enroll` (`Mode is enroll: users without two-factor can already sign in to set it up, so the pass changes nothing.`). Unlike the user's edit screen, it also grants a pass to a user who already has a second factor that counts, with no warning. It refuses with `No user matches that ID, email address or login.` for an unknown user, and with `Give exactly one user: allow-setup <user>.` for none or several.

### wp vip-sso two-factor revoke-setup

Takes back a user's setup pass.

```
- Take back the pass of user 12.
$ vip @example-app.production -- wp vip-sso two-factor revoke-setup 12
```

The command prints `Success: Setup pass for user 12 revoked.` and writes a `two_factor_setup_pass_revoked` audit line. It fails with `User 12 has no setup pass.` when there is none.

## Related commands

The bundled WP Simple SAML plugin also registers the `wp simple-saml` command. VIP SSO keeps its `attribute-mapping` and `metadata` subcommands and removes `wp simple-saml response`, because that command parses a pasted SAML response without refusing a document type declaration (DOCTYPE), so a response from an untrusted party could make the server expand XML entities. There is no replacement: use `wp vip-sso preflight` and `wp vip-sso status` to check a configuration, and the [audit log](audit-log.md) to see what happened at a sign-in. Running `wp simple-saml response` reports that `response` is not a registered subcommand of `simple-saml`.
