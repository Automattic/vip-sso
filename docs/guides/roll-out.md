# Roll out VIP SSO

This runbook takes a site from installing **VIP SSO** to requiring single sign-on (SSO) for every sign-in, without locking anyone out. It puts the other VIP SSO guides in order, adds a test plan and a kill switch drill, and uses `wp vip-sso preflight` to check the configuration before each step that users notice. Follow it on a non-production environment first, then repeat the production steps.

> **Prerequisites**
> - The site runs PHP 8.2 or later and WordPress 6.9 or later.
> - [VIP-CLI](https://docs.wpvip.com/vip-cli/) is installed and up to date, and the user can run WP-CLI commands on the site's environments.
> - The people listed in the next section are available for the steps they own.

## Limitations

- Each environment has its own configuration and needs its own application in the identity provider (IdP). Configuring the develop environment does not configure production.
- VIP SSO finds a returning user's WordPress account by email address. An account whose email address differs from the address the identity provider sends is not matched, and a new account is created at the first SSO sign-in. VIP SSO then ties the account to the NameID of its first sign-in. An existing administrator-level account cannot sign in with SSO until an operator binds it, as described in [Bind existing administrators before enabling SSO](#bind-existing-administrators-before-enabling-sso).
- VIP SSO accepts sign-in responses over the SAML HTTP-POST binding only. It does not support the HTTP-Artifact binding. An identity provider that requires artifact binding needs an artifact-capable broker in front of WordPress, such as Keycloak, PingFederate, or Shibboleth, that sends VIP SSO a signed response over HTTP-POST.
- An organization that used VIP Dashboard sync and relied on the VIP Dashboard's enforce-SSO setting to force SSO stops being forced at the next sign-in after the upgrade to 0.12.0, because VIP SSO no longer reads that setting. Before you upgrade, force SSO yourself: set `VIP_SAML_FORCE` to `true` (or `WPVIP_SSO_FORCE` as a VIP Dashboard environment variable), or choose **Force Redirect** in **SSO Status**.
- `wp vip-sso preflight` checks the site's configuration. It does not test a sign-in with the identity provider, so the [test plan](#test-sign-in) is still needed. Preflight sees the settings as WP-CLI builds them. A filter that behaves differently during a real sign-in, for example one that checks for a SAML response in the request, is not visible to it. Review custom `vip_simple_saml_settings` and `wpsimplesaml_config` code for conditions on the request.

## Who does what

| Role | Responsibilities |
|---|---|
| Identity provider administrator (customer) | Creates a SAML application for each environment, assigns groups and test accounts, sends the identity provider metadata, and rotates its signing certificate. |
| Developer (customer) | Installs the plugin in the site's wpcomvip GitHub repository, sets environment variables, runs the preflight and the test plan, and holds the recovery steps. |
| WordPress VIP | Reviews the plan and the preflight results on request, and helps with recovery through VIP Support. |

At least one person with an [Org admin role or an App admin role](https://docs.wpvip.com/manage-user-access/vip-dashboard/org-roles/) for the application must be available for every step from the kill switch drill onward. Turning on the kill switch from the VIP Dashboard requires one of those roles.

For demonstration purposes, the `<app-name>` value `example-app` and the `<env>` values `develop` and `production` are used in the VIP-CLI command examples below. Read more about [how to target environments in VIP-CLI commands](https://docs.wpvip.com/vip-cli/target-environments/).

## Install the plugin

1. Follow [Install VIP SSO](install.md) to add the plugin to the site's repository.
2. Deploy to a non-production environment, such as develop. Do not deploy to production yet.
3. Confirm that the plugin loaded:

   ```
   vip @example-app.develop -- wp vip-sso status
   ```

   Before configuration, `config_present` shows `no`. That is expected.

If the site already signs in with another SAML plugin, read [Move from another SAML plugin](#move-from-another-saml-plugin) before deploying.

## Configure the develop environment

Settings that should not change by accident, and the secrets, belong in [VIP Dashboard environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/), under their `WPVIP_SSO_*` names. Environment variables apply without a code deployment and lock the matching fields on the settings screen. Read more in the [configuration reference](configuration-reference.md#set-values-from-vip-dashboard-environment-variables).

1. Set the identity provider. Either paste its metadata on the settings screen, as described in [Configure the identity provider](configure-identity-provider.md#add-the-identity-provider-metadata), or set it in environment variables. Enter each value at the prompt:

   ```
   vip @example-app.develop config envvar set WPVIP_SSO_IDP_ENTITY_ID
   vip @example-app.develop config envvar set WPVIP_SSO_IDP_SSO_URL
   vip @example-app.develop config envvar set WPVIP_SSO_IDP_SLO_URL
   vip @example-app.develop config envvar set WPVIP_SSO_IDP_CERT --from-file=idp-signing.crt
   ```

2. Set the role mapping and the default role, so that the first sign-ins get the intended roles. Read more about the format in [Map identity provider groups to roles](role-mapping.md).

   ```
   vip @example-app.develop config envvar set WPVIP_SSO_ROLE_MAP
   vip @example-app.develop config envvar set WPVIP_SSO_DEFAULT_ROLE
   ```

3. Optional: to sign requests to the identity provider or to accept encrypted assertions, add an SP certificate and key. Set both or neither: one without the other is ignored. Read more in [Signing, encryption, and certificate rotation](certificates.md#add-an-sp-certificate-and-key).
4. Leave **SSO Status** on **Display log-in link**, so that the WordPress login form keeps working while SSO is tested. Do not force SSO yet.

> **Warning**
> Bind existing administrator-level accounts before you turn SSO on, which this step does. In the default `strict` identity binding mode, an administrator-level account that an operator has not bound cannot sign in with SSO: the sign-in is refused with `unbound_privileged`. While SSO is configured and binding is strict, the VIP SSO settings screen shows a warning with the number of unbound accounts, and the warning goes away when the next count, which a binding change books, reaches zero. On a multisite network in network mode, the count covers the administrator-level accounts of every network site plus Super Admins, because a sign-in refuses an administrator of any network site that is not bound. Follow [Bind existing administrators before enabling SSO](#bind-existing-administrators-before-enabling-sso) before anyone signs in.

## Exchange metadata

1. Give the identity provider administrator the service provider (SP) values listed in [Configure the identity provider](configure-identity-provider.md#give-the-service-provider-details-to-the-identity-provider-administrator): the SP metadata URL, SP entity ID, assertion consumer service (ACS) URL, single logout URL, and NameID format.
2. Ask for the email address, first name, last name, and group attributes in each sign-in response, and confirm their names. Set the **Group attribute** and **Profile attributes** fields if the names differ from the defaults.
3. Tell the identity provider administrator that the identity provider must sign the response or the assertion in every sign-in response. VIP SSO refuses a sign-in that carries no verified signature covering the one assertion (since 0.15.0 a response signed only at the response level is accepted). If the identity provider encrypts assertions with AES-CBC, it must sign the response around the assertion, or VIP SSO refuses the sign-in; [Certificates and signing](certificates.md) lists the setting for common identity providers. Signing the response is recommended in every other case too.
4. Ask whether the identity provider requires the SAML HTTP-Artifact binding for sign-in responses. VIP SSO supports HTTP-POST only (see [Limitations](#limitations)). If artifact binding is required, plan an artifact-capable broker before going further.
5. Ask for the identity provider metadata XML, and use it in step 1 of the previous section if it was not used yet.

## Run the preflight

Run the preflight after every configuration change, and before each of the next steps:

```
vip @example-app.develop -- wp vip-sso preflight
```

The command ends with `Success: Ready:` when no check failed, or `Error: Not ready:` and exit status `1` when one did. Fix every `fail` before testing. Read every `warn`, and either fix it or record why it is acceptable for this site. To use the result in a script or a deploy pipeline, add `--format=json`, and check both the exit status and the `ready` field, as described in [Next steps](#next-steps). Read more about every check and the JSON format in [VIP SSO WP-CLI commands](wp-cli.md#wp-vip-sso-preflight).

| Check | What to do on a warning or failure |
|---|---|
| `kill_switch` | Turn off the [kill switch](kill-switch.md#turn-off-the-kill-switch). No other check runs while it is on. |
| `config` | Fix the reason in the message. `No identity provider is configured yet` means nothing was pasted on the settings screen and no identity provider values are set: complete [Configure the develop environment](#configure-the-develop-environment) first. A message that names missing settings, such as `VIP_SAML_IDP_CERT`, means only some of the identity provider values are set: set the rest, as `WPVIP_SSO_*` VIP Dashboard environment variables (`WPVIP_SSO_IDP_CERT` for `VIP_SAML_IDP_CERT`). `The SSO configuration could not be built: Invalid IdP XML metadata` means the pasted metadata or the metadata file is incomplete or is not valid XML. `The configured IdP metadata file cannot be read` means `VIP_SAML_IDP_METADATA_XML_PATH` (or a `wpsimplesaml_idp_metadata_xml_path` filter) points at a path with no file, or at a file the web server cannot read: fix the path or deploy the file. `The configured IdP metadata file cannot be used` means the value is not a local file path, such as an `https://` or `ftp://` URL: deploy the metadata file with the site's code and set its absolute path. A warning that `VIP_SAML_IDP_METADATA_XML_PATH` is ignored means SSO works from the other identity provider settings, but the file named in `detail.metadata_file` is not in use: deploy the file, or remove the setting so that nobody relies on it. A warning that the metadata saved on the settings screen (`sso_idp_metadata`), the file `VIP_SAML_IDP_METADATA_XML_PATH` points at, or the XML a `wpsimplesaml_idp_metadata_xml` filter callback returned (since 0.13.1) could not be parsed and is set aside means SSO works from the `VIP_SAML_IDP_*` settings alone (`detail.metadata_set_aside` names what was set aside): correct the metadata, or clear the field or remove the setting, so that removing the `VIP_SAML_IDP_*` settings later does not stop sign-in. A warning that the configuration was supplied by a `wpsimplesaml_config` filter means site code builds the whole SAML configuration itself, after VIP SSO found none, so VIP SSO's hardening does not apply: configure the identity provider in VIP SSO and remove that filter. |
| `config_sources` | If `VIP_SSO_CONFIG` is not an array, correct it in `vip-config/vip-config.php`. If a setting comes from a `VIP_SAML_*` server environment variable, set it as a `WPVIP_SSO_*` VIP Dashboard environment variable instead. A warning that a `vip_simple_saml_config_source` filter tried to turn off `VIP_SAML_WANT_ASSERTIONS_SIGNED`, `VIP_SAML_FORCE`, or `VIP_SAML_REJECT_UNSOLICITED` means site code supplies that value: the value is ignored, signed assertions stay required, and forced SSO set on the settings screen stays forced. Remove the filter, or, if turning the setting off is intended, set it as a `WPVIP_SSO_*` environment variable (for example `WPVIP_SSO_FORCE`). A warning that a `vip_simple_saml_config_source` filter tried to supply `VIP_SAML_NETWORK_MODE` means site code supplies it: a config source can never set network mode, so the value is ignored; set `WPVIP_SSO_NETWORK_MODE` as an environment variable instead. A warning that this site has its own SSO settings while network mode reads the empty network settings (`detail.site_settings`) means the settings were saved per site, as WP Simple SAML does when activated for each site: set `WPVIP_SSO_NETWORK_MODE` to `false`, or move the settings to Network Settings. A warning that a setting is empty or not a recognized value (`detail.ignored_values`) means a boolean setting holds something other than `true`, `1`, `yes`, `on`, `false`, `0`, `no` or `off`, often a typo or an empty Dashboard variable: the value is ignored and the default or the settings screen applies (for `VIP_SAML_ALLOW_VIP_SUPPORT`, VIP Support access stays off). Set it to `true` or `false`, or remove it. It applies to every boolean setting listed in [Boolean values that are not recognized](configuration-reference.md#boolean-values-that-are-not-recognized). |
| `idp_certificate` | Ask the identity provider administrator for the current signing certificate. Before a certificate expires, follow [Rotate the identity provider certificate](certificates.md#rotate-the-identity-provider-certificate). If only a fingerprint is configured, configure the certificate itself. A warning that the metadata lists signing certificates beyond the first that `VIP_SAML_IDP_CERT_NEW` does not name (`detail.extra_signing_certs` is how many) means an extra certificate that signs an account's first bind is recorded alone. Before anyone signs in, remove the extras from the metadata, or name the one the identity provider signs with in `VIP_SAML_IDP_CERT_NEW`, as described in [Extra signing certificates in metadata](certificates.md#extra-signing-certificates-in-metadata). |
| `idp_endpoints` | Use the `https://` sign-in URL from the identity provider metadata. Set the single logout URL so that signing out of WordPress also ends the identity provider session. |
| `sp_endpoints` | Confirm that the identity provider has the ACS URL in `detail.acs_url`, the one the configuration advertises. `detail.expected_acs_url` is the URL this plugin serves, `<site>/sso/verify` with no trailing slash; the two are the same unless a custom **SSO Base URL** is set, and a trailing slash alone is not a difference. A warning about a custom **SSO Base URL** (`detail.custom_sso_base`) means the ACS URL is on that base on purpose: confirm that the identity provider uses that ACS URL and that the URL reaches this site. When the warning says the base is on another host (`detail.custom_sso_base_host`), this site accepts assertions issued to that host, so confirm the host is yours and serves this site. A custom base fails outright when it does not use `https://` (outside local development), carries a user name or password before the host or any `@`, or is not an absolute URL; fix the **SSO Base URL** setting. A warning that the **SSO Base URL** is stored as an empty value is harmless (it is read as the default): save the field blank or run `wp option delete sso_sp_base` to clear it. Do not clear a custom **SSO Base URL** on a site where sign-in works, because that changes the ACS URL and the SP entity ID, and the identity provider then refuses the sign-in. A failure means the ACS URL matches neither this site nor the custom base: give the identity provider the URL in `detail.expected_acs_url`, which has no trailing slash. |
| `sp_keypair` | Set both `WPVIP_SSO_SP_CERT` and `WPVIP_SSO_SP_KEY` from the same key pair, or neither. Replace a certificate before it expires, and give the identity provider the new SP metadata. |
| `signature_policy` | VIP SSO requires, on every site, a verified signature on the response or the assertion that covers the one assertion (`detail.signature_mode` is `covering`, the default, and `detail.signature_floor` is always `true`). A warning means `VIP_SAML_WANT_ASSERTIONS_SIGNED` chose the strict `assertion` mode (the assertion itself must be signed) and code turned `wantAssertionsSigned` off, as named in `detail.source`: `code (wpsimplesaml_config filter)` for a `wpsimplesaml_config` filter at priority 11 to 19 (between the WP Simple SAML settings builder at 10, which replaces anything earlier, and VIP SSO's own at 20), `code (vip_simple_saml_settings filter)` for a `vip_simple_saml_settings` filter, `code (wpsimplesaml_config_late filter)` for a `wpsimplesaml_config` filter that runs after VIP SSO's own (priority above 20), or `code (filter)` for other code. A `vip_simple_saml_config_source` filter cannot lower a mode that a constant, `VIP_SSO_CONFIG` or an environment variable chose; its false value is the default mode and is accepted. A label that ends in `key removed)` means that code removed the setting altogether, so the php-saml library's default, off, applies; `php-saml default` means the setting is missing and no code layer was recorded, usually because VIP SSO's own `wpsimplesaml_config` filter was removed. The `assertion_signing_disabled` audit line usually names the same layer. When a later filter returns the value to what the setting decided, preflight names the setting and the audit line names the filter that changed it. Confirm with the identity provider administrator that every assertion is signed, then remove that override. A `detail.source` that ends in `ignored value)` means the variable, or a `vip_simple_saml_config_source` filter, supplies a value VIP SSO does not understand, such as a typo, so the stricter `assertion` mode applies: correct or remove the value. A failure that strict mode is off, or a warning that debug mode is on, means code in a `vip_simple_saml_settings` filter, or a `wpsimplesaml_config` filter after VIP SSO's own, changed the final SAML settings: remove that change. The `strict_mode_disabled` audit line names which. With strict mode off, the php-saml library does not check signed assertions, the destination, the audience, or the conditions of a sign-in response. Read more in [Signature policy options](certificates.md#signature-policy-options). |
| `crypto_posture` | Informational unless it warns. A SHA-1 signing or digest algorithm comes from code in a `vip_simple_saml_settings` filter: remove that change so that the default, SHA-256, applies. A SHA-1 certificate fingerprint means the identity provider is trusted by fingerprint: configure its signing certificate instead. Confirm that the encryption values in `detail` match what was agreed with the identity provider administrator. A warning about `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` means the escape hatch is on: have the identity provider sign the whole response or encrypt with AES-GCM, then remove it. A warning that `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` is not applied means the SP certificate and key are missing. A warning that a filter tried to turn off `wantAssertionsEncrypted` names the layer; remove that code. A warning that `VIP_SAML_REJECT_UNSOLICITED` is on with no persistent object cache (since 0.13.1) means the sign-in start cap and the hourly audit line limits do not apply: every VIP Platform environment has a persistent object cache, so this shows on another environment, such as a local one, where you can leave it or add a cache. |
| `role_map` | If `VIP_SAML_ROLE_MAP` is not valid JSON, correct it: until then it is ignored. Correct each role named in `detail.missing_roles`. Confirm that every group in `detail.privileged_groups` should give administrator access, and that the default role is not an administrator role. With `VIP_SAML_NETWORK_MODE` set to `false`, or on a single site, remove the `superadmin` entry of each group in `detail.superadmin_ignored_groups`: it is ignored there. On a multisite in per-site mode, `detail.super_admins` is the number of Super Admins; role mapping never revokes Super Admin in that mode, so review the list with `wp super-admin list`. |
| `force_sso` | Before forcing SSO, decide whether [VIP Support access](force-sso.md#vip-support-access) stays on. With it off, VIP Support cannot sign in while SSO is forced. |
| `jetpack_sso` | Jetpack's **Log in with WordPress.com** module signs a user in without the identity provider, and by default it matches a WordPress.com account to a user by email address. Turn off email matching: return `false` from the `jetpack_sso_match_by_email` filter with `add_filter( 'jetpack_sso_match_by_email', '__return_false' );`, define `WPCC_MATCH_BY_EMAIL` as `false`, or turn off the email matching option in the Jetpack settings. A user already linked to a WordPress.com account can still sign in that way. To refuse the sign-in on a site that is not forced, return `true` from the `vip_sso_refuse_jetpack_sso` filter, or turn the module off in Jetpack. Forced SSO refuses it already. Read more in [Force SSO](force-sso.md#what-forced-sso-closes). |
| `jetpack_connection` | A warning that users have a WordPress.com account linked through Jetpack lists their IDs in `detail.user_ids`. WordPress.com can act as each of them on the site without the identity provider. Disconnect users who do not need the link with `wp jetpack disconnect user <ID>`. On a forced site, the message names the filter that keeps the link open: remove `vip_sso_allow_alt_auth_when_forced`, or stop returning `true` from `vip_sso_allow_jetpack_user_token` for those users. On a site that is not forced yet, forcing SSO refuses the link. A warning that the connection is owned by an account other than the VIP connection owner means WordPress.com can act as that administrator whatever the SSO setting, and removing the administrator from the identity provider does not end it: ask VIP Support to move the connection to the VIP connection owner before the administrator is offboarded. See [Offboard an administrator](#offboard-an-administrator). Read more in [Force SSO](force-sso.md#what-forced-sso-closes). |
| `vip_support` | Informational. Confirm that the value is the one the site decided on. |
| `two_factor` | Find the code named in the message. It can give every session, including password sign-ins, an exemption from the platform's two-factor enforcement. If two-factor after SSO is on, it fails when Two Factor is not available: restore Two Factor or turn the setting off. Read more in [SSO and two-factor authentication](two-factor.md). |
| `dashboard_sync_removed` | A warning means a `VIP_SAML_DASHBOARD_*` setting is still set. VIP SSO 0.12.0 removed VIP Dashboard sync, so the setting is ignored. Delete it from `vip-config/vip-config.php`, `VIP_SSO_CONFIG`, and the environment variables, and if a token was set, revoke it in the VIP Dashboard (the message says so only when a token setting is left over). When nothing else forces SSO, the message also tells you to set `VIP_SAML_FORCE` yourself. The check never prints a value. Read more in [Removed settings](configuration-reference.md#removed-settings). |
| `identity_binding` | A warning that administrator-level accounts are not bound lists their user IDs (on a multisite in network mode, the accounts that are administrators of any network site and the Super Admins): bind them, as described in [Bind existing administrators before enabling SSO](#bind-existing-administrators-before-enabling-sso). With `strict`, the default, those accounts are refused at the SSO sign-in until you do. `detail.scope` is `network` when the whole network was counted, however many sites it has. A warning that the count reached its 120-second budget means the live count stopped before the last site of the network (`detail.census_complete` is `false`, with `detail.sites_examined` and `detail.sites_total`): bind the accounts it lists, then read the settings screen, whose job pages the rest of the network without that budget. The command counts live. The [preflight ability](preflight-ability.md) reads the stored count instead, and says so in `detail.census_source` (`live` for the command, `snapshot` for the ability) and `detail.computed_at`. A warning that binding is `off` means `VIP_SAML_IDENTITY_BINDING` or `WPVIP_SSO_IDENTITY_BINDING` is set to `off`: remove it unless the site decided to run without binding. A warning that the service provider requests a transient NameID means administrator-level accounts cannot sign in with SSO: ask the identity provider administrator to send a persistent or email address NameID and set `VIP_SAML_NAMEID_FORMAT` to match. Read more in [Choose the NameID](configure-identity-provider.md#choose-the-nameid). |
| `replay_store` | A failure means a replay protection table is missing, cannot be queried, or failed the installer's self-test. Until it passes, every sign-in response and logout request is refused. Run `wp vip-sso install-tables` (add `--force` after a failed self-test), then run the preflight again. A warning means expired replay claims older than a day are still stored, so the hourly purge is not running: check that WP-Cron runs and that `vip_sso_purge_replay_records` is scheduled. Read more in [`wp vip-sso install-tables`](wp-cli.md#wp-vip-sso-install-tables). |
| `back_channel_logout` | Informational. Confirm that it matches the identity provider: if the identity provider sends back-channel (SOAP) sign-out requests, it must be `enabled`, which needs identity provider metadata that lists a SOAP single logout service. See [Configure the identity provider](configure-identity-provider.md). |

## Bind existing administrators before enabling SSO

An account that already exists is found by its email address, and then VIP SSO checks that the sign-in comes from the identity the account is bound to. In the default `strict` mode, an administrator-level account is not bound by a sign-in: otherwise, whoever signed in first with its email address would become that administrator. An operator binds each existing administrator first. Accounts that SSO creates are bound when they are created, so a site whose administrators will all be created by SSO needs no step here. Read more in [Bind accounts to the identity provider](configure-identity-provider.md#bind-accounts-to-the-identity-provider).

Do this on each environment before anyone signs in with SSO, and again before forcing SSO. The VIP SSO settings screen, in Settings or in Network Settings, also shows a warning while binding is strict and SSO is configured. On a site the screen is Settings > General; in network mode it is Network Settings. The warning gives the number of administrator-level accounts that cannot sign in with SSO yet and names the two `wp vip-sso bind` commands. Its last line points to this section as plain text, not a link. It lists no account names or IDs: run the preflight for those. The count is the census: a cron job counts the accounts and keeps the result as a snapshot, and the screen reads that snapshot and never counts, so loading it runs no counting statement however large the network. In network mode the count covers administrator-level accounts of any network site plus Super Admins, so it does not depend on which site you run the preflight on or which site shows the warning. It includes an account that is administrator-level only through a capability granted to that user directly, such as `manage_options`, because a sign-in refuses it too. The job reads the sites 200 at a time, the main site first, so the network can have any number of sites, and it examines at most 20,000 role rows (one for each site an account is an administrator of) in all. Until the first count has finished, the screen says "VIP SSO is counting administrator-level accounts that are not bound." and names `wp vip-sso preflight`, which counts live. After a change that can alter the count, the screen shows the previous number with "Updating." until the job has counted again. The job is booked 60 seconds out, so a burst of changes is counted once. The changes are: a binding written, removed, approved or used up for an administrator-level account, a role change with an administrator-level role on either side, a capabilities row written with an administrator-level role or capability granted (a direct grant, or a role written straight into the row by an importer or `wp user meta update`), a Super Admin granted or revoked, an account deleted or removed from a site, and a site created or deleted. A direct grant that is removed is not seen by any of these, so a count older than 24 hours is shown as out of date and is counted again. A count that could not be finished is never shown as none. When it found no unbound account but did not finish, or a read failed, the screen says "VIP SSO could not finish counting administrator-level accounts that are not bound." and names `wp vip-sso preflight` for a live count. When it found some, it adds "N of M sites examined so far." while the job is still paging, says the number may be low when a read failed, and says "More administrator-level accounts may exist than were examined." when a limit was reached (`detail.truncated` is `true`, with `detail.more_accounts` for role rows), so the number is a lower bound. `wp vip-sso preflight` and `wp vip-sso bindings` always count live, with a budget of 120 seconds, and write nothing. Read more in [Unbound administrator warning](settings.md#unbound-administrator-warning).

1. Run the preflight and read the `identity_binding` check:

   ```
   vip @example-app.develop -- wp vip-sso preflight
   ```

   While administrator-level accounts are unbound, the check is a warning that lists them:

   ```
   identity_binding   warn   2 administrator-level account(s) are not bound to an SSO identity and cannot sign in with SSO until an operator binds them: wp vip-sso bind <user> --next-sign-in or --name-id. IDs: 1, 12.
   ```

2. For each listed account, choose one:

   - **Approve the next sign-in.** Run `wp vip-sso bind <user> --next-sign-in`, then ask the person to sign in with SSO right away. The account is bound to whatever NameID arrives. The approval lasts 15 minutes by default (`--window=<minutes>` changes it, up to 1,440) and ends when it is used. Anyone whose sign-in response matches the account can use it, so ask the person first.

     ```
     vip @example-app.develop -- wp vip-sso bind 12 --next-sign-in
     ```

   - **Bind an exact NameID.** Run `wp vip-sso bind <user> --name-id=<value>`, with the NameID the identity provider sends for that person, and `--format=<uri>` when it is not the site's `VIP_SAML_NAMEID_FORMAT`. This opens no window for anyone else. The value must match the identity provider's, capital letters included, so use `--next-sign-in` when unsure.

     ```
     vip @example-app.develop -- wp vip-sso bind 12 --name-id=pat@example.com
     ```

   `<user>` is a user ID, an email address, or a login name. WP-CLI does not use the WordPress sign-in, so these commands work with SSO forced and with nobody able to sign in to WP Admin. If a command answers `Busy, retry`, a sign-in of that account or another command was changing it at that moment and nothing was written: run it again in a few seconds. (The one exception is a command that itself stalled past its lock: it may have written part of its change, and running it again completes it. A late `bind --name-id` can also leave an approval from an earlier `--next-sign-in` in place, which `bind <user> --replace --name-id=<value>` removes.) An account bound with `--name-id` records the identity provider's certificates at its first sign-in. If that sign-in is refused with `binding_busy`, the person signs in again.

3. Run the preflight again. `identity_binding` passes when every administrator-level account is bound. List the accounts with `wp vip-sso bindings --status=bound`.
4. Optional: review accounts that signed in with an earlier version of VIP SSO with `wp vip-sso bindings --status=legacy`. Those versions replaced the stored identity at every sign-in, so a `legacy` binding may belong to the last person who signed in, not the account's owner. `unbind` it or `bind --replace` it for any administrator you doubt. A binding recorded before 0.6.1 that the removed migration never indexed has no logout index row. At its next sign-in VIP SSO settles the claim on its NameID before it writes the row: if another account holds that NameID, the binding is removed and the sign-in is refused (`identity_mismatch`, `binding_duplicate`) until you rebind the account with `bind --replace --next-sign-in`.
5. To defer binding, set `WPVIP_SSO_IDENTITY_BINDING` to `first-login` in the VIP Dashboard so administrators bind at their first sign-in, or to `off` for no binding checks. Choose to make the change available immediately, or it takes effect at the next deployment. Both leave `identity_binding_relaxed` audit lines. Remove the variable once the administrators are bound.

For administrators, prefer a persistent NameID, or an identity provider that releases a stable subject attribute for a transient one, over the email address NameID: a binding to an email address does not stop a new person who is given the same mailbox. Read more in [Choose the NameID](configure-identity-provider.md#choose-the-nameid).

## Test sign-in

Test with real identity provider accounts, in a private browser window for each account, on the non-production environment.

1. **A non-administrator test account first.** Select **SSO Login** on the login screen and sign in at the identity provider. Confirm that the browser returns to the site signed in, that the account has the expected email address and name, and that it has the role its groups map to.
2. **Role mapping.** Move the test account to another group in the identity provider, sign in again, and confirm that the role changed. Remove it from every mapped group and confirm that it gets the default role.
3. **An administrator account.** Sign in with an account in a group mapped to an administrator role, and confirm the role. If the account already existed before SSO, bind it first, or the sign-in is refused with "This sign-in could not be matched to an account." and an `identity_refused` audit line with `reason` `unbound_privileged`. On a multisite network, confirm Super Admin only for the groups mapped to `superadmin`.
4. **Sign out.** Select **Log Out** in WordPress. With a single logout URL configured, the identity provider session ends too: a new **SSO Login** asks for credentials again.
5. **Single logout from the identity provider.** If the identity provider can end sessions from its admin console, end the test account's session there, and confirm that the WordPress session is ended as well.
6. **Only with `VIP_SAML_REJECT_UNSOLICITED` on: the assertion names the request.** Sign in from the site's login link and confirm it works. The identity provider must put an `InResponseTo` attribute, equal to the response's, in the assertion's bearer `SubjectConfirmationData` (Keycloak does for a sign-in the site started). If it does not, every sign-in is refused with an `unbound_assertion` audit line; fix the identity provider, or leave the setting off. See [Refuse sign-in responses the site did not ask for](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for).
7. **The login form still works.** With **Display log-in link**, sign in with a local WordPress account. This is the account used for recovery later.

If a step fails, read [Troubleshoot VIP SSO](troubleshooting.md). If the sign-in page shows `The Assertion of the Response is not signed and the SP requires it`, or the audit log records `sign_in_response_refused` with `error` set to `no_signed_assertion`, the site is set to the strict `assertion` mode (`VIP_SAML_WANT_ASSERTIONS_SIGNED` is `true`) and the identity provider is not signing the assertion. Ask the identity provider administrator to turn on assertion signing for the application, or remove the setting to accept a signature on the response. If the refusal is `signature_not_covering_assertion`, read [Troubleshoot SSO sign-in](troubleshoot-sign-in.md#the-sign-in-response-could-not-be-accepted-signature-does-not-cover-the-assertion).

## Practice the kill switch

Practice turning SSO off from outside WordPress before forcing it, so the recovery path is known to work and the person who runs it has done it once.

1. Turn on the kill switch, as described in [Kill switch](kill-switch.md#turn-on-the-kill-switch):

   ```
   vip @example-app.develop config envvar set WPVIP_SSO_KILL_SWITCH
   ```

   Enter `true` at the prompt, and make the change available immediately.

2. Run the preflight. `kill_switch` shows `fail`, every other check shows `skip`, and the command exits with status `1`.
3. Open the login screen in a private browser window. The **SSO Login** button is gone, and a local account can sign in with its password. Open `/sso/login/`: it answers `Single sign-on is turned off on this site.`
4. Set `WPVIP_SSO_KILL_SWITCH` to `false`, or remove it, and make the change available immediately. The kill switch stays on while any source turns it on, so a `VIP_SAML_KILL_SWITCH` constant set to `true` in code keeps it on; preflight names the source.
5. Run the preflight again and confirm `Success: Ready:`.

Record how long the drill took and who ran it.

## Force SSO

1. Run the preflight and confirm that no check fails and that every warning is understood. `identity_binding` should pass: an unbound administrator-level account cannot sign in with SSO once SSO is forced.
2. Find integrations and scripts that sign in with application passwords or XML-RPC. Forced SSO closes both. Read more in [Force SSO](force-sso.md#what-forced-sso-closes).
3. Confirm that a person who can turn on the kill switch is available.
4. Force SSO from the settings screen, or set `WPVIP_SSO_FORCE` to `true`. Read more in [Force SSO](force-sso.md#enable-forced-sso).
5. In a private browser window, open `/wp-admin/`. The browser goes to the identity provider. Sign in with the non-administrator test account, then with an administrator account.
6. Run the preflight again.

## Production cutover checklist

Repeat the installation, configuration, metadata exchange, and test plan on production with production's own identity provider application. Before forcing SSO on production, confirm each item:

- [ ] `wp vip-sso preflight` on production exits with status `0`, and every warning has a recorded decision.
- [ ] The identity provider application for production uses production's SP entity ID and ACS URL, not those of a non-production environment.
- [ ] `idp_certificate` and `sp_keypair` show more than 30 days to expiry, and someone owns the next rotation.
- [ ] The groups in `role_map` `detail.privileged_groups` are exactly the groups that should administer the site.
- [ ] The test plan passed on production with **Display log-in link**.
- [ ] The kill switch drill was run, and a person who can turn on the kill switch is available during the cutover.
- [ ] A local administrator account exists with a strong, unique password, stored in the team's password manager and never in tickets, chat, or this checklist, and with two-factor authentication set up. Its owner is recorded. It is the account used after turning on the kill switch.
- [ ] Integrations that use application passwords or XML-RPC have another way in, or are known to stop.
- [ ] `identity_binding` passes: every administrator-level account is bound, and each administrator signed in with SSO once on production.
- [ ] `jetpack_sso` passes, or the warning has a recorded decision: Jetpack's **Log in with WordPress.com** is off, matches no accounts by email address, or is refused.
- [ ] `jetpack_connection` passes, or the warning has a recorded decision: users who do not need a linked WordPress.com account are disconnected, and the Jetpack connection is owned by the VIP connection owner.
- [ ] The VIP Support access decision is recorded.
- [ ] Users know when the change happens and where to get help.

Then follow [Force SSO](#force-sso) on production.

## Offboard an administrator

When an administrator leaves, do these steps before removing the account from the identity provider or from the site:

1. Run `wp vip-sso preflight` and read `owner_login` in the `detail` of the `jetpack_connection` check. If this administrator owns the Jetpack connection, ask VIP Support to move it to the VIP connection owner. The connection owner is not refused while SSO is forced, so the identity provider cannot end that access, and a site administrator can move the connection to their own linked WordPress.com account at any time.
2. If the administrator has a linked WordPress.com account but does not own the connection, run `wp jetpack disconnect user <ID>`.
3. Remove the account from the identity provider, then from the site.

Read more in [Force SSO](force-sso.md#what-forced-sso-closes).

## Roll back

1. **Turn on the kill switch.** Set `WPVIP_SSO_KILL_SWITCH` to `true` and make the change available immediately. SSO stops at once, the login form returns, and no deployment is needed. Sign in with the local administrator account, using the password from the team's password manager. Read more in [Kill switch](kill-switch.md).
2. **Fix the cause and test again**, then turn off the kill switch. Most rollbacks end here.
3. **Deactivate the plugin** only to remove VIP SSO from the site. Deactivate it, or remove it from the `client-mu-plugins/` directory, and deploy. Accounts that SSO created stay, with the role they had at their last sign-in and a random password. Send a password reset to any account that needs to sign in with a password:

   ```
   vip @example-app.production -- wp user reset-password exampleuser
   ```

   The settings stay in the database and are used again if the plugin is reactivated.
4. **Return to VIP SSO 0.6.0** only if you must. Redeploy 0.6.0; no data needs cleaning up. Before 0.6.1, a sign-in replaced an account's stored identity, so 0.6.0 can overwrite the bindings made since. After you upgrade again, run `wp vip-sso bindings --status=all` and `bind --replace` or `unbind` any administrator whose binding no longer matches the identity provider. To get the 0.6.0 behavior without redeploying, set `WPVIP_SSO_IDENTITY_BINDING` to `off`.

   Returning from 0.7.0 to 0.6.1 needs no data cleanup either: 0.6.1 ignores the short-lived sign-in records of `VIP_SAML_REJECT_UNSOLICITED`, which expire after 10 minutes, and the setting has no effect there. Two 0.7.0 protections end with it: the refusal of unsolicited sign-in responses, and the rule that a `vip_simple_saml_config_source` filter cannot turn off signed assertions or forced SSO.

   Returning from 0.7.1 to 0.7.0 needs no data cleanup: 0.7.0 reads the single logout records 0.7.1 writes, which add the signed-out user's ID after the expiry, and they expire within an hour. One 0.7.1 protection ends with it: a single logout response again ends the session of whoever opens it, not only the session of the user who signed out.

   Returning from 0.8.0 to 0.7.1 needs no data cleanup. 0.7.1 treats the replay records 0.8.0 writes, which add a random value after the old one, as already used, so a sign-in response or logout request accepted on 0.8.0 is still refused as a replay. A single logout started on 0.8.0 and answered on 0.7.1, at most an hour later, ends no session; the user who started it is already signed out of the site where they started. `VIP_SAML_ALLOW_SHA1` and `VIP_SAML_ALLOW_MISSING_AUDIENCE` have no effect on 0.7.1; remove them before upgrading again unless the site still needs them. `wp vip-sso preflight` reports 17 checks on 0.7.1 instead of 19, without `jetpack_connection` and `replay_store`, so a deploy gate that expects those two IDs needs to accept their absence. These 0.8.0 protections end with it: the refusal of SHA-1 signatures and of assertions with no audience or recipient, the uniform refusal message on unencrypted sign-ins, the refusal of sign-in responses posted to `/sso/login/`, the affected-row check on replay records, the removal of `wp simple-saml response`, and the refusal of Jetpack user-token requests while SSO is forced. On a network with `VIP_SAML_NETWORK_MODE` set to `false`, the per-site identity provider protections end too: any site's identity provider can again sign in to, and sign out, an account bound under another site's identity provider, and any site administrator can again change the site's identity provider settings, with no audit line. Prefer the kill switch or `wp vip-sso bind` to a rollback there. 0.7.1 ignores the `_vip_saml_name_id_idp` and `_vip_saml_bind_next_idp` user meta and does not remove them when it unbinds or rebinds an account, so when you upgrade to 0.8.0 again, run `wp vip-sso bind <user> --replace --next-sign-in --url=<site>` for every account that was bound, unbound, or rebound while 0.7.1 ran, give again any approval given on 0.7.1, and check each site's identity provider settings.

## Move from another SAML plugin

Before installing VIP SSO on a site that signs in with another SAML plugin, record from the current setup: the identity provider application in use, its SP entity ID and ACS URL, the attribute names it sends, and how roles are assigned today.

- **Deploy the switch as one change.** Remove or deactivate the other SAML plugin in the same deployment that activates VIP SSO, on a non-production environment first. Two SAML plugins that both handle the login screen conflict.
- **Update the identity provider application.** VIP SSO receives sign-in responses at `/sso/verify`, with no trailing slash. Give the identity provider administrator the new ACS URL and single logout URL. To keep the existing SP entity ID, set `WPVIP_SSO_SP_ENTITY_ID` to it.
- **Existing accounts are matched by email address.** Confirm that the identity provider sends the same email addresses that the WordPress accounts have. The sign-in is refused unless the address is the account's address, ignoring case and surrounding spaces, and an address that only looks the same to the database, such as one with an accent, is refused. The first sign-in then binds a non-administrator account to its NameID, and an operator binds each existing administrator-level account first (see [Bind existing administrators before enabling SSO](#bind-existing-administrators-before-enabling-sso)). The address still decides which account a person reaches, so it must be unique to one person, controlled by the organization, not editable by the user, and verified. Read more about the [requirements for the email address](configure-identity-provider.md#requirements-for-the-email-address).
- **Roles follow the new mapping.** With role management on, roles are set again at every SSO sign-in. Set the role mapping before the first sign-in, or existing users can get the default role.
- **Two-factor enforcement may change.** Read [SSO and two-factor authentication](two-factor.md): administrators who sign in with a password can be asked to set up a second factor. Require MFA at the identity provider first. Requiring a WordPress second factor after SSO is optional and off by default; read [Two-factor after SSO](two-factor.md#two-factor-after-sso) before you turn it on, because it ends every current SSO session.

Then continue from [Configure the develop environment](#configure-the-develop-environment).

### From the WP Simple SAML plugin

VIP SSO bundles the WP Simple SAML plugin by Human Made (`humanmade/wp-simple-saml`) and configures it. A site that uses WP Simple SAML directly moves to VIP SSO like this. Read [Migrate from WP Simple SAML](migrate-from-wp-simple-saml.md) first: it lists what carries over (including the multisite case, where the settings can be stored per site), what behaves differently, the order of the deployment, and how to roll back.

1. Remove WP Simple SAML from the repository, including its Composer requirement and any loader file in `client-mu-plugins/`, in the same change that adds VIP SSO. The two cannot run together: both define the same functions, and the site fails to load.
2. Deploy to a non-production environment. VIP SSO reads the same **SSO Configuration** settings that WP Simple SAML saved, including the pasted identity provider metadata and **SSO Status**. Two exceptions: on a multisite where WP Simple SAML kept its settings per site, set `VIP_SAML_NETWORK_MODE` to `false` first, or VIP SSO reads the empty network settings and every sign-in fails; and a stored **SSO Status** of **Force Redirect** forces SSO from the first request, with every unbound administrator-level account refused. Read [What carries over](migrate-from-wp-simple-saml.md#what-carries-over) and [Choose the SSO Status for the first deployment](migrate-from-wp-simple-saml.md#choose-the-sso-status-for-the-first-deployment).
3. Review custom code that uses `wpsimplesaml_` filters or the `HumanMade\SimpleSaml` namespace. It keeps running, but VIP SSO sets several of the same values, such as roles, attributes, and the final SAML settings, so test that each customization still has its effect.
4. The ACS URL and SP entity ID do not change, because the same code serves them. Run the preflight and confirm that `sp_endpoints` passes. A site that set a custom **SSO Base URL** gets a warning instead: keep that setting, and confirm that the identity provider uses the ACS URL in `detail.acs_url`. If the check fails on that base (plain `http://`, a user name or password in the URL, or not an absolute URL), correct the setting to the same host over `https://` and update the identity provider to match.
5. Continue with the [test plan](#test-sign-in).

## Next steps

- [Rotate the identity provider certificate](certificates.md#rotate-the-identity-provider-certificate) before it expires. `wp vip-sso preflight` warns 30 days ahead.
- Add `wp vip-sso preflight --format=json` to the deploy pipeline, and stop a deployment unless the command exits with status `0` **and** its JSON output has `"ready": true`. Check both, so that the gate stays closed if an exit status is lost on the way back from VIP-CLI or the output cannot be read.

  Running the command from a pipeline needs a VIP-CLI token that can run WP-CLI commands on the environment, and that token can run any WP-CLI command there, including creating users. Treat it as a production credential: give it the least access that works, keep it in the CI system's secret store, and keep the pipeline's logs private.
- Review the [audit log](audit-log.md) after the cutover for refused sign-ins.
