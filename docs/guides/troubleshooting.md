# Troubleshoot VIP SSO

This page helps site administrators diagnose and fix **VIP SSO** problems, from a full lockout under forced single sign-on (SSO) to individual sign-in errors. For the messages users see and what to tell them, read [Troubleshoot SSO sign-in](troubleshoot-sign-in.md).

> **Prerequisites**
> - [VIP-CLI](https://docs.wpvip.com/vip-cli/) is installed and up to date, and the user can run WP-CLI commands on the environment.
> - Some fixes require deploying code to the site's wpcomvip GitHub repository or managing the environment's [environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/).

For demonstration purposes, the `<app-name>` value `example-app` and the `<env>` value `production` are used in the VIP-CLI command examples below, because these fixes usually target production. Read more about [how to target environments in VIP-CLI commands](https://docs.wpvip.com/vip-cli/target-environments/).

## Start with the status command

The status command reports the site's service provider (SP) entity ID and assertion consumer service (ACS) URL, along with the rest of the configuration.

```
vip @example-app.production -- wp vip-sso status
```

Check `kill_switch`, `config_present`, `config_valid`, and `force_sso` first. A `config_valid` value that starts with `NO:` gives the reason. Read more about each row in [VIP SSO WP-CLI commands](wp-cli.md). In WP Admin, the **SSO Config validation** row in the **SSO Configuration** section reports the same state. For example, identity provider metadata that was pasted incompletely shows **Passed config: No** and **Valid config: Invalid IdP XML metadata**.

![The SSO Config validation row showing Passed config: No and Valid config: Invalid IdP XML metadata. The pasted metadata is covered by a gray box.](images/troubleshooting-1-invalid-config.png)

*Example screenshot of the SSO Config validation row with identity provider metadata that is not valid.*

Then search the environment's [Runtime Logs](https://docs.wpvip.com/logs/runtime-logs/) for `vip-sso` to find [audit lines](audit-log.md) and configuration warnings.

## Locked out under forced SSO

Nobody can sign in to WP Admin because SSO is forced and the identity provider (IdP) is down, has changed its certificate, or rejects the site. VIP SSO has no bypass inside WordPress, so recovery happens from outside it. Choose the first option that applies.

**SSO is forced from the settings screen.** `wp vip-sso status` shows `force_sso` as `yes`, and `VIP_SAML_FORCE` is not set in code or `VIP_SSO_CONFIG`. Change **SSO Status** back to **Display log-in link** with WP-CLI. The change applies immediately, with no deployment. On a single site:

```
vip @example-app.production -- wp option update sso_enabled link
```

On a multisite network in network mode:

```
vip @example-app.production -- wp site option update sso_enabled link
```

**The kill switch is connected to an environment variable.** Turn on the [kill switch](kill-switch.md#turn-on-the-kill-switch). This turns off all SSO behavior, whatever forces it. While it is on, every WP Admin screen shows a red **VIP SSO kill switch is ON.** banner to administrators.

![A red notice at the top of WP Admin that reads VIP SSO kill switch is ON, followed by an explanation that local login is active.](images/kill-switch-1-banner.png)

*Example screenshot of the kill switch banner in WP Admin.*

**SSO is forced by `VIP_SAML_FORCE` or `VIP_SSO_CONFIG`, and no kill switch connection exists.** Add `define( 'VIP_SAML_KILL_SWITCH', true );` to `vip-config/vip-config.php` and deploy it.

After recovery:

1. Sign in with a local account that has a known password. Accounts created by SSO have a random password. To send a password reset email to an account, run:

   ```
   vip @example-app.production -- wp user reset-password exampleuser
   ```

2. Fix the cause, using the sections below.
3. Test an SSO sign-in in a private browser window with **Display log-in link** before forcing SSO again, or turning off the kill switch.

> **Caution**
> While the kill switch is on or SSO is optional, the WordPress login form is open. Keep the recovery window short, and remove the `VIP_SAML_KILL_SWITCH` constant or the `WPVIP_SSO_KILL_SWITCH` environment variable when SSO works again.

## /sso/metadata returns a 404 error

The site's stored rewrite rules do not include the `/sso/` endpoints. Since 0.15.2 each site checks its own stored rules on its next request and, when the `sso` rule is missing, flushes them once per plugin version and writes a `sso_rewrite_healed` audit line, so this no longer follows activation or network activation. If the 404 error stays, a cache outside WordPress may still serve the old rules, or the site already healed once on this version. Flush the rewrite rules:

```
vip @example-app.production -- wp rewrite flush
```

The SP metadata does not need an identity provider: an unconfigured site serves it. If `/sso/metadata` shows `Invalid SSO settings. Contact your administrator.` instead of a 404 error, the endpoint is routed but the service provider configuration is not valid, for example an SP certificate or key that cannot be read. Run `wp vip-sso status` to find out which. While the [kill switch](kill-switch.md) is on, every `/sso/` path shows `Single sign-on is turned off on this site.` instead.

## Certificate changes and signature errors

Sign-ins fail with "The sign-in response could not be accepted." and HTTP status 400. The browser never shows the reason, because the Security Assertion Markup Language (SAML) library's text quotes the site's configuration. Search the environment's [Runtime Logs](https://docs.wpvip.com/logs/runtime-logs/) for `sign_in_response_refused`: a signature error is `error` `invalid_signature`. Read more in [Sign-in refusal codes](audit-log.md#sign-in-refusal-codes).

The identity provider is signing with a certificate the site does not trust, most often because the identity provider rotated its certificate. The SAML library does not check certificate expiry dates, so an expired certificate does not cause this error by itself. It appears when the identity provider starts signing with a new certificate.

Add the new certificate by following the steps to [rotate the identity provider certificate](certificates.md#rotate-the-identity-provider-certificate). If SSO is forced and nobody can sign in, first follow the steps for a lockout.

If `error` is `no_signature_found`, the identity provider sends a response with no signature on the response or on the assertion. Ask the identity provider administrator to sign the response or the assertion. A response signed only at the response level is accepted since 0.15.0, unless `VIP_SAML_WANT_ASSERTIONS_SIGNED` is `true`; see [Signature policy options](certificates.md#signature-policy-options).

## A sign-in is refused as not matched to an account

A person sees `This sign-in could not be matched to an account.` with HTTP status 400. The message is the same for every cause, on purpose, so it tells a stranger nothing about the account. On a site with assertion encryption on, the message is "The sign-in response could not be accepted." instead. The reason is only in the audit log.

1. Search the environment's [Runtime Logs](https://docs.wpvip.com/logs/runtime-logs/) for `identity_refused`. The line carries `reason`, an optional `detail`, the `mode`, and the `user_id` of the account the sign-in matched. It never carries the email address or the NameID.
2. Find the account: `vip @example-app.production -- wp user get <user_id> --fields=ID,roles`.
3. Use the row for the `reason`:

| `reason` | Fix |
|---|---|
| `unbound_privileged` | The account is administrator-level and no operator has bound it. Run `wp vip-sso bind <user_id> --next-sign-in` and have the person sign in at once, or `wp vip-sso bind <user_id> --name-id=<value>` with the exact NameID. With `detail` `approval_expired`, an earlier approval ran out: run the command again. |
| `idp_cert_mismatch` | The account's binding records another signing certificate of the identity provider. If the identity provider rotated its certificate without `VIP_SAML_IDP_CERT_NEW`, run `wp vip-sso bind <user_id> --replace --next-sign-in`. Read more in [Rotate the identity provider certificate](certificates.md#rotate-the-identity-provider-certificate). |
| `identity_mismatch` | The account is bound to a different NameID. Decide whether the person is the account's owner. If the identity provider changed (a new application, or a new NameID format), run `wp vip-sso bind <user_id> --replace --next-sign-in`. If the binding belongs to someone else, run `wp vip-sso unbind <user_id> --yes` and end that account's sessions with `wp user session destroy`. |
| `identity_mismatch` with `detail` `name_id_format` | The account holds a binding and the sign-in carried a transient-format NameID. Ask the identity provider administrator to send the persistent or email address NameID the account was bound with, or `unbind` the account so it signs in unbound. |
| `identity_mismatch` with `detail` `binding_busy` | Another request was changing the account's binding at the same moment, or this sign-in had to record something with a bound account and could not take the lock, or it ran past its lock's deadline. Nothing was written for the sign-in, except by one that ran past its deadline: what it had written by then is settled under a fresh lock. Have the person sign in again; a stuck lock clears itself after 30 seconds. |
| `identity_unbindable` | The sign-in has no NameID, or an administrator-level account signed in with a transient NameID. Ask the identity provider administrator to send a persistent or email address NameID, and set `VIP_SAML_NAMEID_FORMAT` to match. |
| `email_mismatch` | The email address differs from the account's address. Read more in [Troubleshoot SSO sign-in](troubleshoot-sign-in.md#this-sign-in-could-not-be-matched-to-an-account). |

Read more about every reason in [Identity refusal reasons](audit-log.md#identity-refusal-reasons). A person refused within seconds of a `bind` can try again after a minute: on a site with database replicas, a read right after the write can briefly still see the old state.

To let administrators through while you work, set `WPVIP_SSO_IDENTITY_BINDING` to `first-login` (administrators bind at their first sign-in) or `off` in the VIP Dashboard. When you choose to make the change available immediately, that needs no deployment, and the setting leaves `identity_binding_relaxed` audit lines. Remove it afterwards. Nobody who can reach WP-CLI is locked out by binding, because `bind` does not use the WordPress sign-in.

## Replayed sign-in responses

A user sees `This sign-in response has already been used. Start the login again.` with an HTTP 403 status, and the log shows an `assertion_replayed` audit line.

Each sign-in response is accepted once, and VIP SSO remembers a hash of its ID in its replay table (one table for the whole network) until 60 seconds after the response can no longer be accepted, and for at least 60 seconds. A response the identity provider made valid for a long time is remembered that long, up to the year 2106; a response valid beyond that is refused. Posting the same response several times at once gets it accepted once; the other copies are refused. A repeat usually comes from the browser's back button, a reloaded tab, or a bookmarked sign-in page, and a fresh sign-in fixes it. Repeated `assertion_replayed` lines for different users with no matching user reports can indicate that captured sign-in responses are being resubmitted. Investigate them as a security event.

The same message, with a `replay_store_unavailable` line before the refusal, means the response was not used before: VIP SSO could not record it because a replay protection table is missing (`reason` `table_missing`) or the query failed (`query_failed`), and it refuses rather than accept a response it cannot record. A missing table schedules its own repair within a cron cycle. Run `wp vip-sso install-tables` to repair it at once, and `wp vip-sso preflight` to confirm that `replay_store` passes. Read more in [`wp vip-sso install-tables`](wp-cli.md#wp-vip-sso-install-tables).

## Clock differences

Sign-ins fail with a message that includes `Could not validate timestamp: not yet valid. Check system clock.` or `Could not validate timestamp: expired. Check system clock.`

The sign-in response is outside its validity window by more than the SAML library's allowance of 180 seconds. A clock difference on the identity provider's side is a common cause. Ask the identity provider administrator to check the identity provider's time synchronization, and to check that assertions are not issued with a very short validity period.

## Settings screen errors

When **Save Changes** finds a problem, the settings screen shows a red error at the top instead of **Settings saved.**. Every other setting on the screen is still saved. On **Network Admin** > **Settings**, the error appears together with **Settings saved.**.

| Message | Cause | Fix |
|---|---|---|
| `The role mapping for IdP group "<group>" was not saved: no WordPress role was selected.` | A **Role mapping** row has an IdP group and **Select a role**. | Select a role for the row and save again. |
| `The role mapping for IdP group "<group>" was not saved: "<role>" is not a role you can assign.` | The row's role does not exist on the site or cannot be assigned by the current user. The **Role mapping** table never grants Super Admin. | Select another role. Map Super Admin, several roles, or per-site roles in `VIP_SAML_ROLE_MAP`. Read more in [Map identity provider groups to roles](role-mapping.md#set-role-mapping-in-code). |
| `The role mapping for IdP group "<group>" was not saved: the Sites value must be site IDs, whole numbers separated by commas.` | A row's **Sites** value holds something that is not a site ID, since 0.15.3. | Choose the sites with the search, or type site IDs only. The row keeps what it had before. |
| `The role mapping for IdP group "<group>" was not saved: site <IDs> is not a site of this network.` | A site ID in the row does not exist, is deleted, or belongs to another network. | Search for the site and choose it. The row keeps what it had before. |
| `The role mapping for IdP group "<group>" was not saved: a mapping can be limited to at most 100 sites. ...` | The row names more than 100 sites. | Use **All sites**, or split the group across several rows. |
| `The role mapping for IdP group "<group>" was not saved: limiting a mapping to sites is available to network administrators, in network mode only.` | The save did not come from a network administrator in network mode. | Save from **Network Admin** > **Settings**, in network mode. |
| `IdP group "<group>" was mapped more than once. Only its last row was saved.` | Two rows have the same IdP group. | Keep one row per group. A user in the group gets the saved row's role. |
| `SSO IdP Metadata was saved, but single sign-on cannot use it. It describes <N> identity providers, and VIP SSO cannot tell which one to use. Paste the metadata of the one you use, or set VIP_SAML_IDP_ENTITY_ID to its entity ID.` | The pasted document is an aggregate with more than one identity provider (the whole InCommon file, for example), since 0.15.0. A document with exactly one identity provider is accepted, also inside an aggregate, and the `shibmd`, `mdui` and `mdrpi` extensions are ignored. | Paste the metadata of the one identity provider you use, or set `VIP_SAML_IDP_ENTITY_ID` to its entity ID, which cuts the document down to that entity. |
| `SSO IdP Metadata was saved, but single sign-on cannot use it. <reason> Paste the complete metadata XML from your identity provider.` | The pasted **SSO IdP Metadata** is incomplete or is not identity provider metadata. The reason names the problem. The **SSO Config validation** row shows the same state. | Ask the identity provider administrator for the metadata XML again and paste all of it. |

### Why pasted metadata is invalid

When the pasted **SSO IdP Metadata** cannot be used, the **SSO Config validation** row shows the reason on the **Errors** line instead of **No**, and **Save Changes** shows the same reason in the red error. **Errors** never says **No** while **Valid config** says **No**. The reason never repeats the pasted XML or a certificate.

| Reason | Cause | Fix |
|---|---|---|
| `It is not well-formed XML.` | The text is cut off, has stray characters, or is not XML. | Paste the whole file again. |
| `The XML is missing its namespace declarations (xmlns:md, xmlns:ds). Paste the raw metadata file, not the browser's rendered view.` | The paste came from a browser's XML viewer, which drops the `xmlns:md` and `xmlns:ds` declarations. Only the missing ones are named. | Download or copy the raw XML file from the identity provider, and paste that. |
| `It has no EntityDescriptor element, so it is not SAML metadata. ...` | The text is XML, but not SAML metadata. | Paste the identity provider's metadata. |
| `It has no IDPSSODescriptor element, so it does not describe an identity provider. ...` | The metadata describes a service provider, for example this site's own SP metadata. | Paste the identity provider's metadata. |
| `It has no SingleSignOnService with a Location, so there is no sign-in URL.` | The identity provider describes no sign-in URL. | Ask the identity provider administrator for complete metadata. |
| `It has no signing certificate.` | The metadata has no certificate for signing. | Ask the identity provider administrator for complete metadata. |
| `No identity provider metadata is available. ...` | Nothing is pasted and no `VIP_SAML_IDP_*` settings supply the identity provider. | Paste the metadata, or set the settings. |

![A red error at the top of General Settings: the role mapping for IdP group CMS-Editors was not saved because no WordPress role was selected.](images/troubleshooting-2-settings-error.png)

*Example screenshot of a settings screen error for a role mapping row with no role.*

**Metadata that cannot be parsed, with `VIP_SAML_IDP_*` settings also set.** Through 0.12.0, when the pasted **SSO IdP Metadata** could not be parsed and the identity provider was also set by `VIP_SAML_IDP_*` settings, the sign-in started (the browser went to the identity provider), but the site then refused every response with HTTP 400 and a `sign_in_response_refused` audit line with `error` `invalid_config`, so nobody could sign in. Since 0.12.1 the two ends agree:

- **The `VIP_SAML_IDP_*` settings are complete** (`VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL` and `VIP_SAML_IDP_CERT` are all set). The document that cannot be parsed is set aside, and both the sign-in start and the response check build the configuration from the settings, with the same hardening and checks as any other configuration, so sign-in completes. This applies to the metadata saved on the settings screen and to a file that `VIP_SAML_IDP_METADATA_XML_PATH` points at. Those settings already took precedence over any metadata document, so which identity provider the site trusts does not change. A `config_value_ignored` audit line names what was set aside, `sso_idp_metadata`, `VIP_SAML_IDP_METADATA_XML_PATH`, or, since 0.13.1, `wpsimplesaml_idp_metadata_xml` for XML that a callback on that filter supplied, and the `config` check of `wp vip-sso preflight` warns and lists it in `detail.metadata_set_aside`. Neither shows the document or the file path. A document that can be parsed is never set aside. Through 0.13.0 the line and the warning named `sso_idp_metadata` for any text that could not be parsed, including XML from a site callback, which sent the administrator to a setting that was not the cause. Since 0.13.1 `sso_idp_metadata` is named only when the text is the stored setting.
- **A callback at priority 12 or higher on `wpsimplesaml_idp_metadata_xml` returns text that cannot be parsed, or an empty value** (0.13.1). With the three settings complete it is set aside as above and sign-in completes, and the audit line names `wpsimplesaml_idp_metadata_xml`. The one exception is an empty value while a metadata file is in use: nothing is wrong then, and nothing is set aside. Through 0.13.0 the sign-in started and the site then refused every response, as in the first paragraph. A callback added at `PHP_INT_MAX` after VIP SSO has loaded is not covered: register it at a lower priority. Read [`wpsimplesaml_idp_metadata_xml`](hooks.md#wpsimplesaml_idp_metadata_xml).
- **The `VIP_SAML_IDP_*` settings are incomplete or not set.** Nothing takes the document's place. Both ends refuse: `/sso/login` answers "Invalid SSO settings" without going to the identity provider, `/sso/verify` refuses every response, and the `config` check of `wp vip-sso preflight` fails.

In both cases, correct the metadata, or clear the field or remove the file setting, so that the site does not depend on a document it cannot read.

A **Role mapping** row with an empty **IdP group** is skipped without a message. That is the blank row the table always ends in, or a mapping removed by clearing its group.

## The managed SP key and new refusal reasons

The reasons below are in the [audit log](audit-log.md#audit-events) as `sign_in_response_refused` lines, and the browser shows the uniform message for all of them. Each links to the page that explains it.

| `reason` | What it means | Fix |
|---|---|---|
| `signature_not_covering_assertion` | No verified identity provider signature covers the one assertion in the response. `detail` says why. | [Signature does not cover the assertion](troubleshoot-sign-in.md#the-sign-in-response-could-not-be-accepted-signature-does-not-cover-the-assertion) |
| `identity_unbindable` with `detail` `subject_ambiguous` (an `identity_refused` line) | The attribute to bind a transient NameID to carries two or more values. | [A sign-in could not be matched](troubleshoot-sign-in.md#this-sign-in-could-not-be-matched-to-an-account) |
| `group_overage` | Entra dropped the group list for a user in too many groups. | [Group overage](troubleshoot-sign-in.md#the-sign-in-response-could-not-be-accepted-group-overage) |
| `decryption_failed` | The assertion could not be decrypted with the managed SP key: the WordPress salts changed, or the response was encrypted to a key that is no longer published. | `wp vip-sso sp-key status`, then `wp vip-sso sp-key rotate` and the new SP metadata to the identity provider. [Decryption failed](troubleshoot-sign-in.md#the-sign-in-response-could-not-be-accepted-decryption-failed) |
| `unauthenticated_ciphertext` | An encrypted assertion with only an assertion signature and AES-CBC, as AD FS sends by default. | [Encrypted assertions need a signed response or AES-GCM](certificates.md#encrypted-assertions-need-a-signed-response-or-aes-gcm) |
| `weak_algorithm` | RSA-SHA1 or SHA-1, as Auth0 signs by default. | [Weak algorithm refusals](audit-log.md#weak-algorithm-refusals) |

A `config_value_ignored` line with an `idp_entities` field means a metadata document that describes several identity providers was set aside: [see the settings error above](#settings-screen-errors).

If `wp vip-sso preflight` fails `sp_keypair` with no `VIP_SAML_SP_CERT` set, the managed key is unreadable or cannot be opened (`detail.sp_key.reason`). Run `wp vip-sso sp-key rotate` and send the identity provider the new SP metadata. If the identity provider does not encrypt, nothing else is affected.

## Other sign-in errors

| Message or symptom | Cause | Fix |
|---|---|---|
| "The sign-in response could not be accepted." with `error` `wrong_destination` or `wrong_audience` in the `sign_in_response_refused` audit line | The identity provider's application uses a different ACS URL or SP entity ID than the site. | Compare the identity provider's settings with `acs_url` and `sp_entity_id` from `wp vip-sso status`, or reload the SP metadata into the identity provider. |
| `The sign-in response could not be accepted.` with a `sign_in_response_refused` audit line whose `reason` is `missing_audience`, `missing_recipient`, `recipient_mismatch`, or `wrong_audience` | The identity provider's assertion does not name the site as its audience, or has no recipient on its bearer subject confirmation, or has an audience restriction for another service. | Set the audience to `sp_entity_id` and the recipient to `acs_url` from `wp vip-sso status` in the identity provider's application. Read more in [Audience and recipient](configure-identity-provider.md#audience-and-recipient). |
| `Sign-in is busy`, with `Too many sign-ins have started from your network in the last minute.` or `Too many sign-ins are starting on this site right now.`, and HTTP status 429 | Since 0.13.1, with `VIP_SAML_REJECT_UNSOLICITED` on, one client (`REMOTE_ADDR`) started more than 120 new sign-ins in one minute, and its further starts are refused until the minute ends (the `Retry-After` header says how long). Other clients are not affected. It writes a `sign_in_start_capped` audit line with `cap` `client`, at most once an hour. Since 0.14.0 a site that passes 6,000 new starts in a minute does not refuse them: it binds them with a signed cookie (`sign_in_start_cookie_bound`), and the page "Too many sign-ins are starting on this site right now." (`cap` `ceiling`) appears only when no signed cookie could be made. | Wait a minute and use the link on the page. If many real users reach the client limit, they share one `REMOTE_ADDR`: a reverse proxy without VIP's request header verification, or one busy office or VPN address. Read [Sign-in is busy](troubleshoot-sign-in.md#sign-in-is-busy). |
| `Sign-in not started`, with `This sign-in was not started from this site.` (or `Sign-in has to open in the full browser window.` for a request from the site itself, such as the session-expired dialog), and HTTP status 409 | Since 0.14.0, with `VIP_SAML_REJECT_UNSOLICITED` on, a page, on another site or on this one, requested `/sso/login/` (or a forced `wp-login.php`) as an image, a frame or a script's request, not as a page the person opened (`Sec-Fetch-Mode` other than `navigate` or `Sec-Fetch-Dest` other than `document`, whatever `Sec-Fetch-Site` says). Nothing was started, written or counted (red team 0.14.0 VAL-02). With `because the browser was only preparing the page.`, the request was a prefetch or a prerender (`Sec-Purpose` or an older purpose header), from any site; the browser normally throws it away and asks again on the click. | Use the link on the page; it opens in the full window. A portal or intranet that frames the site should link to `/sso/login/` instead. Read [Sign-in not started](troubleshoot-sign-in.md#sign-in-not-started). |
| The identity provider refuses a sign-in that was started twice (a double click, or a second tab), for example Shibboleth's "message replay" or "stale request" | Since 0.15.0 every start makes a new request, so this happens only when site code returns `true` from the `vip_sso_reuse_sign_in_start` filter: with `VIP_SAML_REJECT_UNSOLICITED` on, a second start from the same browser on the same site within 3 minutes of the first then sends the same sign-in request to the identity provider again, with the same ID. An identity provider that refuses a request ID it has already seen refuses the second one. | Finish the sign-in in the tab that started it, or wait until 3 minutes have passed since the first start and start again. Remove the code that returns `true` from the `vip_sso_reuse_sign_in_start` filter. Read [what it costs](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for). |
| The identity provider is Shibboleth IdP, and its log says "unsupportable identifier format" or the response status is `InvalidNameIDPolicy` | The request asked for a NameID format that the IdP does not issue, such as the email address format, because `VIP_SAML_NAMEID_FORMAT` is set to it. The default request, unspecified, is accepted. | Remove `VIP_SAML_NAMEID_FORMAT`, or set it to a format the IdP issues. Read [Shibboleth refuses the request](troubleshoot-sign-in.md#shibboleth-refuses-the-request-invalidnameidpolicy-or-messagereplay). |
| The IdP's log says "Rejecting replayed message ID" or the status is `MessageReplay` | The IdP's replay cache refused a sign-in request ID it had already seen. With the default, every start makes a new request, so the cause is a reload or a resubmit of a page the browser kept, or site code that returns `true` from the `vip_sso_reuse_sign_in_start` filter. | Start again from the site. If the filter is the cause, remove that code. |
| `Single sign-on is not configured.`, with HTTP status 400 | Since 0.15.2, a request to `/sso/verify`, `/sso/sls`, `/sso/login` or any other `/sso/` path except `/sso/metadata` reached a site with no SSO configuration (before 0.15.2 it answered 500). It writes a `sso_endpoint_unconfigured` audit line, at most once an hour for each site and action. | Run `wp vip-sso status`, and finish the setup. See [Troubleshoot SSO sign-in](troubleshoot-sign-in.md#single-sign-on-is-not-configured). |
| `Invalid SSO settings. Contact your administrator.` | The configuration is present but not valid. | Run `wp vip-sso status`. |
| `Single sign-on is turned off on this site.` | The [kill switch](kill-switch.md) is on. Every `/sso/` path answers with status 503 and writes a `kill_switch_blocked` audit line (since 0.13.1, at most once an hour for each site and action when nobody is signed in, so a flood of requests does not fill the log). | Sign in with a password, or turn off the kill switch. |
| `wp vip-sso preflight` warns in `identity_binding` | Administrator-level accounts are not bound, binding is `off`, or the service provider requests a transient NameID. | Read the message. Bind the listed accounts with `wp vip-sso bind`. Read more in [Roll out VIP SSO](roll-out.md#bind-existing-administrators-before-enabling-sso). |
| `wp vip-sso bind` says the account is already bound | A binding exists, and `bind` does not change one without `--replace`. | Run it again with `--replace` if you mean to move the binding. |
| Everyone is refused as `identity_mismatch` after the identity provider changed | The identity provider sends different NameIDs, or a different NameID format, than before. Bindings compare the format and the value exactly. | Follow [Change the identity provider](configure-identity-provider.md#change-the-identity-provider): rebind the administrators, and unbind everyone else. As a short-term bridge, set `WPVIP_SSO_IDENTITY_BINDING` to `off`. |
| A user who signed in with an earlier version of VIP SSO is refused as `identity_mismatch` | VIP SSO 0.6.0 and earlier replaced the stored identity at every sign-in, so the binding is whoever signed in last. | `wp vip-sso bindings --status=legacy` lists those accounts. Rebind the ones you doubt. |
| "The sign-in response could not be accepted." with `error` `cross_site_host_refused` in the `sign_in_response_refused` audit line | A multisite sign-in started on a host that is not in the delegation allowlist. | Add the host. Read more in [VIP SSO on multisite](multisite.md#allow-sign-ins-on-network-sites). |
| "The sign-in response could not be accepted." for a first-time user, with `error` `other` in the `sign_in_response_refused` audit line | The username or email address of a new SSO user belongs to an existing account. This often happens when a user's email address changed in the identity provider. | Update the existing account's email address to the new one, then ask the user to sign in again. |
| Users sign in with the wrong role | Group names do not match exactly, the group attribute name is wrong, or role management is off. | Check **Group attribute**, compare group names including capitalization, and confirm role management is on. Read more in [Map identity provider groups to roles](role-mapping.md). |
| Every SSO user, including administrators, has the default role | Role management is on with no matching role mapping, or the identity provider stopped sending the group attribute. | Add role mappings, or ask the identity provider administrator to send the group attribute. |
| The **SSO Login** button appears even though **SSO Status** is **Disabled** | **Disabled** does not turn off SSO. It only means SSO is not forced. | Check **Hide the "SSO Login" link on the WordPress login screen**, remove the metadata, or use the kill switch. |
| The **Role mapping** table is empty after the first save on a site that never saved VIP SSO settings before | Earlier versions of VIP SSO discarded the table on the first save of the VIP SSO settings. Later saves kept it. | Update VIP SSO, then add the rows again and select **Save Changes**. |
| A user lost or gained Super Admin after an SSO sign-in on a multisite network | Role mapping in network mode sets Super Admin on every SSO sign-in. | Search the Runtime Logs for `superadmin_granted` and `superadmin_revoked` lines. The `reason` field shows why. Read more in [VIP SSO audit log and Tracks events](audit-log.md#audit-events). |
| `wp vip-sso status` shows `role_map_entries` as `0` although roles are mapped | The count includes only `VIP_SAML_ROLE_MAP`, not the **Role mapping** table. | No fix needed. |
| Signing out does not end the identity provider session | The identity provider metadata has no single logout URL, or the session did not sign in through SSO. | Set **Identity provider single logout URL** in the **VIP SSO** section. |
| Signing out ends in `No logout message received.` (HTTP 400) when the identity provider answers by POST, for example Okta | Versions before 0.12.0 read single logout messages from the query string only, and the identity provider sent its response as a form POST. | Upgrade to 0.12.0 or later. The site then accepts a signed POSTed `LogoutResponse` or `LogoutRequest`. Read more in [HTTP-POST sign-out refusals](audit-log.md#http-post-sign-out-refusals). |
| The identity provider says the sign-out did not complete, or the audit log has `slo_response_warning` with `reason` `logout_not_success` | The identity provider answered the site's sign-out request with a signed response whose status is not Success. Okta does this when its own session has already ended. From 0.12.0 the site accepts such a response once and lands the user on the home page. | Nothing to fix on the site: the WordPress session ended when the user signed out, whatever the identity provider's status. `status` and `sub_status` in the line are the identity provider's status codes. If the identity provider session must end too, check the session at the identity provider. Read more in the [audit log](audit-log.md#audit-events). |
| Signing out of WordPress does not end the identity provider session, and the SSO Config block or the preflight `idp_endpoints` check warns that the metadata lists a single logout service at this site's own address | The `SingleLogoutService` `Location` in the identity provider metadata (pasted, or the file at `VIP_SAML_IDP_METADATA_XML_PATH`) points at this site, for example `/sso/sls`, `/index.php/sso/sls` or `?sso=sls`. A logout request sent there would loop, so since 0.15.3 the site ignores that service and sends no logout request to itself. | Correct the `Location` in the metadata to the identity provider's own logout URL and paste or load it again, or enter the identity provider's logout URL in the single logout URL field (or `VIP_SAML_IDP_SLO_URL`), which is used when the metadata has none. A configured single logout URL that points at this site is ignored the same way. Read more in [Settings](settings.md). |
| A POSTed sign-out message fails with `Could not process the logout message.` | The message is unsigned, is signed somewhere other than the `LogoutResponse` or `LogoutRequest` element, uses RSA-SHA1, is ambiguous, is over 64 KiB, carries an encrypted NameID, answers a request the site did not send, or was already used. | Search the Runtime Logs for `slo_rejected`, `slo_request_rejected` and `slo_response_rejected` lines and read `reason`. Read more in [HTTP-POST sign-out refusals](audit-log.md#http-post-sign-out-refusals). |
| Sign-outs from the identity provider fail with `Logout requests must be signed.` | The identity provider sends unsigned sign-out requests. | Ask the identity provider administrator to sign single logout messages. |
| Back-channel (SOAP) sign-outs from the identity provider fail with `The logout request was refused. It must be a SAML LogoutRequest carrying a valid identity provider signature.` | The request is not signed on the `LogoutRequest` element, the signature is not valid, or the request contains an encrypted NameID. | Search the Runtime Logs for `slo_request_rejected` and `slo_rejected` lines and read the `reason`, `detail`, and `error` fields. Read more in [VIP SSO audit log and Tracks events](audit-log.md#back-channel-sign-out-refusals). For `encrypted_name_id`, ask the identity provider administrator to send a plain NameID in SOAP sign-out requests, or to use the HTTP-Redirect binding. |
| Sign-outs started at the identity provider fail after an upgrade to 0.9.2 with `Could not process the logout message.` and an `slo_rejected` line with `reason` `ambiguous_message` | The sign-out request's query string spells `SAMLRequest`, `SAMLResponse`, `RelayState`, `SigAlg` or `Signature` other than plainly, or repeats one of them with a different value. 0.9.2 refuses such a request because the signed message and the one acted on could differ. | Ask the identity provider administrator to send each parameter once, under its plain name. Read more in the [audit log events](audit-log.md#audit-events). |
| Back-channel (SOAP) sign-outs from the identity provider fail after an upgrade to 0.9.2, with the same SOAP fault | The site's identity provider metadata does not list a SOAP single logout service (often an identity provider set only by `VIP_SAML_IDP_*` settings, which have no metadata), so the request is refused before it is read. | Search the Runtime Logs for `slo_rejected` with `reason` `soap_not_advertised` and read `metadata`. A site configured with `VIP_SAML_IDP_*` settings only loses back-channel logout; to keep it, set `VIP_SAML_IDP_METADATA_XML_PATH` to the IdP metadata that lists a SOAP `SingleLogoutService`. Otherwise paste metadata that lists the SOAP service. Read more in [Back-channel sign-out refusals](audit-log.md#back-channel-sign-out-refusals). |
| The `dashboard_sync_removed` preflight check warns | A `VIP_SAML_DASHBOARD_*` setting is still set. VIP SSO 0.12.0 removed VIP Dashboard sync and ignores the setting. | Delete the setting, and revoke the token in the VIP Dashboard if one was set. Read more in [Removed settings](configuration-reference.md#removed-settings). |
