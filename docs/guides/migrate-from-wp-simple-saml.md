# Migrate from WP Simple SAML

This guide moves a site that runs the WP Simple SAML plugin by Human Made (`humanmade/wp-simple-saml`) on its own to VIP SSO, without a broken site, a lost configuration, or locked-out users. It lists what to record first, what carries over, what behaves differently, the order of the deployment, how to go back, and what to check in the site's own code.

**VIP SSO is not a drop-in replacement for WP Simple SAML.** VIP SSO bundles WP Simple SAML (version 0.5.5) and drives it through its public hooks, so a working configuration carries over. But VIP SSO is stricter. It refuses sign-ins that WP Simple SAML accepts, and for many hooks its callbacks replace or constrain what the site's own code returns. A site that forces SSO today can lock out its administrators on the first request after the switch if it is moved without the steps below.

> **Prerequisites**
> - The site runs PHP 8.2 or later and WordPress 6.9 or later, as [Install VIP SSO](install.md) requires.
> - The developer has write access to the site's wpcomvip GitHub repository and can run WP-CLI commands on the site's environments with [VIP-CLI](https://docs.wpvip.com/vip-cli/).
> - An identity provider (IdP) administrator is available for the steps they own.
> - A non-production environment exists, with its own SAML application in the identity provider. Read more in the [limitations of the roll-out runbook](roll-out.md#limitations).
> - On a multisite network, the user who configures VIP SSO must have the Super Admin role.

## Limitations

- This guide covers WP Simple SAML 0.5.5, the version VIP SSO bundles. It cannot say how another version behaves. Record the installed version first and compare it with 0.5.5.
- WP Simple SAML and VIP SSO cannot run on the same site together. Both define the same functions, and the site fails to load. The switch is one deployment. Read more in [Install VIP SSO](install.md#limitations).
- Settings are stored per environment. Migrate and test each environment, and give each its own identity provider application.
- The guide cannot test the site's own code or see what the identity provider sends. Test both in a non-production environment.
- A site that signs in with a different SAML plugin follows [Move from another SAML plugin](roll-out.md#move-from-another-saml-plugin) instead.

## Before you start

For demonstration purposes, the `<app-name>` value `example-app` and the `<env>` value `develop` are used in the VIP-CLI command examples below. Read more about [how to target environments in VIP-CLI commands](https://docs.wpvip.com/vip-cli/target-environments/).

Record the following for every environment. Keep the answers: the steps below and the [rollback](#roll-back-to-wp-simple-saml) use them.

| Record | How to find it | Why it matters |
|---|---|---|
| The WP Simple SAML version | `wp plugin list --fields=name,status,version`, or the `Version:` line of the plugin file. | VIP SSO bundles 0.5.5. |
| How it is installed | Look in the repository: `plugins/wp-simple-saml/`, a loader file and a directory in `client-mu-plugins/`, or a `humanmade/wp-simple-saml` entry in `composer.json`. `wp plugin list` shows only a plugin that WordPress activated. | The removal differs for each. See [Install the new plugin](#install-the-new-plugin). |
| Network or per site (multisite only) | `wp plugin list --status=active-network` lists plugins activated for the network. A plugin activated on single sites, or loaded from `client-mu-plugins/`, is not listed. | WP Simple SAML saves its settings network-wide only when it is activated for the network, or when site code returns `true` from `wpsimplesaml_network_activated`. VIP SSO defaults to network mode on every multisite. See [Settings that carry over](#settings-that-carry-over). |
| The stored settings | `wp option list --search='sso_*' --fields=option_name`. On a multisite in network mode: `wp site option list --search='sso_*' --fields=meta_key`. | These are the settings VIP SSO reads. |
| The current SSO Status | `wp option get sso_enabled`, or `wp site option get sso_enabled` on a network. An empty value is **Disabled**, `link` is **Display log-in link**, and `force` is **Force Redirect**. | A site that forces SSO needs the extra step in [Choose the SSO Status for the first deployment](#choose-the-sso-status-for-the-first-deployment). |
| Custom code | Search the repository, outside `vendor/`: `grep -rnE 'wpsimplesaml_\|HumanMade\\SimpleSaml\|wp-simple-saml' --include='*.php' --include='composer.json' --exclude-dir=vendor --exclude-dir=node_modules .` | Every hit goes through [Check the site's code](#check-the-sites-code). |
| Sign-in started from the identity provider | Ask the identity provider administrator whether users open the site from a tile or link in the identity provider's portal. | This keeps working by default. Read more in [What changes](#what-changes). |
| Sign-out | Ask whether the identity provider application has a single logout URL for the site, and search the code for a `wpsimplesaml_action_sls` handler. | WP Simple SAML never acted on a single logout URL. VIP SSO does. |
| Role handling | Check whether **SSO Role Management** is not **Disabled**, and whether code uses `wpsimplesaml_map_role` or `wpsimplesaml_manage_roles`. Ask whether administrators change roles by hand in WP Admin. | VIP SSO sets roles at every sign-in, not only when it creates an account. |
| Exemptions the site relies on | Check whether **SSO Debug via Cookies** is on (`wp option get sso_debug`), and whether anyone signs in with a password through the Automattic network while SSO is forced. | VIP SSO honors neither exemption for forced SSO set on the settings screen. |
| Administrator accounts | `wp user list --role=administrator --fields=ID,roles`. On a multisite network: `wp super-admin list`. | Each administrator-level account needs an operator to bind it. See [Bind the administrators](#bind-the-administrators). |
| The identity provider application | Ask for the SP entity ID, the ACS URL, the NameID format, the attribute names, whether it signs the assertion or only the response, the signature algorithm, whether it encrypts assertions, and the single logout settings. | These decide whether the first sign-in passes the stricter checks. |

If the site forces SSO, also list the integrations that use application passwords, XML-RPC, or Jetpack's WordPress.com sign-in. Forced SSO closes them. Read more in [What forced SSO closes](force-sso.md#what-forced-sso-closes).

## What carries over

### Settings that carry over

VIP SSO reads the same settings WP Simple SAML saved. It does not copy or rewrite them, and the settings screen is the same place (**Settings** > **General**, or **Network Settings**).

| Setting | Stored as | In VIP SSO |
|---|---|---|
| **SSO Status** | `sso_enabled` | Read as is. `Disabled` (empty) and `link` behave the same. `force` forces SSO. Only `''`, `link`, and `force` can be saved from now on. |
| **SSO Base URL** | `sso_sp_base` | Read as is. A stored empty value is read as the default. |
| **SSO IdP Metadata** | `sso_idp_metadata` | Read as is. Saving metadata that cannot be used now shows an error. |
| **SSO Role Management** | `sso_role_management` | Read as is. `enabled` and `forced` both turn role management on. A role mapping turns it on too. |
| **SSO delegation whitelisted hosts** | `sso_whitelisted_hosts` | Read as is. The hosts are used only in network mode: in per-site mode nothing is forwarded. |
| **SSO Debug via Cookies** | `sso_debug` | Read, then ignored. The next save of the settings clears it. |

Read more in [VIP SSO settings](settings.md).

Where the settings are stored depends on the mode:

- **A single site** reads them from the site's options.
- **A multisite network in network mode** reads them from the network options. Network mode is the default on every multisite, whether WP Simple SAML was activated for the network or not.
- **A multisite where each site has its own identity provider** needs `VIP_SAML_NETWORK_MODE` set to `false` (`WPVIP_SSO_NETWORK_MODE` as a VIP Dashboard environment variable). Without it, VIP SSO reads the network options, finds nothing where WP Simple SAML saved the settings per site, and every sign-in answers "Invalid SSO settings. Contact your administrator.", unless the identity provider is set in code. Set the variable before the code that loads VIP SSO is live. Since 0.9.5, `wp vip-sso preflight` warns in its `config_sources` check when it finds this (the network has no identity provider metadata, none is set in code, and the site it runs on has its own `sso_idp_metadata`), and a sign-in that fails for this reason writes a `sign_in_response_refused` audit line with reason `network_settings_empty_site_settings_present`. The preflight reads only the site it runs on, so run it with `--url` for a site other than the main site. Per-site mode has its own rules, listed in the [multisite rows of the next section](#what-changes).

### Endpoints that carry over

The service provider (SP) values stay the same, because the same code serves them, so the identity provider application needs no change for them:

- The SP entity ID is the **SSO Base URL**, which defaults to the site's home URL (the main site's on a network in network mode).
- The assertion consumer service (ACS) URL is that address followed by `sso/verify`, and the single logout URL is that address followed by `sso/sls`. The SP metadata is at `/sso/metadata`.
- The requested NameID format is unspecified since 0.15.0 (the email address format through 0.14.0), so the identity provider sends its own default. Set `VIP_SAML_NAMEID_FORMAT` to keep asking for the email address format.

Two settings change them: `VIP_SAML_SP_ENTITY_ID` and `VIP_SAML_NAMEID_FORMAT`. Do not set them unless the site's code did. If site code builds the SAML settings itself in a `wpsimplesaml_config` filter, the values are the ones that code sets. Run the preflight and read `sp_endpoints`: it shows `detail.acs_url` and `detail.sp_entity_id`, and it warns about a custom **SSO Base URL**. A database copied from production carries a custom **SSO Base URL** with it, which triggers the same warning. Read more in [Give the service provider details to the identity provider administrator](configure-identity-provider.md#give-the-service-provider-details-to-the-identity-provider-administrator).

The SP metadata says `WantAssertionsSigned="false"` since 0.15.0, in the default `covering` mode, and `"true"` in the strict `assertion` mode. In either mode the identity provider must sign the response or the assertion, with a signature that covers the one assertion.

### Accounts and sessions

- WordPress users, their roles, and their passwords are not changed. Sessions that are signed in are not ended, with one exception: on a forced site in per-site mode, a session that no SSO sign-in on that site started is refused once. Read more in [Sessions on a forced site in per-site mode](force-sso.md#sessions-on-a-forced-site-in-per-site-mode).
- A returning user is found the way WP Simple SAML finds one: by the email address in the NameID when the NameID format is the email address format, otherwise by the email attribute. VIP SSO adds two checks. The asserted address must equal the account's address after trimming spaces and lowercasing, and the sign-in must come from the identity the account is bound to. Read more in [Requirements for the email address](configure-identity-provider.md#requirements-for-the-email-address).
- WP Simple SAML never recorded a NameID, so no existing account is bound. At the first SSO sign-in, VIP SSO binds an existing account that is not administrator-level to the NameID it presents (a transient NameID binds nothing). It refuses an existing administrator-level account until an operator binds it. Read more in [Bind accounts to the identity provider](configure-identity-provider.md#bind-accounts-to-the-identity-provider).

## What changes

Each row names the VIP SSO behavior and where to read more. A row that says "no change by default" works as it does in WP Simple SAML until a setting turns on the stricter behavior.

### Sign-in checks

| Area | WP Simple SAML 0.5.5 | VIP SSO | Read more |
|---|---|---|---|
| Signed assertion | Accepts a response signed at the response level or an assertion signed at the assertion level, and requires one of the two. | Since 0.15.0 the same by default (`covering`), plus a check on every sign-in that exactly one assertion is present and covered by the signature. `VIP_SAML_WANT_ASSERTIONS_SIGNED` set to `true` requires the assertion itself to be signed, and a response signed only at the response level is then refused (`no_signed_assertion`). | [Signature policy options](certificates.md#signature-policy-options) |
| SHA-1 | Accepts RSA-SHA1 signatures and SHA-1 digests. | Refuses them on sign-in and on sign-out, and requires SHA-256 or stronger. `VIP_SAML_ALLOW_SHA1` is a temporary escape hatch. | [Weak algorithm refusals](audit-log.md#weak-algorithm-refusals) |
| Audience and recipient | Checks them only when the assertion has them, and tests only that the recipient contains the ACS URL. | Requires an audience equal to the SP entity ID and a bearer recipient equal to the ACS URL (one trailing slash is also accepted). `VIP_SAML_ALLOW_MISSING_AUDIENCE` is a temporary escape hatch. | [Audience and recipient](configure-identity-provider.md#audience-and-recipient) |
| Encrypted assertions | Decrypts whenever the SP private key is in the settings. | Decrypts only an authenticated ciphertext: the response is signed, or the content is AES-GCM. Key transport must be RSA-OAEP. | [Encrypted assertions need a signed response or AES-GCM](certificates.md#encrypted-assertions-need-a-signed-response-or-aes-gcm) |
| Used responses | Accepts a response again if its window is still open. | Accepts each assertion once. A second use shows "This sign-in response has already been used." An assertion with no `NotOnOrAfter` time is refused. | [Troubleshoot SSO sign-in](troubleshoot-sign-in.md#this-sign-in-response-has-already-been-used-start-the-login-again) |
| SAML library settings | Uses what the settings or site code give it. | Sets strict mode on and debug off after the site's `wpsimplesaml_config` code at priority 19 or lower has run, and requires a covering signature (the assertion itself too, in the `assertion` mode). A later filter can still change them, and the change is audited. | [`wpsimplesaml_config`](hooks.md#wpsimplesaml_config) |
| Accounts | Matches by email address. | Adds the email check and the NameID binding. | [Configure the identity provider](configure-identity-provider.md#bind-accounts-to-the-identity-provider) |
| Sign-in started from the identity provider | Accepted. | Accepted (no change by default). `VIP_SAML_REJECT_UNSOLICITED` refuses it. | [Refuse sign-in responses the site did not ask for](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for) |

### Forced SSO

| Area | WP Simple SAML 0.5.5 | VIP SSO | Read more |
|---|---|---|---|
| What is closed | Redirects to the identity provider when `wp_authenticate` fires. | Also closes application passwords, XML-RPC, password sign-in through `wp_authenticate()`, Jetpack's WordPress.com sign-in, and Jetpack requests signed for a user's linked WordPress.com account. | [What forced SSO closes](force-sso.md#what-forced-sso-closes) |
| Exemptions | While **SSO Debug via Cookies** is on, a request with the `sso_debug` cookie is decided by the cookie alone: the value `force` skips the redirect and any other value forces SSO, whatever **SSO Status** says. Otherwise, a proxied request (`A8C_PROXIED_REQUEST` or `HM_IS_PROXIED`) skips the redirect. That includes a request that carries the `sso_debug` cookie while **SSO Debug via Cookies** is off, because the cookie counts only while the option is on. | Neither lifts forced SSO. Only a VIP Support account, through the Automattic network, can sign in with a password. | [VIP Support access](force-sso.md#vip-support-access) |
| A stored `force` | Forces SSO. | Forces SSO from the first request after the switch, under the stricter rules above, with every unbound administrator-level account refused. | [Choose the SSO Status for the first deployment](#choose-the-sso-status-for-the-first-deployment) |
| Recovery | None outside WordPress. | The kill switch turns off all SSO from outside WordPress. | [Kill switch](kill-switch.md) |
| Two-factor authentication | When WP Simple SAML has a configuration, the VIP Platform treats every session on the site as an SSO session. | Only a session that signed in through SSO is exempt. A session that started before the switch carries no SSO flag. | [SSO and two-factor authentication](two-factor.md) |

### Roles and attributes

| Area | WP Simple SAML 0.5.5 | VIP SSO | Read more |
|---|---|---|---|
| When roles are set | Only when SSO creates the account. | At every SSO sign-in, for new and existing accounts, while role management is on. A role changed by hand in WP Admin is overwritten at the next sign-in. | [How roles are applied](role-mapping.md#how-roles-are-applied) |
| Role mapping | Site code on `wpsimplesaml_map_role`. | A **Role mapping** table and `VIP_SAML_ROLE_MAP`. Mapped roles of every matching group are combined, and a mapping VIP SSO does not recognize adds nothing and does not drop the user to the default role. The code's value is only the fallback. | [When a user belongs to several groups](role-mapping.md#when-a-user-belongs-to-several-groups) |
| Super Admin | Granted or revoked from the `network` roles when SSO creates the account. | Follows the mapping at every sign-in, and is removed when the sign-in no longer resolves to `superadmin`. | [Role mapping](role-mapping.md#multisite-role-mapping) |
| Profile attributes | Site code on `wpsimplesaml_attribute_mapping`. | The **Profile attributes** fields and `VIP_SAML_ATTRIBUTE_MAP` override code for `user_email`, `first_name`, and `last_name` when they are set. | [Map profile attributes](role-mapping.md#map-profile-attributes) |

### Sign-out

| Area | WP Simple SAML 0.5.5 | VIP SSO | Read more |
|---|---|---|---|
| Signing out of WordPress | Ends the WordPress session and goes to the home page. | Also sends the identity provider a logout request when the session started with SSO and the identity provider metadata has a single logout URL. Sessions that started before the switch end only in WordPress. | [Sign out](sign-in-with-sso.md#sign-out) |
| `/sso/sls` | Listed in the SP metadata, with no handler. | Handles logout requests and responses from the identity provider. | [Identity provider single logout URL](settings.md#identity-provider-single-logout-url) |
| Back-channel (SOAP) logout | Not supported. | Accepted only when the identity provider metadata lists a SOAP `SingleLogoutService`. Requests must be signed on the `LogoutRequest` element. | [Configure the identity provider](configure-identity-provider.md#limitations) |
| Front-channel logout | Not supported. | A request or response must carry a signature and a SHA-2 `SigAlg`, each parameter once, and each request ID is accepted once. A response must carry the identity provider's issuer and answer a request the site sent, once. | [Front-channel sign-out refusals](audit-log.md#front-channel-sign-out-refusals) |
| HTTP-POST logout (0.12.0 and later) | Not supported. | A request or response in the form body must carry a signature on its root element, with SHA-2 algorithms. The same issuer, replay and answer rules as front-channel logout apply. | [HTTP-POST sign-out refusals](audit-log.md#http-post-sign-out-refusals) |

### Multisite and the rest

| Area | WP Simple SAML 0.5.5 | VIP SSO | Read more |
|---|---|---|---|
| Mode | Network mode only when activated for the network, or when site code says so. | Network mode on every multisite unless `VIP_SAML_NETWORK_MODE` is `false`. | [Network mode](multisite.md#network-mode) |
| Forwarding to network sites | Forwards to listed hosts, and always to a host ending in `.local`. | Outside local development, a `.local` host must be listed like any other. In per-site mode nothing is forwarded. | [Allow sign-ins on network sites](multisite.md#allow-sign-ins-on-network-sites) |
| Identity provider settings in per-site mode | Any site administrator can change them. | Only a user with `manage_network_options` can. | [Identity provider trust in per-site mode](multisite.md#identity-provider-trust-in-per-site-mode) |
| Settings values | Any value is saved. | Unsupported values of **SSO Status** and **SSO Role Management** are refused. | [VIP SSO settings](settings.md#sso-status) |
| Login button | A bare link in a white box. | A WordPress button. The `login-via-sso` ID is kept. | [Style the SSO login button](login-button.md#markup) |
| WP-CLI | `wp simple-saml response` decodes pasted XML. | The command is removed. `attribute-mapping` and `metadata` stay. | [Related commands](wp-cli.md#related-commands) |

## Prepare the identity provider

Do this with the identity provider administrator, on the application for the non-production environment first. The application needs no change for the URLs. It needs a change only when one of the checks above would refuse its sign-ins.

1. Confirm the application **signs the assertion** in every sign-in response. Signing only the response is not enough. Read more in [Signature policy options](certificates.md#signature-policy-options).
2. Confirm it signs with **SHA-256 or stronger** (RSA or ECDSA) and SHA-256 or stronger digests, for sign-in responses and for single logout.
3. Confirm every assertion carries an **audience** equal to the SP entity ID and a **recipient** equal to the ACS URL.
4. If the application **encrypts** assertions, confirm it also signs the whole response or encrypts with AES-GCM, and that it uses RSA-OAEP key transport. The SP certificate and private key must be set in VIP SSO, as `VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY`. If site code put them in a `wpsimplesaml_config` filter, move them to the settings so the key leaves the repository. Read more in [Add an SP certificate and key](certificates.md#add-an-sp-certificate-and-key).
5. Keep the **NameID format** the application sends today. Changing it changes the NameID of every account, which matters once accounts are bound. Read more in [Choose the NameID](configure-identity-provider.md#choose-the-nameid).
6. Decide about **single logout**. If the identity provider metadata has a single logout URL, the first sign-out of a session that started after the switch redirects the browser to it. Configure the application with the SP's single logout URL (`https://example.com/sso/sls`) first, or the user sees an error at the identity provider. Read more in [Identity provider single logout URL](settings.md#identity-provider-single-logout-url).

## Migrate step by step

Remove WP Simple SAML and add VIP SSO in the same deployment, on the non-production environment first. Leave WP Simple SAML active until that deployment removes it: deactivating it earlier ends SSO sooner and, on a site that forces SSO, opens the login form. WP Simple SAML has no deactivation hook, so deactivating it deletes no data. Read the install steps in [Install VIP SSO](install.md).

### Choose the SSO Status for the first deployment

Keep the SSO Status at **Display log-in link**, or **Disabled**, for the first deployment. The first sign-ins then happen with the login form still open, before any administrator is bound.

If `sso_enabled` is `force` today, VIP SSO forces SSO on its first request, under the default binding mode, in which every unbound administrator-level account is refused. Choose one:

- **Set `WPVIP_SSO_FORCE` to `false`** as a VIP Dashboard environment variable, and apply it with the deployment. WP Simple SAML ignores the variable, so it keeps forcing until the deployment removes it, and VIP SSO starts unforced. While a recognized `VIP_SAML_FORCE` value is set, the **SSO Status** field is locked, so remove the variable when you reach the [Force SSO](roll-out.md#force-sso) step. Read more in [Enable forced SSO](force-sso.md#enable-forced-sso).
- **Set the status in WP Simple SAML just before the deployment:** `wp option update sso_enabled link`, or `wp site option update sso_enabled link` on a network in network mode. The login form is open from that moment until SSO is forced again.

### Install the new plugin

Use the row for the site's installation. In every case, commit the removal and the addition together.

| Installed as | In the change | After the deployment |
|---|---|---|
| A plugin in `plugins/` | Delete `plugins/wp-simple-saml/`. Add `plugins/vip-sso/`, with its `vendor/` directory. | Activate VIP SSO: `wp plugin activate vip-sso`, or with `--network` for a network. Until it is active, nobody can sign in with SSO. |
| A client MU plugin | Delete the WP Simple SAML loader file and its directory in `client-mu-plugins/`. Add `client-mu-plugins/000-vip-sso.php` and `client-mu-plugins/vip-sso/`, with its `vendor/` directory. The `000-` prefix loads VIP SSO before other client MU plugins. | Nothing to activate. Create the database tables once: `wp vip-sso install-tables`. Until they exist, nobody can sign in with SSO (the main site's cron also creates them within a cron cycle). If both loaders are present for even one deployment, the site fails to load. |
| A Composer requirement | Run `composer remove humanmade/wp-simple-saml`, and commit `composer.json` and `composer.lock`. Add VIP SSO as a plugin or a client MU plugin, as in the rows above. | As the row for the chosen location. |

On a multisite network:

- **Activated for the network, or a client MU plugin (network mode):** follow the same row. The settings are in the network options and carry over.
- **Activated on single sites (per-site mode):** set `VIP_SAML_NETWORK_MODE` to `false` before the code goes live, and switch every site that used WP Simple SAML in the same deployment. Activate VIP SSO on the same sites and on the main site, or for the network: the hourly purge of expired replay claims runs only where VIP SSO loads on the main site. Read more in [Network mode](multisite.md#network-mode).

Then confirm the result:

```
vip @example-app.develop -- wp plugin list --fields=name,status,version
vip @example-app.develop -- wp vip-sso status
```

`wp plugin list` must show no `wp-simple-saml` row. `wp vip-sso status` must show `config_present` as `yes`. Open `/sso/metadata`: it must return the SP metadata. Read more in [Verify the installation](install.md#verify-the-installation).

### Run the preflight

```
vip @example-app.develop -- wp vip-sso preflight
```

Fix every `fail` and read every `warn`. These checks matter most for a migration:

- `config` warns when a `wpsimplesaml_config` filter supplies a configuration after VIP SSO found none, because VIP SSO's hardening does not apply to it.
- `sp_endpoints` shows the ACS URL and SP entity ID, and warns about a custom **SSO Base URL**.
- `signature_policy` and `crypto_posture` show the signing and encryption settings in force.
- `force_sso` shows whether SSO is forced and why, and warns about an ignored **SSO Debug via Cookies** option.
- `identity_binding` lists the administrator-level accounts that are not bound.
- `replay_store` fails until the tables VIP SSO keeps replay protection in exist.
- `two_factor` names code that exempts password sessions from the platform's two-factor enforcement.

Read more about every check in [Run the preflight](roll-out.md#run-the-preflight).

### Bind the administrators

An existing administrator-level account cannot sign in with SSO until an operator binds it. Do this before anyone signs in with SSO:

```
vip @example-app.develop -- wp vip-sso bindings
vip @example-app.develop -- wp vip-sso bind 12 --next-sign-in
```

Replace `12` with each ID from the first command, run the second, and ask the person to sign in with SSO right away. On a network, include Super Admins. Read more in [Bind existing administrators before enabling SSO](roll-out.md#bind-existing-administrators-before-enabling-sso) and [`wp vip-sso bind`](wp-cli.md#wp-vip-sso-bind).

### Test

Test with real identity provider accounts in a private browser window for each, with SSO not forced. The full plan is in [Test sign-in](roll-out.md#test-sign-in). For a migration, add these:

1. **A non-administrator account that already exists.** Select **SSO Login**. The browser must return signed in, to the same account, with the role you expect.
2. **An administrator account that you bound.** It must sign in. An administrator you did not bind gets "This sign-in could not be matched to an account." Read more in [Troubleshoot SSO sign-in](troubleshoot-sign-in.md#this-sign-in-could-not-be-matched-to-an-account).
3. **A sign-in started from the identity provider's portal**, if users do that. It must work. If it fails with "The sign-in response could not be accepted.", read the `sign_in_response_refused` audit line for the reason.
4. **Roles.** If role management is on, confirm that a user whose role was changed by hand in WP Admin gets the mapped role at the next sign-in, and that you want that.
5. **Sign-out**, with a session that started after the switch. If the identity provider has a single logout URL, the identity provider session must end too. If it uses back-channel logout, end a session from its console and confirm the WordPress session ends.
6. **A password sign-in by an administrator** on a site with the platform's two-factor enforcement. Read more in [SSO and two-factor authentication](two-factor.md).
7. **The site's own code.** Repeat each customization found in [Check the site's code](#check-the-sites-code).
8. **On a network:** a sign-in that starts on a network site other than the main site.

If a sign-in fails, read [Troubleshoot VIP SSO](troubleshooting.md).

### Repeat on production, then force SSO

Repeat the steps in this order on production, with production's own identity provider application: choose the SSO Status, make the change, run the preflight, bind the administrators, and test. Keep **Display log-in link** until the test plan passes on production. Then follow the [production cutover checklist](roll-out.md#production-cutover-checklist), practice the [kill switch](roll-out.md#practice-the-kill-switch), and [force SSO](roll-out.md#force-sso). Remove `WPVIP_SSO_FORCE` if you set it to `false`.

## Check the site's code

Search the repository for every hit of the command in [Before you start](#before-you-start). Use this table for each one. [VIP SSO hooks reference](hooks.md) has the full treatment, security notes, and examples.

| Hook or function | VIP SSO | What to do |
|---|---|---|
| [`wpsimplesaml_idp_metadata_xml_path`](hooks.md#wpsimplesaml_idp_metadata_xml_path), [`wpsimplesaml_idp_metadata_xml`](hooks.md#wpsimplesaml_idp_metadata_xml), [`wpsimplesaml_idp_metadata`](hooks.md#wpsimplesaml_idp_metadata) | Honored. `VIP_SAML_IDP_*` settings win when set, at priority 10 on the path and parsed metadata filters and at priority 11 on `wpsimplesaml_idp_metadata_xml` (after WP Simple SAML's own callback). | Keep, or move to `VIP_SAML_IDP_METADATA_XML_PATH` or `VIP_SAML_IDP_*`. |
| [`wpsimplesaml_config`](hooks.md#wpsimplesaml_config) | Honored, then hardened at priority 20. Strict mode is forced on and debug off. A `security` key from priority 11 to 19 is kept, and turning off signed assertions with it is audited. Above priority 20 the result is not hardened. | Keep only what reads the configuration. Move changes to `vip_simple_saml_settings`. |
| [`wpsimplesaml_force`](hooks.md#wpsimplesaml_force) | Add-only. A `true` forces SSO. A `false` from a callback that runs before priority 20 never lifts forcing set on the settings screen. | Keep a `true`. To turn forcing off, set `VIP_SAML_FORCE` to `false`. |
| [`wpsimplesaml_log_in_link`](hooks.md#wpsimplesaml_log_in_link), [`wpsimplesaml_log_in_text`](hooks.md#wpsimplesaml_log_in_text) | Honored. The **Login screen** setting and `VIP_SAML_HIDE_LOGIN_LINK` can hide the link. | Keep. |
| [`wpsimplesaml_network_activated`](hooks.md#wpsimplesaml_network_activated) | VIP SSO sets it at priority 10 from `VIP_SAML_NETWORK_MODE`. A callback that runs after it changes every mode check. | Remove it. Set `VIP_SAML_NETWORK_MODE` instead. |
| [`wpsimplesaml_attribute_mapping`](hooks.md#wpsimplesaml_attribute_mapping) | The **Profile attributes** fields and `VIP_SAML_ATTRIBUTE_MAP` override `user_email`, `first_name`, and `last_name` when set. | Keep, or move to the fields. A `user_login` mapping stays. |
| [`wpsimplesaml_manage_roles`](hooks.md#wpsimplesaml_manage_roles) | Your value stands unless `VIP_SAML_MANAGE_ROLES` is set, which decides, or a role mapping exists, which turns role management on. | Keep, or replace with **Role mapping** or `VIP_SAML_MANAGE_ROLES`. Roles are set at every sign-in whichever you use. |
| [`wpsimplesaml_map_role`](hooks.md#wpsimplesaml_map_role) | Overridden at priority 20. Your value is used only when no role mapping, no `vip_simple_saml_mapped_roles` result, and no default role gives a role. | Move the logic to **Role mapping**, or to [`vip_simple_saml_mapped_roles`](hooks.md#vip_simple_saml_mapped_roles). |
| [`wpsimplesaml_add_users_to_site`](hooks.md#wpsimplesaml_add_users_to_site) | Your value stands unless `VIP_SAML_ADD_USERS_TO_SITE` is set or the **Multisite access** setting was saved. | Keep, or move to the setting. |
| [`wpsimplesaml_match_user`](hooks.md#wpsimplesaml_match_user) | Honored between VIP SSO's checks. Binding and the VIP Support refusal run again for the account you return. | Register at priority 17 or lower, and return only the account the asserted identity owns. |
| [`wpsimplesaml_user_data`](hooks.md#wpsimplesaml_user_data) | Honored. | Keep `user_email` and `user_login` as the identity provider sent them. |
| [`wpsimplesaml_user_created`](hooks.md#wpsimplesaml_user_created) | Honored. WP Simple SAML's own role callback is removed, and role mapping runs at priority 10. The new account is bound at priority 11. | Grant roles through role mapping, not after priority 11. |
| [`wpsimplesaml_allowed_hosts`](hooks.md#wpsimplesaml_allowed_hosts) | Extended by `VIP_SAML_ALLOWED_HOSTS`. A `.local` host must be listed. Nothing is forwarded in per-site mode. | Keep, or move to `VIP_SAML_ALLOWED_HOSTS`. |
| [`wpsimplesaml_redirection_url`](hooks.md#wpsimplesaml_redirection_url) | Honored. | Keep. |
| [`wpsimplesaml_action_{action}`](hooks.md#wpsimplesaml_action_action) | Honored. VIP SSO screens `login` and `verify` first and handles `sls` itself. | Keep your own actions. If your code handles `/sso/sls`, test which handler answers and retire yours. |
| `HumanMade\SimpleSaml\` functions | The same bundled code. They exist only after VIP SSO loads. | Call them after VIP SSO loads. Use the `000-` loader for a client MU plugin. |
| `wp simple-saml response` | Removed. | Use `wp vip-sso preflight`, `wp vip-sso status`, and the [audit log](audit-log.md). |

## Roll back to WP Simple SAML

If SSO locks people out, do not roll back the code first. Turn on the [kill switch](kill-switch.md): it needs no deployment and restores the login form. Roll back the code only to remove VIP SSO. Read more in [Roll back](roll-out.md#roll-back).

1. Redeploy the previous version of the repository: it adds WP Simple SAML and removes VIP SSO. Do not leave both in the repository.
2. Run `wp plugin list`. If WP Simple SAML is not active, activate it with `wp plugin activate wp-simple-saml` (`--network` for a network). A client MU plugin needs no activation.
3. Restore what lived only in VIP SSO's places. WP Simple SAML reads the six `sso_*` options and the site's code. It cannot read `VIP_SSO_CONFIG`, `VIP_SAML_*` constants, or Dashboard environment variables. If the identity provider was set only there, paste its metadata into **SSO IdP Metadata**, or restore the code that supplied it.
4. Check **SSO Status**. A `force` stored in `sso_enabled` forces SSO again on WP Simple SAML, with its debug cookie and proxied-request exemptions.
5. Test a sign-in.

What reverts when WP Simple SAML runs again: roles are set only when an account is created; assertions signed only at the response level, SHA-1 signatures, and assertions without an audience or recipient are accepted again; used responses are accepted again; forced SSO no longer closes application passwords, XML-RPC, or Jetpack sign-in; signing out no longer reaches the identity provider; and the kill switch, the preflight, and `wp vip-sso` are gone. Roles that VIP SSO set stay as they were last set, so review the administrator accounts that role mapping created.

VIP SSO leaves the following data behind. WP Simple SAML reads none of it, so none of it needs cleaning up. The settings and bindings are used again if you return to VIP SSO.

| Data | Where | Cleanup |
|---|---|---|
| Account bindings | User meta `_vip_saml_name_id_hash`, `_vip_saml_nid_*`, `_vip_saml_name_id_idp`, `_vip_saml_name_id_cert`, `_vip_saml_bind_next`, `_vip_saml_bind_next_idp` | Keep. To clear them, run `wp vip-sso unbind <ids> --yes` before you remove VIP SSO. |
| Network role records | User meta `_vip_sso_network_roles_applied`, `_vip_sso_network_roles_pending` | Keep. |
| VIP SSO settings | Option `vip_simple_saml_settings` (a network option in network mode) | Keep, or delete with `wp option delete vip_simple_saml_settings` (`wp site option delete` in network mode). |
| Replay protection and NameID claims | Tables `vip_sso_replay` and `vip_sso_name_id` with the network's base prefix (for example `wp_vip_sso_replay`), the main site option `vip_sso_db_version`, and the network option `vip_sso_store_self_test` | Keep. Deleting VIP SSO from WP Admin **Plugins** drops both tables and both options. A client MU plugin copy is never deleted that way, so they stay; WP Simple SAML does not read them. To have the tables removed, ask VIP Support. |
| Sign-in and outgoing logout records | Options named `_transient_vip_sso_*` and `_transient_timeout_vip_sso_*`, on the main site | VIP SSO removes expired ones hourly. After the rollback nothing does. List them with `wp option list --search='*vip_sso_*' --fields=option_name`, and delete them with `wp option delete <name>` if you want. |
| Network site records | Option `vip_sso_network_sites_version` (a network option on a multisite). VIP SSO 0.12.1 and earlier also wrote `vip_sso_name_id_index`; 0.13.0 neither reads nor writes it | Keep. |
| Scheduled events | `vip_sso_purge_replay_records`, `vip_sso_install_tables`, `vip_sso_apply_network_roles` (and `vip_sso_index_name_ids` on a site that ran VIP SSO 0.12.1 or earlier) | They stay scheduled and fire with nothing attached. Remove one with `wp cron event delete <hook>`. |
| Accounts SSO created | Users | They keep the role last set and a random password. Send a password reset to any account that needs to sign in with a password. |
| Audit lines | The PHP error log only | Nothing is stored in the database. |

## Next steps

- [Roll out VIP SSO](roll-out.md), from the preflight to forced SSO.
- [VIP SSO hooks reference](hooks.md).
- [Troubleshoot VIP SSO](troubleshooting.md).
