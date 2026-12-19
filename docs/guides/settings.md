# VIP SSO settings

The **VIP SSO settings** control single sign-on (SSO) over Security Assertion Markup Language (SAML) for a site. They are two sections on one settings screen in WP Admin. The **SSO Configuration** section comes from the bundled WP Simple SAML plugin and holds the identity provider (IdP) metadata and the SSO mode. The **VIP SSO** section, directly above it on the screen, holds role mapping, profile attributes, and the other settings that VIP SSO adds.

> **Prerequisites**
> - To view or edit the settings on a single site, a user must have at minimum the WordPress Administrator role (the `manage_options` capability).
> - To view or edit the settings on a multisite network in network mode, a user must have the Super Admin role (the `manage_network_options` capability).

## Limitations

- A setting that is also set in code, in the `VIP_SSO_CONFIG` array, in a `VIP_SAML_*` constant, or in a `WPVIP_SSO_*` environment variable is controlled from there, not from this screen. Fields in the **VIP SSO** section show **Locked: managed by** and the name of the constant, `VIP_SSO_CONFIG` key, or environment variable that sets them. Fields in the **SSO Configuration** section are not locked on screen, even when code overrides them. Check the **Environment overrides** row for every value that code controls. Saving the screen never stores a value for a locked field: the field keeps whatever was stored before (or stays unsaved), so removing the variable later brings back that earlier value or the default.
- Settings are stored per environment. Each environment must be configured separately.

## Access

On a single site:

1. In WP Admin, select **Settings** from the sidebar navigation.
2. Select **General** from the submenu.
3. Scroll to the **SSO Configuration** and **VIP SSO** sections.

![The WP Admin sidebar with Settings marked as step 1 and its General submenu item marked as step 2, next to the General Settings screen.](images/settings-1-access-menu.png)

*Example screenshot of the Settings menu in WP Admin with General selected.*

On a multisite network in network mode, which is the default:

1. In the Network Admin dashboard, select **Settings** from the sidebar navigation.
2. Scroll to the **SSO Configuration** and **VIP SSO** sections.

![The Network Admin sidebar with Settings marked as step 1, next to the Network Settings screen.](images/multisite-1-network-settings-menu.png)

*Example screenshot of the Settings menu in the Network Admin dashboard.*

After changing any field, select **Save Changes** at the bottom of the screen. Changes apply to the next request.

![The VIP SSO section and, below it, the SSO Configuration section, each heading marked as step 3. The identity provider metadata is covered by a gray box.](images/settings-2-sso-sections.png)

*Example screenshot of the VIP SSO and SSO Configuration settings sections with no environment overrides.*

## SSO Configuration section

### SSO Status

Sets how users reach SSO.

- **Disabled**: The default. Does not force SSO. The **SSO Login** button still appears on the login screen and `/sso/login/` still works whenever identity provider metadata is configured. This option behaves the same as **Display log-in link**.
- **Display log-in link**: Shows an SSO button on the WordPress login screen. The WordPress login form stays available.
- **Force Redirect**: Sends every sign-in to the identity provider and closes application passwords and XML-RPC. Read more in [Force SSO](force-sso.md).

To stop SSO sign-ins entirely, remove the identity provider metadata or use the [kill switch](kill-switch.md). Selecting **Disabled** does not stop them.

Only these three values are saved. Any other value, from the screen, Network Settings, or WP-CLI (`wp option update sso_enabled`), keeps the value already saved and shows "SSO Status was not changed: unsupported value".

The `VIP_SAML_FORCE` constant overrides this field in both directions. While it is set to a recognized value (`true`, `1`, `yes`, `on`, `false`, `0`, `no`, `off`), the select is disabled and a note says "Locked: managed by" the setting that decides and whether Force Redirect is in effect. The select shows the saved choice, which is not used, and saving does not change it: from the screen, Network Settings or WP-CLI, the stored value is kept (a different non-empty value, as WP-CLI can send, also shows "SSO Status was not changed: it is managed by VIP_SAML_FORCE" and writes a `config_value_ignored` line). An empty or unrecognized `VIP_SAML_FORCE` is ignored and does not lock the select.

### SSO Base URL

The base address of the service provider (SP). The site's SP entity ID is this address, and its assertion consumer service (ACS) URL is this address followed by `sso/verify`, with no trailing slash. The default is the site's home URL, or the main site's home URL on a multisite network in network mode.

A value stored as empty (a leftover of 0.8.0) is read as the default too, so sign-in keeps working until someone clears it; `wp vip-sso preflight` warns about it in `sp_endpoints`. Saving it blank means the default (the main site's home URL in network mode): no empty value is stored, and a saved address is removed. Leave this field empty unless the identity provider must address the site by a different domain. A change here must also be made in the identity provider's SAML application, or every sign-in fails. The `VIP_SAML_SP_ENTITY_ID` constant overrides the entity ID only.

On a multisite in per-site mode, only a user with `manage_network_options` can change this field, like the other identity provider settings. For anyone else it is read-only and shows the address the site uses now (the home URL when nothing was saved). Read more in [Identity provider trust in per-site mode](multisite.md#identity-provider-trust-in-per-site-mode).

### SSO IdP Metadata

The identity provider's metadata XML, pasted from the identity provider administrator. Paste the raw XML file, not the browser's rendered view of it: the rendered view drops the namespace declarations. The metadata supplies the identity provider's entity ID, sign-in URL, signing certificates, and single logout URL.

If the pasted metadata cannot be used, because it is not well-formed XML, describes no identity provider sign-in URL, or has no signing certificate, **Save Changes** shows an error that says so instead of **Settings saved.**. The metadata is still saved. Read more in [Settings screen errors](troubleshooting.md#settings-screen-errors).

When `VIP_SAML_IDP_METADATA_XML_PATH` names a metadata file, this field shows **Managed via code**. When `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, and `VIP_SAML_IDP_CERT` are all set, their values replace the identity provider details from this field, and the field shows a note that the pinned identity provider is in effect and names the settings that supply it (never their values). The note appears whether they come from `VIP_SSO_CONFIG`, constants or `WPVIP_SSO_*` variables; the box stays editable, but pasted metadata is ignored.

### SSO Role Management

Sets whether VIP SSO sets user roles on each SSO sign-in.

- **Disabled**: The default. Roles are not changed on sign-in, unless a role mapping exists.
- **Enabled, fails gracefully**: Roles are set on every SSO sign-in.
- **Enabled, forced**: Roles are set on every SSO sign-in. With VIP SSO, this option behaves the same as **Enabled, fails gracefully**.

Only these three values are saved. Any other value keeps the value already saved and shows "SSO Role Management was not changed: unsupported value".

VIP SSO turns role management on automatically when a role mapping exists, either in the **Role mapping** table or in `VIP_SAML_ROLE_MAP`, whatever this field says. The `VIP_SAML_MANAGE_ROLES` constant overrides both this field and that automatic behavior: `true` turns role management on, and `false` turns it off even when a role mapping exists. An empty or unrecognized `VIP_SAML_MANAGE_ROLES` value is ignored, so the mapping and this field decide (since 0.12.1). Read more in [Map identity provider groups to roles](role-mapping.md).

### SSO delegation whitelisted hosts

A comma-separated list of hosts that sign-in responses can be forwarded to on a multisite network, for example `site-one.example.com, site-two.example.com`. Read more in [VIP SSO on multisite](multisite.md). Hosts in the `VIP_SAML_ALLOWED_HOSTS` constant are added to this list.

### SSO Debug via Cookies

VIP SSO ignores this option, and the checkbox is disabled. WP Simple SAML uses it to let a browser that sends a debug cookie skip a forced redirect. VIP SSO does not: forced SSO set with **Force Redirect** holds whether or not the option is on or a request sends the cookie. **Save Changes** clears the option, and `wp vip-sso preflight` warns while it is on.

VIP SSO always turns off the SAML library's own debug output, whatever this field says.

### SSO Config validation

A read-only report on the current configuration:

- **XML Path**: The metadata file path from code, or **No**.
- **XML**: Whether identity provider metadata is available.
- **Passed config**: Whether a configuration was built.
- **Valid config**: **Yes**, or the reason the configuration is not valid.
- **Errors**: Errors from the most recent SAML operation, or the reason the metadata cannot be used. **No** appears only when **Valid config** is **Yes**. Read more in [Why pasted metadata is invalid](troubleshooting.md#why-pasted-metadata-is-invalid).
- **SP Metadata**: A link to the site's SP metadata, printed as `<site>/sso/metadata`.

## VIP SSO section

### Group attribute

The name of the SAML attribute that contains the user's identity provider group names. The default is `groups`, which Okta and Microsoft Entra ID commonly use. AD FS commonly uses `memberOf`. Overridden by `VIP_SAML_ROLE_ATTRIBUTE`.

### Role mapping

A table that pairs an **IdP group** name with a **WordPress role**. Select **Add mapping** to add a row, and **Remove** to delete one. New rows start on **Select a role**, and a row saved with an IdP group but no role is not saved and is reported as an error. The table always ends in one blank row, so without JavaScript a mapping is added by filling in that row and saving, and removed by clearing its **IdP group** and saving. While `VIP_SAML_ROLE_MAP` is set, the table is locked: its fields, **Remove**, and **Add mapping** are disabled. A user who matches several rows receives every matched role. Each row stores one role. In network mode on a multisite network, each row also has a **Sites** control (since 0.15.3): **All sites**, the default, or the sites you choose by searching for their address or ID. A row with chosen sites gives the role on those sites only. Without JavaScript, **Sites** is a box for site IDs separated by commas. While `VIP_SAML_ROLE_MAP` is set, **Sites** shows each row's scope read-only. Read more in [limit a mapping to sites](role-mapping.md#limit-a-mapping-to-sites-in-the-settings-screen). Mappings that grant several roles to one group, different roles on different sites, or Super Admin are set in `VIP_SAML_ROLE_MAP` and show in the table as read-only JSON.

Mapped roles are applied on every SSO sign-in while role management is on, as the field description on screen says. When `VIP_SAML_MANAGE_ROLES` turns role management off, the description says instead that the mappings are not applied. When `VIP_SAML_MANAGE_ROLES` is set to an empty or unrecognized value, the description starts with "`VIP_SAML_MANAGE_ROLES` is empty or not a recognized value (use true or false) and is ignored." and then says the mappings are applied, because that is what a sign-in does. Read more in [Map identity provider groups to roles](role-mapping.md).

**Role mapping and SSO Role Management.** The **SSO Role Management** field in the SSO Configuration section can say **Disabled** while role management is on, because a role mapping (the table or `VIP_SAML_ROLE_MAP`) turns it on. Only `VIP_SAML_MANAGE_ROLES` set to `false` turns it off. The screen does not change the field to show this.

### Default role

The role for SSO users whose groups match no row in **Role mapping**. The first option, **Site default (Settings > General)**, uses the WordPress **New User Default Role** setting. On a multisite network in network mode it is the main site's **New User Default Role**, whichever site the sign-in finishes on (since 0.15.3). Used only while role management is on. Overridden by `VIP_SAML_DEFAULT_ROLE`. Read more in [How roles are applied](role-mapping.md#how-roles-are-applied).

### Profile attributes

The SAML attribute names for three profile fields: **Email attribute** (default `email`), **First name attribute** (default `firstName`), and **Last name attribute** (default `lastName`). On a multisite in per-site mode, only a network administrator (a user with `manage_network_options`, a Super Admin by default) can change all three, because **Email attribute** decides which account a sign-in matches and the name attributes decide which values a sign-in writes to profiles that every network site shares. Other users see the fields read-only. The three fields share one note, which names all of them: "Only a network administrator can change the identity provider, account-matching or name attribute settings for this site. A network administrator can change it on this screen, with WP-CLI, or in code (VIP_SSO_CONFIG, constants, or environment variables)." Read more in [Identity provider trust in per-site mode](multisite.md#identity-provider-trust-in-per-site-mode). The first name and last name that these attributes carry are copied to the WordPress profile at account creation and refreshed at each later sign-in when they differ. Read more in [Sign in with SSO](sign-in-with-sso.md). Leave a field empty to use its default. All three fields are locked when `VIP_SAML_ATTRIBUTE_MAP` is set. The locked fields show the saved values, not the ones in force: the environment map is applied on top of them, key by key, so a key it does not contain still uses the saved or default attribute name.

### Multisite access

Shown on multisite only. When **Automatically add SSO users to network sites they visit, using the default role** is checked, which is the default, a user who completes an SSO sign-in on a network site they do not belong to is added to that site with the site's WordPress **New User Default Role**. Uncheck it on networks that manage site membership explicitly. Overridden by `VIP_SAML_ADD_USERS_TO_SITE`. An empty or unrecognized value of that setting does not lock the field: the checkbox applies, and a warning under it names the setting (since 0.12.1).

### Login screen

When **Hide the "SSO Login" link on the WordPress login screen** is checked, the SSO button is not shown on the login screen. SSO sign-in stays available at the site's `/sso/login/` path. This setting has no effect under **Force Redirect**, because the login screen is not shown. Overridden by `VIP_SAML_HIDE_LOGIN_LINK`. An empty or unrecognized value of that setting does not lock the field: the checkbox applies, and a warning under it names the setting (since 0.12.1).

### VIP Support access

When **Allow WordPress VIP Support to sign in while SSO is forced** is checked, which is the default, WordPress VIP Support can sign in with a password while SSO is forced. Only temporary VIP Support accounts can sign in this way, and only through the Automattic network. Uncheck it to require the identity provider for every sign-in, including VIP Support and requests through the Automattic network. This setting has no effect when SSO is not forced. Overridden by `VIP_SAML_ALLOW_VIP_SUPPORT`. An empty or unrecognized value of that setting keeps VIP Support access off, whatever is saved here: the field stays locked and unchecked, and a warning under it says the value is not recognized. Set it to `true` or `false`, or remove it. Read more in [Force SSO](force-sso.md#vip-support-access).

### Two-factor after SSO

Requires WordPress two-factor authentication after an SSO sign-in (since 0.17.0). Off by default. When it is on, no WordPress session starts until the user passes a second factor from the Two Factor plugin. Your identity provider's own MFA stays the first control, and this adds a second one that a stolen identity provider account alone cannot pass. Read more in [SSO and two-factor authentication](two-factor.md#two-factor-after-sso).

The field has three controls:

- **Require WordPress two-factor authentication after SSO sign-in**: the checkbox. Turning it on ends every current SSO session on the site, and those users sign in again and are asked for a code. Beneath it, a status line reads **Status:** Two Factor is available on this site, or **Error:** Two Factor is not available on this site. While this is on, SSO sign-ins are refused. Enable Two Factor, or turn this off. The checkbox refers to that line, so a screen reader reads it with the control.
- **Who must have two-factor**: **Everyone who signs in with SSO** (the default) or **Users with administrator capabilities**, which means users who have the platform's two-factor enforcement capability, `manage_options` by default. Users who already have a second factor are asked for it either way. This chooses who must have one to sign in.
- **Users without two-factor**: **Refuse sign-in until an administrator allows setup (recommended)** (the default) or **Let them sign in to set it up**. Letting them set up their own factor trusts whoever holds the identity provider account at that moment. Refusing, then allowing setup per user from the user's edit screen, does not. Read more in [Users without a second factor](two-factor.md#users-without-a-second-factor).

Saving the checkbox on while Two Factor is not available stores it and shows the settings error "Two-factor after SSO was saved, but Two Factor is not available on this site, so SSO sign-ins are refused until it is available or this setting is turned off. To recover now: " followed by the recovery that works on your site, the same text the `two_factor` preflight check prints: the kill switch always works, and `WPVIP_SSO_REQUIRE_2FA` set to `false` is named only when no `VIP_SSO_CONFIG` key or `VIP_SAML_REQUIRE_2FA` constant decides the setting. A choice other than the two known ones on a save falls to the stricter one: **Everyone who signs in with SSO** and **Refuse sign-in until an administrator allows setup**.

Overridden by `VIP_SAML_REQUIRE_2FA`, `VIP_SAML_2FA_SCOPE` and `VIP_SAML_2FA_UNENROLLED`. A recognized value of a setting disables its control and shows **Locked: managed by** and the name of the constant, `VIP_SSO_CONFIG` key, or environment variable that sets it. A recognized `VIP_SAML_REQUIRE_2FA` decides either way, which makes `WPVIP_SSO_REQUIRE_2FA` set to `false` the way to turn the requirement off from the VIP Dashboard while the screen is out of reach. An empty or unrecognized `VIP_SAML_REQUIRE_2FA` does not lock the checkbox: the checkbox applies, and a warning under it names the setting. An unrecognized `VIP_SAML_2FA_SCOPE` or `VIP_SAML_2FA_UNENROLLED` does not lock its choice either: the saved choice applies, or the default (**Everyone who signs in with SSO**, **Refuse sign-in until an administrator allows setup**) when none is saved, and a warning under the choice names the setting and says "The selection above applies.", meaning the choice the radios show. Read more in the [Configuration reference](configuration-reference.md#two-factor-after-sso).

On a user's edit screen, while the requirement is on, **SSO two-factor setup** shows the user's setup pass: whether setup is allowed and until when, and the button **Allow setup for 72 hours** or **Revoke**. Read more in [Allow setup for one user](two-factor.md#allow-setup-for-one-user).

### Identity provider single logout URL

The identity provider's single logout URL, for the HTTP-Redirect binding, for example `https://idp.example.com/slo`. The site sends its sign-out request to this URL. The identity provider can answer, or send its own sign-out request, over the HTTP-Redirect, HTTP-POST or SOAP binding at `/sso/sls`. Needed only when the pasted identity provider metadata does not include a SingleLogoutService. Do not enter this site's own `/sso/sls` address: it is the endpoint where the site receives messages, not where the identity provider's logout lives. A save with that address is refused with a settings error and the previous value is kept, whichever way it is written: any letter case, a trailing slash, http or https, extra path after `/sso/sls` (`/sso/sls/extra`), `/index.php/sso/sls`, repeated or percent-encoded slashes, or a `?sso=sls` query with other parameters (on a network, the main site's address). The check follows how the site routes `/sso/`, not a list of spellings. If `VIP_SAML_IDP_SLO_URL` supplies it, the field shows a warning, the value is ignored, and sign-out sends no logout request to the site itself. When pasted metadata (or the file at `VIP_SAML_IDP_METADATA_XML_PATH`) includes a SingleLogoutService, the metadata's URL is used, unless its Location is this site's own address: then that URL is ignored as well, the SSO Config status block under Settings shows a warning, the preflight `idp_endpoints` check warns, and a single logout URL from this field or `VIP_SAML_IDP_SLO_URL` is used instead if there is one. Correct the Location in the metadata your identity provider publishes. Overridden by `VIP_SAML_IDP_SLO_URL`.

With a single logout URL, signing out of WordPress also ends the identity provider session. The site accepts sign-out requests from the identity provider at `/sso/sls` whether or not this field is set. Without a single logout URL, a sign-out request from the identity provider still ends the sessions it names, and the browser lands on the site's home page with no sign-out response sent. Read more about [signing out](sign-in-with-sso.md#sign-out).

![The Login screen row with an unchecked hide-link option, and an empty Identity provider single logout URL field with an example address and help text.](images/settings-4-login-screen-slo.png)

*Example screenshot of the Login screen and Identity provider single logout URL fields in the VIP SSO section.*

### Environment overrides

A read-only list of every `VIP_SAML_*` setting that code or an environment variable currently controls, under **These values are managed in code or the VIP Dashboard and cannot be changed here:**. When nothing is overridden, it shows **None. All SSO behavior is controlled from this screen.**

The row also lists the **SP metadata** and **ACS URL** values to give to the identity provider administrator. They come from the same source as the configuration the site advertises: the **SSO Base URL** when one is set, and the main site's address in network mode, not the address of the screen you are on. The SP metadata URL is printed as `<site>/sso/metadata`, without a trailing slash, as in `wp vip-sso status` and the preflight. The route answers with or without the slash.

![A locked Role mapping table with disabled Remove and Add mapping buttons, a locked Single logout URL, and Environment overrides listing seven constants.](images/settings-3-environment-overrides.png)

*Example screenshot of fields locked by code and the Environment overrides row on a site with settings pinned in code.*

## SSO identity providers

Since 0.18.0, the **SSO identity providers** screen lists the primary identity provider (IdP) and up to 9 additional ones, and adds, changes and removes the additional ones. The primary IdP is still configured in the sections above. Read [Use more than one identity provider](multiple-idps.md) first.

> **Prerequisites**
> - To use the screen, a user must have the `manage_network_options` capability (Super Admin) on any multisite, or the `manage_options` capability (Administrator) on a single site.

### Open the screen

- On a single site, and on a multisite in per-site mode (`VIP_SAML_NETWORK_MODE` set to `false`): in WP Admin, select **Settings**, then **SSO identity providers**. In per-site mode only a Super Admin can open it.
- On a multisite network in network mode: in the Network Admin dashboard, select **Settings**, then **SSO identity providers**.

### The list

The table has one row for the primary IdP, with a link to the settings above, and one row for each additional IdP:

| Column | Shows |
|---|---|
| **Label** | The label shown on the login screen and the chooser. |
| **Key** | The key, used in sign-in links as `vip_sso_idp=<key>`. |
| **Entity ID** | The IdP's entity ID. |
| **Email domains** | The domains the IdP serves. The primary IdP shows **Every other domain** unless you set `VIP_SAML_IDP_EMAIL_DOMAINS`. |
| **Offered on sites** | Network mode only. **All sites**, or the site IDs. |
| **Status** | **Primary**, **Active**, **Disabled**, or **Not loaded:** and the reason. |
| **Actions** | **Edit** and **Remove**. |

An entry in a list set in code that did not validate is listed under the table with its position in the list and the reason.

### Add or edit an identity provider

The form has these fields. A field marked required shows **(required)**.

| Section | Field | Notes |
|---|---|---|
| **Identity provider** | **Key** (required) | Lowercase letters, digits and hyphens, up to 32 characters. It cannot change once saved, and `primary` is reserved. |
| | **Label** (required) | 1 to 64 characters. |
| | **Enabled** | A disabled IdP is kept and never offered or trusted. |
| | **Metadata (optional)** | Paste the IdP's metadata XML to fill the empty fields. Metadata never replaces a value you typed. A document that describes several IdPs is cut down to the one named in **Entity ID**; without one, it is refused. |
| **Sign-in** | **Entity ID** (required) | Must differ from every other IdP's and from the primary's. |
| | **Sign-in URL** (required) | An `https` address with no user name or password. |
| | **Sign-out URL (optional)** | Stored for later. Sign-out through an additional IdP is not used yet. |
| | **Signing certificate** (required) | The public certificate, as PEM or base64. A value that holds a private key is refused and is never kept. |
| | **Next signing certificate (optional)** | A second certificate, trusted alongside the first during a rotation. |
| **Accounts** | **Email domains** (required) | Separated by spaces or commas. An email address in any other domain is refused. Read [Email domains](multiple-idps.md#email-domains). |
| | **NameID format (optional)**, **Requested authentication context (optional)**, **Subject attribute (optional)** | As for the primary IdP. |
| | **Attribute map (optional JSON)** | For example `{"user_email":"mail"}`. Attribute names only. |
| **Roles** | **Group attribute (optional)** | The attribute that carries the groups. |
| | **Role map (optional JSON)** | For example `{"Editors":"editor"}`. Since 0.18.1, with `VIP_SAML_MANAGE_ROLES` set to off, the screen says that roles are not managed, the map is not applied, and an empty map changes no role of an existing account. With it set to on, it says "Empty means the default role only". Since 0.18.2, with it not set, it says roles are managed only while the map has entries: an empty map changes no role of an existing account, and a new account gets the default role. Read [Per-IdP role maps](multiple-idps.md#per-idp-role-maps). |
| **Sites** | **Offered on sites (optional)** | Network mode only. Site IDs separated by commas. Empty means every site. It limits only where the sign-in buttons show and where a sign-in can start, not which sites accept the identity provider's users. |

Select **Add identity provider** (or **Save identity provider** when editing). A saved change shows **Identity provider saved.** A refused save shows the reason next to the field and keeps what you typed, except any private key text, for 5 minutes for the same user. A save is refused when it would make two entries conflict, because the site would then skip both: the same key, the same entity ID, or an email domain that is already claimed.

### Remove an identity provider

Select **Remove**, then **Confirm removal**. The screen shows **Identity provider removed.** Read [Remove an IdP](multiple-idps.md#remove-an-idp) for what happens to sessions and accounts.

### When the list is set in code

When `VIP_SAML_IDPS`, `WPVIP_SSO_IDPS` or the `idps` key of `VIP_SSO_CONFIG` sets the list, the screen is read-only and shows "The list is set in code (VIP_SAML_IDPS or VIP_SSO_CONFIG), so this screen cannot change it." The stored list is not used and not merged.

### Every change is logged

A saved change is written to the audit log as `idp_list_changed`, and a refused one as `idp_list_change_refused`, with the reason. Neither holds a submitted value. Read [Audit log](audit-log.md). In per-site mode, a change by anyone without `manage_network_options` is also refused as `idp_trust_change_refused`.

## Unbound administrator warning

While identity binding is `strict` (the default) and SSO is configured, the screen shows a warning when administrator-level accounts are not bound, because those accounts cannot sign in with SSO until an operator binds them. It shows on **Settings** > **General** on a single site and in per-site mode, and on **Network Settings** in network mode, and nowhere else. It names the two `wp vip-sso bind` commands and the roll-out guide, and never an account.

- On a single site and in per-site mode it reads "N administrator-level accounts cannot sign in with SSO until an operator binds them."
- On **Network Settings** it reads "N administrator-level accounts across this network cannot sign in with SSO until an operator binds them." The count covers the administrator-level accounts of every network site plus Super Admins, the accounts a sign-in refuses.
- Before the first count has finished, it shows a note in place of the warning: "VIP SSO is counting administrator-level accounts that are not bound. Run `wp vip-sso preflight` for the count now."
- While the count is out of date, it keeps the previous number and adds "Updating."
- While the census job is still paging a network, it adds "N of M sites examined so far."
- When the count reached its limit, it adds "More administrator-level accounts may exist than were examined." On a single site and in per-site mode the count reads at most 20,000 accounts. On **Network Settings** it reads at most 20,000 role rows, one for each site an account is an administrator of, so the limit can be reached with every account already read, when the same accounts are administrators of many sites. A network can have any number of sites: the count has no site limit.
- When the last count could not read every account because a read failed, it adds "The last count could not read every administrator-level account, so this number may be low. Run wp vip-sso preflight for the cause."
- When the count found no unbound account but did not finish, or a read failed, it shows a warning instead of nothing: "VIP SSO could not finish counting administrator-level accounts that are not bound. Run `wp vip-sso preflight` for a live count." A zero from a count that did not finish is never shown as none.
- When the count found no unbound account but is out of date, it shows a note: "The last count found no administrator-level account that is not bound. Run `wp vip-sso preflight` for the count now." and "Updating." Only a finished, current count of zero shows nothing.

The count includes an administrator-level account that is administrator-level only through a capability granted to that user directly, such as `manage_options`, which a sign-in refuses until it is bound. It is the census, kept as a snapshot by the cron event `vip_sso_census`; `wp vip-sso preflight` and `wp vip-sso bindings` count the same accounts live, and the `vip-sso/preflight` ability reads the snapshot.

Loading the screen never counts. It reads the stored count and, when there is none or it is out of date, books the job (a cron read, and a cron write when no job is booked). The job runs on the main site in network mode and on the site itself otherwise. Each run pages for up to 20 seconds and books the next run at once until the count is complete, so a network of thousands of sites takes a few runs, and the screen says "N of M sites examined so far." meanwhile. A change during those runs does not send the count back to the start: it finishes, is shown with "Updating.", and one more run counts again. A change that can alter the count books a job 60 seconds out: a binding written, removed or approved for an administrator-level account, a role change with an administrator-level role on either side, a capabilities row written with an administrator-level role or capability granted (a direct grant, or a role written straight into the row by an importer or `wp user meta update`; read as WordPress reads it, so a role counts whatever its value and a capability when its value is not empty, such as `1`), a Super Admin granted or revoked, an account deleted or removed from a site, and a site created or deleted. The count reads each capabilities row by the same rule, the one sign-in uses: a row makes an account administrator-level when it holds an administrator-level role key, whatever its value, or an administrator-level capability whose value is not empty. A count made before the latest such change, or more than 24 hours ago, is out of date, because a direct grant that is removed is not seen by any hook. A subscriber created at sign-in changes nothing. In per-site mode on a multisite network each site has its own count, made when someone who may change that site's settings opens its screen and finds none or an out-of-date one; a change on any site makes every site's count out of date.

The snapshot is the option `vip_sso_census` (a network option in network mode, not autoloaded). It holds numbers only: the unbound and administrator-level counts, the sites examined and in the network, whether the count is complete or was cut short, whether a read failed, and when it was made. A run that has not finished keeps its place in `vip_sso_census_progress`, which holds the numeric IDs of the accounts counted so far (no login, email or name) and is deleted when the run completes; a third option, `vip_sso_census_generation`, holds a random token that each change replaces. Uninstalling the plugin deletes all three and the scheduled job. Read more in [Bind existing administrators before enabling SSO](roll-out.md#bind-existing-administrators-before-enabling-sso).

## Kill switch banner

While the [kill switch](kill-switch.md) is on, every WP Admin screen shows this notice to users with the `manage_options` capability: **VIP SSO kill switch is ON.** All SAML SSO behavior is disabled and local login is active. Managed via the VIP_SAML_KILL_SWITCH environment variable.

![A red notice at the top of the WP Admin dashboard reads: VIP SSO kill switch is ON. All SAML SSO behavior is disabled and local login is active.](images/kill-switch-1-banner.png)

*Example screenshot of the kill switch notice in WP Admin.*
