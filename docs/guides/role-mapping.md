# Map identity provider groups to roles

**Role mapping** sets the WordPress role of each user who signs in with single sign-on (SSO) from the groups that the identity provider (IdP) sends at sign-in. With role mapping, access to WP Admin is managed in the organization's directory instead of by hand in WordPress. This page also covers the default role and profile attribute mapping.

> **Prerequisites**
> - The identity provider is [configured](configure-identity-provider.md) and sends a group attribute in each sign-in response.
> - To edit role mapping on a single site, a user must have at minimum the WordPress Administrator role.
> - To edit role mapping on a multisite network in network mode, a user must have the Super Admin role.

## Limitations

- Roles are applied only during an SSO sign-in. A change to a user's groups takes effect the next time that user signs in with SSO. Signed-in sessions keep their current role until then.
- The **Role mapping** table stores one role per group. On a multisite network in network mode, a row can be limited to chosen sites with its **Sites** control (since 0.15.3). Several roles for one group, different roles on different sites for one group, and the Super Admin role are set in `VIP_SAML_ROLE_MAP` only.
- Role mapping matches group names exactly, including capitalization.

## How roles are applied

Role management is on when any of these is true, checked in this order:

1. `VIP_SAML_MANAGE_ROLES` is set to a recognized boolean value. Its value decides, and nothing below is checked. An empty or unrecognized value is ignored, with a `config_value_ignored` audit line, and the next two are checked (since 0.12.1).
2. A role mapping exists in `VIP_SAML_ROLE_MAP` or in the **Role mapping** table.
3. **SSO Role Management** in the **SSO Configuration** section is set to either enabled option.

![The SSO Role Management field in the SSO Configuration section, set to Disabled, with a description that links to the Role mapping table.](images/role-mapping-2-sso-role-management.png)

*Example screenshot of the SSO Role Management field and its description with the Role mapping link.*

While role management is on, VIP SSO sets roles on **every** SSO sign-in, for new and existing accounts. On each sign-in, VIP SSO resolves the user's roles in this order:

1. **Group mapping**: Every role mapped to a group the user belongs to, combined across all of the user's groups. The order in which the identity provider lists the groups never changes the result. `VIP_SAML_ROLE_MAP` replaces the **Role mapping** table when it is set.
2. **Default role**: When nothing above produced a role: `VIP_SAML_DEFAULT_ROLE`, then the **Default role** field, then the WordPress **New User Default Role** setting. On a multisite network in network mode (since 0.15.3) that setting is the **main site's**, whichever site the sign-in finishes on, because the role is applied to every site. A sub-site's own **New User Default Role** is not used. VIP SSO keeps a copy of the main site's value in the network option `vip_sso_main_default_role`, updated when the main site's setting changes and on each sign-in on the main site. A sign-in on a sub-site reads the copy and needs no switch to the main site; only the first one on a network with no copy yet reads the main site's setting directly and writes the copy. Before 0.15.3 it was the setting of the site the sign-in finished on, so one sub-site's value could spread to every site; set the network **Default role** field or `VIP_SAML_DEFAULT_ROLE` to close that on 0.15.2 and earlier. In per-site mode and on a single site it is each site's own setting, as before. The default role never grants Super Admin, whatever its value: only a `network` mapping or `VIP_SAML_DEFAULT_ROLE` set by the operator can.

On a single site, the first resolved role replaces the user's current roles and any further roles are added.

While role management is off, VIP SSO does not change roles. A new account receives the WordPress **New User Default Role**.

> **Caution**
> Turning on role management without a role mapping gives every user who signs in with SSO the default role on each sign-in, including existing administrators. Configure the **Role mapping** table or `VIP_SAML_ROLE_MAP` before turning on **SSO Role Management**, and keep at least one local administrator account that does not sign in with SSO.

> **Caution**
> An identity provider that stops sending the group attribute gives every user who signs in the default role, including administrators, at their next sign-in. VIP SSO finds no group to map, so it falls through to the default role. The usual causes are a renamed attribute, a group claim removed from the identity provider's application, or an application changed to release no groups. VIP SSO does not leave roles untouched when the attribute is absent, because some identity providers, such as Entra ID, omit the attribute for a user who is in no groups. A removed administrator would then keep the role indefinitely. After any change to the application's attributes at the identity provider, sign in with an administrator test account and confirm the role. Keep a local administrator account that does not sign in with SSO.

## Configure role mapping

1. Open the settings screen. Read more about [how to access the settings](settings.md#access).
2. In the **VIP SSO** section, enter the name of the Security Assertion Markup Language (SAML) attribute that carries group names in **Group attribute**. The default is `groups`.
3. In **Role mapping**, enter an identity provider group name in **IdP group** and select a role in **WordPress role**. New rows start on **Select a role**, not on a role.
4. Select **Add mapping** to add each further row.
5. In **Default role**, select the role for users whose groups match no row. **Subscriber** gives the least access.
6. Select **Save Changes**.

Mapped roles are applied the next time each user signs in with SSO.

To remove a mapping, select **Remove** on its row, then select **Save Changes**. A removed row stays in the saved settings until **Save Changes** is selected.

The table always ends in one blank row, so role mapping also works when JavaScript is off in the browser. In that case **Add mapping** and **Remove** are not shown: fill in the blank row and save to add a mapping, save again to add the next one, and clear a row's **IdP group** and save to remove it.

A row that cannot be saved is reported at the top of the screen after **Save Changes**, instead of **Settings saved.**. The rest of the settings are saved. Read more about [each message](troubleshooting.md#settings-screen-errors).

![The VIP SSO section with Group attribute as step 2, a role mapping row as step 3, Add mapping as step 4, and Default role as step 5.](images/role-mapping-1-role-mapping.png)

*Example screenshot of role mapping in the VIP SSO section.*

## Set role mapping in code

`VIP_SAML_ROLE_MAP` holds the role mapping as a JSON object that pairs each group name with a role slug or a list of role slugs. When it is set, the **Role mapping** table is locked: its fields, **Remove**, and **Add mapping** are disabled, and the note under the table names `VIP_SAML_ROLE_MAP`. Read more about where to set constants in the [configuration reference](configuration-reference.md).

vip-config/vip-config.php

```php
define( 'VIP_SAML_ROLE_MAP', '{"CMS-Editors":"editor","CMS-Writers":["author","contributor"]}' );
```

### Multisite role mapping

On a multisite network in network mode, a mapping value can also be an object with a `network` key or a `sites` key:

- `{"CMS-Admins":{"network":["administrator"]}}` sets the Administrator role on every site in the network.
- `{"Network-Admins":{"network":["superadmin","administrator"]}}` grants Super Admin and sets the Administrator role on every site.
- `{"Site-Two-Editors":{"sites":{"2":["editor"]}}}` sets the Editor role on the network site with ID `2` only.

A plain role or list of roles, without a `network` or `sites` key, applies to every site in the network, the same as a `network` list. The default role does too.

#### Site membership in network mode

With role management on, a plain role mapping row and the default role apply to every site in the network, and add the user to every site whatever the **Automatically add SSO users to network sites they visit, using the default role** checkbox says. The checkbox only controls sites where no role is mapped to the user. To limit a mapping to specific sites, choose them in the **Sites** column of the **Role mapping** table, or use a `sites` mapping in `VIP_SAML_ROLE_MAP`. When a user also matches a row limited to sites, the **All sites** rows and the default role do not apply to them, and they are removed from the sites that row does not list (see [When a user belongs to several groups](#when-a-user-belongs-to-several-groups)). Read more about [adding users to network sites](multisite.md#add-users-to-network-sites).

In the settings screen, the **SSO Role Management** description in **SSO Configuration** links to the **Role mapping** table in the **VIP SSO** section.

#### Limit a mapping to sites in the settings screen

In network mode, each row of the **Role mapping** table has a **Sites** column (since 0.15.3). The default is **All sites**, which saves the plain role and behaves as before. To limit a row to some sites:

1. In **Sites**, enter part of a site's address, or a whole site ID, in **Search sites to add**. A number that is the ID of a site on this network (not deleted) finds that site, in addition to any sites whose address contains it. The search shows at most 20 matches and never lists the whole network, so it works on a network of any size. With JavaScript off there is no search: type the site IDs in the **Sites** box, separated by commas.
2. Select a match to add it. Add as many sites as the row needs, up to 100. Select **Remove** next to a chosen site to take it out. A row with no chosen sites is **All sites**.
3. Select **Save Changes**.

![The Role mapping table on a network with a Sites column: a CMS-Editors row limited to one chosen site, and a Staff row on All sites.](images/role-mapping-4-sites.png)

*Example screenshot of the Sites column of the Role mapping table in Network Settings.*

A row with chosen sites is saved as the same `sites` value that `VIP_SAML_ROLE_MAP` takes, for example `{"CMS-Editors":{"sites":{"2":["editor"],"5":["editor"]}}}`, and sign-in applies it through the same code. The group gets the role on those sites only, and the [`sites` rules](#when-a-user-belongs-to-several-groups) below apply, including the removal of the user from sites the mapping does not list.

The screen saves a row with chosen sites only when all of these are true. Otherwise it reports "was not saved" at the top of the screen and keeps what the group had before:

- The save comes from a network administrator (`manage_network_options`) in network mode. On a single site, or a network in per-site mode, there is no **Sites** control and a posted one is refused.
- Every site ID is a whole number and a site of this network that is not deleted. An ID of a site on another network, or one that does not exist, is refused.
- The role is one the saver can assign.

The table shows a `sites` value in `VIP_SAML_ROLE_MAP` as a role with its sites when every site gets the same one role, and the table is locked as before: the **Sites** column then shows the scope read-only. A value with different roles per site, several roles, or a `network` key shows **Set in code** and is kept as it is when other rows are saved.

If a site in a saved row is later deleted, sign-in skips that site, writes a `role_map_site_skipped` audit line, and still applies the row's other sites. `wp vip-sso preflight` warns in its `role_map` check and lists the sites in `detail.unavailable_sites`.

### When a user belongs to several groups

VIP SSO combines every group the user belongs to, whatever order the identity provider lists them in. Groups are read in the order they appear in the role mapping, so a list of roles also keeps that order.

- **Network-wide roles**: Plain roles and `network` lists from all matched groups are merged. If any matched group's `network` list includes `superadmin`, the user is a Super Admin.
- **Per-site roles**: The `sites` mappings of all matched groups are merged by site ID. A user receives every role that any matched group gives them on that site; for example, `editor` from one group and `administrator` from another on site `2` give both roles on site `2`. To give a user only one role on a site, map that role in one group only.
- **`superadmin` in per-site mode**: With `VIP_SAML_NETWORK_MODE` set to `false`, a `superadmin` entry in a role map is ignored. VIP SSO writes no role named `superadmin`, grants no Super Admin, and never revokes Super Admin on a sign-in. `wp vip-sso preflight` warns in its `role_map` check when a map holds the entry, and when Super Admins exist while per-site mode is on. Map Super Admin only in network mode.
- **Network-wide roles and a `sites` mapping together**: When a user's groups give both, the `sites` mapping decides the roles on each site, and the network-wide roles are not applied, apart from `superadmin`. This is how one group that has both keys already behaved.
- **A mapping VIP SSO does not recognize, or an empty one**: A group mapped to an object with neither a `network` nor a `sites` key (usually a typo), or to an empty list (`[]`), adds nothing when another of the user's groups has a mapping VIP SSO recognizes: the recognized groups decide the roles. Before 0.9.2, such a group listed first decided the result on its own and the user's other groups were ignored. When none of the user's groups has one, the sign-in resolves as it did before VIP SSO combined groups, and never falls through to the default role. An unrecognized object whose values are lists changes no role and keeps Super Admin. On a single site, or on a multisite in per-site mode, an unrecognized key with a plain string value (for example `{"foo":"editor"}`) also changes no role; write the plain role (`"editor"`). `wp vip-sso preflight` warns for each group mapped to a value VIP SSO does not recognize. An empty list leaves the user's roles as they are; on a multisite network in network mode it also removes Super Admin, as an empty list always has. A user in one group gets the same result as before.

### How network-wide roles reach every site

- A sign-in updates the network's sites in order for up to 3 seconds. On most networks that covers every site, and the roles are in place when the sign-in finishes.
- On a larger network, the remaining sites are finished in the background by WordPress cron, usually within a few minutes. The sign-in isn't slowed down or cut off by the size of the network. Each deferral is recorded in the audit log as `network_roles_deferred`.
- A later sign-in with the same roles skips the sites entirely, unless something else has changed the user's roles or site memberships since, or a site was created or deleted. In those cases every site is brought back in line with the mapping, as before.
- The `vip_sso_network_roles_inline_seconds` filter changes the 3-second budget.

> **Caution**
> A `sites` mapping removes the user from every network site that the mapping does not list, on every sign-in. Use it only when the mapping lists every site the user needs. While **Automatically add SSO users to network sites they visit, using the default role** is on, the default, a user who signs in on an unlisted site is added back to it with that site's default role. Read more in [VIP SSO on multisite](multisite.md#add-users-to-network-sites).

> **Caution**
> On a multisite network in network mode with role management on, Super Admin follows the mapping on every SSO sign-in. A user whose sign-in resolves to roles without `superadmin`, including the default role and a per-site (`sites`) mapping, loses Super Admin, even if Super Admin was granted by hand. Only a `network` list, or `VIP_SAML_DEFAULT_ROLE` set to `superadmin` by the operator, can grant it. A response that carries no group attribute at all also removes Super Admin, unless your own code grants it: a [`vip_simple_saml_mapped_roles`](hooks.md#vip_simple_saml_mapped_roles) callback (or a `wpsimplesaml_map_role` callback after priority 20) that returns `superadmin` in a `network` list. The role map reads only the group attribute, so on its own it cannot grant Super Admin to such a response. VIP SSO removes it because Keycloak, Entra ID and Okta leave the attribute out for a user who is in no groups, so removing someone from every group at the identity provider is how they are offboarded. Site roles for that sign-in follow the default role, as described above. Super Admin is kept only when the response carries a group attribute and the role map has a shape VIP SSO does not recognize (neither `network` nor `sites`, including a value keyed by bare site IDs such as `{"2":["editor"]}`; write it as `{"sites":{"2":["editor"]}}`), which is treated as a configuration mistake rather than a reason to remove every Super Admin. An identity provider that stops releasing the group attribute by mistake therefore removes Super Admin from each Super Admin who signs in. To restore one, fix the attribute at the identity provider first (otherwise the next sign-in removes Super Admin again), then run `wp super-admin add <user>` (on VIP, `vip @example-app.production -- wp super-admin add <user>`) and confirm with a test sign-in. Map every Super Admin's group to `superadmin`, and keep a Super Admin account that does not sign in with SSO.

VIP SSO writes a `superadmin_granted` line to the [audit log](audit-log.md) when a sign-in grants Super Admin, and a `superadmin_revoked` line when a sign-in removes it. The `reason` field of a `superadmin_revoked` line shows whether the user's roles no longer include `superadmin`, the identity provider sent groups and none matched, or the response carried no group attribute (`group attribute absent, treated as no groups`).

## Attribute names recognized automatically

Since 0.15.0, for a field you have not named, VIP SSO uses the first name in the list below that this response carries with a value, so the first sign-in works with an identity provider's default attribute names. Names are compared exactly, and the list order decides, never the order the identity provider sends them in.

| Field | Names, in order |
|---|---|
| Email | `email`, `mail`, `urn:oid:0.9.2342.19200300.100.1.3`, `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`, `urn:oid:1.2.840.113549.1.9.1` |
| First name | `firstName`, `givenName`, `given_name`, `urn:oid:2.5.4.42`, `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname` |
| Last name | `lastName`, `sn`, `surname`, `family_name`, `urn:oid:2.5.4.4`, `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname` |
| Display name (used for nothing but the display name) | `displayName`, `urn:oid:2.16.840.1.113730.3.1.241`, `http://schemas.microsoft.com/identity/claims/displayname`, `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` |
| Groups | `groups`, `urn:oid:1.3.6.1.4.1.5923.1.5.1.1` (`isMemberOf`), `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`, `http://schemas.microsoft.com/ws/2008/06/identity/claims/role`, `urn:oid:1.3.6.1.4.1.5923.1.1.1.7` (`eduPersonEntitlement`), `memberOf`, `Role` |

- **A name you chose always wins.** A name in the **VIP SSO** section's fields or in `VIP_SAML_ATTRIBUTE_MAP`, or a **Group attribute** other than the default `groups` (or `VIP_SAML_ROLE_ATTRIBUTE`), is used as it is. If the response lacks it, nothing falls back to the list: the value is missing, as it was before 0.15.0.
- **`.../claims/name` maps to the display name only.** Entra often puts the user principal name there.
- **Group names that are GUIDs.** Entra can send group object IDs instead of names (from the Entra plan for this release; Microsoft's group claim options were not re-fetched). Key the role map by what the response carries.
- **`wp vip-sso preflight` shows what matched.** The `config` check's `detail.attributes_matched` lists the names the last recorded sign-in matched (names only, never values) and whether the email came from an attribute or from the NameID.

## Group overage

Entra omits the groups claim for a user in more than 150 groups, and sends `http://schemas.microsoft.com/claims/groups.link` instead (Microsoft's limit; see [Microsoft Entra ID](identity-provider-compatibility.md#group-overage)). With role management on, a sign-in whose response carries that attribute and no group attribute is refused as `group_overage` (since 0.15.0). No role changes, no account is created, and no session starts, because treating the missing groups as "no groups" would silently give the user the default role, and in network mode would remove Super Admin. An app role claim does not count as the group list for this check unless you name it in `VIP_SAML_ROLE_ATTRIBUTE`. The attribute names that mean overage are filterable with [`vip_sso_group_overage_attributes`](hooks.md#vip_sso_group_overage_attributes). A response that carries a group attribute, even an empty one, and every response while role management is off, is not affected.

## Map profile attributes

VIP SSO reads four profile values from the sign-in response. The defaults suit most identity providers, and [other common names are recognized automatically](#attribute-names-recognized-automatically):

| WordPress field | Default SAML attribute | Key in `VIP_SAML_ATTRIBUTE_MAP` |
|---|---|---|
| Email address | `email` | `user_email` |
| First name | `firstName` | `first_name` |
| Last name | `lastName` | `last_name` |
| Username | `email` | `user_login` |

- When the response carries no email attribute, the email address comes from the NameID, if its format is the email address format, or the unspecified format for Google Workspace and Okta. Read [Choose the NameID](configure-identity-provider.md#choose-the-nameid). The email attribute is used whenever the response carries one.
- The username of a new account is the email attribute the response carries (since 0.15.0), unless you name a username attribute in `VIP_SAML_ATTRIBUTE_MAP`. Before 0.15.0, a site that named an email attribute but no username attribute got the NameID as the username. If the response carries no email attribute, the username is the NameID.
- The username is set only when the account is created. The first name and last name are set when the account is created and updated at a later sign-in when the response carries a different, non-empty value. An empty or missing attribute never blanks a name. Each name is sanitized and cut to 100 characters, and VIP Support accounts are never updated. Read more in [Sign in with SSO](sign-in-with-sso.md). The [`vip_sso_sync_profile_names`](hooks.md#vip_sso_sync_profile_names) filter turns the update off.
- WordPress matches returning users by email address.

To change the attribute names, enter them in **Email attribute**, **First name attribute**, and **Last name attribute** in the **VIP SSO** section. On a multisite in per-site mode, only a network administrator can change these fields, because the name attributes write to profiles that every network site shares (read more in [Identity provider trust in per-site mode](multisite.md#identity-provider-trust-in-per-site-mode)). To set them in code, or to change the username attribute, set `VIP_SAML_ATTRIBUTE_MAP`:

vip-config/vip-config.php

```php
define( 'VIP_SAML_ATTRIBUTE_MAP', '{"user_email":"mail","first_name":"givenName","last_name":"sn"}' );
```

Values in `VIP_SAML_ATTRIBUTE_MAP` take precedence over the fields on the settings screen.

![The Profile attributes row with Email attribute, First name attribute, and Last name attribute fields showing their defaults.](images/role-mapping-3-profile-attributes.png)

*Example screenshot of the Profile attributes fields in the VIP SSO section.*
