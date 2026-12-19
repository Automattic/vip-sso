# Use more than one identity provider

Since 0.18.0, VIP SSO can sign people in through more than one **identity provider (IdP)** on the same site. The IdP you already configured stays the **primary** IdP, with the key `primary`. You can add up to 9 **additional** IdPs next to it, each with its own sign-in URL, signing certificate, email domains and role map.

> **Prerequisites**
> - The primary IdP is [configured](configure-identity-provider.md) and works.
> - To add, change or remove an additional IdP on the **SSO identity providers** screen, a user must have the `manage_options` capability on a single site, or the `manage_network_options` capability (Super Admin) on any multisite.
> - The administrator of each additional IdP has the site's SP metadata (`/sso/metadata`) and ACS URL. Every IdP uses the same ones.

## Limitations

- One site has one service provider (SP). Every IdP sends its responses to the same ACS URL, `/sso/verify`, and reads the same SP metadata at `/sso/metadata`. There is no per-IdP ACS path.
- A sign-in uses exactly one IdP. The IdP is chosen when the sign-in starts, or from the one `Issuer` of the response, and it cannot change in between.
- There can be 9 additional IdPs at most, and 50 entries at most in a list set in code. Read [Limits](#limits).
- Single logout works with the primary IdP only. A session that began at an additional IdP ends on the site when the user signs out of WordPress, and the IdP session is left as it is. An IdP-initiated logout from an additional IdP is not supported, because `/sso/sls` always answers as the primary. Read [Sign out](#sign-out).
- These settings are shared by every IdP, because they belong to the site: the kill switch, forced SSO, VIP Support access, Jetpack refusals, the SP keys, the ACS URL and audience, the start gates and budgets, the signature mode, the encryption requirements, every escape hatch (`VIP_SAML_ALLOW_SHA1`, `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`, `VIP_SAML_ALLOW_MISSING_AUDIENCE`), the account binding mode, `VIP_SAML_MANAGE_ROLES` and `VIP_SAML_DEFAULT_ROLE`. An escape hatch that you turn on for one IdP applies to all of them, and `wp vip-sso preflight` warns about it in the `idps` check.
- A session that goes through two-factor authentication does so the same way whichever IdP signed the person in.
- With `VIP_SAML_IDENTITY_BINDING` set to `off`, no additional IdP loads. Binding is what keeps one IdP from claiming another IdP's accounts.
- This guide assumes a new installation. VIP SSO does not test or document an upgrade path for existing sites.

## When to use more than one IdP

Use it when different groups of people have their accounts in different directories, and every group must reach the same site. Examples:

- Staff sign in through the company IdP, and partner or agency staff sign in through their own.
- A business unit that joined through an acquisition keeps its own IdP.
- A site moves from one IdP to another, and both must work while accounts move over.

Do not use it to give one group a second way in. A person belongs to one IdP at a time: their email domain decides which one. Read [Email domains](#email-domains).

## How it works

Each IdP has a **key**: a short name you choose, such as `partner`. The primary IdP's key is always `primary`.

1. A sign-in starts, and the site picks the IdP: the one in the `vip_sso_idp` start argument, the only one offered, one the [`vip_sso_sign_in_idp`](hooks.md#vip_sso_sign_in_idp) filter chooses, or the one the person selects on the chooser page.
2. The person signs in at that IdP.
3. The response comes back to `/sso/verify`. The site finds the IdP by the one `Issuer` in the response, compared byte for byte with the configured entity IDs, and verifies the response with that IdP's certificates only. A response from an `Issuer` that no IdP owns is refused as `idp_unknown`. One exception: when the primary IdP is configured from a metadata document and `VIP_SAML_IDP_ENTITY_ID` is not set, the site does not know the primary's entity ID at this point, so such a response is judged as the primary's and refused by the primary's own issuer check, with another reason. Set `VIP_SAML_IDP_ENTITY_ID` to get `idp_unknown`.
4. The site checks that the email address in the response belongs to a domain that this IdP serves, then matches or creates the account, binds it to this IdP, and maps roles with this IdP's role map.

The choice is locked for the whole request. Nothing the browser sends afterward can switch a response to another IdP's settings. With `VIP_SAML_REJECT_UNSOLICITED` on, a sign-in that you start at one IdP cannot be finished with a response from another: the start record carries a tag of the IdP, and a response for a different one is refused as `unbound_request`.

With `VIP_SAML_REJECT_UNSOLICITED` off, which is the default, no start record is kept, so that tag does not exist. Any loaded IdP can then post a response that the site accepts without a start, as it accepts an IdP-initiated sign-in from the primary. That is login cross-site request forgery: a person who has an account at any loaded IdP can have a victim's browser sign the victim in to that person's own account. It gives no access to anyone else's account. Turn `VIP_SAML_REJECT_UNSOLICITED` on when you load more than one IdP, unless a site depends on sign-in that starts at an IdP.

With only the primary IdP loaded, nothing in the sign-in changes and nothing is read from the request. With one IdP offered on a site, the login screen looks as it did, but while other IdPs are loaded the site still reads the response's `Issuer` to choose among them.

## Add an IdP

You can add an IdP on the **SSO identity providers** screen, or in code.

### Add an IdP on the screen

1. Open the screen. On a single site, and on a multisite in per-site mode, it is under **Settings**. On a multisite in network mode, it is under **Network Admin** > **Settings**. Read [SSO identity providers](settings.md#sso-identity-providers).
2. Scroll to the **Add an identity provider** form below the table.
3. Under **Identity provider**, enter a **Key** and a **Label**. Optionally paste the IdP's metadata, which fills only the fields that are still empty.
4. Under **Sign-in**, enter the **Entity ID**, the **Sign-in URL** and the **Signing certificate**. Add a **Next signing certificate** only while the IdP rotates its certificate.
5. Under **Accounts**, enter the **Email domains** this IdP serves. At least one is required.
6. Under **Roles**, enter the **Group attribute** and the **Role map**, or leave both empty. Read [Per-IdP role maps](#per-idp-role-maps) first: an empty map behaves differently with `VIP_SAML_MANAGE_ROLES` on and off.
7. On a multisite in network mode, under **Sites**, choose the sites that offer this IdP, or leave it empty for all sites.
8. Select **Add identity provider**. To change one later, select **Edit** next to it and select **Save identity provider**. The key cannot change once saved.

Give the IdP administrator the site's SP metadata URL and ACS URL, which are the same as for the primary IdP. Then run `wp vip-sso preflight` and read the `idps`, `idp_credentials` and `idp_roles` checks. Read [Check the list](#check-the-list).

### Add an IdP in code

Set `VIP_SAML_IDPS` as a constant, a Dashboard environment variable (`WPVIP_SSO_IDPS`), an environment variable, or the `idps` key of `VIP_SSO_CONFIG`. The value is a JSON string or a PHP array of entries. For example:

```php
define( 'VIP_SAML_IDPS', wp_json_encode( array(
	array(
		'key'           => 'partner',
		'label'         => 'Partner staff',
		'entity_id'     => 'https://idp.partner.example/metadata',
		'sso_url'       => 'https://idp.partner.example/sso',
		'certs'         => array( $partner_cert_pem ),
		'email_domains' => array( 'partner.example' ),
		'role_attribute' => 'groups',
		'role_map'      => array( 'partner-editors' => 'editor' ),
	),
) ) );
```

Load the certificate from a secret store, not from the repository. When the list comes from code, it is the whole list: it is never merged with the stored option, even when it is an empty list or a value that cannot be read (an empty string counts as not set), and the screen is read-only with the note "The list is set in code (VIP_SAML_IDPS or VIP_SSO_CONFIG), so this screen cannot change it." The list is never read from a `vip_simple_saml_config_source` filter.

### Fields of an entry

| Field | Rules |
|---|---|
| `key` | Required. Lowercase letters, digits and hyphens, starting with a letter or digit, up to 32 characters. `primary` is reserved. |
| `label` | Required. 1 to 64 characters. Shown on the login screen and the chooser. |
| `entity_id` | Required. Up to 1,024 characters, no spaces. Must differ from every other IdP's, including the primary's. |
| `sso_url` | Required. An `https` URL with no credentials. A plain `http` URL is accepted only in a local environment. |
| `slo_url` | Optional. Stored and not used: single logout works with the primary only. |
| `certs` | Required. One signing certificate, or two while the IdP rotates (the second is the next certificate), as PEM. The key must be RSA of 2048 bits or more, or an elliptic curve key of 256 bits or more. DSA keys and every other key type are refused. Read [Certificate fingerprints and the key size floor](#certificate-fingerprints-and-the-key-size-floor). |
| `email_domains` | Required. Up to 50 lowercase host names, with no wildcard. Read [Email domains](#email-domains). |
| `sites` | Network mode only. Up to 1,000 site IDs. Empty means every site. |
| `nameid_format`, `requested_authn_context`, `subject_attribute`, `role_attribute` | Optional strings, up to 255 characters. They work like the settings of the same name for the primary IdP. |
| `attribute_map`, `role_map` | Optional maps, up to 500 entries. Read [Roles](#per-idp-role-maps). |
| `enabled` | Optional. `false` keeps the entry and does not load it. |

An entry that is not valid is not loaded. In code, the reason is written to the audit log as `config_value_ignored`, and `wp vip-sso preflight` fails the `idps` check for it.

### Certificate fingerprints and the key size floor

The **SSO identity providers** screen lists each additional IdP's signing certificates under **Signing certificates**, with the SHA-256 fingerprint (uppercase hex pairs separated by colons, for example `3A:9F:...`) and the expiry date. `wp vip-sso idp list` shows the same in its `certificates` column. Compare the fingerprint with the one in the IdP's console to confirm you pasted the right certificate. Only the fingerprint and the date are shown, never the certificate.

An additional IdP's certificate must have an RSA key of at least 2048 bits or an elliptic curve key of at least 256 bits. A DSA key, or any other key type, is refused. The screen refuses the save and names the minimum. In code (`VIP_SAML_IDPS`, `VIP_SSO_CONFIG` or `WPVIP_SSO_IDPS`) the entry is not loaded, the audit log records `config_value_ignored` with the reason `cert_key`, and the `idp_credentials` check of `wp vip-sso preflight` fails with the IdP's key and the reason. An entry already stored with a key below the floor is not loaded either, and the screen names it. A certificate that cannot be read is refused with the reason `certs`.

The primary IdP's certificate is not subject to this floor. An elliptic curve certificate passes the floor, but php-saml does not verify ECDSA signatures, so an IdP that signs with ECDSA fails every sign-in. Use an RSA signing key. Since 0.18.2 the screen saves an entry with an elliptic curve certificate and shows a warning, once, that every sign-in through it will fail (since 0.18.3 the warning is kept for the administrator and the site that saved, so a reload or a typed address shows nothing), and `wp vip-sso preflight` warns the same way in `idp_credentials` (additional IdPs) and `idp_certificate` (the primary). It is a warning, not a refusal, because the key passes the floor.

### Limits

| Limit | Value |
|---|---|
| Additional IdPs loaded | 9 (`MAX_ADDITIONAL`) |
| Entries in a list set in code | 50 |
| Size of a list set in code | 262,144 bytes |
| Label | 64 characters |
| Email domains for one IdP | 50 |
| Sites for one IdP | 1,000 |
| Entries in one map | 500 |

The 10th additional IdP is not loaded, and the audit log records the reason `cap`.

## Email domains

Every additional IdP lists the email domains it serves, and the site refuses an account from any other domain. When 2 or more IdPs are loaded, a sign-in is refused as `identity_refused` with the reason `idp_domain` unless the domain of the email address in the response belongs to the IdP that verified the response. The NameID stands in for the address when the response carries no email attribute.

- No two IdPs may list the same domain.
- The primary IdP serves `*` by default: every domain that no additional IdP lists, and a response with no email address. To list domains for the primary instead, set `VIP_SAML_IDP_EMAIL_DOMAINS` or the `idp_email_domains` key of `VIP_SSO_CONFIG`. They take effect only when an additional IdP is loaded, and there is no settings-screen field for them.
- A domain with characters outside ASCII is compared in its IDNA form, and a domain that cannot be converted fails closed.
- Domains match exactly. `partner.example` does not cover `eu.partner.example`: with the primary's default `*`, that subdomain belongs to the primary. List every subdomain an IdP serves.
- When a site's own matcher returns an account, the account's own email address must be in the verifying IdP's domains too.

This is the control that keeps one IdP's administrator from signing in as someone in a domain that belongs to another IdP.

## Per-IdP role maps

Each additional IdP has its own **Group attribute** and **Role map**. The primary IdP keeps the settings it has today, on the settings screen or in `VIP_SAML_ROLE_MAP`.

- An IdP with an empty role map never uses the primary's map. What it does depends on `VIP_SAML_MANAGE_ROLES`:
  - **`VIP_SAML_MANAGE_ROLES` on (`true`).** Every sign-in resets the person's roles to the VIP default role (`VIP_SAML_DEFAULT_ROLE`, else the Default role setting). A role someone gave by hand is replaced at the next sign-in. In network mode Super Admin is revoked at the next sign-in too.
  - **`VIP_SAML_MANAGE_ROLES` off or not set.** The IdP changes no role of an existing account. A new account gets the default role of the site where it signs in. Emptying a role map therefore does not take back a role the map granted earlier, Super Admin included. Revoke those roles by hand, for example with `wp user remove-role` and `wp super-admin remove`. `wp vip-sso bindings --idp=<key> --status=all` lists the IdP's administrator-level accounts.
- The role map has the same format as the primary's. Read [Role mapping](role-mapping.md).
- `VIP_SAML_MANAGE_ROLES` is one site-wide switch. While it is off, no IdP maps roles, and preflight warns when an additional IdP has a map.
- `VIP_SAML_DEFAULT_ROLE` is shared, but for an additional IdP the `superadmin` keyword is removed at any depth. An additional IdP can grant Super Admin only through its own role map, and `wp vip-sso preflight` names the groups that map to an administrator-level role or to `superadmin` in the `idp_roles` check.
- The attribute map holds attribute names only. The attribute fields of the settings screen apply to the primary IdP only.

## Choose the IdP at sign-in

### The login screen and the chooser

When more than one IdP is offered on a site, the login screen shows one button for each, named **Sign in with** and the IdP's label, in place of the single SSO button. Each button has the ID `login-via-sso-<key>` and the class `vip-sso-login-list` on its list. The label of the primary IdP is `VIP_SAML_IDP_LABEL` (or `idp_label` in `VIP_SSO_CONFIG`), and defaults to the text of the `wpsimplesaml_log_in_text` filter, **SSO Login**.

A visit to `/sso/login/` with no IdP named goes to the chooser: `wp-login.php?action=vip-sso-choose`. It shows **Choose how to sign in**, the line "Select the account provider you use for this site." and one link for each IdP. This works on a site that forces SSO too, also when the login link is hidden: on a forced site the hidden link only hides the button on the password form, and the chooser still shows. The chooser page redirects to the normal login URL when fewer than 2 IdPs are offered, when the person is already signed in, or, on a site that does not force SSO, when the login link is hidden.

### The `vip_sso_idp` start argument

Link straight to an IdP with the key as a query argument on the start URL:

```
https://example.com/sso/login/?vip_sso_idp=partner&redirect_to=%2Fwp-admin%2F
```

- An unknown key is refused with `sign_in_start_refused` and the reason `idp_unknown`.
- A key that is not offered on this site is refused with the reason `idp_not_offered`.
- Both give HTTP 400 and the message "Single sign-on could not be started. Go back and choose again, or contact your administrator." The audit line never holds the key the request named, and is written at most once an hour for each site and reason.

### The `vip_sso_sign_in_idp` filter

Code can pick the IdP so that the chooser is skipped, for example from a hint in the URL. Read [`vip_sso_sign_in_idp`](hooks.md#vip_sso_sign_in_idp). The filter runs only when the request names no IdP and more than one is offered, and it must return one of the offered keys or an empty string for the chooser.

### Which IdPs a site offers

The [`vip_sso_offered_idps`](hooks.md#vip_sso_offered_idps) filter can remove IdPs from the offered list. It cannot add one. On a multisite in network mode, the `sites` field of each IdP does the same without code. Offering an IdP on a site is not a security boundary between sites: roles are. In network mode the `sites` field limits only where the sign-in buttons show and where a sign-in can start. It does not limit which sites accept the IdP's users: a response from the IdP can add its person to any site of the network, with that site's default role. Keep the role map of an IdP narrow when it is offered on more than one site.

## Accounts and binding

An account is bound to the identity that signed in and to the IdP that verified it. With more than one IdP loaded, the binding records the entity ID of the IdP, and a sign-in is matched to the account only when both the NameID and the IdP match. Read [Bind accounts to the identity provider](configure-identity-provider.md#bind-accounts-to-the-identity-provider).

- A binding made before the second IdP existed has no recorded IdP. It counts as the primary's.
- An account bound to one IdP cannot be taken over by another IdP, even with the same email address. The sign-in is refused as `identity_refused`.
- To move an account to another IdP, run `wp vip-sso bind <user> --replace --next-sign-in --idp=<key>`. Only a sign-in verified by that IdP can use the approval, and the person's email domain must be one of that IdP's domains. Read [`bind`](wp-cli.md#wp-vip-sso-bind).
- A new account that an additional IdP creates is bound to that IdP at once, except an account created from a transient NameID, which cannot be bound (the same rule as for the primary).
- Binding stays per IdP for as long as any account is bound to an IdP that is no longer loaded. If you remove or turn off the last additional IdP, the primary still cannot sign in to the accounts that IdP bound: the sign-in is refused as `identity_mismatch` with `mismatch` set to `idp`, until you rebind them.
- Changing an IdP's entity ID on the screen leaves the accounts it bound under the old entity ID: they are refused as `identity_mismatch` until you rebind them with `--idp=<key>`. The same holds for the primary: while an additional IdP is loaded, or accounts are still bound to one that is not, a change of the primary's entity ID (for example a tenant move) refuses every account the primary bound. Rebind them with `wp vip-sso bind <user> --replace --next-sign-in`.

## Use per-site mode

On a multisite in per-site mode (`VIP_SAML_NETWORK_MODE` set to `false`), each site has its own primary IdP, its own list of additional IdPs and its own bindings. Then:

- The list is stored for the site, in the option `vip_sso_idps`, and the `sites` field is ignored.
- Only a user with `manage_network_options` can change the list, and the same trust guard that protects the primary IdP's settings covers the `vip_sso_idps` option: a change by anyone else is refused as `idp_trust_change_refused`, from the screen, the REST API or a direct `update_option()` call. WP-CLI is not restricted.
- Every account's binding is tied to the site's own IdP configuration, as it is without the feature.

In network mode, one list serves the network, and the `sites` field decides where each IdP is offered.

## Remove an IdP

Select **Remove** next to the IdP and confirm. The screen says: "Its responses are refused from then on, and sessions that began there are refused on sites that force SSO. Accounts bound to it stay bound to it, and no other identity provider, the primary included, can sign in to them, until you rebind them."

What happens after you remove an IdP, or turn it off with **Enabled**:

- A response with its `Issuer` is refused as `idp_unknown`.
- A person who signed in through it keeps the session on a site that does not force SSO.
- On a site that forces SSO, the session is refused from the next request on, and the audit log records `session_refused` with the reason `idp_not_loaded`, at most once an hour for each session and site. The kill switch turns this off together with the rest of SSO.
- Their accounts stay bound to the removed IdP, and that holds when it was the last additional IdP: no other IdP, the primary included, can sign in to them. `wp vip-sso bindings` shows them as `removed:<key>`. Run `wp vip-sso bind <user> --replace --next-sign-in --idp=<key>` for each person to move them. `wp vip-sso preflight` warns, and names the IdP key, when administrator-level accounts are bound to an IdP that is no longer loaded, also after the list is empty.
- On a site that forces SSO, a session is refused when the entry under its key is no longer the IdP that started it. That covers an entry edited in place to a new entity ID, or to certificates that include none the session saw, and a key that was removed and used again for another IdP. A certificate change that keeps the old certificate next to the new one (a rotation) does not end sessions.

### If a partner IdP is compromised

1. List its accounts before you change anything: `wp vip-sso bindings --idp=<key> --format=ids`. Once the entry is removed the command no longer accepts its key.
2. Stop trusting it. Turn **Enabled** off or remove the entry, or edit it to the IdP's new entity ID or to a new certificate (and delete the old one). The IdP's responses are refused from then on.
3. End the sessions it started. On a site that forces SSO this happens at the next request. A site that does not force SSO keeps them, so run `wp user session destroy <user> --all` for each ID from step 1.
4. Look at what it did. Search the audit log for `login` lines with `idp=<key>`, and check the roles and the memberships of those accounts.
5. The accounts stay bound to that IdP, so the primary cannot sign in to them. When the IdP is trusted again, or its people have another way in, rebind each account with `wp vip-sso bind <user> --replace --next-sign-in --idp=<key>`.
6. Set `VIP_SAML_REJECT_UNSOLICITED` to on if it is not, so that a compromised IdP cannot finish a sign-in that you did not start.

## Sign out

A session from an additional IdP ends on the site when the person signs out of WordPress. VIP SSO sends no sign-out request to that IdP, and `wp vip-sso preflight` shows `logout: local` in the `idp_credentials` detail. The primary IdP's single logout works as before. If the IdP's own sign-in session must end too, the person signs out at the IdP.

## Check the list

```
wp vip-sso idp list
wp vip-sso preflight
```

`wp vip-sso idp list` shows each IdP, whether it loaded and why not. Read [`idp list`](wp-cli.md#wp-vip-sso-idp-list). The preflight checks are:

| Check | What it reports |
|---|---|
| `idps` | A failure for each entry that did not load, with the reason, and a warning when an escape hatch that applies to every IdP is on, when `VIP_SAML_REJECT_UNSOLICITED` is off with 2 or more IdPs loaded, or when accounts are bound under an entity ID that is not the primary's now and that no IdP has (a changed primary entity ID). Move those accounts with `wp vip-sso bind <user> --replace --next-sign-in`. The last check makes one query and runs only while an additional IdP is loaded, and not with per-site configs; it looks at up to 5000 bindings only, and says so in `detail.stale_bindings_truncated` when there are more. It counts up to 25 accounts (`25 or more`), and does not run when the primary's entity ID is not known here. |
| `idp_credentials` | A failure for a certificate that cannot be read or has expired, and a warning inside the warning window, for each IdP. A failure naming each entry that was not loaded because a certificate cannot be read or its key is below the minimum. |
| `idp_roles` | A failure for a role that does not exist, and warnings for administrator-level and Super Admin mappings, a role map the site switch turns off, and a group attribute with no map (with `VIP_SAML_MANAGE_ROLES` off it says roles are not managed). |

The `vip-sso/status` ability lists the IdPs in `idps` and counts the rejected entries in `idps_rejected`.

## Audit lines

With more than 1 IdP loaded, these lines carry an `idp` field with the key of the IdP, or `none` when no IdP was selected: `sign_in_response_refused`, `sign_in_start_refused`, `identity_refused`, `user_provisioned` and `login`. Changes on the screen are written as `idp_list_changed` and `idp_list_change_refused`. Read [Audit log](audit-log.md).

## Troubleshoot

### The button or chooser does not show an IdP

The IdP is not offered on this site. Run `wp vip-sso idp list` and read the `status` and `offered` columns. An IdP that is `not loaded` shows the reason, for example `domain_overlap`. A key in `vip_sso_offered_idps` or a `sites` list can leave it out too.

### An IdP is not loaded

| Reason | What to do |
|---|---|
| `key_duplicate` | Two entries use the same key. Both are skipped. Give one a new key. |
| `entity_id_duplicate` | Two entries, or an entry and the primary IdP, use the same entity ID. Both are skipped. One limit: when the registry is first loaded inside the primary's `wpsimplesaml_idp_metadata_xml` filter, the check sees the primary entity IDs from the callbacks up to the plugin's own (priority 11), so an entry that reuses an entity ID only a later callback supplies can load for that one request. Every `/sso/` route loads the registry outside the filter first, and the save on the screen and `wp vip-sso preflight` read the full chain, so such an entry is skipped at sign-in and refused at save. |
| `domain_overlap` | Two IdPs list the same email domain, or an entry lists a domain the primary lists. Both are skipped. |
| `binding_off` | `VIP_SAML_IDENTITY_BINDING` is `off`. Set it to `strict` or `first-login`. |
| `cap` | There are more than 9 additional IdPs. |
| `cert_key` | A signing certificate has a key below the minimum: RSA under 2048 bits, an elliptic curve under 256 bits, or a DSA key. Ask the IdP for a certificate with a stronger key. |
| `shape`, `key`, `label`, `entity_id`, `sso_url`, `slo_url`, `certs`, `domains`, `sites`, `field`, `map` | The named field is not valid. Fix it using [Fields of an entry](#fields-of-an-entry). |

The screen refuses a save that would make the loader skip both of two conflicting entries. A list set in code has no such check, so read the audit log for `config_value_ignored`.

### A sign-in is refused

| What you see | Cause |
|---|---|
| `sign_in_start_refused`, reason `idp_unknown` | The `vip_sso_idp` argument names a key that no IdP has. |
| `sign_in_start_refused`, reason `idp_not_offered` | The IdP exists, but is not offered on this site. |
| `sign_in_response_refused`, reason `idp_unknown` | The response came from an `Issuer` that no loaded IdP owns. Check the entity ID with the IdP administrator. With a primary configured from metadata and no `VIP_SAML_IDP_ENTITY_ID`, the same response is refused by the primary's own issuer check instead, with another reason than `idp_unknown`. |
| `identity_refused`, reason `idp_domain` | The person's email domain is not one of the IdP's domains. Add the domain to the IdP, or use the person's own IdP. |
| `identity_refused`, reason `identity_mismatch` with `mismatch` set to `idp` | The account is bound to another IdP. Move it with `bind --replace --next-sign-in --idp=<key>`. |
| `session_refused`, reason `idp_not_loaded` | The IdP that started the session was removed, turned off or replaced (another entity ID or certificate under the same key), on a site that forces SSO. The person signs in again through an IdP that is loaded. |

Read [Troubleshoot SSO sign-in](troubleshoot-sign-in.md) for the messages people see.

### The login screen lists every IdP although a filter picks one

The login form lists every offered IdP even when a `vip_sso_sign_in_idp` rule would choose one for a keyless start. The filter changes where `/sso/login/` goes, not which buttons the login screen shows.

## Related guides

- [Configure an identity provider](configure-identity-provider.md)
- [Role mapping](role-mapping.md)
- [Hooks and filters](hooks.md)
- [VIP SSO WP-CLI commands](wp-cli.md)
- [Audit log](audit-log.md)
