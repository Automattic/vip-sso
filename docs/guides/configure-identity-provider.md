# Configure the identity provider

Configuring the **identity provider (IdP)** connects a site that uses VIP SSO to the organization's identity provider, such as Okta, Microsoft Entra ID, Active Directory Federation Services (AD FS), or OneLogin. The site administrator and the identity provider administrator exchange metadata once. After that, users can sign in to the site with single sign-on (SSO) over Security Assertion Markup Language (SAML) 2.0.

> **Prerequisites**
> - VIP SSO is [installed](install.md) and deployed to the environment.
> - To configure VIP SSO on a single site, a user must have at minimum the WordPress Administrator role.
> - To configure VIP SSO on a multisite network, a user must have the Super Admin role.
> - An identity provider administrator is available to create a SAML application for the site.

## Limitations

- Each environment has its own settings. Configuring SSO on the develop environment does not configure it on the production environment.
- The identity provider must sign the response or the assertion, with a signature that covers the one assertion in the message. The site rejects a response that is signed on neither, and one that carries a second assertion. Since 0.15.0 a response signed only at the response level is accepted, which is what Shibboleth IdP and Keycloak send by default. To require the assertion itself to be signed, set `VIP_SAML_WANT_ASSERTIONS_SIGNED` to `true`. Read more in [Signature policy options](certificates.md#signature-policy-options).
- Every assertion must name the site as its audience and carry a recipient: an `AudienceRestriction` whose `Audience` is the SP entity ID, and a `Recipient` on the bearer `SubjectConfirmationData` that is the ACS URL. A sign-in that lacks either one is refused with HTTP 400, even when the assertion is signed, because nothing else in it says the identity provider issued it for this site. Read more in [Audience and recipient](#audience-and-recipient).
- The identity provider must sign with SHA-256 or stronger: RSA or ECDSA with SHA-256, SHA-384, or SHA-512, and SHA-256 or stronger digests. Sign-in responses and single logout messages signed with RSA-SHA1 or SHA-1 digests are refused before their signature is checked. Most identity providers default to RSA-SHA256; check older AD FS relying party trusts and Keycloak clients that were set to RSA_SHA1. Read more in [Weak algorithm refusals](audit-log.md#weak-algorithm-refusals).
- An account is tied to the NameID of its first accepted sign-in, and a later sign-in with a different NameID is refused. In the default `strict` mode, an existing administrator-level account cannot sign in with SSO until an operator binds it, and that holds when the sign-in's own role mapping would make the account administrator-level (since 0.15.0; before, such an account was promoted past the check). A transient NameID cannot be bound as it is, and an account that holds a binding refuses one. Since 0.15.0 an account is bound to a stable attribute instead when the identity provider sends one: read [Stable subject for a transient NameID](#stable-subject-for-a-transient-nameid). Read more in [Bind accounts to the identity provider](#bind-accounts-to-the-identity-provider).
- The site supports the HTTP-POST binding for sign-in responses and the HTTP-Redirect binding for sign-in requests and for the single logout requests it sends. Single logout messages from the identity provider can use the HTTP-Redirect, HTTP-POST (0.12.0 and later) or SOAP binding.
- A single logout request from the identity provider ends the sessions of the account whose NameID matches the request's NameID value and `Format` exactly, over both the SOAP and the HTTP-Redirect binding and for any NameID format, persistent and unspecified included. The same value under a different format is another identity and ends no session. A request whose NameID has no `Format` attribute is matched against the email address format, `VIP_SAML_NAMEID_FORMAT`, no format, and the unspecified format, so for a persistent NameID the identity provider must put the persistent `Format` on the logout request, or `VIP_SAML_NAMEID_FORMAT` must be set to it. A request that names an identity the site does not know ends no session and gets the same reply as any other request.
- A single logout request sent over the SOAP binding must be signed on the `LogoutRequest` element itself, with one signature that is a direct child of that element and references its `ID`. A signature on the SOAP envelope, or only on an embedded assertion, is refused. Keycloak, for example, signs SOAP single logout requests this way.
- A single logout request sent over the SOAP or the HTTP-POST binding must carry a plain NameID. A SOAP or POST request with an encrypted NameID, or any other encrypted content, is refused. Only the HTTP-Redirect binding accepts an `EncryptedID`. To encrypt the NameID in single logout requests, use the HTTP-Redirect binding, which accepts encrypted NameIDs when the site has an [SP certificate and key](certificates.md#add-an-sp-certificate-and-key).
- The site accepts a SOAP single logout request only when the identity provider's metadata lists a `SingleLogoutService` with `Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP"` and a `Location`. The metadata is the one the site already uses: a metadata file (`VIP_SAML_IDP_METADATA_XML_PATH`), the metadata pasted on the settings screen, or metadata XML that a `wpsimplesaml_idp_metadata_xml` callback in the site's code supplies, for the site in per-site mode or for the network in network mode. Without it the request is refused with the SOAP fault before the site parses its body, and an `slo_rejected` line with `reason` `soap_not_advertised` is written to the [audit log](audit-log.md#back-channel-sign-out-refusals). A site whose identity provider is set only by individual settings (`VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, `VIP_SAML_IDP_CERT`) has no metadata document, so SOAP single logout is off there. A site configured with `VIP_SAML_IDP_*` settings only loses back-channel logout; to keep it, set `VIP_SAML_IDP_METADATA_XML_PATH` to the IdP metadata that lists a SOAP `SingleLogoutService`. The identity provider settings stay the constants; the file only supplies the SOAP listing. Keycloak lists the SOAP binding in its SAML descriptor. HTTP-Redirect single logout and sign-in do not depend on this. `wp vip-sso preflight` reports the state in its `back_channel_logout` check.
- A single logout message sent over the HTTP-POST binding (a `SAMLResponse` or `SAMLRequest` in the form body of a POST to `/sso/sls`, at most 64 KiB of base64) must carry its signature inside the message: one `ds:Signature` that is a direct child of the `LogoutResponse` or `LogoutRequest` element, with a single reference whose URI is exactly `#` plus that element's `ID`. Okta answers a logout this way. The site checks the signature against the same identity provider certificates as a sign-in (the active certificate and `VIP_SAML_IDP_CERT_NEW`). A response must carry the identity provider's issuer, a destination equal to the site's `/sso/sls` URL (required, and compared exactly), and a status code, and must answer a logout request the site sent, once. A response whose status is not Success is accepted once with a `slo_response_warning` audit line, and the user lands on the home page as for Success. A message that is unsigned, signed somewhere else in the document, signed with RSA-SHA1 or SHA-1 digests, encrypted, or ambiguous (both a request and a response in the body, a repeated or oddly spelled SAML parameter, or any SAML parameter in the query string, `RelayState`, `SigAlg` and `Signature` included) is refused with HTTP 400, ends no session and is written to the [audit log](audit-log.md#http-post-sign-out-refusals). The `RelayState` is never used as a redirect target. The site answers a POSTed request with a signed `LogoutResponse` over the HTTP-Redirect binding when the identity provider's metadata lists it, and otherwise with an auto-submitting HTTP-POST form.
- Every refused SOAP single logout request gets the same SOAP fault. The reason is written to the [audit log](audit-log.md#back-channel-sign-out-refusals).
- Each back-channel (SOAP) single logout request `ID` is accepted once. A second request with the same `ID`, including an identity provider's retry of a request the site already accepted, gets the SOAP fault. A request without a `NotOnOrAfter` time is remembered for one day, and is refused once its `IssueInstant` is older than that (23 hours 56 minutes, which leaves room for clock drift) or more than three minutes in the future. Keep the identity provider's clock in sync, and send the request when it is issued.
- The same holds for an HTTP-Redirect single logout request: its `ID` is accepted once, the signed URL cannot be used again, and a request without a `NotOnOrAfter` time is subject to the same `IssueInstant` limits. Refused requests are written to the [audit log](audit-log.md#front-channel-sign-out-refusals).
- A single logout response from the identity provider must answer a single logout request the site sent, and the response must carry `InResponseTo` and a `Destination` equal to the site's `/sso/sls` URL. A response with no `Destination` is refused on both bindings (`wrong_destination`). A response whose status is not Success is accepted, with a `slo_response_warning` audit line. The site remembers each request it sends for one hour and accepts one response to it. A response without `InResponseTo`, one that answers a request the site did not send, and a second delivery of the same response are refused with HTTP 400 instead of landing on the home page. The user's WordPress session has already ended at that point. An identity provider that leaves `InResponseTo` out of its logout responses, or that keeps the user longer than an hour before it responds, shows the user that refusal after every sign-out.
- An accepted single logout response ends a WordPress session in the browser that opens it only when that session belongs to the user who signed out. From 0.12.0 the sign-out on the site has already ended the sessions an identity provider logout would end, before the browser went to the identity provider (on a single site and in network mode, every session of the user, the main site's included), so the response usually ends nothing. Anyone else who opens the response stays signed in.
- Sign-in started from the identity provider (a tile or link in its portal) works only while `VIP_SAML_REJECT_UNSOLICITED` is off, the default. Read more in [Refuse sign-in responses the site did not ask for](#refuse-sign-in-responses-the-site-did-not-ask-for).

## Access

On a single site:

1. In WP Admin, select **Settings** from the sidebar navigation.
2. Select **General** from the submenu.
3. Scroll to the **SSO Configuration** section. The **VIP SSO** section is directly above it.

![The WP Admin sidebar with Settings marked as step 1 and its General submenu item marked as step 2, next to the General Settings screen.](images/settings-1-access-menu.png)

*Example screenshot of the Settings menu in WP Admin with General selected.*

On a multisite network in network mode, which is the default:

1. In the Network Admin dashboard, select **Settings** from the sidebar navigation.
2. Scroll to the **SSO Configuration** section. The **VIP SSO** section is directly above it.

![The Network Admin sidebar with Settings marked as step 1, next to the Network Settings screen.](images/multisite-1-network-settings-menu.png)

*Example screenshot of the Settings menu in the Network Admin dashboard.*

Read more about each field in [VIP SSO settings](settings.md).

## Give the service provider details to the identity provider administrator

The site is the service provider (SP). Give the identity provider administrator these values. Replace `example.com` with the site's domain. On a multisite network in network mode, use the main site's domain.

| Value | Example |
|---|---|
| SP metadata URL | `https://example.com/sso/metadata` |
| SP entity ID | `https://example.com/` |
| Assertion consumer service (ACS) URL | `https://example.com/sso/verify` |
| Single logout service URL | `https://example.com/sso/sls` |
| NameID format | Unspecified (`urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified`) by default since 0.15.0, so the identity provider sends its own default. A persistent NameID is recommended for administrators: read [Choose the NameID](#choose-the-nameid). |

Most identity providers can read every value from the SP metadata URL. The SP metadata URL answers before you save any identity provider settings, so the identity provider can import it first and you can add the identity provider's metadata to the site afterward. Before the identity provider is configured, the metadata is served by the plugin itself (`src/sp-metadata.php`) and holds the service provider's entity ID, ACS URL, single logout URL and, when the site has one, SP certificate, and no identity provider data. It never holds the SP private key. An SP certificate or key that cannot be read answers `Invalid SSO settings. Contact your administrator.` instead of a document. Once an identity provider is configured, the bundled WP Simple SAML plugin serves the metadata, unchanged. While the [kill switch](kill-switch.md) is on, the SP metadata URL answers with status `503`.

The SP metadata URL and an ACS URL are also listed at the bottom of the **VIP SSO** section, in the **Environment overrides** row. If an identity provider needs the exact ACS URL, copy the `acs_url` value from the `wp vip-sso status` command after configuration. Read more about [`wp vip-sso status`](wp-cli.md).

Ask the identity provider administrator to send these attributes in each sign-in response. Since 0.15.0 the names below are only the first choice: when you name no attribute and the response uses another common name, VIP SSO uses the first of a fixed list that the response carries. Read [Attribute names recognized automatically](role-mapping.md#attribute-names-recognized-automatically).

| Attribute | Default attribute name | Purpose |
|---|---|---|
| Email address | `email` | Matches the user to a WordPress account. Also used as the WordPress username for new accounts. |
| First name | `firstName` | Copied to new accounts and refreshed at later sign-ins. |
| Last name | `lastName` | Copied to new accounts and refreshed at later sign-ins. |
| Groups | `groups` | Optional. Used by [role mapping](role-mapping.md). AD FS usually sends `memberOf`. |

If the identity provider uses different attribute names, set them in the **Profile attributes** and **Group attribute** fields of the **VIP SSO** section.

Ask the identity provider administrator to sign with **RSA-SHA256** (or stronger) and SHA-256 digests, for sign-in responses and for single logout. In Keycloak this is the client's **Signature algorithm**; in AD FS, the relying party trust's **Secure hash algorithm**.

For what to change, and what not to, on each identity provider, read [Identity provider compatibility and setup](identity-provider-compatibility.md).

### Audience and recipient

Each assertion must say which service it is for. Ask the identity provider administrator to make sure every sign-in response carries both:

- An **audience restriction** (`saml:AudienceRestriction`) with an `Audience` equal to the SP entity ID. When an assertion has more than one audience restriction, each one must name the SP entity ID.
- A **recipient** (the `Recipient` attribute of the bearer `saml:SubjectConfirmationData`) equal to the ACS URL, character for character. Exactly two strings are accepted: the configured ACS URL without its one trailing slash, and that URL with one trailing slash, because some identity providers normalize the URL that way. The site prints and advertises the ACS URL without a trailing slash, `https://example.com/sso/verify`, everywhere, so the two accepted strings are `https://example.com/sso/verify` and `https://example.com/sso/verify/`. Anything else is refused with `recipient_mismatch`: a doubled slash (`/sso/verify//`), a query string, other text added, a different case, or a URL that only contains the ACS URL. An empty ACS URL accepts no recipient. The escape hatch below does not accept a mismatch.

Mainstream identity providers, Keycloak included, send both by default. Some generic SAML application templates have an **Audience** or **Recipient** field to fill in: enter the SP entity ID and the ACS URL. A sign-in without an audience is refused with a `sign_in_response_refused` audit line whose `reason` is `missing_audience`, and one without a recipient with `missing_recipient`. The browser shows "The sign-in response could not be accepted."

If the identity provider cannot send them, the escape hatch `VIP_SAML_ALLOW_MISSING_AUDIENCE` (`WPVIP_SSO_ALLOW_MISSING_AUDIENCE` on VIP) accepts such assertions and writes a `sign_in_response_warning` audit line every time. It weakens the site: an assertion the same identity provider issued for another service could then sign in here. Use it only until the identity provider is fixed. Read more in the [configuration reference](configuration-reference.md#service-provider).

Ask the identity provider administrator for the identity provider's **metadata XML**. It is a public XML document that contains the identity provider's entity ID, sign-in URL, and signing certificate. It contains no secrets.

## Requirements for the email address

An existing WordPress account is found by the email address in the sign-in response. VIP SSO then checks that the sign-in comes from the identity provider identity (the NameID) the account is [bound to](#bind-accounts-to-the-identity-provider), so the address alone no longer decides who signs in to an account. That check cannot tell two people apart when the NameID is their email address and both present the same address, and an account's first sign-in binds it to whoever makes it, so the address still has to be right. Whoever the identity provider says has an address can sign in to the account that has that address, unless the account is bound to someone else. The identity provider administrator must make sure that the email address in the sign-in response is:

- **Unique to one person.** No two identity provider users can have the same address.
- **Controlled by the organization.** The address is on a domain the organization owns, and the organization decides who holds it.
- **Not editable by the user.** Turn off self-service editing of the email address, and do not take the address from a profile field that users can change or from self-registration.
- **Verified.** The identity provider has confirmed that the user can receive mail at the address.

Accounts made on the WordPress side count too. A shop or membership plugin (WooCommerce registration and checkout, Newspack reader registration) or a profile form that changes an email address without confirming it can give someone an account with an employee's address before the employee signs in with SSO. Since 0.18.4, an SSO sign-in of any account that VIP SSO has not yet dealt with ends what the account held before that sign-in, once, before the sign-in's own session is issued: every session and any pending two-factor challenge; two-factor enrollment (the employee enrolls their own); the WordPress password (replaced with a random one, with no email); the application passwords; a pending email change; the account's Jetpack user connection, when Jetpack is active (never the site's connection owner); and the WooCommerce customer session and saved cart, when WooCommerce is active. The sign-in that does it is the only session left, with the roles the role map gives it. A person who set the account up in the shop can no longer sign in to it with the old password, and the employee uses SSO. VIP SSO then marks the account (user meta `_vip_sso_takeover`) and does not reset it again. If a step fails, the sign-in is refused and tried again at the next one.

This covers every way such an account signs in: the first-login binding, a transient NameID that binds nothing, a bound account that was never reset, and binding mode `off` (which still binds nothing, and resets once). It does not run for an account SSO created (marked at creation, so not after an unbind either), for an account an operator bound with `wp vip-sso bind --name-id`, or for one bound by a consumed `--next-sign-in` approval: those are deliberate trust, and an operator bind keeps every credential the account has, so use it only for an account you created yourself. The `identity_credentials_reset` [audit line](audit-log.md#audit-events) records each reset. On a site upgraded from 0.18.3, an account bound before 0.18.4 has no mark, so it is reset once at its next sign-in.

What the reset does not reach: a custom session manager or a plugin's own authentication cookie or token (it ends WordPress's session tokens, Jetpack's user connection and WooCommerce's session); a magic-login link or social-login link a plugin such as Newspack keeps for the account (not verified, so check what the plugin offers); extra capabilities on the account and the login name and nicename it was made with (they are not credentials); and a password change the previous holder had already started when the reset ran, which can land afterward on a site that does not force SSO (the next request of that person fails, because their session is gone). Even so, an address the site lets other people register or change is a way into the account before the employee signs in, so do not let the shop take addresses on the organization's domain.

A WooCommerce Store API Cart-Token that was issued before the bind can read and change the account's cart for up to 48 hours. It carries no billing data, and WooCommerce has no way to revoke the tokens of one user. On a network with WooCommerce on several sites, the customer session is ended on the site of the sign-in and the saved carts on every site; WooCommerce stops honoring the other sites' session cookies once the person is signed out.

Two first sign-ins of the same account at the same moment can end the earlier sign-in's fresh session. Signing in again heals it, and it happens once per account.

An account without the mark that has a Jetpack user connection makes synchronous calls to WordPress.com during that one sign-in, which can add up to about 25 seconds. If WordPress.com cannot be reached, the connection is removed on the site anyway.

Users who sign in to the identity provider through another provider (a social or OpenID Connect login brokered by Okta Identity Providers, Microsoft Entra External Identities, or Keycloak identity brokering) need extra care. Require the other provider to assert a verified email address (`email_verified` set to true) before the identity provider passes the address on, and do not turn on automatic linking of a brokered identity to an existing identity provider user by email address alone. Otherwise a user who registers with an outside provider using an administrator's address can arrive at the site as that administrator.

VIP SSO adds one check of its own. A sign-in is refused, with HTTP 400 and an `identity_refused` audit line, unless the address in the sign-in response is the matched account's address after lowercasing and trimming whitespace. The database treats some different addresses as equal, such as `admin@example.com` and an address with an accented letter in it, and without this check the second would sign in to the first one's account. Differences in capital letters are not refused: `Admin@Example.com` and `admin@example.com` are the same address. This check does not stop two different identity provider users whose addresses differ only in capital letters, so the requirements above still apply.

Addresses with a non-ASCII character (internationalized addresses) are refused for an existing account unless the site opts in. To accept them, return `true` from the `vip_sso_allow_non_ascii_email` filter in a file in the [`client-mu-plugins/` directory](https://docs.wpvip.com/wordpress-skeleton/client-mu-plugins-directory/). The address still has to equal the account's address after lowercasing and trimming.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

add_filter( 'vip_sso_allow_non_ascii_email', '__return_true' );
```

Parameters:

- `$allow` (bool): `false` by default. Only a return value of `true` turns it on.

## Choose the NameID

The **NameID** is the identity provider's name for the person who signed in. VIP SSO ties each WordPress account to the NameID of its first accepted sign-in, so the NameID format decides how well that tie holds. The site requests the format in `VIP_SAML_NAMEID_FORMAT`, which defaults to the unspecified format since 0.15.0, so the identity provider sends the format its SAML application is set to. To pin a format, set it in both places.

| Format | Value | Binding |
|---|---|---|
| Persistent (`urn:oasis:names:tc:SAML:2.0:nameid-format:persistent`) | An opaque identifier the identity provider keeps the same for one person and one application, and does not reuse. | **Recommended for administrators.** A new hire who gets a leaver's mailbox has a different NameID, so the binding refuses them. |
| Email address (`urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`) | The person's email address. | Works, and was the default through 0.14.0. The NameID is the address, so a new person who holds the same address presents the same NameID and signs in to the old person's account. What the binding still catches is a NameID that differs in capital letters, an identity brokered with a differently normalized address, and a change of format. |
| Unspecified (`urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified`) | Whatever the identity provider decides, often the login name or the email address. | Works when the value is stable and unique to one person. |
| Transient (`urn:oasis:names:tc:SAML:2.0:nameid-format:transient`) | A new identifier at every sign-in. | **Cannot be bound.** An administrator-level account that signs in with a transient NameID is refused. So is any account that already holds a binding (`identity_mismatch`, `detail` `name_id_format`, since 0.13.0), because a transient value can never be the one it is bound to. An account with no binding signs in without one, and nothing is recorded. Binding mode `off` checks none of this. |

For administrators, ask the identity provider administrator to send a persistent NameID, and set `VIP_SAML_NAMEID_FORMAT` to `urn:oasis:names:tc:SAML:2.0:nameid-format:persistent`. Most identity providers have a **Persistent** option for the NameID in the SAML application. A persistent NameID is not an email address, so the identity provider must also send the email address as an attribute (`email` by default); VIP SSO reads the address from the NameID only when the response carries no email attribute and the format is the email address format, or the unspecified format for Google Workspace (the primary email) and Okta (the Okta username, which an Okta administrator manages). An unspecified NameID from any other identity provider is never read as an address, because it is often a login name the person chose (since 0.15.0).

The comparison is exact: the format and the value, byte for byte, with no change of capital letters or spaces. Switching an existing site from email address NameIDs to persistent ones changes the NameID of every bound account, so follow [Change the identity provider](#change-the-identity-provider) before the switch.

Unless the mode is `off`, VIP SSO also does not record a transient NameID in the logout index, so a sign-out started by the identity provider cannot find an account that signed in with one. That affects only an identity provider that sends transient NameIDs.

## Stable subject for a transient NameID

Shibboleth IdP sends a transient NameID by default: a new value at every sign-in, which can never be bound. Since 0.15.0, when the NameID is transient or absent, VIP SSO binds the account to a stable attribute of the same signed assertion instead, the first of these that the assertion carries:

1. `urn:oasis:names:tc:SAML:attribute:pairwise-id`
2. `urn:oasis:names:tc:SAML:attribute:subject-id`
3. `urn:oid:1.3.6.1.4.1.5923.1.1.1.10` (`eduPersonTargetedID`)
4. `http://schemas.microsoft.com/identity/claims/objectidentifier` (Entra's object ID)

Rules:

- **A persistent, email address or unspecified NameID always wins**, so no existing binding changes.
- **The value must be usable.** A `pairwise-id` or `subject-id` value must be a SAML subject identifier, `unique@scope` (the scope is not case sensitive), or it counts as absent and the next attribute is tried. An attribute that carries two or more values, or one longer than 1,024 bytes, refuses the sign-in as `identity_unbindable` with `detail` `subject_ambiguous`, and no other attribute is tried, so the choice never depends on order.
- **An attribute value can never equal a NameID binding.** The binding hash of an attribute is namespaced, so a NameID with the same text does not match it.
- **Without any of them**, a transient NameID is refused for an administrator-level account (`identity_unbindable`, `transient`) and for an account that already holds a binding (`identity_mismatch`, `name_id_format`). A new account without a binding signs in, and nothing is recorded.
- **The institution decides whether the attribute is released.** Ask for `pairwise-id` or `subject-id`. Read [Shibboleth IdP and InCommon](identity-provider-compatibility.md#shibboleth-idp-and-incommon).
- **`eduPersonPrincipalName` is not in the list.** The eduPerson specification lets an institution reassign it. To bind to it or to another attribute of your choice, set `VIP_SAML_SUBJECT_ATTRIBUTE` to that attribute's `Name`. That setting replaces the list, applies only when the NameID is transient or absent, and can be set only from a constant, `VIP_SSO_CONFIG` or an environment variable.
- **Bind an administrator ahead of time** with `wp vip-sso bind <user> --name-id=<value> --subject-attribute=<name>`. Read [`wp vip-sso bind`](wp-cli.md#wp-vip-sso-bind).

## Bind accounts to the identity provider

VIP SSO finds an existing WordPress account by the email address in the sign-in response, and decides who may use it by the NameID. The first NameID accepted for an account is stored as a hash of its format and value, and from then on a sign-in for that account with any other NameID is refused, a transient one included. The email address locates the account. The NameID proves who is using it.

An administrator-level account that already exists when SSO is switched on is the dangerous case: if the first sign-in bound it, whoever the identity provider said had its email address first would become that administrator. So in the default `strict` mode an administrator-level account is **not** bound by a sign-in. An operator binds it first, from WP-CLI, which does not depend on signing in to WordPress.

### Modes

Set the mode with `VIP_SAML_IDENTITY_BINDING`, or `WPVIP_SSO_IDENTITY_BINDING` as a VIP Dashboard environment variable. There is no settings screen field, on purpose: a setting that weakens the check should not be one click away for anyone with the Administrator role. Read more in the [configuration reference](configuration-reference.md#sign-in-behavior).

| Mode | Behavior |
|---|---|
| `strict` (default) | An account binds to the NameID of its first sign-in, except an administrator-level account, which is refused until an operator binds it. |
| `first-login` | Every account binds at its first sign-in, administrators included. Use it only while binding the administrators, or where the identity provider is the only way to reach the site. A transient NameID is still refused for an administrator-level account. |
| `off` | No binding is checked, as in VIP SSO 0.6.0 and earlier. The email address check still applies. `wp vip-sso preflight` warns. |

An unrecognized value applies `strict` and writes a `config_value_ignored` audit line. While the mode is `first-login` or `off`, VIP SSO writes an `identity_binding_relaxed` audit line for every request that runs a sign-in, so the weaker setting leaves evidence.

### Which accounts are administrator-level

An account is administrator-level when it holds any capability that `wp vip-sso preflight` treats as administrator access in its `role_map` check: `manage_options`, `edit_users`, `promote_users`, a network management capability, or a capability that runs or changes code (`activate_plugins`, `install_plugins`, `upload_plugins`, `edit_plugins`, `install_themes`, or `edit_themes`), or a core, file, theme, user or network site management capability (`edit_files`, `update_core`, `delete_plugins`, `switch_themes`, `edit_theme_options`, `delete_users`, `manage_sites`, or `create_sites`). `unfiltered_html` is not on the list, because Editors hold it on single sites. That includes a custom role or a capability granted to a single user. On a multisite network it also includes Super Admin, and an account that is an administrator on any other network site, because its capabilities are evaluated on the site that completes the sign-in. A site can add more accounts with the `vip_sso_identity_is_privileged` filter, which can only widen the test. `wp vip-sso preflight` and `wp vip-sso bindings` list the accounts that hold such a role on the site they run on, and Super Admins on a network. An account that is administrator-level only through a capability granted to that user directly, or through the filter, is not listed, though a sign-in still refuses it until an operator binds it.

### When an account is bound

| Account | Bound |
|---|---|
| Created by an SSO sign-in | At creation, so its second sign-in works, including an administrator that role mapping makes. A new account that role mapping makes an administrator and that signs in with a transient NameID is refused after it is created and has no session. |
| Already existing, not administrator-level | At its first SSO sign-in. |
| Already existing, administrator-level | By an operator: [`wp vip-sso bind <user> --next-sign-in`](wp-cli.md#wp-vip-sso-bind) approves the account's next sign-in to bind whatever NameID arrives, or `bind <user> --name-id=<value>` binds an exact NameID. |
| Signed in with VIP SSO 0.6.0 or earlier | Already. The stored identity counts as the binding, so nobody is locked out by the update. It is listed as `legacy`. Those versions replaced the stored identity at every sign-in, so a `legacy` binding may belong to the last person who signed in. On a site that suspects a look-alike sign-in, review it with `wp vip-sso bindings --status=legacy`. |

`--next-sign-in` is the practical choice when the operator does not know the NameID: run the command, and have the person sign in right away. The approval lasts 15 minutes by default, ends when it is used, and can be used by anyone whose sign-in response matches the account, so keep the window short. `--name-id` never opens such a window, because the operator supplies the identity, but the value must match the identity provider's exactly, capital letters included.

### What you see when a sign-in is refused

The person sees one message for every refusal, "This sign-in could not be matched to an account." with HTTP 400, so a stranger who asserts an administrator's email address learns nothing about whether the account exists, is bound, or has administrator access. The reason is in the [audit log](audit-log.md#identity-refusal-reasons) as an `identity_refused` line with the account's user ID. The operator looks up the reason and fixes it with `bind` or `unbind`. Read more in [Troubleshoot SSO sign-in](troubleshoot-sign-in.md#this-sign-in-could-not-be-matched-to-an-account).

A refusal changes nothing: no role is applied, no binding is written, and no session starts.

### Recover access

- WP-CLI works with SSO forced and with nobody able to sign in: `vip @example-app.production -- wp vip-sso bind <user> --next-sign-in`, then the person signs in.
- To let administrators bind themselves for a short time, set `WPVIP_SSO_IDENTITY_BINDING` to `first-login` in the VIP Dashboard, and remove it once they are bound. To stop the check altogether, set it to `off`. Neither needs a deployment when you choose to make the change available immediately, and both leave `identity_binding_relaxed` lines.
- The [kill switch](kill-switch.md) turns off all SSO and restores the WordPress login form.

### What binding does not protect

- **A non-administrator account binds to whoever signs in first.** A look-alike identity that signs in before the real owner takes the account, and the owner is then refused until an operator runs `unbind`. The default accepts that trade-off so that ordinary users need no setup.
- **A reassigned mailbox passes with email address NameIDs**, as described in [Choose the NameID](#choose-the-nameid).
- **An identity provider that maps a group to an administrator role creates that administrator.** Binding protects existing accounts. Who may be an administrator is the identity provider's decision, so protect the groups that map to administrator roles.
- **A compromised identity provider** signs whatever it likes.
- **Who may change a site's identity provider settings.** A binding records the identity provider's entity ID and signing certificate, but whoever can change those settings decides which identity provider the site trusts. Restrict that to network administrators.
- The stored value is an unsalted SHA-256 hash of the format and the value, so someone who can read the database can confirm a guess of a NameID. Treat database access accordingly.

### Multisite

The binding is stored once for the whole network, with the account. VIP SSO checks it once, on the network site that completes the sign-in, so a sign-in started on a subsite and forwarded from the main site is checked on the subsite.

With every binding, VIP SSO also records the identity provider it was made under: the entity ID of the identity provider configured on the site that verified the sign-in, or on the site where an operator ran `bind`, in the `_vip_saml_name_id_idp` user meta. It is never taken from the sign-in response itself.

- **In network mode** (the default) and on a single site there is one identity provider, so the recorded entity ID is kept current and never compared. Sign-in and single logout behave as in VIP SSO 0.7.1.
- **With `VIP_SAML_NETWORK_MODE` set to `false`**, each site trusts its own identity provider, and a NameID alone does not say whose user it is: with an email address NameID, two identity providers send the same NameID for the same address. So an account bound under one site's identity provider cannot be signed in to through another site's identity provider, unless `VIP_SAML_IDENTITY_BINDING` is `off`, which checks no binding. The sign-in is refused as `identity_mismatch` with `mismatch` `idp`, transient NameIDs included. A single logout request from another site's identity provider ends none of the account's sessions. A `--next-sign-in` approval can be used only by a sign-in through the identity provider of the site where the operator gave it.

An account signs in through one identity provider. To move it to another, run `wp vip-sso bind <user> --replace --next-sign-in --url=<site>` with the site whose identity provider it should use, or `--name-id` with the new NameID. Two sites whose identity provider settings use the same entity ID and the same signing certificate count as one identity provider. Run `wp vip-sso preflight` on each site: it lists Super Admins and the administrator-level accounts of the site it runs on.

### Bind the identity provider certificate

A binding also records SHA-256 fingerprints of the identity provider signing certificates, in the `_vip_saml_name_id_cert` user meta (one row per fingerprint, at most four, the oldest dropped), next to the entity ID. At every successful sign-in it records every certificate the site configures for that entity ID at that moment (`VIP_SAML_IDP_CERT` and `VIP_SAML_IDP_CERT_NEW`), added to the set it holds. VIP SSO finds which of the configured certificates (`VIP_SAML_IDP_CERT`, and `VIP_SAML_IDP_CERT_NEW` during a rotation) verified the response by checking each alone, after the SAML library has accepted the response. So an identity provider configuration that copies another one's entity ID but signs with its own certificate is not the same identity provider.

- A sign-in verified by a certificate that is not in the recorded set is refused as `idp_cert_mismatch`, unless it is a rotation certificate: `VIP_SAML_IDP_CERT_NEW`, or, on a single site or in network mode, a signing certificate after the first in pasted metadata (never with per-site SSO configurations). Then it is accepted and added to the set. Any change to the set writes an `identity_binding_rotated` audit line. If the identity provider rolls back to a certificate the site configured at one of the account's earlier sign-ins, the sign-in is accepted. Read more in [Rotate the identity provider certificate](certificates.md#rotate-the-identity-provider-certificate).
- A binding with no fingerprint, written by VIP SSO 0.8.0 or earlier, or by `wp vip-sso bind`, records the set at its next successful sign-in. A single fingerprint recorded by an earlier build is a set of one. Nobody is locked out by the upgrade. Since 0.13.0 that sign-in records the set (and the identity provider, and the logout index entry) under the account's binding lock, only when something has to be written. If another request is changing the account at that moment, the sign-in is refused with `identity_mismatch` and `detail` `binding_busy`, nothing is written, and the person signs in again. A bound sign-in with nothing to record takes no lock.
- If the certificate that verified a sign-in cannot be identified (for example an identity provider set up only by a certificate fingerprint), a binding with no fingerprint still signs in and records none, and a binding with one is refused.
- On a single site or in network mode, if the identity provider's entity ID itself changes, the recorded set is replaced by the new configuration's certificates, as the recorded entity ID does. If the site cannot tell which certificate signed that sign-in, the sign-in is refused as `idp_cert_mismatch` and the set is left as it was (through 0.12.1 the set was deleted and the sign-in accepted).
- When a set is written from nothing, at a first bind or at an entity ID change, and an extra signing certificate from pasted metadata signed the sign-in, the set is that certificate alone and later sign-ins never add to it. Read [Extra signing certificates in metadata](certificates.md#extra-signing-certificates-in-metadata) before you roll out with pasted metadata that lists more than one signing certificate.
- `wp vip-sso bind <user> --replace` clears the fingerprint with the binding. `wp vip-sso bindings` shows the first 12 characters of the newest fingerprint in the `cert` column, followed by `(+N)` when the binding holds N others.

#### Upgrading to 0.9.1

The first sign-in after the upgrade records each account's fingerprint. From then on, rotate the identity provider certificate only through `VIP_SAML_IDP_CERT_NEW`. Replacing `VIP_SAML_IDP_CERT` with the new certificate directly refuses every account as `idp_cert_mismatch` until each is rebound.

#### Upgrading to 0.8.0 with per-site identity providers

A binding written by VIP SSO 0.6.1 to 0.7.1 records no identity provider. With `VIP_SAML_NETWORK_MODE` set to `false`, at the account's next sign-in:

- **An administrator-level account is refused** as `identity_mismatch` with `mismatch` `idp` and `detail` `idp_unrecorded`, because which identity provider bound it is not known. Rebind it on the site whose identity provider it uses: `wp vip-sso bind <user> --replace --next-sign-in --url=<site>`, then the person signs in, or `--name-id`. `wp vip-sso preflight` warns with the number of these accounts and their IDs. Rebind right after the deploy: VIP SSO 0.7.1's `bind` records no identity provider, so rebinding before the upgrade does not help. Before the deploy, `wp vip-sso bindings --status=all` lists the bound administrator-level accounts of each site; every one of them is affected.
- **Any other account** records the identity provider of the site it signs in through, and signs in. From then on only that identity provider can sign in to it.
- A `--next-sign-in` approval given before 0.8.0 names no identity provider and is not used. Give it again with `--url`.

In network mode the identity provider is recorded at the next sign-in, and nobody is refused.

## Refuse sign-in responses the site did not ask for

By default the site accepts any valid sign-in response from the identity provider, including one it did not ask for. That allows **sign-in started from the identity provider**, where a user selects the site in the identity provider's portal. It also allows **login cross-site request forgery**: anyone with an account at the identity provider can obtain a valid response for their own account and have a web page make a victim's browser post it to the site. The victim is then signed in as the attacker, and anything the victim enters is saved to the attacker's account.

Set `VIP_SAML_REJECT_UNSOLICITED` to `true` (`WPVIP_SSO_REJECT_UNSOLICITED` in the VIP Dashboard) to accept only a response that answers a sign-in the same browser started on the site. **On a multisite network, set it for the whole network**, with the constant, `VIP_SSO_CONFIG` or the environment variable, never per site: a site where it is off checks nothing and accepts a response it did not ask for, whatever the main site does. A `vip_simple_saml_config_source` filter that answers differently per site, or a constant defined per host in `wp-config.php`, can split the network; `wp vip-sso preflight` warns in `crypto_posture` when the main site and one of the first 100 sites disagree (a per-host constant cannot be seen from one request).

- When a sign-in starts, from the SSO button or from the forced SSO redirect, the site gives the browser a random value in a cookie named `__Host-vip_sso_sign_in`, which is `HttpOnly`, `Secure`, `SameSite=None` and `Path=/`, with no `Domain`. On the main site of the network it records, for 10 minutes, a hash of the sign-in request's `ID` under a hash of that value. A browser has one sign-in in progress at a time: a new start replaces the record of the last one, except that a start on the same site, for the same identity provider, within 3 minutes of the last one sends that request again (the next bullet but one). Since 0.13.0 a start that the browser says another site caused (`Sec-Fetch-Site: cross-site`) does not replace a record that is still live: it starts nothing and answers HTTP 409 with a link to start again from the site. Since 0.14.0 this also holds for `Sec-Fetch-Site: same-site`, which is what a page on a sibling subdomain of the site sends, and for a signed token that is still live (see the ceiling below). Since 0.14.0 a start from another site (`cross-site` or `same-site`) that is not a top-level navigation, such as an image, a frame or a script's request (`Sec-Fetch-Mode` other than `navigate`, or `Sec-Fetch-Dest` other than `document`), starts nothing whether or not a sign-in is in progress: it answers HTTP 409 ("Sign-in not started") with a link to start from the site, and is not counted. A link from another site, such as an intranet page or the identity provider's portal, still starts a sign-in. A browser that sends no such header is treated as before. Since 0.14.0 a request the browser makes ahead of a click, a prefetch or a prerender (`Sec-Purpose` naming `prefetch` or `prerender`, or the older `Purpose: prefetch`, `X-Purpose: preview` or `X-Moz: prefetch`), starts nothing, from any site: it answers HTTP 409 and is not counted, and the browser throws that answer away, so when the person clicks the browser asks again and that request starts the sign-in. Chromium sends a prefetch that another site's page asks for with `Sec-Fetch-Site: none`, as for an address the person typed, so `none` counts as a person's own navigation only when the request carries no `Sec-Purpose`. Every start answer is sent with `Cache-Control: no-store` and a `Vary` on the cookie and these headers, so no cache in front of the site keeps one.
- The `__Host-` prefix means the browser accepts the cookie only from the site's own host, so another host under the same domain, such as a sibling subdomain, cannot plant a value of its own. A cookie named `vip_sso_sign_in` or any other name without the prefix is ignored.
- A response must come from a browser that holds the cookie, name the sign-in that browser started in `InResponseTo`, arrive within the 10 minutes, and be the first answer to the request. A response posted without the cookie is refused before anything is looked up. The assertion that the identity provider signed must name the request too: its bearer `SubjectConfirmationData` must carry an `InResponseTo` equal to the response's, or the response is refused (`unbound_assertion`). The response's own `InResponseTo` is outside the signature when only the assertion is signed, so on its own it would bind nothing. Check that your identity provider includes the attribute for a sign-in the site started. Anything else is refused with HTTP 400 and "The sign-in response could not be accepted." The reason is in the [audit log](audit-log.md#unsolicited-sign-in-refusals).
- Since 0.13.0 the request is marked answered only after the SAML library has validated the response. The checks above run first and write nothing. A response that fails validation, such as an unsigned one a hostile page posts with the right `InResponseTo`, writes no record and does not use up the sign-in, so the genuine response from the same browser still signs in. No refusal removes the browser's cookie or the sign-in request: only a response that passed every check and was claimed removes the cookie, so a response that a page on another site makes the browser post cannot end the sign-in in progress. Each response is answered once: of several copies of one valid response posted at once, all are validated and one is accepted.
- Since 0.13.1, and only when the `vip_sso_reuse_sign_in_start` filter returns `true` (the default is `false` since 0.15.0, and every start then makes a new request), a start writes only what it must. A browser whose cookie names a sign-in request that can still be answered, issued at most 3 minutes ago (and with at least 2 minutes left of its 10), on the same site (in network mode, on any site of the network) and for the service provider, ACS URL, identity provider, request signing and (since 0.14.0) NameID format and requested authentication context the site uses now, is sent to the identity provider with that same request again: the same `AuthnRequest`, the same `ID`, signed again as before when `VIP_SAML_SIGN_REQUESTS` is on. Nothing is built or written, and the request keeps its original expiry, so repeated clicks cannot keep a sign-in alive past 10 minutes. The record keeps the request encrypted under a key made from the browser's cookie value, which the site never stores, so only the browser that holds the cookie can have it sent again, and no browser can choose a request ID. The record also names, under the same key, the service provider entity ID, ACS URL, identity provider entity ID, SSO URL and request signing it was made for and, in per-site mode, the site that made it. A start after any of those settings changed makes a new request of its own. Since 0.14.0 the NameID format the request asks for (`VIP_SAML_NAMEID_FORMAT`) and the authentication context it requests are in the record too, so a start after either changes makes a request of its own. In per-site mode and on a single site, a request is never sent again from another site, so on a subdirectory network, where every site shares the host and the cookie, one site never sends another site's request to its identity provider. In network mode every site uses the main site's service provider, so a start on any site of the network sends the request again while the service provider, ACS URL, identity provider, signing, NameID format and authentication context are the same. Why 3 minutes: a request sent again carries the time it was first made, and identity providers commonly refuse a request older than their allowance for clock skew or their maximum request age. A start from another site (`Sec-Fetch-Site: cross-site` or `same-site`) is still ended first with the 409 page.
- Since 0.13.1 a start that has to make a new request, because the browser holds no cookie, its request is older than 3 minutes or nearly out of time, or it was made on another site or for other settings, is counted twice: once for its client and once for the site's options table. A start that writes rows is counted, and since 0.15.1 so is a start that sends a request again when the managed SP signing key signs it, once, for its client only: signing costs a private key operation. A request sent again with no managed signing key (`VIP_SAML_SIGN_REQUESTS` set to `false`, or your own SP keypair), a refused start and the 409 pages are not counted. A request that is not a top-level navigation (an image, a frame, a script's request) is never counted, from another site or from the site's own origin (red team 0.14.0 VAL-02, verify 0.14.0 r2), and neither is a prefetch or a prerender from any site, so no page can spend a budget from its visitors' browsers: not another site's, not a sibling site of a subdirectory network (which shares the origin), and not a post on the site itself. Only a page the person opens, or a client that sends no fetch metadata, such as curl, is counted. The budgets apply only with `VIP_SAML_REJECT_UNSOLICITED` on. With it off (the default) a start writes no row and there is no start budget, as before 0.15.1, but since 0.15.1 the same gates apply there before anything is built or signed: a prefetch or prerender, or a request that is not a top-level navigation, from any site, gets the 409 page "Sign-in not started", never stored, so no page can make its visitors' browsers start or sign a sign-in. A request without fetch metadata is unchanged. On a forced site a password posted to `wp-login.php` starts, signs and counts nothing on either path, unless the `vip_sso_allow_alt_auth_when_forced` filter returns `true`: the password is then not refused, and the attempt starts a sign-in, signed like any other, as before.
  - **Per client: 120 a minute.** The client is the connecting address, `REMOTE_ADDR` (an IPv6 address counts by its /56, the block an internet provider commonly gives one household or small office, and an IPv4-mapped IPv6 address such as `::ffff:192.0.2.1` as its IPv4 address; through 0.13.1 an IPv6 address counted by its /64, so one /56 was 256 clients). VIP SSO never reads `X-Forwarded-For`, `True-Client-IP` or `CF-Connecting-IP` for this, because anyone can send them. On the VIP Platform the edge sets `REMOTE_ADDR` to the visitor's address. A client past its budget is refused before anything is built or written, with HTTP 429, the page "Sign-in is busy" ("Too many sign-ins have started from your network in the last minute. Wait a minute, then try again."), a link to start again, and a `Retry-After` header that gives the seconds left in the minute. Other clients are not affected. The budget is per egress address, so everyone behind one office, VPN or security proxy address shares it: anyone there who really starts sign-ins (a top-level navigation, or a client such as curl that sends no fetch metadata) spends it for the others. The budget is sized for shared corporate egress: one person signs in once, a second click within 3 minutes is not counted unless the managed signing key signs the request sent again (since 0.15.1), and 120 a minute is two people a second starting from one office, VPN or security proxy address. Change it with the [`vip_sso_sign_in_start_client_budget`](hooks.md#vip_sso_sign_in_start_client_budget) filter (a positive integer; any other value is ignored and 120 applies).
  - **Behind a reverse proxy.** A site behind its own reverse proxy or CDN (in front of the VIP edge) sees the proxy's address in `REMOTE_ADDR` unless it uses VIP's [request header verification](https://docs.wpvip.com/reverse-proxy/configure/request-header-verification/), which puts the visitor's address there before WordPress loads. Without it every visitor shares one budget. Configure request header verification, or key the budget with the [`vip_sso_sign_in_start_client_key`](hooks.md#vip_sso_sign_in_start_client_key) filter on a value the visitor cannot choose. `wp vip-sso preflight` warns in `crypto_posture` when a request carries `True-Client-IP` or `CF-Connecting-IP` with another address than `REMOTE_ADDR`.
  - **Per options table: 6,000 a minute, the row guard.** Every site's records land in the main site's options table, so on a network this ceiling is the network's, not one per site. Since 0.14.0 a new start past it writes no row: it is bound by a signed cookie instead (see "Past the ceiling: a signed cookie" below), so a flood does not refuse anyone's sign-in. Through 0.13.1 such a start got the 429 page with the site's text ("Too many sign-ins are starting on this site right now. Wait a minute, then try again."), and a flood from more than 50 addresses, each inside its own budget, refused every new sign-in on the site. The per-client budget comes first and still applies: a cookie-bound start counts for its client, not for the ceiling, so one address (one IPv6 /56) still cannot make more than 120 new starts a minute. Filling the ceiling takes more than 50 budgets at once: more than 50 IPv4 addresses or IPv6 /56 blocks, which one holder of a /50 or larger IPv6 block has. The site's 429 page appears only when a signed cookie cannot be made or set (no site key, no sign-in context for the start, or a cookie that cannot be sent because the response has already started). 6,000 a minute is twice the highest rate the plugin's load tests drive.
  - One `sign_in_start_capped` [audit line](audit-log.md#audit-events) per site per hour records a refusal at a limit, with `cap` `client` (the per-client 429) or `ceiling` (a start past the ceiling for which no signed cookie could be made), and never an address. One `sign_in_start_cookie_bound` line per site per hour records starts bound by a signed cookie. A refused start is not counted, the cookie is left alone, and nothing is cached.
  - On a forced site, a password sign-in posted to `wp-login.php` (or any `wp_signon()` with a username or password) starts no sign-in and is not counted: it gets the forced-SSO refusal before WordPress checks the password, "This site requires single sign-on. Password sign-in is not available." Where `vip_sso_allow_alt_auth_when_forced` returns `true`, the password is not refused and the attempt starts a sign-in as before (counted only with `VIP_SAML_REJECT_UNSOLICITED` on). A signed-in user who opens `wp-login.php` starts none either and is sent on, unless WordPress asks for a new sign-in (`reauth`). Before 0.13.1 every start wrote four option rows, with no limit but the VIP edge's.
- **Past the ceiling: a signed cookie (since 0.14.0).** When the options table has taken 6,000 new starts in the minute, a new start builds its request, puts a signed token in the same `__Host-vip_sso_sign_in` cookie, and sends the browser to the identity provider. It writes no row and reads no row. The token reads `v1.`, a payload and a signature, in base64url, 143 bytes. The payload holds a SHA-256 hash of the request `ID` (never the `ID` itself), the time it was made, the time it expires (10 minutes later) and a tag of the site and the settings the request was made for (the same context the reuse above compares, including the NameID format and the authentication context). The signature is HMAC-SHA-256 under a key derived from `wp_salt( 'auth' )` (`AUTH_KEY` and `AUTH_SALT`): the key is never stored or logged, and whoever holds those values can already forge a WordPress sign-in cookie. A response to such a start is checked in this order, with no read keyed by the request before the signature (the configuration is read as on every sign-in): the signature, the expiry, that the tag is this site's with its settings now, and that the hash is that of the response's `InResponseTo`. A cookie holding a sign-in nonce never reads as a token, and a token never reads as a nonce, so neither path can be fed the other's value. Each check that fails refuses with the same HTTP 400 and message as above, with the reason `unbound_request` (no token that reads and verifies, or one made for another request) or `unknown_request` (expired, or made for another site or for settings that have changed). The request is claimed once after the SAML library validated the response, as for a record, so a response is accepted once. What differs:
  - **Nothing is stored, so nothing can be sent again.** A second start in the same browser makes a new request and replaces the cookie. The cross-site and same-site rule above applies to a live token as to a live record.
  - **A change of keys refuses the sign-ins in progress.** After `AUTH_KEY` or `AUTH_SALT` changes, a token made before the change fails its signature, and the person starts again.
  - **The cookie holds a hash of the request `ID`, as a record does.** Neither the token nor a record holds the `ID` in clear; the `AuthnRequest` the browser carries to the identity provider does, as always.
  - **A subdomain network forwards without an index row for a while.** On a network where each site has its own host, the main site forwards a response to the site that started the sign-in after checking that the network started a sign-in under that `ID`, which it reads from an index row. A cookie-bound start writes none. For 10 minutes after the last cookie-bound start on the options table (a flag in the object cache), the main site does not refuse a response only because that row is missing. It still refuses a response with no `InResponseTo`, an answer already claimed and an index row that has expired, and the site that receives the response still requires its token. Outside that window nothing changes. Anyone who can cause starts past the ceiling can keep the window open; that changes only what the main site passes on, never what is accepted (see the next paragraph but one).
  - **Only a start past the ceiling is bound this way.** Below it nothing changes: the record, the reuse and the budgets are as above. Binding two sign-ins per browser was considered and not built: the reuse and the `vip_sso_reuse_sign_in_start` filter cover a second click and a second tab.
- The counts and the hourly limit on the audit line live in the object cache, so both budgets and that line apply only on a site with a persistent object cache. Every VIP Platform environment has one, and `wp vip-sso preflight` warns in `crypto_posture` when this setting is on and a site has none. Without one nothing is capped, as in 0.13.0, and the reuse of an outstanding request still applies. A cache that cannot count lets the start through: refusing everyone's sign-in because a cache node is away would be the worse failure.
- **The reuse is off by default (since 0.15.0).** Some identity providers refuse an `AuthnRequest` ID they have already seen. Shibboleth IdP does by default, and shows "message replay" or "stale request" for a second click, so every start now makes a new request and the newer one wins, which every identity provider accepts. Return `true` from the [`vip_sso_reuse_sign_in_start`](hooks.md#vip_sso_reuse_sign_in_start) filter to send the outstanding request again on a second click within 3 minutes (the 0.13.1 behavior), for an identity provider you know accepts it. The budgets above apply either way.

What it costs:

- **Sign-in started from the identity provider stops working.** Users must start at the site. Remove or hide the site's tile in the identity provider's portal, or point it at the site's `/sso/login/` address, which starts a sign-in the site accepts.
- **A browser that blocks the cookie cannot sign in.** The cookie is set by the site itself, but the identity provider's response arrives from another site, so the cookie must be `SameSite=None`. Browsers send such a cookie with that response unless the user or a policy blocks cookies for the site.
- **A sign-in must finish within 10 minutes** of starting, including the time spent at the identity provider. After that the user starts again.
- **One sign-in in progress per browser.** With the reuse filter returning `true`, a second click sends the same request again. By default (since 0.15.0) a second click makes a new request, and only the newer sign-in can finish: the response to the older one is refused (`unbound_request`) and the user starts again there. When the reuse is on and a user starts a sign-in a second time in the same browser, in another tab or with a double click, on the same site (in network mode, on any site of the network) and within 3 minutes of the first start, the second start sends the identity provider the first request again. Both tabs then wait on one request: the first response to arrive signs the person in, and a second response to it is refused, because the first one removed the browser's cookie, and the person is already signed in. The cost is for an identity provider that refuses an `AuthnRequest` ID it has already seen (Shibboleth IdP by default): it refuses the second click, and the person finishes in the first tab, or starts again once 3 minutes have passed since the first start, which makes a new request. That is why the reuse is off by default. Later than 3 minutes, on another site of a per-site network, or after the site's settings changed, the second start makes a new request and the newer one wins, as through 0.13.0: the response to the older one is refused (`unbound_request`) and the user starts again there. A start that another site caused (a link or an image on another site, or on a sibling subdomain, that opens `/sso/login/`) while a sign-in is in progress is the exception: it does not replace it, and the browser shows "Sign-in already in progress" with a link to start again.
- **The cookie is sent with every request to the host** while a sign-in is in progress, because a `__Host-` cookie must use `Path=/`. It is removed when the answer to the request is accepted, and expires after 10 minutes.
- **The sign-in must finish on the site that started it.** On a multisite network, the main site forwards a response for another network site to that site, and the cookie check runs there. A response forwarded to a different host than the one that started the sign-in is refused. Before forwarding, the main site also refuses a response with no `InResponseTo`, one already answered and, outside the 10 minutes after a cookie-bound start (above), one that names no sign-in the network started in the last 10 minutes. That check is a filter, not the guard: it reads no cookie, uses up nothing and signs nobody in, and a page can post a response straight to the receiving site's ACS without passing the main site at all. The receiving site decides: it accepts a response only from the browser holding the cookie of the sign-in the response names, as above, whether the main site forwarded it or not.
- Only the HTTP-POST binding for responses is supported, as before. The setting does not change single logout.

What it does not stop: a host that can set cookies on this exact host (for example, script injected into the site itself), or an attacker who can read the victim's traffic.

The setting is off by default because it turns off sign-in started from the identity provider. php-saml has a setting with a similar name, `rejectUnsolicitedResponsesWithInResponseTo`. Leave it off: with WP Simple SAML it refuses every sign-in the site starts. `wp vip-sso preflight` reports both settings in `crypto_posture` and warns when the php-saml setting is on.

## Change the identity provider

A new identity provider, a new SAML application, and a change of NameID format can all change the NameID of every person. A bound account then refuses the new NameID, as designed. Plan the change so the administrators are rebound first:

1. **If the new NameIDs are the same bytes as the old ones**, for example email address NameIDs with the same addresses in the same capitals, nothing changes and nobody is refused.
2. **Before the cutover, rebind each administrator** to the NameID the new identity provider will send: `wp vip-sso bind <user> --replace --name-id=<new value> --format=<new format>`. The command rebinds at once, so do it just before the switch.
3. **Or, on the day of the cutover, approve each administrator's first sign-in:** `wp vip-sso bind <user> --replace --next-sign-in`, then the person signs in through the new identity provider. This needs no knowledge of the new NameIDs.
4. **For everyone else, unbind.** List the accounts that have a binding, then `wp vip-sso unbind <ids> --yes`. Each person binds again at their first sign-in through the new identity provider. Do the administrators first, so they can sign in while the rest are rebinding. A user who signs in to an unbound non-administrator account becomes bound to whoever signs in first, so unbind just before the switch.
5. Run `wp vip-sso preflight` and `wp vip-sso bindings`, and test an administrator sign-in.

`unbind` and `bind --replace` remove the old logout index entry together with the old binding, so a sign-out started by the identity provider finds the account by its new NameID.

In network mode the recorded identity provider follows the new entity ID at each account's next sign-in, so a new entity ID alone refuses nobody. With `VIP_SAML_NETWORK_MODE` set to `false`, a new entity ID on a site is a new identity provider: every account bound under the old one is refused there until it is rebound (steps 2 and 3, run with `--url` for that site) or unbound (step 4).

## Configure Okta

Use this section when Okta is the identity provider. For a step-by-step walk-through from creating the app to checking the audit log, read [Set up Okta as the identity provider](okta.md). The steps follow Okta's documentation for a custom SAML 2.0 app integration in the Okta Admin Console. Okta changes its screens from time to time; if a label differs, look for the setting of the same name. A statement that no Okta documentation covers is marked "to be confirmed by the Okta suite": the opt-in suite in [Test VIP SSO locally](test-locally.md#run-the-okta-suite) is what proves it against a real Okta org.

> **Each Okta app has its own issuer, SSO URL, and certificate.** Okta does not share one identity provider record across apps. Every SAML app you create gets its own entity ID (the issuer, `http://www.okta.com/` followed by an app ID), its own sign-in URL, and its own signing certificate. Copy these values from the app you created for that site, never from another app, and never from a customer's other site. In [per-site mode](multisite.md#network-mode) each site needs its own app and its own values. A site that is configured with another app's values refuses the sign-in, because the issuer, the audience, or the signature does not match. The Okta suite proves this both ways: a response from another app posted to a site is refused, and a site given another app's issuer and certificate refuses its own app's sign-ins.

### How many Okta apps to create

Create one SAML 2.0 app for each service provider (SP):

| Setup | Okta apps | Values to use |
|---|---|---|
| Single site | One. | The site's SP values from [the table above](#give-the-service-provider-details-to-the-identity-provider-administrator). |
| Multisite network in network mode (the default) | One for the whole network. | The main site's values. Sign-ins that start on other network sites return through the main site. |
| Multisite network in per-site mode (`VIP_SAML_NETWORK_MODE` set to `false`) | One for each site. | That site's own home URL for the entity ID and ACS URL. |

### Create the SAML app

1. In the Okta Admin Console, select **Applications** > **Applications** > **Create App Integration**.
2. Select **SAML 2.0** and select **Next**.
3. Enter an **App name**, for example the site's name, and select **Next**.
4. In **SAML Settings**, set:

   | Okta field | Value |
   |---|---|
   | **Single sign-on URL** | The site's ACS URL, for example `https://example.com/sso/verify`. Keep **Use this for Recipient URL and Destination URL** selected, so the assertion's recipient equals the ACS URL as [Audience and recipient](#audience-and-recipient) requires. |
   | **Audience URI (SP Entity ID)** | The SP entity ID, for example `https://example.com/`. |
   | **Name ID format** | **EmailAddress**. Choose **Persistent** only if you follow [Choose the NameID](#choose-the-nameid). |
   | **Application username** | **Email**. |

   Copy the ACS URL and the entity ID from the SP metadata at `/sso/metadata`, which is available before the site has any identity provider metadata, so they match character for character. Okta can also import that metadata URL when you create the app. Otherwise copy the values from the table in [Give the service provider details to the identity provider administrator](#give-the-service-provider-details-to-the-identity-provider-administrator).

5. Under **Attribute Statements**, add the attributes the site reads. Okta evaluates the value with its expression language. In Okta's legacy attribute editor, these statements work:

   | Name | Value |
   |---|---|
   | `email` | `user.email` |
   | `firstName` | `user.firstName` |
   | `lastName` | `user.lastName` |

   > **Note**
   > In a field test, Okta's new attribute editor rejected the values `user.email` and `appuser.userName`. Use the legacy editor for these statements. The expressions that the new editor accepts for the same three attributes are to be confirmed, and this guide does not list any until they are tested.

6. Under **Group Attribute Statements**, add one statement with the **Name** `groups` and a **Filter**. Okta sends only the groups the filter matches, and a blank filter sends none. Use **Matches regex** with `.*` to send every group, or a narrower filter that matches the groups you map to roles, for example **Starts with** `wp-`. The site reads the attribute named in **Group attribute** (`groups` by default). Read more in [Map identity provider groups to roles](role-mapping.md).
7. Open **Show Advanced Settings** and set:

   | Okta field | Value |
   |---|---|
   | **Response** | **Signed**. |
   | **Assertion Signature** | **Signed**. The site refuses an assertion that is not signed. |
   | **Signature Algorithm** | **RSA-SHA256**. |
   | **Digest Algorithm** | **SHA256**. |

   The site refuses RSA-SHA1 and SHA-1 digests. Read more in [Limitations](#limitations).
8. Select **Next**, then **Finish**.

### Assign people and groups

An Okta user can sign in to the app only when it is assigned to them. On the app's **Assignments** tab, select **Assign** and assign the people or the groups that should have access. A person who is not assigned cannot sign in to the site: Okta stops the sign-in on its own page with "User is not assigned to this application.", the browser never returns to the site, and no WordPress account is created (proven by the Okta suite). Assigning a group to the app is separate from the group filter: the filter chooses which group names are sent, and the assignment chooses who may sign in.

### Give the metadata to the site

1. On the app's **Sign On** tab, open the **Metadata URL** link, or in the **SAML Signing Certificates** section select **Actions** > **View IdP metadata** for the active certificate.
2. Copy the XML. The metadata holds this app's entity ID, SSO URL, and active signing certificate. It holds no secrets.
3. Paste it into **SSO IdP Metadata**, as in [Add the identity provider metadata](#add-the-identity-provider-metadata). In per-site mode, do this on each site, with that site's own app.

You can also set the three values in code from the metadata: `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, and `VIP_SAML_IDP_CERT`. These constants and environment variables are the same for every site in the environment, so they suit a single site and network mode. In per-site mode, paste each app's metadata on its site.

Paste the metadata where you can: it carries the SSO URL and the single logout URL along with the certificate. The exact location of the metadata link on the **Sign On** tab differs between Okta releases (to be confirmed by the Okta suite).

### Encrypt assertions

Okta can encrypt the assertion for the site. This needs an SP certificate and key on the site:

1. [Add an SP certificate and key](certificates.md#add-an-sp-certificate-and-key) to the site, and read the SP metadata at `/sso/metadata`, which now carries the certificate for encryption.
2. In the Okta app, under **Show Advanced Settings**, set **Assertion Encryption** to **Encrypted**.
3. Upload the SP certificate as the **Encryption Certificate**. Copy the certificate from the `ds:X509Certificate` element of the SP metadata whose `use` is `encryption`, or use the file you generated.
4. Choose an **Encryption Algorithm** of **AES256-GCM** or **AES128-GCM** where Okta offers it, and a **Key Transport Algorithm** of **RSA-OAEP**. The site refuses RSA-1.5. In a developer org, Okta offered AES256-GCM with RSA-OAEP and the sign-in succeeded (proven by the Okta suite). Which algorithms Okta offers for an app can depend on the Okta plan and release, so check the list in your org.
5. Keep **Response** and **Assertion Signature** on **Signed**. The site decrypts only when the response is signed or the encryption is AES-GCM. Read more in [Encrypted assertions need a signed response or AES-GCM](certificates.md#encrypted-assertions-need-a-signed-response-or-aes-gcm).
6. To make encryption mandatory on the site, set `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` to `true`. Test a sign-in first.

### Set up single logout

1. Add an SP certificate and key to the site, as above. With them, the site signs its logout requests by default (`VIP_SAML_SIGN_REQUESTS`), and Okta's single logout verifies the signature with the SP certificate you upload.
2. In the Okta app's **SAML Settings**, select **Show Advanced Settings** and select **Allow application to initiate Single Logout**. The checkbox stays disabled until you upload the certificate (item 4).
3. Set **Single Logout URL** to the site's single logout service URL, `https://example.com/sso/sls`, and **SP Issuer** to the SP entity ID.
4. Upload the SP certificate as the **Signature Certificate**. Use the certificate whose `use` is `signing` in the SP metadata.
5. Paste the app's metadata again so the site learns Okta's single logout URL, or set **Identity provider single logout URL** in the **VIP SSO** section (named **Single logout URL** before 0.15.2). It takes Okta's URL, never the site's own `/sso/sls`. Read more in [Identity provider single logout URL](settings.md#identity-provider-single-logout-url).

Okta turns on single logout for an app only when the app has the site's SP signing certificate: Okta refuses to save the setting without it. Without single logout, a sign-out on the site ends the WordPress session and leaves the Okta session in place. With the certificate uploaded, Okta answers the site's logout request by POST: it posts the `LogoutResponse` to `https://example.com/sso/sls`, and the user lands on the site's home page. The site accepts a POSTed logout message from 0.12.0. When Okta's own session has already ended, it can answer with a status other than Success; from 0.12.0 the site still lands the user on the home page and writes `slo_response_warning` with `reason` `logout_not_success`. Earlier versions read only the query string and refused Okta's answer with HTTP 400 and `No logout message received.` Read more in [Single logout over HTTP-POST](audit-log.md#http-post-sign-out-refusals). The Okta suite proved each of these statements.

### Rotate the Okta signing certificate

Okta lets you generate a new signing certificate for an app and keep it inactive until you activate it. Use `VIP_SAML_IDP_CERT_NEW` so the site trusts both certificates while Okta switches. The steps below follow [Rotate the identity provider certificate](certificates.md#rotate-the-identity-provider-certificate), for the Okta app that belongs to the site:

1. On the app's **Sign On** tab, in **SAML Signing Certificates**, select **Generate new certificate**. The new certificate is inactive and the app keeps signing with the active one.
2. Copy the new certificate from the new row, for example with **Actions** > **View IdP metadata** or a certificate download. The app's regular metadata link does not list the inactive certificate (proven by the Okta suite), so take the certificate from its own row.
3. Set `VIP_SAML_IDP_CERT_NEW` to the new certificate and deploy. `VIP_SAML_IDP_CERT_NEW` takes effect only when `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, and `VIP_SAML_IDP_CERT` are set, and it has no effect on pasted metadata. For a site that uses pasted metadata, paste metadata that lists both certificates instead, or move the identity provider settings to the three constants for the rotation.
4. In Okta, select **Actions** > **Activate** on the new certificate. Okta signs with it from the next sign-in.
5. Check a sign-in. Then move the new certificate to `VIP_SAML_IDP_CERT`, remove `VIP_SAML_IDP_CERT_NEW`, and deploy.

To go back, activate the old certificate in Okta again and leave both settings in place. A site that has only the old certificate refuses a response signed with the new one, with a signature error in the audit log (proven by the Okta suite). Read more in [Rolling back](certificates.md#rotate-the-identity-provider-certificate).

In per-site mode, rotate each site's app on its own. Rotating one app changes nothing for the others.

### Limitations with Okta

- Okta front-channel single logout (Early Access) is not supported: a sign-out at Okta does not reach the site; a sign-out on the site works. A user who signs out in Okta's own dashboard stays signed in to WordPress until the WordPress session ends or the user signs out on the site.
- A person who is not assigned to the app sees Okta's own message, "User is not assigned to this application.", and never reaches the site. The site writes no audit line for it, because the request never arrives. Assign the person or one of their groups, as in [Assign people and groups](#assign-people-and-groups).

## Add the identity provider metadata

1. Open the settings screen described in the Access section.
2. In the **SSO Configuration** section, paste the identity provider's metadata XML into the **SSO IdP Metadata** field.
3. For **SSO Status**, select **Display log-in link**. Do not select **Force Redirect** yet.
4. Select **Save Changes**.

The **SSO Config validation** row in the **SSO Configuration** section reports whether the metadata was read and whether the resulting configuration is valid. **Valid config** shows **Yes** when the configuration is valid. If it shows an error, the pasted metadata is incomplete or is not valid XML.

![The SSO Configuration section with SSO IdP Metadata marked as step 2, SSO Status marked as step 3, and SSO Config validation showing Valid config: Yes.](images/configure-identity-provider-1-sso-configuration.png)

*Example screenshot of the SSO Configuration section with a valid configuration.*

> **Note**
> When the identity provider is configured in code, the **SSO IdP Metadata** field shows **Managed via code** for a metadata file, or is overridden by identity provider values set in constants. Read more in the [configuration reference](configuration-reference.md).

## Test the first sign-in

1. Open a private browser window.
2. Navigate to the site's `/wp-admin/` path.
3. Select the **SSO Login** button above the login form.
4. Sign in at the identity provider.

The identity provider returns the browser to the site, signed in. A WordPress account is created for a first-time user with the email address, first name, and last name from the identity provider. Later sign-ins keep the names current, as described in [Sign in with SSO](sign-in-with-sso.md). If role mapping is not set up, the user receives the site's default role for new users.

![The WordPress login screen with the SSO Login button above the login form marked as step 3.](images/configure-identity-provider-2-test-sign-in.png)

*Example screenshot of the SSO Login button used to test the first sign-in.*

An existing administrator-level account is not bound by this sign-in. If the account already exists locally, the sign-in is refused with "This sign-in could not be matched to an account." until an operator runs [`wp vip-sso bind <user> --next-sign-in`](wp-cli.md#wp-vip-sso-bind). Test with a new account, or bind the administrator first, as described in [Bind existing administrators before enabling SSO](roll-out.md#bind-existing-administrators-before-enabling-sso).

If the sign-in fails, read [Troubleshoot VIP SSO](troubleshooting.md).

## Next steps

- [Map identity provider groups to roles](role-mapping.md).
- Set up [single logout](settings.md#identity-provider-single-logout-url) if the pasted metadata does not include a single logout URL.
- After a pilot group has signed in successfully, [force SSO](force-sso.md) for every sign-in.
