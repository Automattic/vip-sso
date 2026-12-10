# Identity provider compatibility and setup

VIP SSO is built to sign people in against each SAML 2.0 identity provider's default configuration. The only things you change on the identity provider are registering the site as an application (the SP entity ID, the ACS URL, or the SP metadata URL) and, where the identity provider needs it, deciding which attributes it releases. This page says, identity provider by identity provider, whether that holds, how each one was tested, what VIP SSO works out on its own, and what you must change when the default cannot work. It covers every SAML identity provider on the list that the MiniOrange SAML plugin publishes. OAuth and OpenID Connect identity providers are out of scope: VIP SSO speaks SAML only.

> **Prerequisites**
> - VIP SSO is [installed](install.md) and deployed to the environment.
> - An identity provider administrator is available to register the site as a SAML application.
> - You have read [Configure the identity provider](configure-identity-provider.md), which covers the SP values, the settings screen and the first sign-in.

## Limitations

- Entra ID is untested against a live tenant, and its single logout answer is refused (see [Single logout](#single-logout) under Entra). It is tested against a SimpleSAMLphp look-alike that is configured as Microsoft documents Entra's behavior. Until the Entra suite runs against a real tenant, treat Entra as untested live.
- A look-alike proves VIP SSO's side of a vendor's documented behavior. It does not prove the vendor's behavior. Every row in the matrix says which kind of test backs it.
- A statement about a vendor's default is only as good as the vendor page cited for it. Where the vendor's own page was not available when this page was written, the row says so. Check those against the vendor's current documentation before you roll out.
- VIP SSO does not fetch identity provider metadata from a URL. You paste the document, or save it in the repository. Read [Add the identity provider metadata](#add-the-identity-provider-metadata-from-a-url-you-fetch-yourself).
- ECDSA-signed responses are not accepted: the SAML library behind VIP SSO supports RSA signatures only. No identity provider on this page signs with ECDSA by default.
- Single logout depends on the identity provider. Some identity providers send none, and VIP SSO then ends only the WordPress session.

## How to read the matrix

| Value | Meaning |
|---|---|
| **Yes** | A sign-in works with the identity provider's default SAML application settings. Nothing changes on the identity provider beyond registering the application and releasing attributes. |
| **Opt-in** | The identity provider's default is something VIP SSO refuses on purpose, or one setting must change. The cell names what, and whether the change is on the identity provider or on the site. |
| **No** | The identity provider issues nothing useful until an administrator writes configuration that has no default, such as claim rules or custom policies. |

| Tested how | Meaning |
|---|---|
| **Live suite** | The repository's end-to-end suite signs in against the real product: Keycloak (the pinned container in the main suite) and Okta (the opt-in Okta suite against an Okta org). |
| **Real IdP container** | A real identity provider, run locally in a container with its out-of-the-box settings: Shibboleth IdP 5.2.3 from the InCommon Trusted Access Platform image. |
| **Look-alike** | A SimpleSAMLphp container, built from a pinned release, that is set up to behave the way the vendor documents its defaults: issuer, signing element, NameID, claim names, encryption, logout. It tests VIP SSO's handling, not the vendor's truth. |
| **Vendor docs only** | No test. The row rests on the vendor's pages and on VIP SSO's general handling. |

## Compatibility matrix

| Identity provider | Works with its defaults | Why | Tested how | Notes |
|---|---|---|---|---|
| Shibboleth IdP (InCommon, campus identity providers) | **Yes** | It signs the response, encrypts the assertion, and sends a transient NameID. VIP SSO accepts a signed response, publishes an encryption key, and binds on a stable attribute. | Real IdP container (5.2.3); Keycloak client set to Shibboleth's defaults | The institution decides attribute release. Read [Shibboleth IdP and InCommon](#shibboleth-idp-and-incommon). |
| Microsoft Entra ID (Azure AD) | **Yes**, untested live | It signs the assertion. A request for an unspecified NameID is answered with a pairwise identifier. The request names no authentication context: the SAML library's default, `PasswordProtectedTransport`, is not among the classes Entra supports. | Look-alike only. **Untested against a live tenant** until the Entra suite runs. | Read [Microsoft Entra ID and Office 365](#microsoft-entra-id-and-office-365). |
| Office 365 | **Yes**, untested live | People sign in to Office 365 through Entra ID. | Look-alike (Entra) | Same as Entra ID. |
| Okta | **Yes** | Okta's NameID format defaults to unspecified, the value is the Okta username, and VIP SSO reads it as the email address for Okta. | Live suite | Add a group attribute statement to send groups. Read [Okta](#okta) and [Set up Okta](okta.md). |
| Google Workspace | **Yes** | "Signed response" is unchecked by default, so the assertion is signed. The NameID is the primary email address. | Look-alike | Google sends no group attribute and no single logout. Read [Google Workspace](#google-workspace). |
| Keycloak | **Yes**, with defaults | It signs the response. A client created through the admin API on 26.0.8 has "Client signature required" on, and VIP SSO signs its requests with the managed SP signing key, whose certificate the SP metadata publishes. The default NameID is the username. | Live suite | Import the SP metadata into the client. Add attribute mappers for the email address (required: the default NameID is the username). Read [Keycloak](#keycloak). |
| AD FS (Windows) | **No** | A relying party issues no claims until claim rules exist, and an assertion encrypted to the published key is refused while only the assertion is signed. | Look-alike | Read [AD FS](#ad-fs-and-windows). |
| Azure AD B2C | **No** | B2C has no SAML application to register. SAML assertions need custom policies. | Vendor docs only | Read [Azure AD B2C](#azure-ad-b2c). |
| Auth0 | **Opt-in** | The SAML2 add-on signs with RSA-SHA1 and SHA-1 digests by default, which VIP SSO refuses. | Look-alike | Change the add-on to RSA-SHA256, or opt in on the site. Read [Auth0](#auth0). |
| OneLogin | **Yes**, expected | Unverified. OneLogin's own pages could not be retrieved, and third-party guides disagree on its signature defaults and NameID. | Vendor docs only | If a connector signs with SHA-1, VIP SSO refuses it. Read [Other SAML identity providers](#other-saml-identity-providers). |
| PingOne | **Yes**, expected | The application signs the assertion by default, and the subject NameID format is unspecified. | Vendor docs only | The unspecified NameID is not read as an email address, so release an email attribute. |
| JumpCloud | **Yes**, expected | The response is signed by default, with SHA-256, and the default subject is the email. | Vendor docs only | The default NameID format is not stated on the page. Release an email attribute. |
| Duo Single Sign-On | **Yes**, expected | "Sign response" and "Sign assertion" are on by default, and the signature algorithm defaults to SHA-256. | Vendor docs only | The default NameID format is not stated on the page. Release an email attribute. |
| Salesforce | **Yes**, expected | The Name ID format defaults to unspecified (from a search result of Salesforce's documentation; the page itself was not retrievable). | Vendor docs only | Release an email attribute. |
| Oracle (Identity Cloud Service, OCI IAM identity domains) | Unknown | Unverified. Oracle's documentation says the SAML response or assertion must be signed, but its defaults were not read. | Vendor docs only | Read [Other SAML identity providers](#other-saml-identity-providers). |
| CyberArk | Unknown | Unverified. Not read. | Vendor docs only | Same. |
| SecureAuth | Unknown | Unverified. Not read. | Vendor docs only | Same. |
| Delinea (Centrify) | Unknown | Unverified. Not read. | Vendor docs only | Same. |
| PingFederate | Unknown | Unverified. Not read. | Vendor docs only | Same. |
| miniOrange identity provider | Unknown | Unverified. Not read. | Vendor docs only | Same. |
| WordPress as identity provider | Unknown | Unverified. Depends on the plugin that provides it. | Vendor docs only | Same. |
| Absorb LMS | Unknown | Unverified. It is normally a service provider, not an identity provider. | Vendor docs only | Same. |
| Any other SAML 2.0 identity provider | **Yes**, if it signs the response or the assertion with SHA-256 or stronger | VIP SSO's checks do not depend on the product. | Whatever the nearest class above shows | Read [Other SAML identity providers](#other-saml-identity-providers). |

A **Yes, expected** row means VIP SSO's handling accepts what the vendor documents as its default. It is not a statement that anyone signed in against that product.

## What VIP SSO works out on its own

None of this needs a setting. `wp vip-sso preflight` shows the result of each item for your site: `signature_policy` for the signature mode, `sp_endpoints` for the NameID request and authentication context, `sp_keypair` for the managed keys, and the `config` check's `idp_profile` and `attributes_matched` details. Read [Preflight checks](wp-cli.md#wp-vip-sso-preflight).

| What | What VIP SSO does | Where to read more |
|---|---|---|
| **Signature** | In the default `covering` mode it accepts an identity provider signature on the response or on the assertion, checked against the certificate you configured, as long as the signature covers the one assertion in the message. A response with no valid signature, a second assertion anywhere, or an assertion outside the signed element is refused as `signature_not_covering_assertion`. | [Signature policy options](certificates.md#signature-policy-options) |
| **Encryption** | With no `VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY` set, the site makes an RSA-3072 encryption key the first time its SP metadata is requested and publishes it as an encryption key only. It decrypts and never signs. An identity provider that encrypts by default can then sign people in. | [The managed SP key](certificates.md#the-managed-sp-encryption-key) |
| **Request signing** | With no `VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY` set, the site also makes a separate RSA-3072 signing key (since 0.15.1), publishes it as a signing key only, and signs every sign-in request, logout request and logout response with it, with RSA-SHA256. It signs and never decrypts. An identity provider that requires signed requests by default (Keycloak) can then sign people in. One that honors the metadata's `AuthnRequestsSigned` flag (Shibboleth IdP) checks the signature against the published certificate, so it needs the current SP metadata. `VIP_SAML_SIGN_REQUESTS` set to `false` turns it off. Read [How request signing works](#how-request-signing-works). | [The managed SP signing key](certificates.md#the-managed-sp-signing-key) |
| **NameID request** | The request asks for the unspecified NameID format, so each identity provider answers with its own default. Set `VIP_SAML_NAMEID_FORMAT` to pin one. | [Choose the NameID](configure-identity-provider.md#choose-the-nameid) |
| **Stable subject** | An account is bound to the NameID. When the NameID is transient or absent, VIP SSO binds to the first of `pairwise-id`, `subject-id`, `eduPersonTargetedID` and Entra's object ID that the assertion carries. | [Stable subject for a transient NameID](configure-identity-provider.md#stable-subject-for-a-transient-nameid) |
| **Attribute names** | When you name no attribute, VIP SSO uses the first name from a fixed list that the response carries: `email`, `mail`, the OID names, and the Entra claim URIs. | [Attribute names recognized automatically](role-mapping.md#attribute-names-recognized-automatically) |
| **Email from the NameID** | When the response carries no email attribute, the NameID is used as the address if its format is the email address format, or if it is unspecified and the identity provider is Google Workspace or Okta. | [Choose the NameID](configure-identity-provider.md#choose-the-nameid) |
| **Authentication context** | The request names none, so the identity provider applies its own sign-in policy. Set `VIP_SAML_REQUESTED_AUTHN_CONTEXT` to ask for one. | [Configuration reference](configuration-reference.md#service-provider) |
| **Repeated sign-in start** | A second click makes a new request, because an identity provider with a replay cache refuses a request ID it has already seen. | [Refuse sign-in responses the site did not ask for](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for) |
| **Metadata** | On a single site and in network mode, every signing certificate in metadata you paste joins the configured set (up to four). With per-site SSO configurations on a multisite (`VIP_SAML_NETWORK_MODE` set to `false`), only the first certificate in the pasted metadata counts, plus the one `VIP_SAML_IDP_CERT_NEW` names. A document that lists one identity provider inside an aggregate is accepted. | [Add the identity provider metadata](#add-the-identity-provider-metadata-from-a-url-you-fetch-yourself) |

## How request signing works

The same for every identity provider:

- **With your own keypair** (`VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY`), the site signs with it, as before 0.15.1. Give the identity provider the SP metadata, or the certificate, so it can check the signatures.
- **With no keypair of your own**, the site signs with the managed SP signing key, made the first time `/sso/metadata` is requested. The SP metadata carries its certificate as `use="signing"` and says `AuthnRequestsSigned="true"`. An identity provider that checks request signatures, or that honors the metadata's `AuthnRequestsSigned` flag (Shibboleth IdP does, and refuses an unsigned or unverifiable request with `MessageAuthenticationError`), needs that metadata, or the certificate from it, before the first sign-in, and again after a rotation. Only one that ignores both the signature and the flag is unaffected.
- **With `VIP_SAML_SIGN_REQUESTS` set to `false`**, nothing is signed, with the managed key or your own (the SOAP logout answer included), and no signing key is made or published. The SP metadata says `AuthnRequestsSigned="false"`.
- **php-saml's `certs/` files** (`sp.crt`, `sp.key`) are not your own keypair: VIP SSO never signs or decrypts with them and does not publish them. Use `VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY`.
- **What is signed.** Sign-in requests (HTTP-Redirect, the only binding the site sends them on), the single logout requests the site sends, and the single logout responses it sends back on the HTTP-Redirect, HTTP-POST and SOAP bindings. Every sign-in request is signed, whichever path starts it: `/sso/login`, the forced SSO redirect from `wp-login.php`, or the bound start of `VIP_SAML_REJECT_UNSOLICITED`. The managed key always signs with RSA-SHA256; your own keypair uses the algorithm your settings choose.
- **When the signing key cannot be used** (the WordPress salts changed), requests go out unsigned and the `sp_keypair` check of `wp vip-sso preflight` fails. Run `wp vip-sso sp-key rotate --use=signing` and give the identity provider the new SP metadata.
- **After a rotation** (`wp vip-sso sp-key rotate --use=signing`) requests are signed with the new key at once. Give the identity provider the new SP metadata straight away.

## Values to enter on every identity provider

Registering the site is the same everywhere. Replace `example.com` with the site's domain, and on a multisite network in network mode use the main site's domain. Most identity providers can import all of this from the SP metadata URL.

| Value | Example |
|---|---|
| SP metadata URL | `https://example.com/sso/metadata` |
| SP entity ID (audience) | `https://example.com/` |
| Assertion consumer service (ACS) URL, HTTP-POST binding | `https://example.com/sso/verify` |
| Single logout service URL | `https://example.com/sso/sls` |
| NameID format | Leave it at the identity provider's default, or choose unspecified. |
| Attributes | Email, first name, last name, and optionally groups. Any of the names VIP SSO recognizes works. |

If the identity provider asks which signing option to use, any of "sign the response", "sign the assertion" or "sign both" works. Choose SHA-256. If it asks whether to encrypt, either answer works: the SP metadata carries an encryption key.

## Add the identity provider metadata from a URL you fetch yourself

VIP SSO never fetches metadata over the network. You copy the identity provider's document, then paste it in the **SSO IdP Metadata** field or save it in the repository and set `VIP_SAML_IDP_METADATA_XML_PATH`. Read [Add the identity provider metadata](configure-identity-provider.md#add-the-identity-provider-metadata).

- **One identity provider per document.** A document that holds one `EntityDescriptor` with an identity provider role is used as is, also when it is wrapped in an `EntitiesDescriptor`. Extensions such as `shibmd:Scope`, `mdui` and `mdrpi`, and the WS-Federation role descriptor Entra includes, are ignored.
- **More than one identity provider is refused** with a message that names the count, unless you set `VIP_SAML_IDP_ENTITY_ID` to the entity ID of the one you use. Then VIP SSO cuts the document down to that entity. With `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL` and `VIP_SAML_IDP_CERT` all set, those values are used and the document is not read.
- **The document is not verified.** VIP SSO does not check the signature on a metadata document. The paste is the trust anchor, so copy it from the identity provider's own page, or from a metadata service you trust.
- **Several signing certificates** in a document you paste are all trusted to sign. On a single site and in network mode they all join the account binding, up to four. With per-site SSO configurations on a multisite (`VIP_SAML_NETWORK_MODE` set to `false`), only the first certificate joins it, plus the one `VIP_SAML_IDP_CERT_NEW` names; the others are extras that never open an existing binding, because the metadata can come from another identity provider that copied this one's entity ID. Read [Rotate the identity provider certificate](certificates.md#rotate-the-identity-provider-certificate) and [Extra signing certificates in metadata](certificates.md#extra-signing-certificates-in-metadata).

## Shibboleth IdP and InCommon

Shibboleth IdP 4 and 5 are the identity providers behind InCommon and many campus single sign-on services. VIP SSO is tested against a real Shibboleth IdP 5.2.3 with its out-of-the-box relying party settings.

### What you change on the identity provider

Nothing beyond registering the site, which is the institution's own process, and the institution's decision about which attributes to release.

What the real IdP did in the test (IdP 5.2.3):

- It signed the response with RSA-SHA256, and encrypted the assertion with AES-256-GCM to the managed key from the SP metadata. VIP SSO accepted both.
- It sent a transient NameID.
- It accepted the unspecified NameID request, and refused a request for the email address format with the status `InvalidNameIDPolicy` and no assertion.
- Its replay cache refused a repeated request ID, which is why the site no longer sends the same request twice.

Shibboleth's own documentation says the defaults are `signResponses` true, `signAssertions` false, `encryptAssertions` true and `encryptNameIDs` false ([RelyingPartyConfiguration](https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199508044/RelyingPartyConfiguration)). The data encryption algorithm on an upgraded IdP can be AES-CBC, not AES-GCM ([GCMEncryption](https://shibboleth.atlassian.net/wiki/spaces/IDP4/pages/1285914730/GCMEncryption), summarized from a search result; the page was not re-fetched). VIP SSO accepts either under a signed response.

### Values to enter

1. Give the institution the SP metadata URL from [the table above](#values-to-enter-on-every-identity-provider). The metadata carries the managed encryption key, so it must be the document the IdP imports, not a hand-built entity. Send it again after `wp vip-sso sp-key rotate`.
2. Get the IdP's own metadata, for a single entity, from the institution or from InCommon's metadata query service, whose form is `https://mdq.incommon.org/entities/` followed by the percent-encoded entity ID ([InCommon](https://spaces.at.internet2.edu/x/iAHvCQ), from a search result; the page was not re-fetched). Paste that one document in **SSO IdP Metadata**. Do not paste the whole InCommon aggregate: it describes many identity providers and is refused.

### What VIP SSO detects

| Item | What happens |
|---|---|
| Signature | A signed response or a signed assertion is accepted in the default `covering` mode. |
| Encryption | The managed key is decrypted with. AES-GCM, and AES-CBC under a signed response, are accepted. RSA-OAEP key transport is required. |
| NameID | The request is unspecified, and Shibboleth answers with a transient NameID. |
| Subject | VIP SSO binds an account to `urn:oasis:names:tc:SAML:attribute:pairwise-id` or `...:subject-id` when the institution releases one, otherwise to `eduPersonTargetedID`. Without any of them, a new account signs in but an administrator-level account is refused (`identity_unbindable`, `transient`). |
| Attributes | `mail` as `urn:oid:0.9.2342.19200300.100.1.3`, `givenName` as `urn:oid:2.5.4.42`, `sn` as `urn:oid:2.5.4.4`, `displayName` as `urn:oid:2.16.840.1.113730.3.1.241`, and groups from `isMemberOf` (`urn:oid:1.3.6.1.4.1.5923.1.5.1.1`) or `eduPersonEntitlement` (`urn:oid:1.3.6.1.4.1.5923.1.1.1.7`). |

### Attribute release is the institution's decision

Shibboleth releases an attribute only when the institution's attribute filter says so for your entity ID. VIP SSO cannot ask for more than the institution releases. Ask for:

- `mail`, `givenName` and `sn`, so that accounts are created with an address and a name.
- One stable subject: `pairwise-id` (preferred) or `subject-id`. The transient NameID changes at every sign-in and cannot be bound.
- `isMemberOf` or `eduPersonEntitlement`, if you map roles.

If an IdP releases no attributes, a first sign-in can fail with a login name that is too long, because the account's login falls back to the transient NameID. The fix is the release, not a site setting.

### eduPersonPrincipalName

VIP SSO does not bind to `eduPersonPrincipalName` by default. The eduPerson specification lets an institution reassign it to another person after a gap, and a binding to a reassigned name would sign the new person in to the old person's account (a statement from the plan for this release; the specification was not re-fetched). If your institution never reassigns it, opt in by naming it:

```php
define( 'VIP_SAML_SUBJECT_ATTRIBUTE', 'urn:oid:1.3.6.1.4.1.5923.1.1.1.6' );
```

The setting replaces the built-in list, and applies only when the NameID is transient or absent. A persistent NameID always wins. It can be set only from a constant, `VIP_SSO_CONFIG` or an environment variable, never from a `vip_simple_saml_config_source` filter. Read [`VIP_SAML_SUBJECT_ATTRIBUTE`](configuration-reference.md#service-provider).

### Single logout and replay

- **Single logout** is often off at an institution, or limited to the SOAP binding. VIP SSO uses the logout service URL in the pasted metadata when there is one. Without it, signing out ends only the WordPress session.
- **A replayed request is refused by the IdP.** The IdP logs "Rejecting replayed message ID" and answers with `MessageReplay`. VIP SSO makes a new request for every click, so the cause is a double submit of a stale page. Read [Troubleshoot SSO sign-in](troubleshoot-sign-in.md#shibboleth-refuses-the-request-invalidnameidpolicy-or-messagereplay).

## Microsoft Entra ID and Office 365

**Untested against a live tenant.** The Entra suite runs against a dedicated tenant in a later step, and until it passes this release does not call Entra supported. The rows below describe what Microsoft documents and what the look-alike proves.

### What you change on the identity provider

Nothing beyond registering the application: create an enterprise application, choose SAML single sign-on, and enter the SP entity ID and the ACS URL, or import the SP metadata. No claim renaming is needed.

What Microsoft documents:

- Entra signs the assertion ([SAML protocol](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-on-saml-protocol)).
- If the request carries a `NameIDPolicy`, Entra honors its format. For the unspecified format, Entra issues the NameID as a pairwise identifier, an opaque, persistent value ([SAML protocol](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-on-saml-protocol)). VIP SSO binds an account to it.
- A `RequestedAuthnContext` must use the comparison `exact`, and Entra supports a fixed list of class URIs that does not include `PasswordProtectedTransport` ([SAML protocol](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-on-saml-protocol)). VIP SSO sends none by default, so Entra applies its own policy, MFA and passkeys included. Entra reports an error code of its own when a request asks for a class it cannot satisfy (AADSTS75011 in the Entra plan for this release; not re-fetched).
- The default token carries claims for the user's email address, first name and last name, and a NameID that is the user principal name unless the request or the application says otherwise ([Customize SAML token claims](https://learn.microsoft.com/en-us/entra/identity-platform/saml-claims-customization)).

### Values to enter

The SP entity ID, the ACS URL and the optional logout URL from [the table above](#values-to-enter-on-every-identity-provider). Paste the application's **Federation Metadata XML** in the **SSO IdP Metadata** field. The metadata includes a WS-Federation role descriptor that VIP SSO ignores.

### What VIP SSO detects

| Item | What happens |
|---|---|
| Signature | A signed assertion is accepted. No encryption is needed. |
| NameID | The unspecified request is answered with the pairwise identifier. |
| Subject | The pairwise NameID, or Entra's object ID claim (`http://schemas.microsoft.com/identity/claims/objectidentifier`) when the NameID is transient. |
| Attributes | The claim URIs `.../claims/emailaddress`, `.../claims/givenname`, `.../claims/surname`, and `http://schemas.microsoft.com/identity/claims/displayname`. `.../claims/name` maps to the display name only, because Entra often puts the user principal name there. |
| Groups | `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`, or the app role claim `.../claims/role`. |
| Login name | A new account's login is the email attribute. |

### Single logout

Single logout with Entra is not finished in this release. The Entra plan for this release says Entra's `LogoutResponse` uses an issuer that differs from the sign-in issuer and may carry no `Destination` (not re-fetched), and the look-alike is built that way. VIP SSO today ends the WordPress session, then refuses that answer with HTTP 400 (`wrong_issuer` when it is signed, `unsigned` when it is not), so the person sees an error page after signing out. The session is already ended. The compatibility change is decided after a discovery run against a real tenant. No setting changes that behavior yet.

### Group overage

Entra omits the groups claim for a user who is in too many groups, and sends a pointer instead, `http://schemas.microsoft.com/claims/groups.link`. Microsoft's limit for SAML is 150 groups (stated in the Entra plan for this release; the group claims page was not re-fetched). With role management on, VIP SSO refuses that sign-in as `group_overage`: no role changes, no account is created and no session starts, so the user is not demoted to the default role by accident.

Fix it on the Entra side: assign groups to the application ("Groups assigned to the application") or use app roles, so the claim carries a short list. The app role claim is not a group list for this check: for a user in overage, the sign-in is refused unless you name the claim in `VIP_SAML_ROLE_ATTRIBUTE`. To change the attribute names that mean overage, use the [`vip_sso_group_overage_attributes`](hooks.md#vip_sso_group_overage_attributes) filter.

## Okta

Okta is tested live. The step-by-step setup is [Set up Okta as the identity provider](okta.md); the reference section is [Configure Okta](configure-identity-provider.md#configure-okta).

### What you change on the identity provider

Nothing beyond creating the SAML 2.0 app integration and giving it the SP entity ID and the ACS URL, and assigning people. Okta's own page lists the Name ID format default as unspecified ([SAML application field reference](https://help.okta.com/en-us/content/topics/apps/aiw-saml-reference.htm)). Okta sends no group attribute until you add a group attribute statement named `groups`.

Okta's pages do not list a default for the response and assertion signature or the algorithms, so this page does not state one. The live suite signs in against an Okta app.

### What VIP SSO detects

- The Okta username in the unspecified NameID is read as the email address when the response has no email attribute. VIP SSO recognizes Okta by the host of the entity ID or sign-in URL (`okta.com`, `oktapreview.com`, `okta-emea.com`, `okta.mil`). With an Okta custom domain it cannot, so send an email attribute statement, or set the application's NameID format to email address.
- Okta's friendly attribute names for first name, last name, email and groups.

The Okta username is set by an Okta administrator, which is why VIP SSO reads it as an address. Read [Choose the NameID](configure-identity-provider.md#choose-the-nameid).

## Keycloak

Keycloak is tested live, in the main suite.

### What you change on the identity provider

Keycloak's own default for a SAML client created through its admin API (recorded on Keycloak 26.0.8 by the repository's suite) is:

| Setting | Recorded default |
|---|---|
| Sign documents (`saml.server.signature`) | on |
| Sign assertions (`saml.assertion.signature`) | not set, which means off |
| Client signature required (`saml.client.signature`) | on |
| Signature algorithm | RSA_SHA256 |
| Name ID format | `username` |
| Encrypt assertions | not set, which means off |

So VIP SSO accepts the signed response as is, and signs its requests (since 0.15.1), so **Client signature required** can stay on. The Keycloak form's default is not verified here: that is the value the Admin API stored for a bare client.

1. **Signing certificate.** Import the site's SP metadata from `/sso/metadata` when you create the client (or paste the `use="signing"` certificate from it into the client's **Keys** tab), so Keycloak can check the signatures. With no `VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY` set, that is the managed SP signing key. Read [How request signing works](#how-request-signing-works).
2. **Email address.** The default NameID is the username, in the unspecified format, and the client sends no email attribute. VIP SSO never reads an unspecified NameID as an address for Keycloak, because users may choose a username that looks like one. Add a user property mapper for `email` (and `firstName`, `lastName`), or set the client's Name ID format to **email**.

Keycloak 26.0 encrypts SAML assertions with AES-CBC only, and Keycloak 26.4 and later can use AES-256-GCM. VIP SSO accepts CBC under a signed response. Read [Encrypted assertions need a signed response or AES-GCM](certificates.md#encrypted-assertions-need-a-signed-response-or-aes-gcm).

### What VIP SSO detects

Signature mode, the encryption key, the signing key, and the attribute names `email`, `firstName` and `lastName`, with `groups` for a group mapper set to **Single Role Attribute**.

## Google Workspace

### What you change on the identity provider

Nothing beyond adding the custom SAML app with the ACS URL and the entity ID. Google's page says the Name ID defaults to the primary email, and that **Signed response** is unchecked by default, so only the assertion is signed ([Set up your own custom SAML app](https://knowledge.workspace.google.com/admin/apps/set-up-your-own-custom-saml-app)). The page does not state a default Name ID format; the look-alike and the plugin's handling treat it as unspecified.

### Values to enter

The ACS URL and entity ID from [the table above](#values-to-enter-on-every-identity-provider). Paste the **Google IdP information** metadata, or the entity ID, SSO URL and certificate.

### What VIP SSO detects

- The NameID as the email address, because Google puts the verified primary address there. VIP SSO recognizes Google by `accounts.google.com`.
- Google sends no attribute statements by default, so no names arrive. Add them in the app's attribute mapping if you want first and last names.
- Google sends no group attribute by default. Without one, role mapping has nothing to read, and every user gets the default role.
- **Super Admin in network mode.** On a multisite in network mode with role management on, a response with no group attribute removes Super Admin (since 0.15.0; read [role mapping](role-mapping.md)). With Google's defaults, a Super Admin who signs in through Google therefore loses Super Admin at every sign-in, including one you restore with `wp super-admin add`. To grant Super Admin through Google, add groups to the app: under **Group membership (optional)** in the app's attribute mapping, select the groups that matter for the site (up to 75) and enter `groups` as the **App attribute** (or the name you set in `VIP_SAML_ROLE_ATTRIBUTE`). Google then sends the groups each user belongs to, directly or indirectly, among those selected. Map the Super Admins' group to `superadmin` in a `network` list in `VIP_SAML_ROLE_MAP`, for example `{"WP Super Admins":{"network":["superadmin","administrator"]}}`, with the group value exactly as it arrives in the response (check it in a test sign-in). This setup is from Google's page and is not tested against a live Google Workspace tenant. If you cannot add groups, keep Super Admins on an account that does not sign in with SSO, or turn role management off (then VIP SSO changes no role, Super Admin included).
- Google has no single logout, so signing out ends only the WordPress session.

## AD FS and Windows

AD FS cannot work with defaults, for two reasons that are in AD FS and not in VIP SSO.

### What you change on the identity provider

1. **Write claim rules.** A relying party trust issues the claims its issuance transform rules produce ([Set-AdfsRelyingPartyTrust](https://learn.microsoft.com/en-us/powershell/module/adfs/set-adfsrelyingpartytrust)). Send the email address, the name and the groups as claims (a **Send LDAP Attributes as Claims** rule, then a **Transform an Incoming Claim** rule if the NameID is not an address). Microsoft's page does not say what a trust with no rules issues, and this page does not claim that it issues nothing.
2. **Sign the response too, or turn encryption off.** When the relying party is built from the SP metadata, it has an encryption certificate. The cmdlet's `EncryptionCertificate` is optional and `SamlResponseSignature` accepts `AssertionOnly`, `MessageAndAssertion` and `MessageOnly` (same page). If AD FS signs only the assertion and encrypts with AES-CBC, VIP SSO refuses the sign-in as `unauthenticated_ciphertext` before it decrypts anything. AD FS's default algorithm is not stated on the page and is unverified here. Either of these fixes it:

   ```
   Set-AdfsRelyingPartyTrust -TargetName <name> -SamlResponseSignature MessageAndAssertion
   ```

   or clear the relying party's encryption certificate. As a bridge, the site can opt in with `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`, which is audited every time and weakens a protection: read [the escape hatch](certificates.md#encrypted-assertions-need-a-signed-response-or-aes-gcm).
3. **Sign with SHA-256.** `SignatureAlgorithm` is `rsa-sha1` or `rsa-sha256` (same page). VIP SSO refuses SHA-1.

### What VIP SSO detects

The AD FS claim URIs for email, given name, surname and name, and `memberOf` for groups. AD FS also sends lowercase percent-encoding in the signature of a redirect logout message, which VIP SSO accepts (proved against the look-alike).

## Auth0

### What you change on the identity provider, or on the site

Auth0's SAML2 Web App add-on defaults to `signatureAlgorithm` `rsa-sha1`, `digestAlgorithm` `sha1`, and `signResponse` false ([Customize SAML assertions](https://auth0.com/docs/authenticate/protocols/saml/saml-configuration/customize-saml-assertions)). The page lists the `nameIdentifierFormat` default as unspecified. VIP SSO refuses SHA-1, so the first sign-in is refused as `weak_algorithm` and the operator message names the setting. Choose one:

- **On Auth0 (recommended):** set `signatureAlgorithm` to `rsa-sha256` and `digestAlgorithm` to `sha256` in the add-on's settings.
- **On the site, as a bridge:** set `VIP_SAML_ALLOW_SHA1` to `true`. Every such sign-in writes a warning to the audit log, and preflight warns. Read [Weak algorithm refusals](audit-log.md#weak-algorithm-refusals).

With either, the email comes from the `emailaddress` claim, and the look-alike proves that both paths sign in.

## Azure AD B2C

B2C is not a default SAML identity provider. A SAML application needs custom policies: a token issuer technical profile with signing keys for the assertion and the response, a relying party policy that uses it, and a registered application ([Configure Azure AD B2C as a SAML IdP](https://learn.microsoft.com/en-us/azure/active-directory-b2c/saml-service-provider)). Microsoft's page also notes that B2C is no longer available to purchase for new customers from May 1, 2025. VIP SSO's handling of a B2C assertion is the same as for any other identity provider, and it is not tested against B2C.

What you do:

1. Build the custom policies with the identity provider administrator.
2. Register the application with the SP entity ID as an identifier URI, and the SP metadata URL as `samlMetadataUrl`.
3. Paste the policy's metadata (`https://<tenant>.b2clogin.com/<tenant>.onmicrosoft.com/<policy>/samlp/metadata`) in **SSO IdP Metadata**.

## Other SAML identity providers

This covers OneLogin, PingOne, JumpCloud, Duo, Salesforce, Oracle, CyberArk, SecureAuth, Delinea (Centrify), PingFederate, miniOrange, WordPress as an identity provider, Absorb LMS, and any identity provider that is not named above. VIP SSO recognizes most of them by the host of the entity ID or sign-in URL, which only adds hints to preflight: nothing changes what the site accepts.

### What you change on the identity provider

Nothing beyond registering the application, if the product defaults to:

- signing the response or the assertion with RSA and SHA-256 or stronger. If it signs with SHA-1, VIP SSO refuses the sign-in as `weak_algorithm`: change the algorithm.
- one signature on the message, with one assertion in it.
- any NameID format, including a transient one (then it must release a stable subject attribute if administrators sign in).
- RSA-OAEP key transport, if it encrypts.

What the vendors say (not tested by VIP SSO):

| Identity provider | What its page says | Source |
|---|---|---|
| PingOne | Sign Assertion is the default; the subject NameID format default is unspecified; the algorithm options are RSA SHA-256, 384 and 512 for an RSA certificate, with no default stated. | [Edit a SAML application](https://docs.pingidentity.com/pingone/applications/p1_edit_application_saml.html) |
| JumpCloud | The default subject is the user's email, and the response is signed by default with SHA-256. The NameID format default is not stated. | [SSO application connector fields](https://jumpcloud.com/support/sso-application-connector-fields) |
| Duo Single Sign-On | "Sign response" and "Sign assertion" are on by default, and the algorithm defaults to SHA-256. The NameID format default is not stated. | [Generic SAML service provider](https://duo.com/docs/sso-generic) |
| Salesforce | The Name ID format defaults to unspecified. | From a search result of Salesforce's documentation; the page was not retrievable. **Unverified.** |
| OneLogin | Not available from OneLogin's own pages. Third-party guides disagree on the signature element and the NameID. | **Unverified.** |
| Oracle, CyberArk, SecureAuth, Delinea, PingFederate, miniOrange, Absorb LMS | Not read. | **Unverified.** |

### What VIP SSO detects

The email from an attribute named `email`, `mail`, the OID names or the claim URIs, and only from the NameID when its format is the email address format. For these identity providers, release an email attribute whenever the NameID is not an email address format: an unspecified NameID is never read as an address except for Google Workspace and Okta, because for other products it can be a name the person chose.

## Test an identity provider locally

The repository's end-to-end suite starts Keycloak, a real Shibboleth IdP, and the look-alikes. Read [Test VIP SSO locally](test-locally.md#test-against-a-shibboleth-idp-and-the-look-alike-identity-providers).

## Sources

Fetched or searched on 2026-12-03.

- Shibboleth IdP 5, [RelyingPartyConfiguration](https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199508044/RelyingPartyConfiguration): fetched. [GCMEncryption](https://shibboleth.atlassian.net/wiki/spaces/IDP4/pages/1285914730/GCMEncryption) and [NameIdentifiers](https://shibboleth.atlassian.net/wiki/spaces/CONCEPT/pages/928645231/NameIdentifiers): cited from the plan for this release, not re-fetched.
- InCommon, [MDQ](https://spaces.at.internet2.edu/x/iAHvCQ): search result, not fetched.
- Microsoft, [SAML protocol](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-on-saml-protocol), [Customize SAML token claims](https://learn.microsoft.com/en-us/entra/identity-platform/saml-claims-customization), [Set-AdfsRelyingPartyTrust](https://learn.microsoft.com/en-us/powershell/module/adfs/set-adfsrelyingpartytrust), [Azure AD B2C as a SAML IdP](https://learn.microsoft.com/en-us/azure/active-directory-b2c/saml-service-provider): fetched.
- Okta, [SAML application field reference](https://help.okta.com/en-us/content/topics/apps/aiw-saml-reference.htm): fetched.
- Google, [Set up your own custom SAML app](https://knowledge.workspace.google.com/admin/apps/set-up-your-own-custom-saml-app): fetched.
- Auth0, [Customize SAML assertions](https://auth0.com/docs/authenticate/protocols/saml/saml-configuration/customize-saml-assertions): fetched.
- Ping Identity, [Edit a SAML application](https://docs.pingidentity.com/pingone/applications/p1_edit_application_saml.html), JumpCloud, [SSO application connector fields](https://jumpcloud.com/support/sso-application-connector-fields), Duo, [Generic SAML](https://duo.com/docs/sso-generic): fetched.
- Keycloak: the defaults above were recorded by the repository's own suite on Keycloak 26.0.8. [Keycloak server administration guide](https://www.keycloak.org/docs/latest/server_admin/index.html#_client-saml-configuration): the SAML client section was not reached in the part of the page that was read, so no Keycloak statement here is cited to it.
- MiniOrange, [SAML single sign-on plugin](https://wordpress.org/plugins/miniorange-saml-20-single-sign-on/), version 6.3.0: the list of identity providers this page covers.
