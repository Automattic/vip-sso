# Look-alike IdPs

One SimpleSAMLphp container, four identity providers that behave the way Microsoft Entra ID,
AD FS, Google Workspace and Auth0 behave **by default**, and one WordPress instance per
provider. The point is the 0.15.0 principle ("sign in against each IdP's default SAML
configuration, change nothing on the IdP"): every verify run proves it with a real browser
sign-in, with no network, instead of trusting vendor documentation.

Keycloak cannot play these parts. Its SAML issuer is always its realm URL, so it cannot present
`https://sts.windows.net/<tenant>/`, a LogoutResponse with a different issuer and no
`Destination`, SHA-1 signatures, or lowercase percent-encoded Redirect signatures.
SimpleSAMLphp chooses its entity ID, signed element, signature algorithm, encryption and
NameID per relying party. Decision D-T1 of the 0.15.0 plan.

## What runs where

| Piece | Port | What it is |
|---|---|---|
| `idp-lookalike` | 8220 | SimpleSAMLphp. Four hosted IdPs, picked by the `Host` header: `entra.localhost`, `adfs.localhost`, `google.localhost`, `auth0.localhost` (Chromium resolves `*.localhost` to loopback, as for `sub.localhost:8094`). |
| `wordpress-entra`, `cli-entra` | 8210 | Trusts the Entra-like IdP. |
| `wordpress-adfs`, `cli-adfs` | 8211 | Trusts the AD FS-like IdP; has an SP keypair so the IdP encrypts to it. |
| `wordpress-google`, `cli-google` | 8212 | Trusts the Google-like IdP; no IdP logout URL. |
| `wordpress-auth0`, `cli-auth0` | 8213 | Trusts the Auth0-like IdP; no IdP logout URL. |

Ports are clear of 8090 to 8103, 8190, 8194 and 8200. Each instance is configured with only the
IdP's entity ID, sign-in URL and signing certificate (plus a role map or default role): nothing
that the vendor's own documentation would not have you enter. Every instance mounts the
`e2e-dashboard-env` and `e2e-env-override` fixtures (both guarded by `VIP_SSO_E2E`), so a spec can
turn an escape hatch on for one request without a restart.

Files:

| File | Role |
|---|---|
| `Dockerfile`, `ssp.pin`, `pin-simplesamlphp.sh` | The image and its pin. |
| `entrypoint.sh` | PHP's built-in server on 8220; per-start throwaway signing keys (`openssl`, 2048-bit, 2 days), one per IdP, never committed. |
| `ssp/config/*.php` | SimpleSAMLphp config; the user list (`authsources.php`). |
| `ssp/metadata/saml20-idp-hosted.php` | The four hosted IdPs: entity ID, key, host. |
| `ssp/metadata/saml20-sp-remote.php` | One relying party per instance, set up as the vendor sets up a relying party by default. |
| `lib/lookalike.php` | The IdP and port tables, the mode switch, shared constants. |
| `web/mode.php` | Test-only: switch an IdP to another documented option and back. |
| `web/entra-slo.php`, `web/adfs-slo.php`, `web/slo-lib.php` | Test-only: the logout messages Entra and AD FS send in their own shapes. |
| `../lookalike-instance.sh` | Builds and starts the IdP, reads its certificates and sign-in URLs, exports the four `WORDPRESS_CONFIG_EXTRA_*` values. |
| `../specs/lookalike-*.spec.js`, `../specs/lookalike-idp.js` | The specs and their helpers. |

Everything in `web/` and `lib/` returns at once unless the container was started with
`VIP_SSO_E2E=1`, which only `docker-compose.yml` sets.

## The image: provenance and pinning

- **Base:** the pinned WP-CLI image on PHP 8.4 (`x-idp-base` in `docker-compose.yml`,
  `wordpress:cli-php8.4@sha256:37b7e3ed...`, passed as the `BASE` build argument): Alpine, with dom, openssl,
  mbstring, intl and curl. SimpleSAMLphp 2.5 needs PHP 8.3 or newer, which the stack's PHP 8.2
  WordPress image cannot run, so the server is PHP's built-in one (`php -S`, four workers) with
  `/simplesaml` and `/lookalike` as links under its document root. No Apache, no WordPress.
- **SimpleSAMLphp:** the official `-full` release tarball from
  `https://github.com/simplesamlphp/simplesamlphp/releases`, by version and SHA-256, both in
  `ssp.pin`. The Dockerfile verifies the digest with `sha256sum -c` and fails the build when the
  pin is `UNPINNED`. No third-party SimpleSAMLphp image.
- **Pinning is a one-time, online, human step:** `bash tests/e2e/lookalike/pin-simplesamlphp.sh`
  downloads the tarball, prints its SHA-256 (compare it with the release page) and writes
  `ssp.pin`. Until that is committed the look-alike image does not build. Bump on purpose, after a
  green run, the same way as the other pins (see "Pinned images" in `../README.md`).
- **The build needs network once** (the tarball download), like the cache instance's build. Build
  ahead while online, from `tests/e2e/`:

  ```
  docker compose build idp-lookalike
  ```

  The layers then sit in Docker's build cache, so `run.sh`'s own build step downloads nothing; no
  run reaches out. A changed `ssp.pin`, base digest or `Dockerfile` needs network again.

## What each IdP does by default, and where that comes from

Vendor pages as cited in the 0.15.0 plan (sources S, G1, A1, M1 to M9) and the Entra plan; pages not
fetched in this run are marked.

| IdP | Default modeled | Source |
|---|---|---|
| **Entra** (8210) | Issuer `https://sts.windows.net/<tenant>/`; the **assertion** is signed (RSA-SHA256), the response is not (the portal also offers response, or both: the `sign` mode); no encryption; NameID is the user principal name, format emailAddress; claims `emailaddress`, `givenname`, `surname`, `name` (UPN), `displayname`, `objectidentifier`, `tenantid`, `identityprovider`, `authnmethodsreferences`; groups as object ID GUIDs in `.../claims/groups`; a user in more than 150 groups gets no groups claim and a `.../claims/groups.link` pointer instead; SP-initiated logout over Redirect only, LogoutResponse Issuer `https://login.microsoftonline.com/<tenant>/` and no `Destination`, signed or not unknown (the `slo` mode answers both ways). | Microsoft Learn: [Single sign-on SAML protocol](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-on-saml-protocol), [Customize SAML token claims](https://learn.microsoft.com/en-us/entra/identity-platform/saml-claims-customization), [SAML 2.0 token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/reference-saml-tokens), [Certificate signing options](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/certificate-signing-options), [Group claims](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-group-claims), [Single sign-out SAML protocol](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-out-saml-protocol). The logout signature and `Destination` are **unverified** until the live tenant suite (ticket 189) runs. |
| **AD FS** (8211) | Entity ID `http://<host>/adfs/services/trust`; nothing is sent until the relying party's issuance transform rules say so, so the claims are the documented rules' output: email as the NameID (emailAddress) plus email, given name, surname and role claims; the assertion is signed (assertion-only is the common default; `sign=both` is AD FS's MessageAndAssertion); the relying party imported from our SP metadata holds our encryption certificate, so the assertion is encrypted with AES-128-CBC; Redirect messages are percent-encoded with lowercase hex and signed over that exact string. | Microsoft Learn: AD FS "Create a Rule to Send LDAP Attributes as Claims" and "Create a Rule to Transform an Incoming Claim" (titles from the plan; **pages not fetched**), [Set-AdfsRelyingPartyTrust](https://learn.microsoft.com/en-us/powershell/module/adfs/set-adfsrelyingpartytrust) (`SamlResponseSignature` values; no default stated). The lowercase encoding and the CBC default are **unverified against a live AD FS**. |
| **Google Workspace** (8212) | Entity ID `https://accounts.google.com/o/saml2?idpid=<id>`; NameID is the primary email, format unspecified; no attributes unless an admin maps some; "Signed response" unchecked, so only the assertion is signed (the `sign=response` mode is the box checked); RSA-SHA256; no encryption; no single logout URL. | [Set up your own custom SAML application](https://support.google.com/a/answer/6087519) (plan source G1). Absence of an SLO URL is **unverified**. |
| **Auth0** (8213) | Entity ID `urn:<tenant>.auth0.com`; `signatureAlgorithm` rsa-sha1 and `digestAlgorithm` sha1 by default, `signResponse` false, so the assertion is signed with SHA-1; NameID from the `nameidentifier` claim (format unspecified); claims `nameidentifier`, `emailaddress`, `name`. The `algo=sha256` mode is the add-on changed to RSA-SHA256. | [Customize SAML Assertions](https://auth0.com/docs/authenticate/protocols/saml/saml-configuration/customize-saml-assertions) (plan source A1). The exact default claim list is **unverified**. The digest method follows the SimpleSAMLphp release's SAML library. |

## What the specs prove

| Spec | Proves |
|---|---|
| `lookalike-entra` | Entra defaults sign in with nothing configured but the IdP; claim-URI aliases, GUID group role map, request defaults (NameIDPolicy unspecified, no RequestedAuthnContext); response, assertion and both signing accepted; a transient NameID binds on `objectidentifier`; preflight `idp_profile` names Entra; a user in more than 150 groups is refused `group_overage` with no account. |
| `lookalike-entra-slo` | The Entra-like logout answer's shape (different issuer, no `Destination`, `InResponseTo`, signed or not), and the plugin's current handling: refused after the session ended (`wrong_issuer` signed, `unsigned` unsigned). The baseline ticket 187 changes. |
| `lookalike-adfs` | The AD FS default (assertion-only, CBC) is refused `unauthenticated_ciphertext`; accepted when the Response is signed too, when there is no encryption, and under the audited `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`; a lowercase percent-encoded signed LogoutResponse and LogoutRequest are accepted. |
| `lookalike-google` | Email from the NameID when no attribute carries one, default role, both signing options, logout stays local. |
| `lookalike-auth0` | RSA-SHA1 is refused `weak_algorithm` with the operator message in preflight; accepted and audited with `VIP_SAML_ALLOW_SHA1`; accepted without it once SHA-256. |

No spec posts a hand-altered message. Every message is a genuine, correctly signed IdP message;
what differs from a plain one is only where the vendor differs (issuer string, missing
`Destination`, lowercase hex, SHA-1, CBC).

## First-run findings (2026-12-03, against release/0.15.0 at b9d0b57)

All 23 tests passed on a fresh stack after fixture fixes only: SimpleSAMLphp 2.5 needs PHP 8.3 (base
image changed), `enable.saml20-idp` must be set, a hosted IdP's entity ID is its metadata key (not an
`entityid` option), the NameID generator's option is `identifyingAttribute`, and the plugin applies a
default role only with role management on. The AD FS lowercase percent-encoding cases passed: the
plugin accepts them. Still unverified against the real vendors: see the table above.

## The `spoof` IdP (0.18.0)

A fifth hosted IdP on `spoof.localhost`, not a vendor look-alike: its entity ID is Keycloak realm `vip-e2e`'s (`http://localhost:8091/realms/vip-e2e`) and its signing key is its own (generated at start like the others). Its one relying party is the multi-IdP instance (8107) and its one user, `spoof-user`, asserts an existing account's address and the administrator group. `multi-idp-wrong-issuer.spec.js` redirects the site's own AuthnRequest to it in the browser and expects the response refused at the signature.
