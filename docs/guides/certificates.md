# Signing, encryption, and certificate rotation

VIP SSO validates the **signature** on every Security Assertion Markup Language (SAML) single sign-on (SSO) response from the identity provider (IdP) against the identity provider's certificate. Optionally, the site can have its own service provider (SP) certificate and private key to sign the requests it sends and to decrypt encrypted assertions. This page covers both certificates, the signature policy, and how to rotate the identity provider's certificate without an outage.

> **Prerequisites**
> - The identity provider is [configured](configure-identity-provider.md).
> - To set the SP certificate and key, a user must be able to deploy code to the site's wpcomvip GitHub repository or manage [environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/) for the environment. There is no settings screen field for them.

## Limitations

- The SP private key is read only from a constant or the environment. It is never stored in the database or shown on the settings screen, in `wp vip-sso status`, or in the `vip-sso/status` ability.
- `VIP_SAML_SIGN_REQUESTS`, `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED`, `VIP_SAML_REQUIRE_AES_GCM`, and `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` apply only while both the SP certificate and the SP private key are set. The two signature requirements, `VIP_SAML_WANT_ASSERTIONS_SIGNED` and `VIP_SAML_WANT_MESSAGES_SIGNED`, apply on every site.
- The SAML library in VIP SSO does not check certificate expiry dates. An expired identity provider certificate keeps working until the identity provider signs with a different certificate.
- Single logout supports the HTTP-Redirect binding, plus the SOAP binding for sign-out requests from the identity provider. SOAP sign-out requests must be signed on the `LogoutRequest` element and must not contain encrypted content, such as an encrypted NameID.

## Default behavior

Without an SP certificate and key:

- Sign-in requests to the identity provider are not signed.
- The identity provider must sign the assertion itself. A response signed only at the response level is rejected. To allow it, see `VIP_SAML_WANT_ASSERTIONS_SIGNED` under [Signature policy options](#signature-policy-options).
- Encrypted assertions cannot be decrypted.

VIP SSO always runs the SAML library in strict mode, which also rejects responses sent to the wrong address, for a different service provider, or outside their validity time.

## Add an SP certificate and key

1. Generate an X.509 certificate and private key pair for the site, in PEM format.
2. Set `VIP_SAML_SP_CERT` to the certificate and `VIP_SAML_SP_KEY` to the private key. Newlines in a PEM value can be written as the two characters `\n`. Read more about how to set these values in the [configuration reference](configuration-reference.md#set-values-from-vip-dashboard-environment-variables).
3. Deploy the change.
4. Give the identity provider administrator the updated SP metadata from the site's `/sso/metadata` path, which now includes the certificate.

`wp vip-sso status` then reports `sp_cert_configured` as `yes`. In WP Admin, the **SSO Config validation** row in the **SSO Configuration** section reports **Valid config: Yes** and links to the SP metadata.

![The SSO Config validation row showing Valid config: Yes, Errors: No, and a link to the site's SP metadata.](images/certificates-1-sso-config-validation.png)

*Example screenshot of the SSO Config validation row on a site with an SP certificate and key.*

In a browser, the `/sso/metadata` path shows the SP metadata with the certificate in a `ds:X509Certificate` element for signing and another for encryption.

![The SP metadata XML in a browser, with signing and encryption KeyDescriptor elements whose certificate values are covered by gray boxes.](images/certificates-2-sp-metadata.png)

*Example screenshot of the SP metadata at /sso/metadata with the certificate values redacted.*

## Signature policy options

| Constant | Default | Needs SP certificate and key | Effect |
|---|---|---|---|
| `VIP_SAML_WANT_ASSERTIONS_SIGNED` | `true` | No | Require the identity provider to sign the assertion itself. |
| `VIP_SAML_WANT_MESSAGES_SIGNED` | `false` | No | Require the identity provider to sign whole messages: sign-in responses, and single logout requests and responses. For a SOAP sign-out request, the signature on the `LogoutRequest` element satisfies it. |
| `VIP_SAML_SIGN_REQUESTS` | `true` | Yes | Sign sign-in requests, single logout requests, and single logout responses sent to the identity provider. |
| `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` | `false` | Yes | Reject assertions that are not encrypted to the SP certificate. |
| `VIP_SAML_REQUIRE_AES_GCM` | `false` | Yes | Refuse encrypted assertions unless the content is encrypted with AES-GCM. |
| `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` | `false` | Yes | Escape hatch: decrypt an encrypted assertion even when the response is not signed and the content is not AES-GCM. Read [Encrypted assertions need a signed response or AES-GCM](#encrypted-assertions-need-a-signed-response-or-aes-gcm) first. |

The two signature requirements check the identity provider's signature against the identity provider's certificate, so they don't need an SP certificate or key. Every site requires a signed assertion by default, and the SP metadata at `/sso/metadata` advertises `WantAssertionsSigned="true"`.

`VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` and `VIP_SAML_WANT_MESSAGES_SIGNED` are one-way once on: no `wpsimplesaml_config` or `vip_simple_saml_settings` code can turn either off. VIP SSO keeps it on and writes a `config_value_refused` line to the [audit log](audit-log.md). This holds for callbacks that run before VIP SSO's last one on `wpsimplesaml_config`; a callback added after it at `PHP_INT_MAX` still bypasses it. `VIP_SAML_WANT_ASSERTIONS_SIGNED` is not one-way for code: a callback can turn it off, which writes `assertion_signing_disabled`. See [Customize the final SAML settings](configuration-reference.md#customize-the-final-saml-settings).

Leave `VIP_SAML_WANT_ASSERTIONS_SIGNED` on. The assertion carries the user's identity and groups, and its own signature means those claims are covered by the identity provider no matter how the rest of the response is built. If the identity provider can sign only the response, ask its administrator to turn on assertion signing first: Okta, Microsoft Entra ID, AD FS, Keycloak, and OneLogin can all sign the assertion. As a last resort, set `VIP_SAML_WANT_ASSERTIONS_SIGNED` to `false` in `vip-config.php`, or set the `WPVIP_SSO_WANT_ASSERTIONS_SIGNED` environment variable to `false` on VIP. There is no settings screen field for it, and code in a `vip_simple_saml_config_source` filter cannot turn it off: such a value is ignored and writes a `config_value_refused` event to the audit log. Only `false`, `0`, `no`, or `off` turns it off. Any other value, a typo for example, keeps the requirement on and writes a `config_value_ignored` event naming the setting to the audit log. Each request that runs with the requirement turned off writes an `assertion_signing_disabled` event to the [audit log](audit-log.md#audit-events).

Encrypted assertions are decrypted automatically whenever the SP private key is set. `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` only makes encryption mandatory.

The identity provider must encrypt the assertion key with **RSA-OAEP**. It is the usual default (Keycloak's default, for example), but some identity providers still offer RSA-1.5 as an option. A response that uses RSA-1.5 (PKCS#1 v1.5) key transport is refused before anything is decrypted, because RSA-1.5 lets an attacker recover the key of a captured assertion by sending many altered copies. If sign-in fails after you turn on encryption, check the identity provider's key transport or key encryption setting and choose RSA-OAEP. AES-GCM is the better choice for the data encryption method where the identity provider offers it.

### Encrypted assertions need a signed response or AES-GCM

An encrypted assertion is decrypted only when one of these is true:

- The identity provider signs the **whole response**, not only the assertion. The response signature covers the encrypted assertion, so it is checked first, against the identity provider's signing certificate (including a rotation certificate), and an altered copy is refused without being decrypted.
- The assertion is encrypted with **AES-GCM**. AES-GCM detects any alteration before it releases anything. If the assertion also carries an encrypted NameID, that must be AES-GCM too, unless the response is signed.

Anything else is refused before anything is decrypted, with the usual message, and the audit log records `sign_in_response_refused` with reason `unauthenticated_ciphertext` and a `detail` such as `no_response_signature`. This closes a known attack on XML Encryption: with AES-CBC, which has no integrity check of its own, an attacker could send altered copies of a captured encrypted assertion and learn from how long each refusal took whether the altered result was well-formed XML, until the assertion was decrypted. Because altered AES-CBC ciphertext is never decrypted now, there is no such timing to measure.

Most identity providers sign the response when asked. If encrypted sign-in fails after an update to 0.6.0, ask the identity provider administrator to turn on response signing for the site's SAML application, keeping assertion signing on as well:

| Identity provider | Setting |
|---|---|
| Keycloak | **Sign documents** on (the default for a new SAML client), and **Sign assertions** on. Keycloak 26.4 and later can also encrypt with AES-256-GCM. |
| Microsoft Entra ID | Signing option **Sign SAML response and assertion**. |
| AD FS | `Set-AdfsRelyingPartyTrust -TargetName <name> -SamlResponseSignature MessageAndAssertion` |
| Okta | **Response** set to **Signed**, or an AES-GCM encryption algorithm where offered. |

Other identity providers, such as OneLogin and PingFederate, also offer response signing; the option's name varies by product and version. Identity providers that do not encrypt assertions, such as Google Workspace, are not affected.

As a short-term bridge while the identity provider is changed, set `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` to `true` (on VIP, the `WPVIP_SSO_ALLOW_UNAUTHENTICATED_CBC` environment variable, which needs no deploy). Only `true` or `1` turns it on; any other value, a typo for example, leaves it off. While it is on, such assertions are decrypted as before 0.6.0, the timing risk above applies again, and every such sign-in writes a `sign_in_response_warning` line with reason `unauthenticated_ciphertext_allowed` to the [audit log](audit-log.md#audit-events). There is no settings screen field for it. Remove it as soon as the identity provider signs the response.

The escape hatch lowers a protection, and on VIP anyone who can set a `WPVIP_SSO_*` environment variable in the VIP Dashboard can turn it on without a deploy. Treat that access accordingly. Every sign-in decrypted under it writes the audit line above, and `wp vip-sso preflight` warns in `crypto_posture` while it is on (with `allow_unauthenticated_cbc_source` naming where it was set).

The escape hatch does not make an unsigned response acceptable. With `VIP_SAML_WANT_ASSERTIONS_SIGNED` off, an unsigned AES-CBC response is decrypted under the hatch, and the sign-in is still refused afterward because nothing in it is signed. The person sees the same message and status 400 as any other refusal, whether it was refused before or after decryption.

`VIP_SAML_REQUIRE_AES_GCM` is stricter and wins over the escape hatch: with it on, an assertion that is not AES-GCM is refused even when the response is signed. With both on, the escape hatch has no effect, and `wp vip-sso preflight` says so. Turn it on once the identity provider encrypts with AES-GCM, and leave it off until then, or every encrypted sign-in fails. Some identity providers can't encrypt with AES-GCM: Keycloak 26.0 to 26.3, for example, always uses AES-CBC for SAML assertions.


Every refused sign-in response shows the same message: "The sign-in response could not be accepted." The page doesn't say why, so that it gives nothing away to someone probing with altered responses. The reason is written to the audit log as a `sign_in_response_refused` event, for example `unsafe_key_transport`, `unauthenticated_ciphertext`, `decryption_failed` or `unsafe_signature_transform`.

On a multisite network, a sign-in response that is forwarded to another site is never decrypted on the site that forwards it. That site only forwards or refuses by checks that do not depend on the plaintext, so whether the response was forwarded or refused reveals nothing about what the ciphertext would decrypt to. The site that receives it screens and decrypts it as described above.

Single logout requests from the identity provider must always be signed, whatever these options say. The site refuses unsigned sign-out requests and responses.

A sign-out request over the SOAP binding is checked more narrowly, because the site has no browser request to tie it to:

- The signature must be a direct child of the `samlp:LogoutRequest` element, with exactly one reference, to that element's `ID`. A signature anywhere else in the message, such as on an assertion the identity provider signed for a sign-in, does not count. Otherwise anyone holding a signed assertion from their own sign-in could wrap it in a sign-out request naming another user.
- The signature must verify against the identity provider certificate, or against the new certificate during a [rotation](#rotate-the-identity-provider-certificate).
- The request must not contain encrypted content. The site never decrypts anything on this endpoint with the SP private key, so an encrypted NameID is refused even when the identity provider signed the request. The HTTP-Redirect binding still accepts encrypted NameIDs, decrypted with the SP private key.

Every refused SOAP sign-out request gets the same SOAP fault, `The logout request was refused. It must be a SAML LogoutRequest carrying a valid identity provider signature.` The reason is written to the [audit log](audit-log.md#back-channel-sign-out-refusals).

## Rotate the identity provider certificate

When the identity provider replaces its signing certificate, the site must trust both the old and the new certificate until the identity provider has switched. The steps depend on how the identity provider is configured.

**Identity provider metadata pasted on the settings screen:**

1. Ask the identity provider administrator for metadata XML that lists both the current and the new signing certificate. Most identity providers publish this during a rotation.
2. Paste it into **SSO IdP Metadata** and select **Save Changes**.
3. After the identity provider has switched to the new certificate, paste metadata that lists only the new certificate.

The site verifies a response signed by any certificate in the pasted metadata. On a single site and in network mode, every signing certificate in pasted metadata (or in the file `VIP_SAML_IDP_METADATA_XML_PATH` names) is a certificate you named, as is the one `VIP_SAML_IDP_CERT_NEW` names: the first is the primary and the others are rotation certificates, up to four in all. So there, with these three steps alone, an account bound under the current certificate accepts the new one and adds it to its set at its next sign-in (since 0.15.0). With per-site SSO configurations on a multisite (`VIP_SAML_NETWORK_MODE=false`), only the first certificate in a site's pasted metadata (the primary) and the one `VIP_SAML_IDP_CERT_NEW` names (the rotation certificate) are named. Any other signing certificate that site's metadata lists is an extra, because the metadata can come from another identity provider that copied this one's entity ID and listed this one's certificate first. An extra is never added to a set that exists, and it is recorded only when it signs a sign-in that writes a set from nothing, and then alone (read [Extra signing certificates in metadata](#extra-signing-certificates-in-metadata)). So in per-site mode, with these three steps alone, an account bound under the current certificate is refused as `idp_cert_mismatch` when the identity provider starts signing with the new one. To keep accounts signing in across the rotation there, also set `VIP_SAML_IDP_CERT_NEW` to the new certificate while the metadata lists both: that names it as the rotation certificate, so it is accepted and joins each account's set at its next sign-in. Otherwise rebind each account with `wp vip-sso bind <user> --replace --next-sign-in`.

**Identity provider set with `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, and `VIP_SAML_IDP_CERT`:**

1. Set `VIP_SAML_IDP_CERT_NEW` to the new certificate and deploy.
2. After the identity provider has switched, move the new certificate to `VIP_SAML_IDP_CERT`, remove `VIP_SAML_IDP_CERT_NEW`, and deploy.

**Bindings follow the certificates.** An account's [binding](configure-identity-provider.md#bind-the-identity-provider-certificate) records the fingerprints of the primary signing certificate and of the rotation certificate (`VIP_SAML_IDP_CERT_NEW`) that the site configured for the identity provider at its sign-ins, up to four. A set is written from nothing at two moments: an account's first bind (no fingerprint yet) and a sign-in after its identity provider's entity ID changed in network mode or on a single site. At those moments:

- If the primary or the rotation certificate signed the sign-in, the set is the primary certificate and the rotation certificate if one is configured, with the certificate that signed last.
- If an extra signing certificate from pasted metadata signed it, the set is that certificate alone. The primary certificate is not added.
- If the site cannot tell which certificate signed a sign-in after an entity ID change, the sign-in is refused: an `identity_refused` line with `reason` `idp_cert_mismatch`, and nothing is written. The account's set and its recorded identity provider stay as they were, so every later sign-in of that kind is refused the same way. To recover, run `wp vip-sso bind <user> --replace --next-sign-in` and have the person sign in. Through 0.12.1 the set was deleted and the sign-in accepted.

At every later sign-in of an account whose set holds a certificate the site configures now (the primary or the rotation certificate), a primary or rotation certificate that signs is added to it as before, and a certificate outside the set is refused. A set that holds only an extra signing certificate from pasted metadata, or only certificates the site no longer configures, accepts only the certificates it holds: the primary and the rotation certificate are both refused `idp_cert_mismatch`, nothing is written, and the account stays refused until you run `wp vip-sso bind <user> --replace --next-sign-in` and the person signs in. An entity ID change still rewrites such a set, as it does any set. A sign-in that an extra certificate verifies, because the set already holds it, is accepted and the set does not change. During the rotation, the first sign-in of each account adds the new certificate (`VIP_SAML_IDP_CERT_NEW`) to its set, and VIP SSO writes an `identity_binding_rotated` audit line whenever a set changes. Keep `VIP_SAML_IDP_CERT_NEW` in place until the people who sign in have done so with the new certificate.

**Rolling back.** If the identity provider returns to the old certificate during the rotation, leave `VIP_SAML_IDP_CERT` and `VIP_SAML_IDP_CERT_NEW` as they are. Accounts that signed in with either certificate during the window sign in again with the old one, because it is in their set. After you remove `VIP_SAML_IDP_CERT_NEW`, an account whose set holds the old certificate still signs in with it. A certificate the site never configured for the account's identity provider is refused as `idp_cert_mismatch`, rolled back or not. An account whose set holds neither certificate, because it did not sign in while both were configured, and that signs in only after you moved the new certificate to `VIP_SAML_IDP_CERT` and removed `VIP_SAML_IDP_CERT_NEW` is refused as `idp_cert_mismatch`: rebind it with `wp vip-sso bind <user> --replace --next-sign-in`. Swapping the certificate with no rotation window refuses every bound account the same way, so always use `VIP_SAML_IDP_CERT_NEW`.

`VIP_SAML_IDP_CERT_NEW` adds a certificate to what the site trusts only when all three of `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, and `VIP_SAML_IDP_CERT` are set. It adds nothing to metadata pasted on the settings screen. With pasted metadata it does one thing: when the metadata itself lists the certificate the setting holds, that certificate counts as the rotation certificate for bindings and for the preflight check, not as an extra.

## Extra signing certificates in metadata

Pasted identity provider metadata can list more than one signing certificate. The first is the primary certificate. The site verifies a response signed by any of them, but a binding is meant to follow the certificates you configured, so an extra one gets no more trust than it needs to sign.

- **What counts as an extra.** Every signing certificate after the first that `VIP_SAML_IDP_CERT_NEW` does not name. The certificate that setting names is the rotation certificate, also when the trust comes from pasted metadata.
- **Recorded alone, and only when a set is written from nothing.** If an extra certificate signs the sign-in that records an account's first set (a first bind, the sign-in that uses a `--next-sign-in` approval, or the first sign-in after `bind --name-id`), or the first sign-in after an entity ID change, the account's binding records that certificate and nothing else. The primary certificate is not added to the set.
- **Never added later.** A sign-in that an extra certificate verifies does not add anything to a set, and a certificate that is not in the set is refused.
- **Held to the extra.** A set that holds only an extra accepts only that extra. A sign-in that the primary certificate or the rotation certificate (`VIP_SAML_IDP_CERT_NEW`) verifies is refused `idp_cert_mismatch` and nothing is written, until `wp vip-sso bind <user> --replace --next-sign-in`. The site reads this from its configuration, not from a stored flag: a set that holds none of the certificates the site configures now behaves the same way, so a set of certificates the site no longer configures refuses the rotation certificate too.
- **The consequence.** An identity provider that publishes two signing certificates, signs with the second, and later signs with the first, is refused as `idp_cert_mismatch` for every account whose first bind happened in between. Rebind each one with `wp vip-sso bind <user> --replace --next-sign-in`. The fingerprint pin cannot protect a first bind against a certificate your own metadata lists. What it gives you is that the account stays visible when the identity provider changes certificates.
- **See it before it happens.** `wp vip-sso preflight` warns in `idp_certificate` when the metadata lists signing certificates beyond the first that `VIP_SAML_IDP_CERT_NEW` does not name (`detail.extra_signing_certs` is the count, and the key is absent when there are none). To clear the warning before you roll out, either remove the extra certificates from the metadata, or, if the extra is the one the identity provider signs with or is moving to, name it in `VIP_SAML_IDP_CERT_NEW`. Trusting the identity provider through `VIP_SAML_IDP_CERT` and `VIP_SAML_IDP_CERT_NEW` instead of pasted metadata never has extras.
- **In the audit log.** `identity_bound` carries `cert_source` when a set was recorded with the binding: `primary`, `rotation` or `metadata_extra`. `identity_binding_rotated` carries `primary` or `rotation`, never `metadata_extra`, because a sign-in an extra verifies does not change a set. It is a fixed label, never a fingerprint. Read [audit events](audit-log.md#audit-events).

## Troubleshooting

If sign-ins start failing with `Signature validation failed. SAML Response rejected` in the error message, the identity provider is signing with a certificate the site does not have. Add the new certificate as described in the rotation steps. Read more in [Troubleshoot VIP SSO](troubleshooting.md#certificate-changes-and-signature-errors).
