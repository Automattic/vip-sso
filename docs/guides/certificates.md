# Signing, encryption, and certificate rotation

VIP SSO validates the **signature** on every Security Assertion Markup Language (SAML) single sign-on (SSO) response from the identity provider (IdP) against the identity provider's certificate. Optionally, the site can have its own service provider (SP) certificate and private key to sign the requests it sends and to decrypt encrypted assertions. This page covers both certificates, the signature policy, and how to rotate the identity provider's certificate without an outage.

> **Prerequisites**
> - The identity provider is [configured](configure-identity-provider.md).
> - To set the SP certificate and key, a user must be able to deploy code to the site's wpcomvip GitHub repository or manage [environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/) for the environment. There is no settings screen field for them.

## Limitations

- The SP private key is read only from a constant or the environment. It is never stored in the database or shown on the settings screen, in `wp vip-sso status`, or in the `vip-sso/status` ability.
- `VIP_SAML_SIGN_REQUESTS`, `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED`, and `VIP_SAML_REQUIRE_AES_GCM` apply only while both the SP certificate and the SP private key are set. The two signature requirements, `VIP_SAML_WANT_ASSERTIONS_SIGNED` and `VIP_SAML_WANT_MESSAGES_SIGNED`, apply on every site.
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
4. Give the identity provider administrator the updated SP metadata from the site's `/sso/metadata/` path, which now includes the certificate.

`wp vip-sso status` then reports `sp_cert_configured` as `yes`. In WP Admin, the **SSO Config validation** row in the **SSO Configuration** section reports **Valid config: Yes** and links to the SP metadata.

![The SSO Config validation row showing Valid config: Yes, Errors: No, and a link to the site's SP metadata.](images/certificates-1-sso-config-validation.png)

*Example screenshot of the SSO Config validation row on a site with an SP certificate and key.*

In a browser, the `/sso/metadata/` path shows the SP metadata with the certificate in a `ds:X509Certificate` element for signing and another for encryption.

![The SP metadata XML in a browser, with signing and encryption KeyDescriptor elements whose certificate values are covered by gray boxes.](images/certificates-2-sp-metadata.png)

*Example screenshot of the SP metadata at /sso/metadata/ with the certificate values redacted.*

## Signature policy options

| Constant | Default | Needs SP certificate and key | Effect |
|---|---|---|---|
| `VIP_SAML_WANT_ASSERTIONS_SIGNED` | `true` | No | Require the identity provider to sign the assertion itself. |
| `VIP_SAML_WANT_MESSAGES_SIGNED` | `false` | No | Require the identity provider to sign the whole response message. In this release, back-channel (SOAP) single logout is not compatible with this setting: while it is on, every back-channel sign-out request is refused. |
| `VIP_SAML_SIGN_REQUESTS` | `true` | Yes | Sign sign-in requests, single logout requests, and single logout responses sent to the identity provider. |
| `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` | `false` | Yes | Reject assertions that are not encrypted to the SP certificate. |
| `VIP_SAML_REQUIRE_AES_GCM` | `false` | Yes | Refuse encrypted assertions unless the content is encrypted with AES-GCM. |

The two signature requirements check the identity provider's signature against the identity provider's certificate, so they don't need an SP certificate or key. Every site requires a signed assertion by default, and the SP metadata at `/sso/metadata/` advertises `WantAssertionsSigned="true"`.

Leave `VIP_SAML_WANT_ASSERTIONS_SIGNED` on. The assertion carries the user's identity and groups, and its own signature means those claims are covered by the identity provider no matter how the rest of the response is built. If the identity provider can sign only the response, ask its administrator to turn on assertion signing first: Okta, Microsoft Entra ID, AD FS, Keycloak, and OneLogin can all sign the assertion. As a last resort, set `VIP_SAML_WANT_ASSERTIONS_SIGNED` to `false` in `vip-config.php`, or set the `WPVIP_SSO_WANT_ASSERTIONS_SIGNED` environment variable to `false` on VIP. There is no settings screen field for it. Only `false`, `0`, `no`, or `off` turns it off. Any other value, a typo for example, keeps the requirement on and writes a `config_value_ignored` event naming the setting to the audit log. Each request that runs with the requirement turned off writes an `assertion_signing_disabled` event to the [audit log](audit-log.md#audit-events).

Encrypted assertions are decrypted automatically whenever the SP private key is set. `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` only makes encryption mandatory.

The identity provider must encrypt the assertion key with **RSA-OAEP**. It is the usual default (Keycloak's default, for example), but some identity providers still offer RSA-1.5 as an option. A response that uses RSA-1.5 (PKCS#1 v1.5) key transport is refused before anything is decrypted, because RSA-1.5 lets an attacker recover the key of a captured assertion by sending many altered copies. If sign-in fails after you turn on encryption, check the identity provider's key transport or key encryption setting and choose RSA-OAEP. AES-GCM is the better choice for the data encryption method where the identity provider offers it.

With AES-CBC data encryption, a small risk remains. An altered CBC ciphertext can still be decrypted, and the time a refusal takes can hint whether the result was well-formed XML, the basis of a known attack on XML Encryption. AES-GCM detects any alteration before decrypting. Once the identity provider encrypts with AES-GCM, set `VIP_SAML_REQUIRE_AES_GCM` to `true` (on VIP, the `WPVIP_SSO_REQUIRE_AES_GCM` environment variable) so a CBC-encrypted assertion is refused. Leave it off until the identity provider has switched, or every encrypted sign-in fails. Some identity providers can't encrypt with AES-GCM at all: Keycloak 26.0, for example, always uses AES-128-CBC for SAML assertions.

Every refused sign-in response shows the same message: "The sign-in response could not be accepted." The page doesn't say why, so that it gives nothing away to someone probing with altered responses. The reason is written to the audit log as a `sign_in_response_refused` event, for example `unsafe_key_transport`, `decryption_failed` or `unsafe_signature_transform`.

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

**Identity provider set with `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, and `VIP_SAML_IDP_CERT`:**

1. Set `VIP_SAML_IDP_CERT_NEW` to the new certificate and deploy.
2. After the identity provider has switched, move the new certificate to `VIP_SAML_IDP_CERT`, remove `VIP_SAML_IDP_CERT_NEW`, and deploy.

`VIP_SAML_IDP_CERT_NEW` takes effect only when all three of `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, and `VIP_SAML_IDP_CERT` are set. It has no effect on metadata pasted on the settings screen.

**Identity provider followed through [VIP Dashboard sync](vip-dashboard-sync.md):** The sync copies the VIP Dashboard's secondary certificate as the second certificate. Update the certificates in the VIP Dashboard's identity provider settings, then run `wp vip-sso sync` or wait for the next hourly sync.

## Troubleshooting

If sign-ins start failing with `Signature validation failed. SAML Response rejected` in the error message, the identity provider is signing with a certificate the site does not have. Add the new certificate as described in the rotation steps. Read more in [Troubleshoot VIP SSO](troubleshooting.md#certificate-changes-and-signature-errors).
