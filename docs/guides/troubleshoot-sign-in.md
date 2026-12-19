# Troubleshoot SSO sign-in

This page lists the messages a user can see while signing in or out with **single sign-on (SSO)** on a site that uses VIP SSO, what each message means, and who can fix it. Messages appear on a plain WordPress error page unless noted otherwise.

Most sign-in problems are fixed by one of three people:

- **The user**, by starting the sign-in again.
- **The site administrator**, who manages the SSO settings and WordPress roles.
- **The identity provider (IdP) administrator**, usually the organization's IT team, who manages accounts, groups, and the organization's sign-in page.

## Sign-in messages

### This sign-in response has already been used. Start the login again.

The browser sent a sign-in response that the site already accepted once. This happens after using the browser's back button during sign-in, reloading a tab that was in the middle of signing in, or opening a bookmark of an in-progress sign-in page. Each sign-in response can be used only one time.

Navigate to the site's `/wp-admin/` path and sign in again. If the message appears on a fresh sign-in, contact the site administrator.

![A WordPress error page with the message: This sign-in response has already been used. Start the login again.](images/troubleshoot-sign-in-1-response-already-used.png)

*Example screenshot of the error page shown when a sign-in response is used a second time.*

### Invalid SSO settings. Contact your administrator.

The site's SSO configuration is missing or invalid. Contact the site administrator.

![A WordPress error page with the message: Invalid SSO settings. Contact your administrator.](images/troubleshoot-sign-in-2-invalid-sso-settings.png)

*Example screenshot of the error page shown when the site's SSO configuration is missing or invalid.*

### Single sign-on is not configured.

Since 0.15.2, a request to `/sso/verify`, `/sso/sls`, `/sso/login`, or any other path under `/sso/` except `/sso/metadata` on a site with no SSO configuration answers with HTTP status 400 and this text. Before 0.15.2 the same request answered 500 with "Invalid SSO settings. Contact your administrator.", which monitoring reads as a server fault, even though a stray or probe request causes it. The site has no identity provider (IdP) yet, so no sign-in can work: finish the setup, then the same request is handled as described in the other sections. `/sso/metadata` is not refused, because the IdP administrator imports it to set up the IdP.

A site administrator who sees many of these finds a `sso_endpoint_unconfigured` line in the [audit log](audit-log.md#audit-events), written at most once an hour for each site and action. Turning on the [kill switch](kill-switch.md) is a separate state and answers with 503. A configuration that is present but that the SAML library refuses to load still shows "Invalid SSO settings. Contact your administrator." above.

### Single sign-on is turned off on this site.

The site administrator has turned off SSO with the kill switch. Sign in with a WordPress username and password, or wait until SSO is turned back on.

### The sign-in response could not be accepted.

The site refused the response from the identity provider. The error page is served with HTTP status 400, and it shows the same message whatever the reason, on purpose: the detailed reason from the Security Assertion Markup Language (SAML) library quotes the site's own configuration, such as the identity provider's expected entity ID or the site's sign-in address, so the site never shows it in the browser. Send the time of the failed sign-in to the site administrator.

The site administrator finds the reason in the [audit log](audit-log.md#audit-events): a `sign_in_response_refused` line whose `error` field names what refused the response. Common codes:

- `invalid_signature`: the identity provider signed the response with a certificate the site does not trust, for example after the identity provider changed its certificate. Read more in [Certificates](certificates.md).
- `wrong_destination`: the response was sent to another sign-in address than this site's.
- `wrong_audience`: the response was issued for a different application (SP entity ID).
- `wrong_issuer`: the response came from an identity provider whose entity ID does not match the one the site is configured with.
- `assertion_expired` or `assertion_too_early`: the response has expired or is not valid yet, usually because a clock is wrong on the identity provider or the response is stale.
- `no_signed_assertion`: the site is set to the strict `assertion` signature mode and the identity provider did not sign the assertion. See the next section.
- `status_code_is_not_success`: the identity provider itself reported that the sign-in failed.

Every code is listed in [Sign-in refusal codes](audit-log.md#sign-in-refusal-codes). The site administrator or the identity provider administrator fixes the setting that code names.

### Every user refused with no_signed_assertion ("The Assertion of the Response is not signed and the SP requires it")

The browser shows "The sign-in response could not be accepted.", and the audit log records a `sign_in_response_refused` line with `error` set to `no_signed_assertion`. The SAML library's own text for this refusal, which the browser no longer shows, is `The Assertion of the Response is not signed and the SP requires it`. The identity provider signed the response but not the assertion inside it, and the site requires a signed assertion. Since 0.15.0 that requirement applies only when `VIP_SAML_WANT_ASSERTIONS_SIGNED` is `true` (the strict `assertion` mode): in the default `covering` mode a signature on the response is enough, so remove the setting to accept it. The error page is served with HTTP status 400, a client error, so these refusals do not show up as server errors in monitoring. This usually appears for every user, right after the setting is turned on, or after the identity provider's SAML application is changed.

If you need the assertion itself signed, the identity provider administrator fixes it by turning on assertion signing in the SAML application for the site, for example **Sign assertions** in Keycloak or **Sign SAML assertion** (or **Sign SAML response and assertion**) in Microsoft Entra ID. The site administrator can read more in [Signature policy options](certificates.md#signature-policy-options).

### The sign-in response could not be accepted. (signature does not cover the assertion)

The audit log records a `sign_in_response_refused` line with `reason` set to `signature_not_covering_assertion` (since 0.15.0). VIP SSO checks on every sign-in, in both signature modes, that the response carries exactly one assertion and that a verified identity provider signature covers it. The `detail` field says what failed:

| `detail` | Meaning | Who fixes it |
|---|---|---|
| `unsigned` | Neither the response nor the assertion carries a signature. | The identity provider administrator turns on response or assertion signing. |
| `signature_invalid` | A signature is present and does not verify with a certificate the site is configured with. | Usually a certificate change: read [Rotate the identity provider certificate](certificates.md#rotate-the-identity-provider-certificate). |
| `signature_not_bound` | A signature exists but does not sign the response or the assertion it sits on. | The identity provider administrator. Also what an altered message looks like. |
| `assertion_count` or `assertion_position` | The message carries no assertion, more than one, or one that is not a direct child of the response. | The identity provider administrator, if it happens to every user. Otherwise treat it as a forged message. |
| `document_mismatch`, `document_unreadable`, `wrong_root`, `no_idp_settings` | The message could not be read as the one the SAML library processed. | Contact the site administrator. |

No setting or filter turns this check off.

### The sign-in response could not be accepted. (decryption failed)

The audit log records a `sign_in_response_refused` line with `reason` set to `decryption_failed`. The site could not decrypt the assertion. With the managed SP key (since 0.15.0) the causes are:

- **The salts changed.** An `sp_key_unavailable` line with `reason` `unseal_failed` is in the log, and the `sp_keypair` check of `wp vip-sso preflight` fails. The managed key no longer opens. Run `wp vip-sso sp-key rotate`, then give the identity provider administrator the new SP metadata from `/sso/metadata`.
- **During a key rotation, the response is encrypted to the previous key.** The overlap lets the previous key decrypt, but a response signed only on the assertion, with no certificate in its key info, is tried with the current key only. Ask the identity provider administrator to import the new SP metadata and encrypt to the new key, or to put the certificate in the key info. Read [Rotate the managed key](certificates.md#rotate-the-managed-key).
- **The identity provider encrypted to a key the site no longer holds.** For example, the identity provider still has the SP metadata from before `wp vip-sso sp-key delete`, or from before a rotation overlap ended. Send the identity provider the current SP metadata.

### The sign-in response could not be accepted. (encrypted assertions)

If every user sees this message after an update to VIP SSO 0.6.0 and the identity provider encrypts assertions, check the [audit log](audit-log.md#audit-events) for a `sign_in_response_refused` line with `reason` set to `unauthenticated_ciphertext`. The identity provider encrypts the assertion with AES-CBC but does not sign the whole response, so the site refuses it before decrypting anything. The `detail` field says why: `no_response_signature` (only the assertion is signed), `response_signature_invalid` (the response signature does not match the identity provider's certificate), or another value listed in the audit log reference.

The identity provider administrator fixes it by turning on response signing, for example **Sign documents** in Keycloak, **Sign SAML response and assertion** in Microsoft Entra ID, or `-SamlResponseSignature MessageAndAssertion` in AD FS, or by encrypting with AES-GCM. Read more in [Encrypted assertions need a signed response or AES-GCM](certificates.md#encrypted-assertions-need-a-signed-response-or-aes-gcm), which also describes a temporary escape hatch.

### The sign-in response could not be accepted. (SHA-1 signatures)

If every user sees this message after an update to VIP SSO 0.8.0, check the [audit log](audit-log.md#audit-events) for a `sign_in_response_refused` line with `reason` set to `weak_algorithm`. The identity provider signs with RSA-SHA1, or uses SHA-1 digests, and the site refuses SHA-1 before checking the signature. `detail` says where (`signature_method` or `digest_method`) and `algorithm` says what (`rsa_sha1`, `sha1`, `missing`, or `unlisted`).

The identity provider administrator fixes it by switching the signature algorithm to RSA-SHA256, for example the client's **Signature algorithm** in Keycloak or the relying party trust's **Secure hash algorithm** in AD FS. As a short-term bridge, set `VIP_SAML_ALLOW_SHA1` to `true` (on VIP, the `WPVIP_SSO_ALLOW_SHA1` environment variable, which needs no deploy); every such sign-in then writes a `sign_in_response_warning` line. Remove it as soon as the identity provider signs with SHA-256. Read more in [Weak algorithm refusals](audit-log.md#weak-algorithm-refusals). Sign-out messages signed with SHA-1 are refused the same way, with `Could not process the logout message.` or the back-channel SOAP fault.

### The sign-in response could not be accepted. (group overage)

The audit log records a `sign_in_response_refused` line with `reason` set to `group_overage` (since 0.15.0), for one user or for the users with many groups. Role management is on, and the identity provider (Microsoft Entra ID) omitted the groups claim and sent `http://schemas.microsoft.com/claims/groups.link` instead, which Entra does for a user in more than 150 groups. The site refuses the sign-in instead of treating the user as having no groups, which would give them the default role. Nothing changes for the user, and no session starts. The identity provider administrator fixes it by assigning groups to the application, or by using app roles, so that the claim carries a short list. Read [Group overage](role-mapping.md#group-overage).

### The settings screen refuses the metadata ("It describes N identity providers")

The pasted metadata describes more than one identity provider, as an aggregate such as the whole InCommon file does, and VIP SSO cannot tell which one to use. Paste the metadata of the one you use, or set `VIP_SAML_IDP_ENTITY_ID` to its entity ID, which cuts the document down to that entity. A metadata file (`VIP_SAML_IDP_METADATA_XML_PATH`) or a filter that supplies such a document is set aside the same way: the `config_value_ignored` line in the [audit log](audit-log.md) has an `idp_entities` field with the count (never the entity IDs), and the `config` check of `wp vip-sso preflight` names the source and the count.

### Shibboleth refuses the request (InvalidNameIDPolicy or MessageReplay)

Two errors that Shibboleth IdP shows or logs when a request does not suit its defaults. VIP SSO's own defaults avoid both (since 0.15.0).

- **`InvalidNameIDPolicy`.** The request asked for a NameID format that the IdP is not set up to issue, for example `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress` (the IdP log says "unsupportable identifier format"). The default request asks for the unspecified format, which Shibboleth accepts. If a site sets `VIP_SAML_NAMEID_FORMAT` to the email address format, remove it, or ask the institution to configure the format.
- **`MessageReplay`.** The IdP's replay cache refused a request ID it had seen ("Rejecting replayed message ID"). The default makes a new request for every click. A site whose code returns `true` from the `vip_sso_reuse_sign_in_start` filter sends the same request again on a second click: remove that code.

If a first sign-in is refused because WordPress finds the new account's login too long (`user_login_too_long`), the attribute release is empty: the institution released no `mail`, so the login fell back to the transient NameID, which is long. Ask the institution to release `mail`, `givenName`, `sn` and a stable subject. Read [Shibboleth IdP and InCommon](identity-provider-compatibility.md#shibboleth-idp-and-incommon).

### The sign-in response could not be accepted. (sign-in the site did not start)

On a site with `VIP_SAML_REJECT_UNSOLICITED` on, this message means the sign-in response did not answer a sign-in that the same browser started on the site. The audit log records a `sign_in_response_refused` line with `reason` set to `unsolicited`, `unknown_request`, `replayed`, or `unbound_request`. Since 0.13.0 `replayed` means a valid response for an answered request: a response that fails the SAML library's validation gets the library's refusal instead, and does not use up the sign-in. Common causes:

- The user started at a tile or link in the identity provider's portal. With this setting on, sign-in must start at the site.
- More than 10 minutes passed between starting the sign-in and returning from the identity provider.
- The user started a sign-in in a second tab in the same browser more than 3 minutes after the first, or on another site of the same network, or after the site's identity provider settings changed. Only the newer sign-in can finish. Within 3 minutes on the same site, since 0.13.1 the second start sends the first sign-in's request again, so the first response to arrive signs the person in and a second response to it is refused. (A start that another site caused does not count: it answers "Sign-in already in progress" with HTTP 409 and a link to start again, and the first sign-in can still finish.)
- The browser blocks the site's `__Host-vip_sso_sign_in` cookie.
- The user reloaded the page or used the back button during sign-in. With this setting on, a response that was already used shows this message instead of "This sign-in response has already been used."

The user fixes most of these by going to the site's `/wp-admin/` path and signing in again in one tab. If cookies are blocked for the site, the user allows them. The site administrator can read more in [Refuse sign-in responses the site did not ask for](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for) and [Unsolicited sign-in refusals](audit-log.md#unsolicited-sign-in-refusals).

### Sign-in is busy

The page says "Too many sign-ins have started from your network in the last minute. Wait a minute, then try again." and the response status is 429. Since 0.13.1, with `VIP_SAML_REJECT_UNSOLICITED` on, the site starts at most 120 new sign-ins a minute for one client, and the client is the connecting address (`REMOTE_ADDR`). Other visitors are not affected. Wait a minute, then select **Try signing in again** on the page.

If many real users see it at once, they most likely share one address in `REMOTE_ADDR`:

- **The site is behind its own reverse proxy or CDN.** Without VIP's [request header verification](https://docs.wpvip.com/reverse-proxy/configure/request-header-verification/), `REMOTE_ADDR` is the proxy's address and every visitor shares one budget. Configure request header verification, or key the budget with the [`vip_sso_sign_in_start_client_key`](hooks.md#vip_sso_sign_in_start_client_key) filter. Run `wp vip-sso preflight` from a web request through the proxy: `crypto_posture` warns when `True-Client-IP` or `CF-Connecting-IP` differs from `REMOTE_ADDR`.
- **The users sign in through one busy office or VPN address.** Raise the budget with the [`vip_sso_sign_in_start_client_budget`](hooks.md#vip_sso_sign_in_start_client_budget) filter, or key it more finely with `vip_sso_sign_in_start_client_key`.

The `sign_in_start_capped` line in the [audit log](audit-log.md#audit-events) has `cap` `client` for this page. Since 0.14.0 this is the only limit that refuses a sign-in start for traffic: when the site (on a network, the whole network) passes 6,000 new sign-ins in a minute, which ordinary traffic never reaches, a new start is bound by a signed cookie instead and nobody gets this page for it. A `sign_in_start_cookie_bound` line, at most once an hour, says it happened; look at the request sources in the VIP Platform logs. A person whose sign-in started that way and who changes browser, or whose site keys (`AUTH_KEY`, `AUTH_SALT`) changed meanwhile, sees "The sign-in response could not be accepted." and starts again. If the page says "Too many sign-ins are starting on this site right now." (`cap` `ceiling`), no signed cookie could be made or set for the start: the site has no key or no sign-in context, or the response had already started, so the cookie could not be sent. Read [the budgets](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for).

A password typed into `wp-login.php` on a forced site never reaches this page: it gets "This site requires single sign-on. Password sign-in is not available." and is not counted.

### Sign-in already in progress

A 409 "Sign-in already in progress" page after following a sign-in link from another site means a sign-in is already in progress in that browser; use the link on the page.

### Sign-in not started

The page says "This sign-in was not started from this site. Start it from here instead." and the response status is 409. Since 0.14.0, with `VIP_SAML_REJECT_UNSOLICITED` on, a request to `/sso/login/` or a forced `wp-login.php` that is not a top-level navigation (an image, a frame or a script's request, on another site's page, a sibling subdomain's, a sibling site's of a subdirectory network or the site's own) starts no sign-in and is not counted against the network's budget. Select **Start signing in** on the page; it opens in the full browser window. When the request came from the site itself, the page says "Sign-in has to open in the full browser window. Start it from here instead." instead. That is what WordPress's session-expired dialog shows under forced SSO, since the dialog shows `wp-login.php` in a frame: select **Start signing in**, or reload the page. If a portal or intranet page shows the site in a frame, link to `/sso/login/` instead, so the browser opens it as a page of its own.

The same 409, with "This sign-in was not started, because the browser was only preparing the page. Start it from here instead.", is the answer to a prefetch or a prerender of `/sso/login/` or a forced `wp-login.php` (since 0.14.0; a request with `Sec-Purpose` naming `prefetch` or `prerender`, or the older `Purpose: prefetch`, `X-Purpose: preview` or `X-Moz: prefetch`). A person does not normally see it: the browser throws the answer away and asks again when the link is clicked, and that request starts the sign-in. If it does show, a browser extension or a proxy has shown a preloaded page; select **Start signing in**. A 409 in the server log for a request with one of these headers is expected, and is not counted against any budget.

### The identity provider shows an error when a sign-in is started twice

With `VIP_SAML_REJECT_UNSOLICITED` on, starting a sign-in a second time in the same browser, in a second tab or with a double click, on the same site within 3 minutes of the first sends the same sign-in request to the identity provider again, but only on a site whose code returns `true` from the `vip_sso_reuse_sign_in_start` filter (it is off by default since 0.15.0). An identity provider that refuses a request ID it has seen shows an error for the second one. Finish the sign-in in the tab that started it. If that tab is gone, wait until 3 minutes have passed since the first start and start again, which makes a new request, or ask the site administrator to read [what the setting costs](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for).

On Shibboleth IdP this error says "message replay" or "stale request": its replay cache refuses a repeated request ID by default. Since 0.15.0 the site makes a new request for every start, so this happens only on a site whose code returns `true` from the [`vip_sso_reuse_sign_in_start`](hooks.md#vip_sso_reuse_sign_in_start) filter. Remove that code, or leave the filter at its default, `false`.

### The sign-in response could not be accepted. (no audience or recipient)

If every user sees this message after an update to VIP SSO 0.8.0 or later, check the [audit log](audit-log.md#audit-events) for a `sign_in_response_refused` line with `reason` set to `missing_audience`, `missing_recipient`, or `recipient_mismatch`. The identity provider signs the assertion but leaves out the `AudienceRestriction` that names the site, or the `Recipient` on the bearer subject confirmation, so nothing in the assertion says it was issued for this site. `wrong_audience` means the assertion has a second audience restriction that names another service. `recipient_mismatch` (since 0.9.1) means the `Recipient` is present but is not exactly the site's ACS URL (for example it has a query string or other text added); the escape hatch does not accept it.

The identity provider administrator fixes it by setting the audience to the SP entity ID and the recipient to the ACS URL in the SAML application, or by reloading the SP metadata. Read more in [Audience and recipient](configure-identity-provider.md#audience-and-recipient), which also describes a temporary escape hatch.

### The sign-in response could not be accepted. (the same attribute twice)

If the audit log has a `sign_in_response_refused` line with `error` set to `saml_other` for every user, or for the users of one group, the identity provider may be sending the same attribute name twice in one assertion. A common cause is a Keycloak role list mapper with **Single Role Attribute** turned off: it writes one attribute per role, all with the same name. VIP SSO runs the SAML library in strict mode, which refuses an assertion that repeats an attribute name, and no setting on the site relaxes that.

The identity provider administrator fixes it by sending the values as one multi-valued attribute, for example by turning **Single Role Attribute** on in the Keycloak mapper, then signing in again.

### Error: Authentication wasn't completed successfully.

The identity provider did not confirm the sign-in. Start the sign-in again. If the message repeats, contact the identity provider administrator.

### Invalid request, did not receive a SAMLResponse to parse.

The site's sign-in address was opened without a sign-in response, for example from a bookmark. Navigate to the site's `/wp-admin/` path and sign in again.

![A WordPress error page with the message: Invalid request, did not receive a SAMLResponse to parse.](images/troubleshoot-sign-in-4-no-samlresponse.png)

*Example screenshot of the error page shown when the sign-in address is opened without a sign-in response.*

### A first-time user cannot sign in (the account could not be created)

The browser shows "The sign-in response could not be accepted." The site could not create a WordPress account for a first-time user. The audit log records a `sign_in_response_refused` line with `error` set to `other`. It usually means that an existing account uses the same username, or that the user's email address changed in the identity provider. Contact the site administrator.

### This sign-in could not be matched to an account.

The site refused the sign-in because it does not belong to the WordPress account that its email address points to. The message is the same for every cause, on purpose, so that nobody learns whether an account exists or has administrator access from it. The site sends HTTP 400 and changes nothing: no role, no session, and no binding. On a site with assertion encryption on, the user sees the standard "The sign-in response could not be accepted." message instead. Only the audit log has the reason.

Tell the user to contact the site administrator, who can look up the reason in the audit log: an `identity_refused` line whose `user_id` is the account the sign-in matched. It never holds an email address or a NameID. The `reason` field tells which of these applies:

- **`unbound_privileged`:** The account has administrator access and has not been bound to an identity yet. This is expected right after SSO is switched on for an existing administrator. The site administrator runs `wp vip-sso bind <user> --next-sign-in`, and the user signs in again at once. Read more in [Bind existing administrators before enabling SSO](roll-out.md#bind-existing-administrators-before-enabling-sso).
- **`idp_domain`:** Since 0.18.0, on a site with more than one identity provider: the email domain of the sign-in is not one of the domains of the identity provider that verified it. Add the domain to that identity provider, or have the person use the one that serves it. Read [Email domains](multiple-idps.md#email-domains).
- **`idp_cert_mismatch`:** The account's binding records the identity provider's signing certificate, and this sign-in was verified by a different one. Most often the identity provider switched certificates and the site was not rotated with `VIP_SAML_IDP_CERT_NEW`. Rebind the person with `wp vip-sso bind <user> --replace --next-sign-in`. Read more in [Rotate the identity provider certificate](certificates.md#rotate-the-identity-provider-certificate).
- **`identity_mismatch`:** The account is bound to a different identity than the one that signed in. Either another person signed in with the same email address, or the identity provider now sends a different identity for the same person, for example after a change of NameID format or a new application. The site administrator decides which, and rebinds the account with `wp vip-sso bind <user> --replace --next-sign-in` when the person is the owner. Read more in [Change the identity provider](configure-identity-provider.md#change-the-identity-provider).
- **`identity_mismatch` with `detail` `name_id_format`:** The account holds a binding, and this sign-in carried a transient-format NameID, which changes at every sign-in and can never be the one the account is bound to. The identity provider administrator needs to send the NameID the account was bound with (a persistent or email address NameID). If the person is the right one and the identity provider cannot change, `wp vip-sso unbind <user>` lets the account sign in unbound, with nothing recorded.
- **`identity_mismatch` with `detail` `binding_busy`:** Another request was changing this account's binding at the same moment, most often the same person signing in twice at once, or a `wp vip-sso bind` or `unbind` running for the account. VIP SSO changes one account's binding at a time and refused this sign-in before it wrote anything. Nothing is wrong with the account: the person signs in again. An approval from `bind --next-sign-in` is still in place. A lock left behind by a request that died clears itself after 30 seconds. Since 0.13.0 this also happens to a bound account's sign-in that has to record something, such as the identity provider or the certificates after `wp vip-sso bind --name-id`, when another request holds the lock, and to a request that ran past its own lock's deadline and stopped writing. The person signs in again; a sign-in with nothing to record is never refused for it.
- **`identity_unbindable`:** The sign-in carried no NameID, or an account with administrator access signed in with a transient NameID, which changes at every sign-in, and the assertion carried no stable subject attribute to bind to instead (`pairwise-id`, `subject-id`, `eduPersonTargetedID`, Entra's object ID, or the attribute `VIP_SAML_SUBJECT_ATTRIBUTE` names). The identity provider administrator needs to send a persistent or email address NameID, or release one of those attributes. Read [Stable subject for a transient NameID](configure-identity-provider.md#stable-subject-for-a-transient-nameid).
- **`identity_unbindable` with `detail` `subject_ambiguous`:** The NameID is transient or absent, and the attribute VIP SSO would bind to carries two or more values, or one longer than 1,024 bytes. The choice must be the same every time, so no other attribute is tried and nothing is written. The identity provider administrator needs to release exactly one value of that attribute.
- **`email_mismatch`:** The identity provider sent an email address that the database matched to an existing WordPress account, but the two addresses are not the same address once case and surrounding spaces are ignored. For example, the identity provider sends an address with an accented letter, or a character the database treats as equal to a plain one, and the account has the plain address. Neither address is logged. Compare the email address in the identity provider with the email address of that account in **Users**:
  - If they differ only by an accent or similar character, correct the address in the identity provider, or in the account, so that both are the same. If the identity provider's address was not meant to differ, find out how it changed: read the requirements in [Requirements for the email address](configure-identity-provider.md#requirements-for-the-email-address).
  - If the address is the same but contains non-ASCII characters (an internationalized address), the site has to opt in with the `vip_sso_allow_non_ascii_email` filter described there.

A difference in capital letters, or spaces before or after the address, does not cause an `email_mismatch`. Read more about every reason in [Identity refusal reasons](audit-log.md#identity-refusal-reasons).

### A sign-in started on a network site is refused

The browser shows "The sign-in response could not be accepted." The user started a sign-in on a site in a multisite network, and the network's SSO settings do not allow sign-in responses to be forwarded to that site's address. The audit log records a `sign_in_response_refused` line with `error` set to `cross_site_host_refused`. Contact the site administrator, who adds the address to the delegation allowlist. Read more in [Allow sign-ins on network sites](multisite.md#allow-sign-ins-on-network-sites).

### Single sign-on could not be started. Go back and choose again, or contact your administrator.

The site has more than one identity provider, and the sign-in link named one that does not exist, or one that this site does not offer. The page is HTTP 400 and nothing was sent to an identity provider. Tell the person to go back to the site's login page and choose a button there. The site administrator finds a `sign_in_start_refused` line in the audit log with `reason` `idp_unknown` or `idp_not_offered`, and checks the `vip_sso_idp` value in the link that sent the person. The line never holds that value. Read more in [Use more than one identity provider](multiple-idps.md#a-sign-in-is-refused).

### The sign-in response could not be accepted, and the audit log says `idp_unknown`

The organization's identity provider sent a response with an `Issuer` that no identity provider of the site has. Most often the entity ID on the site is different from the one the identity provider sends. The site administrator compares them (`wp vip-sso idp list`) and corrects the entity ID. No certificate is tried for such a response. When the primary identity provider is configured from a metadata document and `VIP_SAML_IDP_ENTITY_ID` is not set, such a response is refused by the primary's own issuer check instead, with another reason.

### This sign-in could not be matched to an account, with the reason `idp_domain`

The site has more than one identity provider, and the email domain of the person does not belong to the identity provider that signed them in. The site administrator adds the domain to that identity provider, or the person signs in with the identity provider that serves their domain. Read more in [Email domains](multiple-idps.md#email-domains).

### An error or loop on the organization's sign-in page

The organization's sign-in page shows an error, or keeps returning to itself, before the user reaches WordPress. The user's identity provider account most likely does not have access to the WordPress application. Contact the identity provider administrator.

## Access after sign-in

### Signed in, but with the wrong role or missing permissions

The user's identity provider groups do not map to the expected WordPress role, or the user received the site's default role. Contact the site administrator to check the role mapping, and the identity provider administrator to check the user's groups. Read more about [how roles are assigned](roles-and-access.md).

### Your account requires two-factor authentication

This notice appears in WP Admin, with most menus missing, after a user signs in with a WordPress password instead of SSO. The WordPress VIP Platform requires two-factor authentication for administrators who do not sign in through SSO. Either set up two-factor authentication from the user's WordPress profile, or sign in with SSO instead. If the notice appears after an SSO sign-in, contact the site administrator.

### Signed out of a site that forces SSO after an identity provider was removed

On a site that forces SSO and has more than one identity provider, a session that began at an identity provider that was removed, turned off or replaced (another entity ID, or new certificates, under the same key) is refused. The person signs in again through an identity provider the site still has. The audit log has a `session_refused` line with `reason` `idp_not_loaded`. Read more in [Remove an IdP](multiple-idps.md#remove-an-idp).

### Two-factor authentication is required on this site

When the site requires WordPress two-factor authentication after SSO sign-in, a user can see one of these messages. Read more in [SSO and two-factor authentication](two-factor.md#two-factor-after-sso).

- **Two-factor authentication is required on this site and this sign-in could not be completed. Contact the site administrator.** Two-factor is required and this sign-in was refused. The text is the same whether your account has no second factor that counts or Two Factor is not available, so it does not tell you which. Ask a site administrator. If your account has no second factor, they can allow setup for you with a setup pass. You then sign in with SSO once, set up an authenticator on your profile, sign out, and sign in again.
- **Too many attempts. Wait a few minutes and try again.** Since 0.18.3 the text is always the same (before, it said "Too many attempts in a short time. Your code was not checked. Wait a minute, then enter a code again.", with "a few minutes" or "several minutes" for longer waits). Two Factor slows down repeated wrong codes. The code you sent was not checked and did not use one of your attempts, and the sign-in is still open. Wait a few minutes, then enter a code again. The text does not say how long the wait is.
- **The same refusal, because the Two Factor plugin is not available.** Every SSO sign-in is refused until the plugin is restored or the requirement is turned off.
- **This sign-in has expired. Sign in again.** The challenge lasted longer than 10 minutes, was already used, or the browser did not keep its cookie. Start the sign-in again from the login page. A browser that blocks cookies cannot finish the challenge.
- **Single sign-on is turned off on this site.** The kill switch is on. Read [Kill switch](kill-switch.md).
- **Set up two-factor authentication to continue.** You can set up a second factor. Select **Continue to set up**. The session lasts one hour, can only change your own two-factor options, and cannot change your password or email address. Sign out and sign in again afterward.

An SSO session that began before the requirement was turned on ends, and the next request starts a new sign-in. That is expected once, when the requirement is turned on.

### The normal login form appears where SSO used to be

SSO is turned off on the site for maintenance or during an incident. Use the access that the site administrator provides until SSO is turned back on.

![The WordPress login screen with only the Username or Email Address and Password fields, and no SSO Login button.](images/kill-switch-2-login-form.png)

*Example screenshot of the WordPress login form while SSO is turned off by the kill switch.*

### A tool that used an application password or XML-RPC stopped working

The site now requires SSO for every sign-in, which turns off application passwords and XML-RPC. Contact the site administrator. Read more about [application passwords and XML-RPC under forced SSO](roles-and-access.md#application-passwords-and-xml-rpc-under-forced-sso).

## Sign-out messages

These messages appear when the identity provider sends a sign-out request or response to the site that the site refuses. The user's WordPress session is not changed. Contact the site administrator, who can pass the message to the identity provider administrator.

- `Logout requests must be signed.`
- `Logout responses must be signed.`
- `No logout message received.` Before 0.12.0 this also appeared when the identity provider, such as Okta, answered a sign-out by form POST. From 0.12.0 the site accepts a signed POSTed message.
- `Could not process the logout message.`
- `Single sign-on is not configured.`
- `Invalid logout message.`, or a technical reason from the Security Assertion Markup Language (SAML) library in its place.

![A WordPress error page with the message: Logout requests must be signed.](images/troubleshoot-sign-in-7-logout-must-be-signed.png)

*Example screenshot of the error page shown when the site refuses an unsigned sign-out request.*

An expected multi-factor authentication (MFA) prompt from the organization during sign-in is not an error. Complete it to continue.
