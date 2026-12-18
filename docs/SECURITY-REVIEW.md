# VIP SSO security model

This document describes what VIP SSO trusts, the controls it adds on top of WP Simple SAML and php-saml, the risks it accepts and its known limits. It reflects version 0.15.3, plus the opt-in two-factor step added in 0.17.0. To report a vulnerability, read [SECURITY.md](../SECURITY.md).

## How it is reviewed

Every release runs the full unit suite and the Keycloak end-to-end suite, plus an Okta suite against a live tenant. Releases that touch authentication, sessions, roles, signatures, encryption or untrusted XML also go through an adversarial review: two independent passes (attack chains, and the plugin's documented promises), each finding confirmed with a runnable proof of concept, and a re-run of every proof against the fix. The most recent adversarial review of a released version was on 0.15.3 (commit `775917e`, 2026-12-10). TODO(SecUnit): 0.17.0 adds sessions and a second-factor challenge, so the red-team gate applies; put its commit, date and findings here. Earlier ones covered 0.7.0, 0.8.0, 0.12.0, 0.12.1, 0.13.0, 0.13.1, 0.14.0, 0.15.0 and 0.15.1.

The vendored `humanmade/wp-simple-saml` and `onelogin/php-saml` code is never edited. The plugin's assumptions about it are pinned by `bin/check-upstream-contract.php`, and a weekly CI job reports upstream drift.

## Trust boundaries

- **The identity provider** is trusted to authenticate people and to sign what it asserts. Attributes and group claims are used only after the signature has been verified.
- **Operators** configure the plugin through constants, `VIP_SSO_CONFIG`, environment variables, WP-CLI and the network settings screen. These are trusted paths. On the VIP Platform, the VIP Dashboard's integration settings are another: the platform writes them into `VIP_SSO_CONFIG`, so whoever can edit the integration in the Dashboard (organization admins) can override a `VIP_SAML_*` constant in code, just as `VIP_SSO_CONFIG` always could. A `VIP_SSO_CONFIG` defined in `vip-config.php` takes the platform's place entirely. The Dashboard form has no field for the kill switch or the four escape hatches (`allow_sha1`, `allow_missing_audience`, `allow_unauthenticated_cbc`, `subject_attribute`), so turning one on still takes code or an environment variable.
- **Site code** (plugins, themes, mu-plugins) can already do anything on a WordPress site. Filters it adds are treated as trusted code, with the exceptions listed under "Configuration sources" below.
- **Everything else is untrusted:** the posted SAML message, the browser, request headers, and, in per-site mode on a multisite, a sub-site administrator.

## Controls

**Signatures.** A sign-in response must carry exactly one assertion, as a direct child of the response, covered by a verified signature on the response root or on the assertion, made by a configured certificate. A certificate carried in the message is never trusted. Signature and digest algorithms are screened before any verification: only RSA or ECDSA with SHA-256, SHA-384 or SHA-512, and SHA-256, SHA-384 or SHA-512 digests. Unsafe XML signature transforms are refused. `VIP_SAML_WANT_ASSERTIONS_SIGNED` requires the assertion itself to be signed.

**Audience and recipient.** The assertion must name this service provider in its `AudienceRestriction`, and a bearer `Recipient` must equal the ACS URL exactly.

**Replay.** Every accepted assertion ID is claimed once in a plugin table with a single `INSERT IGNORE`, so concurrent copies cannot both pass. A store failure refuses the response.

**Account binding.** Each account is bound to the NameID (or, for a transient NameID, a stable subject attribute) of its first accepted sign-in, plus the identity provider and signing certificate that verified it. Any other identity is refused. In the default `strict` mode an administrator-level account is not bound by a sign-in: an operator binds it with `wp vip-sso bind`, so whoever first signs in with a matching email address cannot take it over. The check also judges the roles the sign-in's role mapping is about to grant. Binding writes run under a per-account lock and fail closed.

**Request binding (`VIP_SAML_REJECT_UNSOLICITED`).** When on, a response is accepted only if it answers a sign-in request this site made for this browser in the last 10 minutes, tied to a `__Host-` cookie, and not answered before. Sign-in starts are rate limited per client and per site, and prefetch, prerender and non-navigation requests start nothing.

**Encryption.** Encrypted assertions are decrypted only when a verified root signature covers the ciphertext or the content is AES-GCM, which closes the AES-CBC padding oracle. Key transport must be RSA-OAEP. XML is loaded without DTD or entity expansion.

**Single logout.** HTTP-Redirect, HTTP-POST and SOAP logout messages must carry a signature bound to the message root and made by a configured certificate. Encrypted NameIDs on the POST and SOAP bindings are refused rather than decrypted. A `LogoutResponse` must answer a request this site sent and ends a session only for the user who signed out.

**Forced SSO.** When SSO is forced, password sign-in, application passwords, XML-RPC and Jetpack user tokens are refused, including password checks made by other plugins through `wp_authenticate()`.

**Per-site identity provider trust.** On a multisite in per-site mode, only a network administrator can change a site's identity provider, the SSO base URL or the email-matching attribute. Refusals and changes are audited with field names, never values.

**Configuration sources.** The `vip_simple_saml_config_source` filter can only tighten security settings, never loosen them, and can never set `VIP_SAML_NETWORK_MODE`. For identity provider details, allowed hosts and role defaults it is trusted code (below).

**Managed service provider keys.** When the operator supplies no keypair, the plugin generates separate RSA-3072 keys for signing and for decryption, sealed with libsodium under a key derived from the site's salts and stored in non-autoloaded options. The decryption key never signs, the signing key never decrypts, and an operator keypair always takes precedence.

**Two-factor after SSO (0.17.0, opt-in, off by default).** With `VIP_SAML_REQUIRE_2FA` on, no WordPress session exists after a SAML sign-in until the user passes a Two Factor provider. The session upstream creates at the ACS is destroyed before its cookies are sent, a short-lived `HttpOnly` challenge cookie ties the challenge to the browser, and only a passed code creates the real session, with the SAML data the ACS would have attached. A second layer refuses any SAML session that never passed the code, wherever the per-site gate already runs. The record and the cookie secret are stored as SHA-256 only and compared with `hash_equals`, the challenge page's form has a one-use token that is spent atomically (one `INSERT IGNORE`, so parallel requests with one token cannot all be judged), a challenge allows five code attempts that are taken the same way before the code is judged, Cancel has its own token, and the code goes to Two Factor's own `process_provider()`, so its rate limit stays its own. Two Factor missing, or any method VIP SSO calls on it missing, refuses every SSO sign-in rather than skip the second factor. A user with no second factor is refused by default, or sent to a one-hour setup session that can only set one up, with a per-user, single-use setup pass an administrator grants from a session that itself used a second factor. A config source can turn the requirement on, never off, and can supply only the strict scope and mode. Read more in [SSO and VIP's 2FA enforcement](2FA-INTERPLAY.md) and [SSO and two-factor authentication](guides/two-factor.md).

**Secrets and logs.** The SP private key can be delivered by the VIP Dashboard's secret field: stored encrypted by the platform and written into the site's configuration file as part of `VIP_SSO_CONFIG`, so it is on the web server's disk the way a key in `vip-config.php` is. VIP SSO reads it from memory and never stores it. No private key, token, certificate body, NameID, assertion or email address is written to the audit log or shown in status output. Refusals show one uniform message; the reason goes only to the audit log as a fixed code.

**Database access.** Only `src/store.php` touches the database directly, with prepared statements on the plugin's own tables. A test pins the exact list of statements.

## Dependency advisories

`onelogin/php-saml` 3.8.2 pins `robrichards/xmlseclibs` to 3.1.x, which cannot be upgraded to 4.x until php-saml allows it. Every advisory `composer audit` reports against xmlseclibs 3.1.5 has a mitigation in the plugin:

| Severity | Advisory | Mitigation |
|---|---|---|
| Critical | RSA-to-HMAC key confusion through `locateKey()` | Only RSA and ECDSA signature methods are accepted, screened before any verification on every binding. |
| High | HMAC-SHA1 timing comparison | HMAC is refused by the same screen, so no HMAC signature is verified. |
| High | XPath transform denial of service | Every transform except enveloped-signature and canonicalization is refused before php-saml runs. |
| Medium | RSA-1.5 (Bleichenbacher) key transport | Only RSA-OAEP key transport is accepted, before any private-key operation. |
| Medium | AES-CBC padding oracle | CBC ciphertext is decrypted only under a verified root signature. `VIP_SAML_REQUIRE_AES_GCM` refuses CBC outright. |
| Medium | XXE in `decryptNode()` on PHP before 8 | Not reachable: the plugin requires PHP 8.2, and a DOCTYPE is refused. |
| Low | Entity reference skips an XPath hash | A DOCTYPE or entity declaration is refused; SOAP envelopes load without entity substitution. |

`composer audit --locked` runs on every push and weekly. The seven advisories above are listed by ID under `config.audit.ignore` in `composer.json`, each with its mitigation as the reason, so the audit still prints them and any other advisory fails the build. A new advisory against xmlseclibs 3.x gets a row here and an entry there only once its mitigation is in place.

## Accepted risks

| Risk | Why it is accepted | What an operator can do |
|---|---|---|
| **Login cross-site request forgery while `VIP_SAML_REJECT_UNSOLICITED` is off (the default).** Anyone with an account at the identity provider can have a victim's browser post a signed response for the attacker's own account, signing the victim in to it. | Turning the setting on also turns off sign-in started at the identity provider, which some sites depend on. Each response is still accepted only once. | Sites that do not use identity-provider-initiated sign-in should turn it on. |
| **First bind is trust on first use.** A non-administrator account binds to whoever first signs in with its email address. | Binding every account by hand does not scale. Administrator-level accounts are excluded in `strict` mode. | Use persistent NameIDs. Keep `strict` mode. |
| **Email-format NameIDs follow a reassigned mailbox.** | With the email address format the NameID is the address. | Use persistent NameIDs for administrators. |
| **The unsigned root `InResponseTo`.** With request binding on, the response root's `InResponseTo` is not covered by an assertion-only signature. | Forging it requires the victim's outstanding request ID, and no way to obtain it has been found. | None needed. |
| **Site code is trusted.** A filter or plugin can change the trusted identity provider, allowed forwarding hosts and default role, set the current user through a token or JWT plugin without the identity provider, or install a `wp_die` handler that returns and so lets a refused sign-in continue. | Site code can already do anything on the site. | Review what adds these filters. A `wp_die` handler on `/sso/verify` must end the request. |
| **Jetpack platform trust.** Requests signed with the site's blog token or the VIP-owned connection owner's token, and `jetpack.remoteProvision`, are not filtered under forced SSO. | They are VIP platform infrastructure that Jetpack Stats, Activity Log, Akismet and Connection Pilot depend on. | `wp vip-sso preflight` warns when the connection owner is not VIP's. |
| **The managed keys depend on the database and the salts together.** Someone with both can decrypt captured assertions and sign requests as the site. They still cannot sign anyone in, because the identity provider authenticates the person and signs the response. | Keys must persist somewhere the site can read. | Supply your own keypair from the environment. |
| **Shared egress shares a start budget.** Everyone behind one address (office NAT, VPN, security proxy) shares 120 new sign-in starts a minute. | The per-client budget stops one client from exhausting the site's. | Raise or key it with the `vip_sso_sign_in_start_client_budget` and `vip_sso_sign_in_start_client_key` filters. |
| **Requests with no fetch metadata (such as curl) are signed without limit** on the default start path, at one RSA-3072 operation each. | Browsers cannot be used to do this, and the cost per request is about 1.5 ms. | The VIP edge rate limits. |
| **Provisioning happens before the challenge.** A valid response creates a new account, applies role mapping, updates names, adds the user to the site and binds the account to the identity before the second factor is asked for. | The identity provider is authoritative for all of those, and no WordPress session exists until the code passes. Holding them back would need a second copy of the sign-in logic. | None needed. Account creation and the roles it grants are the reason to keep the identity provider's own MFA. |
| **`enroll` mode is trust on first use.** A user with no second factor who signs in to a setup session can enroll an authenticator, so whoever holds the identity provider account at that moment can enroll their own. | It is the platform's own behavior for password users, and some sites accept it for onboarding. It is not the default. | Keep the default `refuse` mode and grant a single-use setup pass per user (`wp vip-sso two-factor allow-setup`), which turns the window into an administrator's decision with an expiry. |
| **In per-site mode a `refuse` site counts a factor only if it trusts it.** Two Factor's factors are network-wide user meta. VIP SSO keeps, per provider, the sites that trust it and when it was enabled, and a `refuse` site counts a provider if this site trusts it (a code was passed here with a factor this site counts when it was enabled, an administrator's pass allowed the session, or the user confirmed it here with one code) or it was enabled before this site entered `refuse` mode with the requirement on (including a factor enrolled while it was in `enroll` mode). Enabling or re-enabling resets the list, and a code session on this site keeps its own provider's trust through a reset of that provider. A site in `enroll` mode counts every factor. A single site and network mode track nothing. | In per-site mode the setting is per site and the factor is not. A user who enabled a factor on a weaker sibling after a strict site entered `refuse` mode is unenrolled on the strict site until an administrator allows setup there and the user confirms the factor with one code. A factor enabled from WP-CLI is trusted nowhere. A provider with no trust row (enabled before the plugin tracked it) counts. | Use network mode, or keep every site in `refuse` mode. Preflight warns when per-site mode mixes `refuse` with an `enroll` or off site. |
| **A challenge has five code attempts, counted per challenge.** The fifth ends it. Someone who holds the identity provider session can start a new challenge with a new sign-in and get five more, paced by Two Factor's per-user backoff. | The cap bounds parallel guessing inside one challenge and keeps Two Factor's 30-failure password reset (meaningless for an SSO attacker, and it clears its own counters) out of reach of one challenge. A cap across challenges is a follow-up. | Phishing-resistant MFA and a monitored identity provider. Watch for `two_factor_refused` with reason `too_many_attempts`. |
| **Existing application passwords are not affected.** Two-factor after SSO is a step in the SSO sign-in. An application password that already exists is a separate credential and keeps working. | Creating one needs a session, which needs the second factor, and a setup session cannot create one, but revoking the old ones is a separate task. | Force SSO, which closes application passwords and XML-RPC, and revoke the application passwords that exist. |
| **A TOTP code is not phishing resistant.** A real-time proxy aimed at the challenge page can relay a code the user types. | The second factor is Two Factor's, and the codes it offers are codes. The option adds a check that a stolen identity provider session or account does not carry, not a defense against a proxy on the WordPress page. | Use phishing-resistant MFA at the identity provider first. |
| **The Email provider does not count as a second factor.** | The code goes to a mailbox that is often the same account an attacker with the identity provider account already holds, so counting it would add no second factor. A user whose only factor is Email counts as having none. The `vip_sso_two_factor_accepted_providers` filter can add it back, and site code is trusted. | Leave it out. Preflight lists callbacks on the filter in `detail.site_filters`. |
| **Removing one's own last second factor is not blocked** while the requirement is on. | Blocking it needs a rule in Two Factor's own screens. The setup pass is the recovery. | `wp vip-sso two-factor allow-setup <user>`, or turn the requirement off with the environment variable. |
| **In per-site mode the platform's two-factor exemption follows a SAML session to sibling sites.** | Platform behavior, not the plugin's. | None in the plugin. |

## Known limits

- **Bindings written before 0.8.0** record no identity provider, so until such an account signs in again or is rebound, a sibling site's identity provider can end its sessions with a signed logout request (forced sign-out only). Installs that start on 0.8.0 or later have no such bindings.
- **Encrypted NameIDs** are refused on POST and SOAP logout. An identity provider that encrypts them there must use the HTTP-Redirect binding.
- **The SAML artifact binding** is not supported.
- **ECDSA** signatures pass the plugin's screen but are not supported by php-saml, so they fail. No identity provider on the compatibility list signs with ECDSA by default.
- **Microsoft Entra ID** is tested against a faithful local look-alike, not a live tenant.
- **Without a persistent object cache** there is no sign-in start rate limit and no hourly limit on repeated audit lines. Every VIP Platform environment has one, and preflight warns when it is missing.
- **`VIP_SAML_ALLOW_SHA1`, `VIP_SAML_ALLOW_MISSING_AUDIENCE` and `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`** are escape hatches that restore weaker behavior. Each is off by default, audited on every use and flagged by preflight.
- **A metadata callback added at `PHP_INT_MAX` after the plugin loads** runs after the plugin's last check. It fails closed: nobody signs in on a broken document.
- **On a network with a sub-site whose default role was never copied from the main site,** the preflight role check reports the default role as unknown until the next main-site sign-in.

## Open follow-ups (low or informational)

- The matched attribute names are stored in an autoloaded option that can be rewritten on sign-ins with differing attribute sets. Names only; it should be written only when the set grows.
- The single logout own-address check reads a metadata `Location` but not `ResponseLocation`, and knows only the site's home host.
- Group names in the role mapping table are normalized on save but compared as sent at sign-in.
- Managed keypairs on sites beyond the 10,000-site uninstall walk survive an uninstall.
