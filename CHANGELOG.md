# Changelog

## Unreleased

### Security

- **Sign-ins whose email address only collates to an existing account are refused (PA-vip-sso-025).** Upstream matches an existing account with `get_user_by( 'email' )`, which the database collation makes insensitive to case, accents, and trailing spaces, so an address that differs from an administrator's only by an accent matched the administrator's account. A new `wpsimplesaml_match_user` callback (`src/identity.php`, priority 7, after replay protection and the VIP Support guard, before role re-application) refuses the sign-in unless the asserted address equals the matched account's address after lowercasing (ASCII only) and trimming. A refusal answers HTTP 400, writes an `identity_refused` audit line with `reason` `email_mismatch` and the matched `user_id` (never an address), and applies no roles. Case-only differences and surrounding whitespace still sign in. Non-ASCII addresses that match an account are refused unless the new `vip_sso_allow_non_ascii_email` filter returns `true`. An address that matches no account, and a user an earlier callback already resolved, are unchanged. The documented requirement on the identity provider (the address must be unique, organization-controlled, not user-editable, and verified, with `email_verified` required for brokered logins) is in `docs/guides/configure-identity-provider.md`.

## 0.6.0 - 2026-10-03

### Security

- **Encrypted assertions are decrypted only when their ciphertext is authenticated (PA-vip-sso-004).** An encrypted sign-in response is now decrypted only when the identity provider signs the whole response (the signature on the `samlp:Response` element, checked against the identity provider's certificates, rotation included, must verify and cover the encrypted assertion and its key) or when every encrypted part is AES-GCM. Anything else is refused before anything is decrypted, with the usual "The sign-in response could not be accepted." and HTTP 400, and an audit line `sign_in_response_refused` with reason `unauthenticated_ciphertext` and a `detail` (`no_response_signature`, `response_signature_invalid`, `signature_not_root_bound`, `encrypted_data_outside_signature`, or `inner_encryption_not_aead`). This closes the AES-CBC timing residual left open in 0.4.2: altered CBC ciphertext is never decrypted, so how long a refusal takes cannot depend on what it would decrypt to. It also covers AES-GCM ciphertext relabeled as CBC. When only AES-GCM authenticates the response, an encrypted NameID inside the assertion must be AES-GCM too. The checks run before a multisite network forwards a response, so a forwarded response is screened the same way.
- **`VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`** (`WPVIP_SSO_ALLOW_UNAUTHENTICATED_CBC` on VIP, config key `allow_unauthenticated_cbc`, default off) is a temporary escape hatch that decrypts such responses as before, bringing the timing risk back. Only `true` or `1` turns it on; a typo, `yes`, or `on` leaves it off. It is read only from a constant, `VIP_SSO_CONFIG`, or an environment variable (including a VIP Dashboard one). The `vip_simple_saml_config_source` filter cannot set it, and there is no settings screen field, so code a plugin adds at run time cannot turn it on. Every use writes a `sign_in_response_warning` audit line with reason `unauthenticated_ciphertext_allowed`. `VIP_SAML_REQUIRE_AES_GCM` still wins over it.
- The root signature check shared with SOAP logout now refuses unsafe signature transforms itself, and the sign-in screen refuses an unwrapped session key of the wrong size, as the SAML library does.
- **A configuration supplied after VIP SSO declined to build one is audited (PA-vip-sso-018).** When VIP SSO builds no configuration (nothing is configured, or the kill switch is on) and a `wpsimplesaml_config` filter that runs after VIP SSO's own (priority above 20) supplies a configuration of its own, one `config_supplied_after_finalize` audit line is written per request, naming the hook (`wpsimplesaml_config_late`) and never a value. Before, such a configuration was used with none of VIP SSO's hardening and no audit line. With the kill switch on, every SSO request is still refused, as in 0.5.0; the line only records that site code tried. A normal configuration writes no such line.
- **More escaped `@` shapes are redacted in URL settings (PA-vip-sso-019).** `wp vip-sso preflight`, `wp vip-sso status`, and the `vip-sso/preflight` and `vip-sso/status` abilities now show only the scheme and `[redacted]` for a URL setting that contains a backslash escape of `@` anywhere: `\x40`, `\x{40}`, `@`, `\u{40}` (any case, with leading zeros), and the octal `\100` and `\0100`. A raw `/` in a password ended the part the 0.5.1 rule looks at, so `https://u:12345/\x40h/` and `https://u:12345/\100h/` printed `u:12345`. `\101` (an `A`) and every shape covered in 0.5.1 print as before.

### Changed

- **Status hides the metadata URL while the kill switch is on (PA-vip-sso-019).** The SP metadata endpoint answers 503 while the kill switch is on, so the `vip-sso/status` ability now returns `metadata_url` as an empty string `""` and `wp vip-sso status` prints `(kill switch on)` in that row. With the kill switch off, both show the URL as before.
- **Preflight warns about a configuration supplied by a late filter (PA-vip-sso-018).** In the case above with the kill switch off, the `config` check in `wp vip-sso preflight` and the `vip-sso/preflight` ability is `warn` instead of `pass`, says the configuration did not pass VIP SSO's hardening, and carries `detail.supplied_by` `wpsimplesaml_config_late`.

### Tests

The unit suite (`composer test:unit`) has 2,010 tests, up from 1,901 at 0.5.1, with no failures or errors (counts from `phpunit --list-tests`). New: `tests/CiphertextAuthenticationTest.php` (63) and `tests/CiphertextProbeTest.php` (5). A test-only probe (`tests/shims/xmlseclibs-crypto-probe.php`, not shipped) counts every private-key and symmetric decryption the XML security library makes; the tests assert zero on every refused encrypted input (unsigned, signature over other content, unknown signer, assertion-only signature, relabeled GCM, the signature wrapping shapes, and the escape hatch off) and that the same inputs are decrypted under the escape hatch. Refused inputs are genuine encryptions; no test alters ciphertext. The canary proves the probe sees real decryptions, and a further test proves a config source filter cannot turn the escape hatch on. `ConfigTest` (7 new) covers the late configuration line and a `wpsimplesaml_config` filter that throws (the build fails closed, without the exception message, and the next build is whole; this pins existing behavior), and `KillSwitchTest` (1 new) the late configuration under the kill switch. `PreflightTest` (32 new) covers the backslash and octal escapes, the preflight warning, and preflight after a throwing filter. `DiagnosticsAbilitiesTest` (1 new) covers `metadata_url` on both status surfaces, and the status golden output now carries `""` and `(kill switch on)` under the kill switch. The end-to-end suite is unchanged at 246 tests; the full run passed on the release candidate.

### Docs

`docs/guides/certificates.md` replaces the AES-CBC "small risk remains" paragraph with the new rule, the identity provider settings that meet it, and the escape hatch. `docs/guides/configuration-reference.md` adds the setting, `docs/guides/audit-log.md` the new reason and details, `sign_in_response_warning`, and `config_supplied_after_finalize`, `docs/guides/troubleshoot-sign-in.md` the refusal, and `docs/SECURITY-REVIEW.md` records the residual as closed. `docs/guides/wp-cli.md` and `docs/guides/status-ability.md` describe the kill switch `metadata_url` and the escape redaction, `docs/guides/roll-out.md` the new preflight warning, and `docs/DESIGN.md` the late configuration audit. `docs/CVE-RESPONSE-PLAYBOOK.md` names roles instead of a person. The docs screenshot script captures "Invalid SSO settings" from an instance with no SSO configuration (images not recaptured).

### Upgrading

**Identity providers that encrypt assertions with AES-CBC must sign the whole response, or encrypted sign-in fails.** This affects only sites with an SP private key whose identity provider encrypts assertions with a cipher other than AES-GCM and signs only the assertion, which is the usual default of Microsoft Entra ID and AD FS when encryption is on. Every user then sees "The sign-in response could not be accepted.", and the audit log shows `unauthenticated_ciphertext` with `detail` `no_response_signature`. Fix it at the identity provider by turning on response signing, keeping assertion signing on, or by encrypting with AES-GCM. Keycloak's **Sign documents** is on by default for a SAML client, so a Keycloak client that has not turned it off needs no change. For Microsoft Entra ID, AD FS, and Okta, use the settings in `docs/guides/certificates.md` (**Sign SAML response and assertion**, `-SamlResponseSignature MessageAndAssertion`, and **Response: Signed**). As a temporary bridge, set `WPVIP_SSO_ALLOW_UNAUTHENTICATED_CBC=true` in the VIP Dashboard (no deploy needed) or define `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC` as `true`, and remove it once the identity provider signs the response. Unencrypted sign-ins, response-signed encrypted sign-ins, and AES-GCM sign-ins are unchanged. Rollback: the escape hatch, or redeploy 0.5.1; nothing to clean up.

**`metadata_url` is `""` while the kill switch is on.** A script that reads `metadata_url` from the `vip-sso/status` ability, or the `wp vip-sso status` row, must handle the empty string or `(kill switch on)`. Nothing changes while the kill switch is off.

No database, option, or schema change.

### Known issues

- Preflight and status do not yet report which encrypted-response rule is in effect, or flag the escape hatch when it is on; the `sign_in_response_warning` audit line is the only signal.
- An unsigned AES-GCM response still costs one RSA-OAEP private-key operation before it is refused, as in 0.5.x.
- The end-to-end suite does not yet toggle response signing on the identity provider; that case was checked by hand on the release candidate (refused with response signing off, accepted with the escape hatch, still refused with a mistyped value).
- Rarer escape spellings of `@` in URL settings, such as `\U00000040`, `\N{COMMERCIAL AT}`, or `\o{100}`, are not redacted. None is a working credential URL.

## 0.5.1 - 2026-10-03

### Security

- **More credential shapes are redacted in URL settings (SEC-P3).** `wp vip-sso preflight`, `wp vip-sso status`, and the `vip-sso/preflight` and `vip-sso/status` abilities now show only the scheme and `[redacted]` for a URL setting when the part between the scheme and the first `/` contains a `%`, `&`, or `\`. No host or port needs those characters, but an escaped `@` does, so shapes such as `https://user:password&commat;host/`, `https://user:password%25%34%30host/`, a `\x40`-style escape, and the overlong `%C1%80` printed the credential in 0.5.0 and are now redacted as `https://[redacted]`. That part does not stop at `?` or `#`, so a query or fragment with no path before it (`https://idp.example.com?x=a%20b`) is redacted whole when it holds one of those characters. One function (`Preflight\redact_userinfo()`) still serves every surface. Not affected: the same characters after a path (`https://idp.example.com/a%20b` prints unchanged, and a query after a path is still `?[redacted]`), port numbers, and plain IPv6 hosts. An IPv6 zone ID (`[fe80::1%25en0]`) is redacted by design. None of these shapes is a working credential URL; the rule prefers redacting to guessing.
- **`slo_request_failed` logs a fixed code, never library text (SEC-F4).** When the SAML library cannot build the single logout request at sign-out, the audit line's `error` is now the library's error name in lower case (such as `saml_single_logout_not_supported`) or `other`, the same codes `slo_rejected` uses, instead of the exception message. The local sign-out still completes. A log search that matched the old text must match the code.
- **The kill switch `login_redirect` line is written only for a posted sign-in (SEC-P4).** With the kill switch on and a filter forcing SSO, `kill_switch_blocked` with `action` `login_redirect` was written on every view of `wp-login.php`, an anonymous GET included, so anyone could fill the audit log. It is now written once per sign-in attempt that posts both a username and a password, and never when the form is only viewed or the password is empty. Password login is unchanged, and so is the redirect being unhooked.

### Tests

The unit suite (`composer test:unit`) has 1,899 tests, up from 1,843 at 0.5.0, with no failures or errors (counts from `phpunit --list-tests`). `tests/PreflightTest.php` (41 new, 545 in all) and `tests/DiagnosticsAbilitiesTest.php` (10 new, 86 in all) cover the SEC-P3 shapes in preflight (with the IdP settings and the custom SSO Base URL), `wp vip-sso status`, and the status ability, plus the cases that stay unredacted. `tests/SecurityTest.php` (1 new, 89 in all) checks that a failed logout request is logged as a code, and `tests/SecretHygieneTest.php` (1 new, 6 in all) fails if any log call carries exception or library text. `tests/KillSwitchTest.php` (1 new, 20 in all) covers the `login_redirect` line: none on a form view or an empty password, exactly one on a posted sign-in. New `tests/E2eImagePinTest.php` (2 tests) fails if any `image:` in `tests/e2e/docker-compose.yml` lacks a `@sha256:` digest.

End to end (`playwright test --list`: 246 tests in 43 spec files, up from 245): `kill-switch.spec.js` gains a test that keeps one real Keycloak SSO session on the default instance and checks it against the VIP Platform's own `two-factor.php`: exempt with the kill switch off, held to two-factor once it is on, exempt again once it is off, with the switch restored in a `finally` block. It fails with the 0.5.0 SEC-P2 guard removed. The kill switch is toggled at runtime through an e2e-only fixture (`tests/e2e/fixtures/client-mu-env-override.php`, guarded by `VIP_SSO_E2E`). The MariaDB and Keycloak images are now pinned by digest (MariaDB 12.3.3, Keycloak 26.0.8, SEC-P5), like the WordPress and WP-CLI images, and `tests/e2e/README.md` lists all four with the bump procedure. The full e2e run on the pinned images passed 246 of 246.

### Docs

`docs/guides/wp-cli.md` and `docs/guides/status-ability.md` describe the authority escape rule, including the query-with-no-path case. `docs/guides/audit-log.md` updates the `slo_request_failed` and `kill_switch_blocked` rows.

### Upgrading

Nothing to do. No settings, database, or configuration change. A detection rule that matched `slo_request_failed` message text must match the code, and a dashboard that counted `login_redirect` lines from form views will see fewer.

### Known issues

- With the kill switch on, `wp vip-sso status` still prints the SP `metadata_url`, although that URL answers 503 (cosmetic, unchanged from 0.5.0).

## 0.5.0 - 2026-10-01

### Security

**Security fix: SOAP back-channel logout (SEC-1, critical: decryption oracle; SEC-2, high: forced logout of any user).** This release fixes the SOAP back-channel logout endpoint, which accepted a logout request the identity provider never signed. Affected: 0.2.0 through 0.4.2 (0.2.0, 0.3.0, 0.4.0, 0.4.1, and 0.4.2). **Every site with VIP SSO configured should update**, whether or not its identity provider uses SOAP logout: the endpoint treats any request whose body carries a SOAP envelope as a SOAP logout.

- **The SOAP logout signature was not bound to the logout request.** `/sso/sls` checked that the SOAP message contained a valid identity provider signature somewhere, but not that the signature covered the `samlp:LogoutRequest` it then acted on. Anyone holding an assertion signed by the site's identity provider, for example the one from their own sign-in, could place it inside a logout request they wrote, and the site accepted that request as signed. Two consequences:
  - **SEC-2 (high): forced logout of any user.** The request names any NameID, and the site ended every WordPress session of that user. This needs no SP keypair.
  - **SEC-1 (critical): a decryption oracle on sites with an SP keypair** (`VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY`). The request could carry a `saml:EncryptedID`, which php-saml decrypted with the SP private key, using RSA-1.5 key transport, and the SOAP fault returned php-saml's decryption error word for word. Status codes and error text told an attacker whether chosen ciphertext decrypted to well-formed XML.

  Now the site accepts only a signature that is a direct child of the `samlp:LogoutRequest` root, whose single Reference points at the root's `ID` (or is empty, meaning the whole message), and that verifies against the identity provider certificate, including a rotation certificate (`VIP_SAML_IDP_CERT_NEW`, or a second certificate in pasted metadata). A request whose root `ID` is shared with another element, or with two root signatures, is refused before any signature is checked.
- **Encrypted content is refused on SOAP logout, never decrypted.** A SOAP logout request that contains any XML Encryption element, or any `EncryptedID`, is refused before any signature or key work, whoever signed it. Nothing is decrypted with the SP private key on this endpoint any more; the key only signs the reply to an accepted request, as before.
- **SOAP logout refusals are uniform.** Every refused SOAP logout request gets the same SOAP fault, HTTP 400 with faultcode `soap:Client` and faultstring `The logout request was refused. It must be a SAML LogoutRequest carrying a valid identity provider signature.` The reason is written to the audit log only. PHP warnings and XML parser errors raised while handling the request are no longer printed, even with `display_errors` on. When PHP warnings or notices were raised, the audit line records how many as `php_warnings`, never their text.
- **SOAP logout works with `VIP_SAML_WANT_MESSAGES_SIGNED`.** With the setting on, php-saml looked only for the HTTP-Redirect binding's detached signature, which a SOAP message never has, so every genuine SOAP logout request was refused. The root-bound signature above is the message signature, and it now satisfies the setting. The setting itself is unchanged for every other message.

Other security changes in this release:

- **Signed assertions are required with or without an SP keypair.** `Config\harden()` now sets `wantAssertionsSigned` (default `true`) and `wantMessagesSigned` (default `false`) on every site. Both only check the identity provider's signature against its certificate, so neither ever needed the SP keypair. Request signing (`VIP_SAML_SIGN_REQUESTS`) and `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` still apply only with the keypair. php-saml in strict mode already refused a response with no signature at all, so this closes a defense-in-depth gap rather than an open door: the claims WordPress acts on are now always covered by the identity provider's own signature on the assertion. The SP metadata at `/sso/metadata/` now advertises `WantAssertionsSigned="true"` on every site.
- **`VIP_SAML_WANT_ASSERTIONS_SIGNED` and `VIP_SAML_WANT_MESSAGES_SIGNED` are no longer ignored without a keypair.** Before, setting either on a keypair-less site did nothing, with no warning.
- **Only an explicit false turns assertion signing off.** `false`, `0`, `no`, `off` (any case) or boolean `false`, from any layer (`VIP_SSO_CONFIG['want_assertions_signed']`, the constant, the `WPVIP_SSO_` environment variable, or the `VIP_SAML_` server variable). Any other value, a typo such as `flase` for example, keeps the requirement on and writes one `config_value_ignored` audit line per request naming the setting (never its value). Other boolean settings keep their existing parsing.
- **Turning assertion signing off leaves a trace.** When an explicit false actually turns the requirement off, each request that builds the SSO configuration writes one `assertion_signing_disabled` audit line naming the setting (never its value), so a downgrade made through a constant or an environment variable shows up in the Runtime Logs.
- **Code that turns assertion signing off leaves a trace too.** Each request that builds the SSO configuration writes one `assertion_signing_disabled` audit line per layer whose `name` is the code that set `security.wantAssertionsSigned` to false, never a config value: `wpsimplesaml_config` for a `wpsimplesaml_config` filter at priority 11 to 19 (the WP Simple SAML settings builder at 10 replaces anything earlier), `vip_simple_saml_settings` for that filter, `wpsimplesaml_config_late` for a `wpsimplesaml_config` filter after VIP SSO's own (priority above 20, seen by a new observer at `PHP_INT_MAX` that changes nothing), and `vip_simple_saml_config_source` when that filter supplied the false value (before, that line named `VIP_SAML_WANT_ASSERTIONS_SIGNED`, a setting that was not set). A new `strict_mode_disabled` line names the filter that turned strict mode off. On multisite these configuration lines carry `site_id` and are written once per request for each site. Which layer wins is unchanged. `wp vip-sso preflight` usually names the same layer in `signature_policy`'s `detail.source`, such as `code (wpsimplesaml_config filter)`, and credits a filter only when the final value differs from what the setting decided, so a filter that a later one undid is never named (when a later filter returns the value to what the setting decided, preflight names the setting while the audit line names the filter that changed it). Code that removes the key altogether is named too, as `code (<layer> filter, key removed)`, instead of `php-saml default`. Before, every such case was labeled `vip_simple_saml_settings filter`. These lines catch configuration mistakes, not a plugin that sets out to hide a change: removing VIP SSO's callbacks or building the SAML settings outside the filter chain avoids them.
- **`VIP_SAML_IDP_METADATA_XML_PATH` is read only as a local file path.** New `Config\is_local_path()` refuses any value that starts with a URL scheme or PHP stream wrapper, in any case (`https://`, `ftp://`, `FTP://`, `phar://`, `file://`, `compress.zlib://`, `data:`), with the scheme read the way PHP's wrapper lookup reads it, so `9ftp://` and `.ftp://` count too. It also refuses a value with a control character (such as a NUL), one that starts with whitespace or an invisible character (such as a no-break space or a byte order mark), and one that is not valid UTF-8, rather than looking it up as a missing file. Such a value is treated like a path with no file, so PHP's file functions never see it, and each request writes one `config_value_ignored` audit line naming the setting (never its value). Before, an `ftp://` value opened a network connection on every request that built the SSO configuration, sign-in included. The rule is a case-insensitive scheme match rather than `wp_is_stream()`, which treats `FTP://` and `data:` as local paths although PHP opens them.
- **Refused sign-ins are audited with a fixed code, never the error text.** Each `sign_in_response_refused` line written for a later refusal (`reason` `validation_failed` on an encrypted response, and new: `upstream_refusal` on an unencrypted one that set no status) now carries `error` as a fixed code: php-saml's error name, such as `wrong_audience` or `status_code_is_not_success`, a name for a known fixed refusal, or `other`. Before, `validation_failed` logged php-saml's text, which can quote values an unauthenticated sender chose (audience, issuer, the identity provider's status message) at any length. `sign_in_forward_refused` caps `host` at 253 characters. During the sign-in, a `WP_Error` die's own `status` and the `wp_die( $message, '', 403 )` shorthand are kept, and both sign-in flags are cleared once the verify action ends.
- **Each SOAP logout request is accepted once.** A genuine, identity-provider-signed `LogoutRequest` captured on the server-to-server channel could be sent again until its `NotOnOrAfter` time, ending the same user's sessions again. The site now records a hash of each accepted request `ID` on the main site, in the same store and with the same hourly cleanup as sign-in assertion IDs, until shortly after `NotOnOrAfter`, or for one day when the request has none. A request without `NotOnOrAfter` is refused once its `IssueInstant` is older than 23 hours 56 minutes (`stale`), more than three minutes in the future (`issued_in_future`), or not a UTC time (`bad_issue_instant`), so its record always outlives the window in which it is accepted. A second request with the same `ID` gets the uniform SOAP fault and a `slo_request_rejected` audit line with `reason` `replayed` and a `request` hash; a request with no `ID` is `no_request_id`. The record is written only after every other check passes, so a refused request never uses up an `ID` the identity provider may still send.
- **The SAML library must act on exactly the verified bytes.** php-saml's `LogoutRequest` inflates a message that happens to be a valid DEFLATE stream. The site now refuses, as `processed_bytes_mismatch`, unless the document php-saml holds is byte-identical to the one whose signature was verified. The check runs before php-saml's own checks, so php-saml never parses bytes whose signature was not checked. Not reachable with a genuine request; this removes the parse differential.
- **An empty request body gets the uniform fault.** `process_soap_logout()` threw a PHP `ValueError` for an empty or whitespace-only body instead of returning the SOAP fault. Not reachable over HTTP, since `/sso/sls` routes only a body containing a SOAP envelope to this path, but the function now refuses every string input the same way (`no_message`).
- **Sign-out refusals are audited with a fixed code, never the error text.** `slo_rejected` logged php-saml's message as `error` (SOAP, and a redirect-binding exception) or `reason` (next to `errors`), and that text quotes values the sender chose, such as the issuer or destination. Like sign-in since this release, those fields now hold php-saml's error name in lower case (`wrong_issuer`, `response_expired`), `saml_other`, or `other`. `errors` keeps php-saml's fixed names. A detection rule that matched the old text must match the code.
- **The `vip-sso/status` ability no longer answers any input with a 500.** Its input schema declared `properties` as an empty object, and core's validator, which runs before the permission check, fails with a PHP fatal on that for any input key. Anyone, signed in or not, could post `{"input":{"x":1}}` and get HTTP 500, a fatal and stack trace in the PHP log, and possibly a recovery-mode email to the administrator. No data was exposed. The schema now takes no properties and refuses any key, so core answers 400 `ability_invalid_input`.
- **The kill switch is absolute.** Before, the kill switch emptied VIP SSO's own configuration, but a `wpsimplesaml_config` filter in the site's own code that ran after VIP SSO's (priority above 20) could supply a configuration of its own, and then `/sso/login` reached the identity provider and `/sso/verify` signed a user in, and could create the account, with none of VIP SSO's hardening and with preflight reporting the kill switch as on. Now, while the kill switch is on, every SSO request is refused at `parse_request`, before any configuration is built: starting a sign-in, a sign-in response (including one the identity provider started), single logout over both bindings, SP metadata, and any other path under `/sso/`. Each answers 503 with the text "Single sign-on is turned off on this site." and writes one new `kill_switch_blocked` audit line that names the action only (`login`, `verify`, `sls`, `metadata`, or `other`). The same refusal runs first on each WP Simple SAML action hook, VIP SSO's own `wpsimplesaml_config` filter at `PHP_INT_MAX` returns an empty configuration whatever a filter at a lower priority returned (best effort only: a filter the site adds at `PHP_INT_MAX` after VIP SSO loads runs after it and keeps its configuration, and every SSO request still refuses it), forced SSO's redirect from the login form is unhooked so a late `wpsimplesaml_force` filter cannot send password logins to the identity provider (`login_redirect`), and signing out sends no logout request to the identity provider (`idp_logout`). Password login is unchanged.
- **The kill switch ends the platform two-factor exemption for every session (SEC-P2).** Since 0.2.0, an SSO session that started before the kill switch was turned on kept the VIP Platform's two-factor exemption, although the docs said the platform enforces two-factor authentication on every session while the kill switch is on. Now, while the kill switch is on, `Security\custom_sso_for_platform_2fa()` answers `wpcom_vip_use_custom_sso` with `false` for every session: an existing SSO session, the SSO sign-in request itself, and a site-wide exemption that an earlier callback returned. It answers `false` rather than leaving the decision to the platform, which would fall back to whether WP Simple SAML has a configuration. Sessions are not signed out: an administrator who signed in with SSO and has no second factor is restricted until the kill switch is off or a second factor is set up. Nothing changes while the kill switch is off.
- **Status reports no configuration while the kill switch is on (SEC-P1).** A `wpsimplesaml_config` filter that the site adds at priority `PHP_INT_MAX` after VIP SSO loads runs after VIP SSO's kill-switch filter and keeps its configuration, so `wp vip-sso status` printed `config_present yes` and `config_valid yes` next to `kill_switch ON (SSO disabled)`. No SSO request succeeded that way, because every one is refused. `Preflight\build_config()` now builds no configuration while the kill switch is on, without running the filter chain, so `wp vip-sso status` shows `config_present no` and `config_valid no`, and the `vip-sso/status` ability returns `configured` and `valid` as `false`. Preflight already skipped every check after `kill_switch`. `Security\saml_auth()` also returns no php-saml instance to VIP SSO's own callers while the kill switch is on.

There is deliberately no settings screen field for `VIP_SAML_WANT_ASSERTIONS_SIGNED`: turning off a signature requirement takes a deploy or an environment variable change, like the kill switch.

### Added

**New command: `wp vip-sso preflight` (`src/preflight.php`, `src/class-cli.php`)**

- Grades a site's SSO readiness check by check, each `pass`, `warn`, `fail`, or `skip`, as a table or as JSON (`--format=json`), and exits 1 when any check fails so a deploy pipeline can gate on it. Fifteen checks: kill switch, config build and php-saml validation (which also warns when `VIP_SAML_IDP_METADATA_XML_PATH` is set but ignored, because no file exists there or it is not a local file path, while SSO works from other settings), config sources, IdP signing certificates (parse and expiry, every rotation certificate, `--expiry-warn-days`, default 30), IdP endpoints, SP endpoints (the ACS URL is the one the plugin serves, with a warning rather than a failure for an ACS URL at upstream's custom SSO Base URL, which names the host when it is not this site's, and a failure when that base is not `https://` outside local development, carries a user name or password, or is not an absolute URL), SP keypair, signature policy (fails when the final settings turn php-saml strict mode off, which disables its signed-assertion, destination, audience, and conditions checks; warns when debug is on), crypto posture (report-only: the signature and digest algorithms, encryption requirements, `VIP_SAML_REQUIRE_AES_GCM`, unsolicited response rejection, and how the IdP is trusted; warns only on SHA-1 signing, digests, or certificate fingerprints, never fails), role map (with VIP Dashboard sync on, also every role the Dashboard role map can assign: a missing role fails, and an administrator-level role beyond the `org:admin` and `app:admin` defaults warns), forced SSO against VIP Support access, VIP Support access, the platform 2FA exemption, VIP Dashboard sync freshness, and the back-channel logout index.
- Catches failure modes the config pipeline tolerates silently: an SP certificate without its key (or the reverse), a `VIP_SSO_CONFIG` that is not an array, a role map naming a role that does not exist, a `VIP_SAML_ROLE_MAP` (or, under Dashboard sync, `VIP_SAML_DASHBOARD_ROLE_MAP`) that is not valid JSON and is therefore ignored, a group or default role that grants an administrator-level role (`manage_options`, `edit_users`, `promote_users`, `manage_network`, `manage_network_users`, `manage_network_options`, `activate_plugins`, `install_plugins`, `upload_plugins`, `edit_plugins`, `install_themes`, `edit_themes`, or Super Admin), another callback on `wpcom_vip_use_custom_sso` that can restore the site-wide 2FA exemption, and legacy `VIP_SAML_*` server environment variables on a VIP environment.
- Read-only by construction and by test: no option, transient, user meta, or cron write, and no HTTP request. It never prints a key, token, certificate body, or other secret value, and URL and path settings (SP and IdP URLs, entity IDs, the custom SSO Base URL, the IdP metadata path) follow one redaction rule: a value with an `@` anywhere, or `%40`, `＠` (U+FF20), `﹫` (U+FE6B), or an encoded `@` (`%2540` and deeper percent-encoding, `&#64;`, `&#x40;`, or `%u0040`), shows only its `http://` or `https://` scheme and `[redacted]`, never a guessed host, and a custom SSO Base URL with one fails `sp_endpoints` without naming a host, and otherwise a query string or fragment shows as `?[redacted]` or `#[redacted]`; certificate subject, issuer, serial, and dates are reported. Cost does not grow with users or sites (roles judged by name, the NameID index by its status option, no `switch_to_blog`). The signature check reads the effective `wantAssertionsSigned` from php-saml's validated settings, so it follows whatever default the config pipeline applies.
- Table output removes control characters and terminal escape sequences from check messages, which can carry administrator-controlled text such as group names; JSON output escapes them.
- The checks live in `WPVIP\SSO\Preflight\run()`, free of WP-CLI, so the `vip-sso/preflight` ability below returns the same report.
- **One bad setting fails one check.** A value a `vip_simple_saml_settings` filter puts where text belongs (an object or a list as a URL, certificate, or key) fails only the check that reads it, naming the field, instead of stopping the command with exit status 255 or printing PHP warnings. A check that throws fails alone with `This check could not run` and the class name in `detail.error_class` (never the error message), and a settings filter that throws fails `config` the same way; every other check still runs. Table output shows invisible characters (bidirectional-text controls, zero-width characters and joiners, Unicode line separators, Hangul fillers) as a visible code point such as `<U+200B>`, so a look-alike group name is visibly different; JSON keeps the exact text. A throwing `home_url` or `wpsimplesaml_network_activated` filter no longer escapes the run, and a value php-saml cannot read prints only its class, never its message. A fault in the plugin's own code reads as an internal error instead of pointing at customer filters. Redaction is one deliberate rule instead of host-shape guesses, which closes every remaining shape, including a short all-digit password before a host with no dot, and an `@` in a path or query no longer shows the text after it as the host. The docs state what preflight cannot see: a filter that behaves differently during a real sign-in.

**New ability: `vip-sso/preflight` (`src/abilities.php`)**

- The preflight checks for AI agents and other Abilities API clients (WordPress 6.9+), such as through an MCP server. Returns exactly the report `wp vip-sso preflight --format=json` prints. One optional input, `expiry_warn_days` (0 to 3650, default 30); any other input is refused. Read-only, not destructive, and idempotent, so its REST run endpoint answers `GET` only. A report with failing checks, including the kill-switch report, is a result, not an error.
- Same gate as `vip-sso/status`, now one shared function: `manage_options`, or `manage_network_options` when SSO runs network-wide, so a subsite administrator cannot read network-tier configuration through either ability. Anonymous REST access is refused.

### Changed

- **Refused sign-ins answer 400, not 500.** During the `/sso/verify` sign-in, a `wp_die()` that sets no status of its own (upstream's refusal of a missing, unparseable, or unsigned response, such as `The Assertion of the Response is not signed and the SP requires it`) now answers HTTP 400 instead of WordPress's default 500, from every die handler including JSON and XML, so an identity provider misconfiguration no longer shows up as a burst of 5xx in platform monitoring. Message text is unchanged on both paths, explicit statuses are kept (403 for a replayed response or a VIP Support account), and errors outside the sign-in, such as `Invalid SSO settings`, stay 500. The die-handler wrapper is now `Security\sign_in_die_handler()` (was `mask_encrypted_sign_in_errors()`); no vendor files change.
- **A message that does not parse has its own audit reason.** It was logged as `saml_transform_refused`, the same event as a refused XPath transform. It is now `slo_request_rejected` with `reason` `malformed_xml`, so `saml_transform_refused` means only a transform refusal.
- `wp vip-sso status` and the `vip-sso/status` ability now build and validate the configuration through the same function preflight uses, instead of two copies of it. Their output is unchanged, with six exceptions:
  - A `wpsimplesaml_config` filter that returns something other than an array, `false`, `null`, or a `WP_Error` now reads as no configuration, as it already did in preflight, and the error names the type it returned: `a wpsimplesaml_config filter returned string, not an array.` Before, it read as configured, and the error was PHP's type error text, which included a server file path; an object without array access stopped the command with a fatal error. The preflight `config` check gives the same reason.
  - A user name or password written into a URL setting is now redacted in both status surfaces, by the same function preflight uses: the IdP and SP entity IDs, the ACS URL, the IdP sign-in URL row, and the ability's `dashboard.idp_entity_id`. Before, the status ability returned it over REST.
  - The `vip-sso/status` ability accepts a call with no input at all, such as a REST run with no request body, the same as an empty object. Before, core refused it as input that is not an object.
  - `wp vip-sso status` table rows go through the same `terminal_safe()` as the preflight table: control characters and terminal escape sequences are removed, and invisible characters are shown as `<U+XXXX>`. Values such as an entity ID, an error message, or the VIP Dashboard identity provider name can come from a filter or the Dashboard.
  - A URL value a settings filter supplies as something other than text (an object, an array, a bool) is shown as its type only, such as `(array)` or `(ArrayObject)`, in both status surfaces. Its `__toString()` is never called, so an object cannot print a credential URL, and neither a throwing `__toString()` nor an object without one ends `wp vip-sso status` with a PHP fatal. An object where the `sp` or `idp` section belongs shows `-` (or `''` in the ability). Before, the ability returned a non-string value as it was, so an array holding a credential URL reached its JSON whole.
  - While the kill switch is on, both report no configuration, whatever a `wpsimplesaml_config` filter returns (SEC-P1, under Security).

### CI

- **Weekly upstream drift check** (`.github/workflows/upstream-drift.yml`, `bin/check-upstream-drift.php`, `composer drift`). Fails the scheduled run when the newest `onelogin/php-saml` in the humanmade line (what `humanmade/wp-simple-saml`'s locked constraint resolves to) or overall (installable on the repo's PHP floor) allows `robrichards/xmlseclibs` ^4, which fixes the 3.1 transform and RSA-1.5 classes by default, and says whether that version is reachable without a humanmade change. Also fails, once per event, when php-saml ships a release above the PHP floor or `humanmade/wp-simple-saml` tags a release newer than the locked one. Probes pin exact php-saml versions in a throwaway Composer project, so an older release with an open-ended constraint cannot report a downgrade as drift. Record a decision in `.github/upstream-drift.json` and the run goes green until the next new event. Runs on schedule and by hand only, never on push or pull request. Playbook: `docs/CVE-RESPONSE-PLAYBOOK.md`, "Upstream drift".
- **Drift check and CI hardening.** The drift check now exits 2 with an `::error` line, not a PHP fatal (exit 255), when `composer.lock` holds a php-saml constraint with unexpected characters, and fails with exit 2 on an unknown key in `.github/upstream-drift.json`, so a typo such as `php_saml_acks` is never a silent non-acknowledgement. Upstream text in the job summary can no longer turn into a link: the `:` of `scheme://`, the `.` after a standalone `www`, and every `@` are encoded, so neither URLs nor email addresses (bare, `mailto:`, `xmpp:`) link. The visible text is the same and version strings are unchanged. Every action in `ci.yml` and `upstream-drift.yml` is pinned to a commit SHA with a tag comment, Dependabot now proposes `github-actions` bumps weekly, every checkout sets `persist-credentials: false`, and `ci.yml` runs with a `contents: read` token.

### Tests

The unit suite (`composer test:unit`) has 1,843 tests, up from 286 at 0.4.2, with no failures or errors. Signed assertions: `tests/AssertionSignatureWrappingTest.php` (12 tests) runs real php-saml `Response::isValid()` against the settings `Config\harden()` builds for a site with no SP keypair, covering a response signed only at the response level and XML signature wrapping variants with schema validation on and off; `tests/ConfigTest.php` (112 new, 140 in all) covers the keypair-less defaults, every false and ignored value on every layer, the configuration audit events, each filter layer that turns signing off or back on, the late-filter observer, per-site audit lines, and every local and non-local form of `VIP_SAML_IDP_METADATA_XML_PATH`, multibyte paths included. Preflight: `tests/PreflightTest.php` (504 tests) covers every check's pass, warn, and fail paths, the code layer named in `signature_policy` (including a removed key, and a late filter that removed a key an earlier layer set false), every administrator-level capability (user, network, plugin, and theme), secret hygiene over every secret-typed key in `integration.json`, redaction across URL shapes and fields (lookalike and encoded at signs included), the no-write guarantee across six site shapes, and the metadata path guard through the real hooks with a local listener that proves no connection; `tests/bootstrap.php` gains `delete_option`, `set_transient`, `wp_remote_get`, `wp_remote_request`, and `get_role` shims, and every write or outbound shim records its call. Abilities and status: `tests/DiagnosticsAbilitiesTest.php` (76 tests) covers registration, both input and output schemas (every object node survives core's property lookup), the shared gate on single site and network mode, the ability's report against the command's, `wp vip-sso status` and the status ability against their previous code across eight configuration states, the reason for six kinds of non-array configuration, URL redaction in every status field, terminal-safe status rows, and non-string values a settings filter supplies (an object whose `__toString()` returns a credential URL or throws, an object without one, an `ArrayObject`, an array, and an object in place of a config section), shown as their type only, with no `__toString()` call and no fatal, and both status surfaces reporting no valid configuration while the kill switch is on, even with a late `PHP_INT_MAX` configuration filter (with the kill-switch-off control); `tests/StaticGuardsTest.php` allows exactly the two read-only abilities. Sign-in and logout: `tests/SecurityTest.php` (28 new) covers the kill switch revoking the platform 2FA exemption for an existing SSO session, the sign-in request, and an earlier site-wide exemption (with the kill-switch-off control), the 400 status and its die-handler cases, the fixed sign-in refusal codes, the 253-character forward host cap, and the redirect-binding `slo_rejected` codes with a genuinely signed message; `tests/SoapLogoutWrappingTest.php` (50 tests, all new: 29 for the SOAP logout signature fix, listed below, and 21 that cover the `wantMessagesSigned` regression with and without an SP keypair, the `IssueInstant` bound, the processed-bytes check and its source order, root signature `URI` forms, empty bodies, `malformed_xml`, the request-ID store, and exact `slo_rejected` codes with no php-saml text); `tests/KillSwitchTest.php` (19 tests) covers the kill switch: every `/sso/` request refused with 503 and one `kill_switch_blocked` line naming the action only, the refusal first on each action hook, a late config filter at a lower priority that cannot supply a config (with the kill-switch-off control), a config filter at `PHP_INT_MAX` registered after VIP SSO, whose config survives the chain while every SSO action is still refused and VIP SSO's own readers see no SSO, forced SSO's redirect unhooked, no logout request to the identity provider, and password login untouched; `tests/SecretHygieneTest.php` also scans `log_once()` and `soap_logout_refused()` calls in full, across lines. Upstream drift: `tests/UpstreamDriftTest.php` (147 tests) covers the check's decision logic, the constraint and acknowledgement-key errors, and job-summary link encoding against recorded Composer and git output, with no network. Docs: `tests/DocsDriftTest.php` (6 tests) holds the audit-log events table to the events `src/` writes and back, the sign-in and logout refusal codes to the codes the code can return, the e2e README to the spec files, and every tracked text file to the customer-name denylist; `tests/DocsDenylistTest.php` (3 tests) covers the denylist itself; `tests/IntegrationContractTest.php` (1 new, 7 in all) holds the `integration.json` abilities and WP-CLI lists to the code. Acceptance tests written from each change's requirements, in `tests/Acceptance/` (598 in all): 22 for the SOAP logout signature fix, 106 for the drift check (the real script against stub `composer` and `git` executables), 59 for signed assertions, 120 for preflight, 28 for refused sign-ins, 195 for preflight robustness and redaction, 33 for the preflight ability, and 35 for the SOAP logout follow-ups. End to end (43 spec files, not counted above): `assertion-signing-default.spec.js` and `acceptance-pa-002-assertion-signing.spec.js` flip a Keycloak client to sign the response only and check refusal by default, the override, and the `no_signed_assertion` audit code; `malformed-response.spec.js` and the new `acceptance-pa-007-refused-sign-in-status.spec.js` check 400 refusals; `cli-and-abilities.spec.js`, `acceptance-pa-003-preflight.spec.js`, `status-ability-idor.spec.js`, and the new `acceptance-pa-009-preflight-robustness.spec.js` and `acceptance-pa-011-preflight-ability.spec.js` run preflight, the abilities, and status on the default, kill-switch, UI-config, and multisite instances, check that a run changes no option or cron event within 20 queries and 2 seconds, and that any status ability input is a 400; `acceptance-pa-011-preflight-ability.spec.js` also checks the REST paths a real caller takes (an administrator cookie without a nonce gets 401, an editor with an application password 403, a POST 405, and the administrator's 200 carries `Cache-Control: no-store`); `kill-switch.spec.js` installs a late `wpsimplesaml_config` and `wpsimplesaml_force` filter on the kill-switch instance and checks that `/sso/login`, a genuine signed IdP-initiated response, single logout over both bindings, metadata, and `?sso=` all answer 503 with no session or account, and that password login still works.

SOAP logout signature fix: `tests/SoapLogoutWrappingTest.php` adds 29 regressions, and `tests/Acceptance/` adds 22 acceptance tests written from the fix's requirements. Both run the attacks against the real vendored php-saml and xmlseclibs, under strict settings. The security review's proof of concept, which reproduces both attacks on 0.4.2, is refused by this release. The end-to-end suite has no new attack spec, so attack coverage is at the unit level plus that proof of concept. The existing `slo-backchannel` spec still drives Keycloak's real SOAP client, so a genuine back-channel logout is checked end to end, and `signature-transform-dos` now expects the uniform fault text.

### Docs

New `docs/guides/roll-out.md`, a customer-agnostic rollout runbook (who does what, configuration with `WPVIP_SSO_*` environment variables, metadata exchange, reading every preflight check, a test plan, a kill switch drill, forcing SSO, a production cutover checklist, rollback, and moving from another SAML plugin including WP Simple SAML used directly), and new `docs/guides/preflight-ability.md` for the `vip-sso/preflight` ability, listed in the guides index. `docs/guides/wp-cli.md` documents `preflight` (options, every check, exit status, JSON fields, the single redaction rule, example) and `index-name-ids`, and points `status` and both ability guides at that rule. `docs/guides/audit-log.md` documents `config_value_ignored`, `assertion_signing_disabled` with its filter names, `strict_mode_disabled`, one row per sign-in refusal event with every fixed `error` code, a new "Sign-in refusal codes" section listing every php-saml code that can be logged, `slo_rejected` codes, the SOAP logout reasons `malformed_xml`, `processed_bytes_mismatch`, `stale`, `issued_in_future`, `bad_issue_instant`, `no_request_id`, and `replayed`, and two new limitations: configuration lines do not stop code that hides a change, and code that supplies its own configuration while the kill switch is on is not hardened. `docs/guides/certificates.md` (signature policy no longer depends on the keypair, how to turn it off and why not to), `configuration-reference.md` (the local metadata path rule), `configure-identity-provider.md` (a limitation on SOAP logout request IDs), `vip-dashboard-sync.md` (an identity provider that signs only the response is refused), `troubleshooting.md` (the `No Signature found` advice and the logout `error` field), and `troubleshoot-sign-in.md` (the unsigned-assertion error, and 400 for refused sign-ins). `docs/DESIGN.md` now says sign-in validates with the configuration the `wpsimplesaml_config` chain builds, and that the kill switch turns off VIP SSO's configuration, not code that supplies one. `docs/CVE-RESPONSE-PLAYBOOK.md` gains "Upstream drift" (what a red run means, who is notified, how to acknowledge), `tests/e2e/README.md` has a row for every spec, and the README lists `composer drift` and the weekly workflow.

For the SOAP logout fix, `docs/guides/audit-log.md`, `configure-identity-provider.md`, `certificates.md`, `configuration-reference.md`, and `troubleshooting.md` cover the SOAP logout requirements and the new audit fields.

### Upgrading

- **Encrypted NameIDs on SOAP logout are refused.** An identity provider that encrypts the NameID in SOAP logout requests now gets the uniform fault. On 0.4.2 the same request returned success and ended no session, so no working logout is lost. Have the identity provider send a plain NameID in SOAP logout requests, or use the HTTP-Redirect binding, which still accepts encrypted NameIDs on sites with an SP keypair.
- **One fault text replaces several.** The faultstrings `No SAML message found in the SOAP body.`, `The logout request uses a signature transform this site does not accept.`, `The logout request signature is missing or invalid.`, and php-saml's validation errors are gone. Update any monitoring that matched them. The reason is in the audit log instead.
- **New audit fields and events.** `slo_request_rejected` has new `reason` values `no_message` and `encrypted_name_id`, and a `detail` field with `reason` `unsigned_or_invalid_soap_signature`. `slo_sessions_ended_via_soap` now records `"signature":"root_bound"`. Any SOAP logout refusal can carry `php_warnings`. A SOAP request with no message in its body is now audited; it was not before. Read more in `docs/guides/audit-log.md`.
- **Interim mitigation, for a site that cannot update yet.** At the edge or in a web application firewall, block every request to the logout endpoint (the path `/sso/sls` and the query form `?sso=sls`) except a GET with no request body. That blocks every POST. The HTTP-Redirect binding's logout is a GET with no body, so it keeps working. Blocking only POST is not enough, because the site reads a SOAP envelope from the body of any method, a GET or PUT included. Matching on a SOAP content type is not enough either, because the site detects SOAP from the request body. Removing the SOAP logout URL from the identity provider's configuration is not enough either, because an attacker posts to the site directly. The kill switch (`WPVIP_SSO_KILL_SWITCH`) also closes the endpoint, but it turns off SSO. After deploying this release, remove the block, and restore the SOAP logout URL at the identity provider if it was removed.
- **The kill switch now blocks every SSO endpoint.** While `WPVIP_SSO_KILL_SWITCH` (or `VIP_SAML_KILL_SWITCH`) is on, `/sso/login/`, `/sso/verify/`, `/sso/sls/`, `/sso/metadata/`, any other path under `/sso/`, and the `?sso=` query forms answer 503 with `Single sign-on is turned off on this site.` instead of 500 with `Invalid SSO settings. Contact your administrator.`, and each refusal writes a `kill_switch_blocked` audit line. **Who is affected:** a site whose own code supplies an SSO configuration through a `wpsimplesaml_config` filter after VIP SSO's: SSO stops while the kill switch is on, as the kill switch always promised. Update any monitoring that matched the old 500 or its text for a kill-switched site. Password login is unchanged, and so is everything once the kill switch is off.
- **Every site now requires the identity provider to sign the assertion.** Until now, `wantAssertionsSigned` was on only for sites with an SP certificate and key (`VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY`). Most sites have neither, so they accepted a response whose assertion was unsigned as long as the response itself was signed. **Who is affected:** a site with no SP certificate and key whose identity provider signs only the response. After this update, every sign-in there fails with `"invalid_response" ("The Assertion of the Response is not signed and the SP requires it")`. The fix is on the identity provider: turn on assertion signing for the site's SAML application. The one-line override, for when that can't happen right away, is `define( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', false );` in `vip-config.php`, or the `WPVIP_SSO_WANT_ASSERTIONS_SIGNED=false` environment variable on VIP. Sites with an SP certificate and key already required signed assertions and see no change.
- **Refused sign-ins answer 400, and their audit lines carry codes.** A sign-in the site refuses, such as an unsigned assertion or a missing `SAMLResponse`, now answers HTTP 400 instead of 500, so a monitoring alert keyed on 5xx from `/sso/verify` stops firing for identity provider misconfigurations; watch 4xx or the `sign_in_response_refused` audit line instead. The `error` field of `sign_in_response_refused`, and of `slo_rejected` (with `reason` next to `errors`), now holds a fixed code such as `no_signed_assertion` or `wrong_issuer`, never php-saml's text: update any log search or detection rule that matched the text. The codes are listed in `docs/guides/audit-log.md`, "Sign-in refusal codes".
- **`VIP_SAML_IDP_METADATA_XML_PATH` must be a file on the server.** A value that starts with a URL scheme or PHP stream wrapper, in any case (`https://`, `ftp://`, `phar://`, `file://`, `data:`), is now ignored, the same as a path with no file, and so is a value with a control character, leading whitespace or an invisible character, or invalid UTF-8, and each request writes one `config_value_ignored` audit line naming the setting. Before, VIP SSO passed the value to PHP's file functions, so an `ftp://` value opened a network connection on every request that built the SSO configuration. **Who is affected:** a site whose setting holds a URL instead of a path. **Fix:** deploy the metadata file with the site's code and set its absolute path (`/srv/idp.xml`, not `file:///srv/idp.xml`), paste the metadata on the settings screen, or set the `VIP_SAML_IDP_*` values. Run `wp vip-sso preflight`: the `config` check names the ignored value.
- **An identity provider that retries a SOAP logout request with the same `ID` gets a fault on the retry.** The first attempt already ended the user's sessions, so nothing is lost, but the retry writes a `replayed` audit line. Identity providers that send each logout request once, such as Keycloak, see no change. A SOAP logout request without `NotOnOrAfter` must also be sent within 23 hours 56 minutes of its `IssueInstant`, and its `IssueInstant` must not be more than three minutes ahead of the site's clock.
- **Run the preflight after updating.** `wp vip-sso preflight` reports the site's readiness check by check without changing anything; the `signature_policy` check shows whether signed assertions are required and where that setting comes from. It exits 1 when a check fails, so a deploy pipeline can gate on it. Read more in `docs/guides/roll-out.md`.
- **Nothing to do for the upstream drift check.** It runs only in this repository's CI, on a weekly schedule or by hand, and is not part of the plugin. A fork that keeps `.github/workflows/upstream-drift.yml` gets the scheduled run; record decisions in `.github/upstream-drift.json` as `docs/CVE-RESPONSE-PLAYBOOK.md` describes.

## 0.4.2 - 2026-09-28

A security release. It closes xmlseclibs 3.1's RSA-1.5 decryption oracle on encrypted assertions, and the related oracles two independent adversarial reviews found around it, and adds an opt-in AES-GCM requirement. **Sites that accept encrypted assertions, or that run cross-site delegation, should update.**

**Security (`src/security.php`, `src/namespace.php`)**

- **RSA-1.5 key transport is refused on encrypted assertions.** xmlseclibs 3.1, which php-saml still requires, decrypts with whatever key transport the message names, and RSA-1.5 (PKCS#1 v1.5) makes each decryption attempt a padding oracle (Bleichenbacher) that can recover the key of a captured encrypted assertion. The sign-in screen now accepts only RSA-OAEP and refuses anything else before any private-key operation. It does this on the response and inside the decrypted assertion, where an `EncryptedID` could carry a victim's RSA-1.5 key inside an assertion the attacker encrypted with OAEP. The screen decrypts with its own OAEP-only code instead of php-saml's `Response` constructor, which would decrypt that inner key. xmlseclibs 4.0 denies RSA-1.5 by default; this closes the gap until php-saml can use it.
  The screen parses the response exactly as php-saml does (its own non-strict base64 decoding and `Utils::loadXML()`) and resolves keys through xmlseclibs' own lookup. An earlier draft that imitated them could be skipped (a foreign-namespace `EncryptedAssertion`, a stray character in the base64, `<!DOCTYPE` inside a comment) or steered away from the key actually used (a nested `EncryptionMethod`, an `EncryptedKey` in another namespace). The independent review that found those also found the rest of this list.
- **Sign-in refusals are uniform, in every response format.** Every refused sign-in response now shows the same message with status 400, whatever the cause: bad key transport, failed decryption, unsafe signature transform, or, for encrypted responses, any later validation failure that php-saml would have described in detail. That holds for JSON and XML responses too, which an `Accept` header selects and which used to return php-saml's error text with status 500. The page no longer tells a prober how far decryption got. The reason goes to the audit log as `sign_in_response_refused`. Tampered CBC ciphertext that xmlseclibs 3.1 unpads to an empty string also gets the uniform refusal; it used to cause a fatal error (500).
- **Redirect-binding logout checks the signature before php-saml touches the message.** In strict mode php-saml's `LogoutRequest::isValid()` decrypts an `EncryptedID` before it checks the redirect binding's signature, and the error came back verbatim, so an unauthenticated request could use the SP key as a decryption oracle. `/sso/sls` now verifies the signature first, with the same inputs php-saml uses, and shows a fixed message.
- **No forwarding a sign-in to a `.local` host nobody allowed.** Upstream's cross-site delegation forwards the SAMLResponse, before it is used, to any host ending in `.local`, and the target comes from a login link's `redirect_to`. mDNS answers `.local` names on a shared network, so someone there could receive another person's valid sign-in. Outside local development, a `.local` target now has to be allowed explicitly, like any other host. A response being forwarded is also no longer decrypted on the way through, so "forwarded" versus "refused" can't be used as an oracle; the target site screens it.

**New setting**

- **`VIP_SAML_REQUIRE_AES_GCM`** (`WPVIP_SSO_REQUIRE_AES_GCM` on VIP, default off) refuses encrypted assertions whose content isn't encrypted with AES-GCM, before decrypting. With AES-CBC, an altered ciphertext still decrypts, and how long a refusal takes can hint whether it came out as well-formed XML. That timing residual remains even with the uniform refusals above. AES-GCM detects any alteration first. Turn it on once the identity provider encrypts with AES-GCM. Some can't: Keycloak 26.0 always uses AES-128-CBC for SAML.

**Docs:** `docs/guides/certificates.md` states the RSA-OAEP requirement and how to read a refused sign-in; `docs/guides/multisite.md` covers `.local` delegation targets.

## 0.4.1 - 2026-09-28

A security release. It fixes a forced-SSO bypass and a pre-auth denial of service, plus the other findings of a security review (2026-09-28) of everything that changed since the 0.3.0 pre-release review. Each fix was confirmed by an independent verification pass and is covered by a test that fails on the earlier code. The review also checked the plugin against the MiniOrange SAML incident (CVE-2026-61979, CVE-2026-15981): neither reproduces. **Sites that force SSO, or that are reachable by untrusted clients (all of them), should update.**

**Security fixes (`src/security.php`, `src/users.php`, `src/namespace.php`)**

- **Forced SSO could be bypassed with Jetpack's "Log in with WordPress.com".** Jetpack SSO handles `wp-login.php?action=jetpack-sso` itself and sets the auth cookie without reaching `wp_authenticate`, where forced SSO sends users to the IdP. With the Jetpack SSO module on, any user with a linked WordPress.com account signed in without the IdP, including one the IdP had offboarded. That action is now refused (403) while SSO is forced, with the same kill switch and `vip_sso_allow_alt_auth_when_forced` opt-out as application passwords and XML-RPC.
- **Replay records expired while php-saml still accepted the assertion.** Records lasted until the SubjectConfirmationData `NotOnOrAfter`, but php-saml accepts for 180 s of clock drift past that, and until the Conditions bound. When an assertion carries several bearer confirmations, it also accepts the first one still valid. An hourly purge in that gap let a captured response sign in again. Records now last until 60 s past php-saml's real acceptance end, with no one-day cap. An assertion that nothing bounds is refused.
- **Pre-auth denial of service through signature transforms.** xmlseclibs 3.1, which php-saml still requires, applies a signature Reference's transforms while checking the digest, and php-saml does that before verifying the signature, so on the sign-in and SOAP logout endpoints the transforms were unauthenticated input. An XPath filter transform costs time quadratic in the document size: an 81 KB SOAP logout request took 20 s of CPU and a 41 KB sign-in response 3.5 s before being refused, enough for a handful of requests to tie up a site's PHP workers. Any transform other than enveloped-signature and the canonicalization methods is now refused (400) before php-saml runs, including inside an encrypted assertion (anyone can encrypt to the SP's certificate). xmlseclibs 4.0 refuses XPath transforms by default; this closes the gap until php-saml can use it.
- **Deferred network-role fan-out could restore removed roles.** A fan-out queued on cron (large networks) kept running after a later sign-in moved the user to per-site roles or to no mapped roles. And a job still applying old roles could overwrite or delete the target a newer sign-in had just queued. Both brought back the higher roles on the sites the job reached. Sign-ins now claim the target before applying it, jobs check that they still own it before every site and release it with a compare-and-delete, and any mapping that isn't network-wide cancels the queue.

**Hardening**

- `Update URI: false` in the plugin header, so wordpress.org can never offer a different plugin that claims the `vip-sso` slug as an update.
- CI runs `composer audit` on every push and weekly. A CVE in php-saml or xmlseclibs, where signature verification lives, is never seen by slug-based plugin scanners.
- `tests/SignatureConfusionTest.php` attacks both SAML bindings with the MiniOrange CVE classes (HMAC keyed with the IdP's public certificate; `openssl_verify()` returning -1) and acts as a tripwire on php-saml's algorithm allowlist and strict `=== 1` checks.

## 0.4.0 - 2026-09-25

**Settings can be set from VIP Dashboard environment variables (`src/namespace.php`, `src/admin.php`)**

On VIP no setting could be delivered from the VIP Dashboard. The platform reserves the `VIP_` prefix, so no `VIP_SAML_*` name could be created as an environment variable, and VIP SSO read environment variables with `getenv()`, which never sees Dashboard variables. That included the kill switch, which is meant to be flippable without a deployment.

- **Every setting now also has a `WPVIP_SSO_*` name** (`VIP_SAML_KILL_SWITCH` becomes `WPVIP_SSO_KILL_SWITCH`), read with `vip_get_env_var()` on VIP and `getenv()` elsewhere.
- **Nothing existing changes.** The `VIP_SAML_*` constants and `VIP_SSO_CONFIG` are unchanged and take precedence. A server environment variable under the old `VIP_SAML_*` name still works.
- **The settings screen names the source.** It shows which source locked each field (the constant, the `VIP_SSO_CONFIG` key, or the environment variable), and so does the kill switch notice.

## 0.3.0 - 2026-09-25

This release follows the first load test of VIP SSO (a VIP-shaped local stack, `tests/load/`: sign-in storms, 1M users, 5,000-site networks, a 45-minute soak). Every failure it found is fixed below, and every fix was re-measured under the load that found it. It also carries five security fixes from a code-level review of everything since 0.2.0.

**Security fixes from the pre-release review (`src/security.php`, `src/dashboard.php`, `src/abilities.php`)**

- **Pre-auth XXE on SOAP single logout.** The SOAP logout endpoint parsed unauthenticated request bodies with entity substitution on (`LIBXML_NOENT`), before any signature check, so an external entity could read a local file and internal entities could expand without limit. Entity substitution is off on that parse and on the reply envelope; `LIBXML_NONET` stays. Legitimate SOAP logout is unchanged.
- **Forged logout responses signed users out.** The redirect-binding logout endpoint refused unsigned LogoutRequests but not unsigned LogoutResponses, and a response also ends the session, so any link to `/sso/sls?SAMLResponse=<a Success response>` logged the visitor out (cross-site request forgery). Responses now need the same signature as requests.
- **Forced SSO could be bypassed with application passwords or XML-RPC.** Forced SSO was enforced only on the interactive login form, so on a `VIP_SAML_FORCE` site an application password still authenticated to the REST API: for example, an offboarded user whose IdP access was revoked, or anyone avoiding IdP-enforced MFA. Application passwords and XML-RPC are now off while SSO is forced (the kill switch lifts it; the `vip_sso_allow_alt_auth_when_forced` filter is the deliberate opt-out). Sites without forced SSO are unchanged.
- **The VIP Dashboard client followed redirects with its API token.** Requests carry `VIP_SAML_DASHBOARD_TOKEN`, an organization-scoped VIP Public API token, as a Bearer header, and WordPress re-sends headers to a redirect target, even on another origin. Redirects are now refused (`redirection => 0`) and reported as `api_redirected`, without echoing the token.
- **The status ability showed network settings to subsite admins.** On a network install, `vip-sso/status` answered any user with `manage_options`, so a subsite-only administrator could read network-level SSO configuration they cannot manage. In network mode it now requires `manage_network_options`.

**Plugin version reported correctly (`vip-sso.php`, `bin/build.sh`)**

The `VERSION` constant was still `0.1.0` in 0.2.0, so the Dashboard API User-Agent and the telemetry `plugin_version` reported 0.1.0. It now matches the release, and `bin/build.sh` refuses to build when the header and the constant disagree.

**Back-channel logout finds the account by an indexed key (`src/security.php`, `src/class-cli.php`)**

A SOAP logout looks the account up by its NameID. That lookup matched `_vip_saml_name_id_hash` by value, and core doesn't index `usermeta.meta_value`, so every logout read the row of every user who had ever signed in: 0.92 s per logout at 1M users, and a collapse at 5 logouts a second (load test S4). Each sign-in now also writes the hash as the meta key of its own row (`_vip_saml_nid_<sha256>`), which core's `meta_key` index finds directly. A changed NameID removes the user's old key.

- **Users who signed in before this version** get the key from a background migration: a cron step every minute, 20 s each, walking user IDs in blocks of 1,000. `wp vip-sso index-name-ids` runs it to the end now. Until it finishes, the old by-value lookup stays as a fallback, so no logout is missed.
- **After the migration** the by-value lookup never runs again, including for NameIDs that match nobody.

**Network-wide roles on large multisite networks (`src/users.php`)**

With role mapping on a multisite, every sign-in set the mapped role on every site of the network, inside the sign-in request. Load testing (`tests/load`, S3) measured it:

- **First sign-ins and group changes** took about 4 ms and 6 queries per site. That's 4 to 6 s at 1,000 sites. At 5,000 sites the request ran past the 60 s limit and was killed, leaving the user's roles set on some sites and not others.
- **Every later sign-in** still switched to every site, even with nothing to change: 0.7 s at 5,000 sites.

Now:

- A sign-in applies roles for up to 3 s (filter `vip_sso_network_roles_inline_seconds`). The rest is recorded in user meta and finished by a cron job (`vip_sso_apply_network_roles`) that resumes where it stopped. A partial state is always recorded and completed, never left silently. Deferrals are audited as `network_roles_deferred`.
- A later sign-in skips the sites entirely when the user's roles and the network's sites are unchanged since the last complete pass. Any outside change to the user's roles or memberships (a site admin's edit, another plugin, WP-CLI) clears that record, so the next sign-in still reverts it. The IdP stays authoritative.

**Per-request cost: the VIP Dashboard snapshot is no longer read on every request (`src/admin.php`, `src/dashboard.php`)**

Load testing (`tests/load`, S7) found two ways ordinary requests paid for the Dashboard snapshot:

- **Every wp-admin screen** called `Dashboard\status()` to decide whether to show the VIP Dashboard field. That deserialized the whole snapshot, 369 KB at 5,000 members, to read one boolean: about 2.5 ms and 376 KB per page, even on sites with sync off. It now calls `Dashboard\is_enabled()`.
- **Every request on a synced site** loaded the per-member role index along with the IdP settings, because they were one option and `config_source()` backs `env()`. The index now has its own non-autoloaded option (`vip_simple_saml_dashboard_roles`), read only at sign-in, and the snapshot keeps a `roles_count`. A snapshot stored before this change still works until the next sync splits it.

**Replay protection: atomic and durable (`src/security.php`), security fix**

Accepted assertion IDs were recorded in a site transient: a read, then a write. Load testing (`tests/load`, S5) found two ways through it:

- **Concurrent copies:** the same sign-in response posted 8 times at once was accepted more than once for 62 to 97 of 100 responses, because every copy read "not seen" before any wrote.
- **Eviction:** on VIP a site transient lives only in memcached. Under memory pressure the records were evicted (0 of 50 survived) and all 50 old responses were accepted again.

The record is now an options-table row on the main site, claimed with `add_option()`, whose insert is decided by the unique index on `option_name`. Exactly one copy wins, and no cache eviction can remove the record. Rows are autoload off, kept until the assertion's `NotOnOrAfter` (at least a minute, at most a day), and removed hourly by core's `delete_expired_transients( true )` (cron hook `vip_sso_purge_replay_records`). Records from the old transient store are still honoured until they age out, so upgrading opens no window.

**VIP Support access under forced SSO (`src/support.php`, `src/admin.php`)**

Forced SSO sent every `wp-login.php` request to the customer's IdP, which locked VIP Support out: support accounts are created by the platform (`wp vipsupport create-user`, the vip-support mu-plugin) and sign in with a password through the Automattic proxy, and the IdP has never heard of them. A new **VIP Support access** checkbox on the settings screen (default on; `VIP_SAML_ALLOW_VIP_SUPPORT` overrides it) lets exactly that path through:

- only on requests VIP's edge marks as Automattic-proxied (`A8C_PROXIED_REQUEST`); anything else still goes to the IdP;
- only for active, verified VIP Support accounts, judged by the vip-support mu-plugin itself; any other account with a correct password gets "password sign-in is only available to VIP Support";
- application passwords and XML-RPC stay closed under forced SSO, proxied or not;
- every support sign-in and refusal is written to the audit log (`vip_support_login`, `vip_support_login_refused`).

Also closes the reverse direction: a SAML assertion can no longer be matched (by email) to a VIP Support account, active or not, so an IdP cannot hand out a support account's access (`saml_into_support_refused`, 403).

**Role mapping: new rows no longer default to Administrator (`src/admin.php`)**

- The role select in the Role mapping table had no empty option, so a blank row, and every row Add mapping created, preselected the first assignable role, Administrator. An admin who typed a group and missed the dropdown mapped that group to Administrator. Rows now start on "Select a role", and a row saved with a group but no role is not saved and is reported.
- Role mapping works without JavaScript: the table always ends in one blank row. Fill it and save to add a mapping; clear a group and save to remove one. Add mapping and Remove only show when scripts run.

**WCAG 2.2 AA fixes (audit findings F1 to F10)**

- Every VIP SSO control has a real label: `label_for` on Group attribute, Default role and Single logout URL, `<label for>` on the profile attribute fields, and helper text and lock notes tied to controls with `aria-describedby` (F2, F3).
- Role mapping rows have per-row names ("IdP group, row 2", "WordPress role, row 2"), locked rows included; Remove is named per row ("Remove mapping for CMS-Editors"); the table has a caption and an "Actions" header for screen readers (F1, F9).
- Remove is a core secondary button instead of a low-contrast delete link (F7). After Remove, focus moves to the next row, the previous row, or Add mapping; Add mapping focuses the new row (F8). The last row can be removed.
- Saving no longer shows "Settings saved." while dropping data: a role mapping row with no role, a role that cannot be assigned, or a duplicate group is reported as a settings error. On Network Settings the errors show on the next screen (F5).
- Upstream's SSO Configuration fields get labels from this plugin (`label_for` set on `admin_init`, vendor untouched) (F4), and pasted IdP metadata that single sign-on cannot use is reported at the save (F6).
- The cross-site delegation page on multisite is now a document with a language, a title ("Continuing sign-in"), visible text, and a Continue button when JavaScript is off (`src/delegation.php`) (F10).
- New e2e spec `accessibility.spec.js` runs `@axe-core/playwright` (WCAG 2.0 to 2.2 A/AA) on every settings variant, wp-login.php, the error pages and the delegation page, plus label, focus and save-error checks. `bin/check-upstream-contract.php` covers the upstream ids and hooks these fixes rely on.

**Settings screen fixes (`src/admin.php`)**

- A role map locked by `VIP_SAML_ROLE_MAP` now disables its Remove buttons and Add mapping button along with the inputs. Remove kept its red delete-link styling while disabled, and Add mapping was hidden, so the locked table did not read as locked.
- The Role mapping help text said users get the mapped role "on their first login". Roles are applied on every SSO sign-in while role management is on. The text now says so, shows for a locked table too, and says the mappings are not applied when `VIP_SAML_MANAGE_ROLES` turns role management off.
- The VIP SSO section description pointed at the SSO Configuration section "above". It renders below, on Settings > General and on Network Settings.

## 0.2.0 — 2026-09-11

**Project renamed: VIP Simple SAML → VIP SSO**

Plugin slug (`vip-simple-saml` → `vip-sso`), PHP namespace (`WPVIP\SimpleSaml` →
`WPVIP\SSO`), composer package (`wpvip/vip-simple-saml` → `wpvip/vip-sso`), WP-CLI
command (`wp vip-saml` → `wp vip-sso`). Anyone on 0.1.0 needs to update deployment
paths and any scripted `wp vip-saml` calls. Deliberately **not** renamed: the entire
`VIP_SAML_*` env var/constant family (a config-format break, not a project-identity
one) and upstream's own `HumanMade\SimpleSaml` namespace, which isn't ours to rename.

**Single logout URL setting (`src/admin.php`, `src/config.php`)**

`VIP_SAML_IDP_SLO_URL` and pasted IdP metadata both had a path to configure single
logout, but a UI-configured IdP with no pasted metadata had no way to set one. Adds
a "Single logout URL" field to the settings screen, using the same env-then-option
fallback as every other UI-backed field, and applied in both the fully-env-configured
IdP path and the pasted-metadata overlay path.

**The wp-login.php SSO link now follows the site's own styling (`src/login.php`)**

Upstream renders the link as `<div style="padding:8px; background: #fff;
text-align: center;"><a id="login-via-sso">`. On a stock login screen that is
unremarkable. On a site that has themed its login page it is a white slab with
an unstyled hyperlink in it, and because the background is an inline style it
beats anything the site enqueues on `login_enqueue_scripts` without
`!important`. Reported against a dark-themed login screen, where it is exactly
as conspicuous as it sounds.

Upstream exposes filters for whether the link shows and what it says, and none
for its markup, so this replaces the callback rather than filtering it. Same
`plugins_loaded` priority 20 and the same reason as the existing
`map_user_roles()` displacement: upstream's `bootstrap()` has to have run first.

- The link now carries core's `button button-large` classes plus a
  `vip-sso-login-button` hook class, and **no colour of its own**. It inherits
  core's button styling on a stock install and the theme's on a themed one,
  which is what "follows the local scheme" has to mean for a plugin that
  deploys to many sites.
- The only CSS added is geometry (full width, spacing), attached to core's
  `login` handle so a theme enqueued afterwards can still override it.
- `vip_sso_login_button_classes` lets a site promote the link to the primary
  action without fighting specificity by ID.
- `wpsimplesaml_log_in_link` and `wpsimplesaml_log_in_text` are both still
  honoured. Dropping the first while swapping renderers would have turned the
  link back on for every site that had hidden it, which is a security-posture
  regression wearing a styling fix's clothes.
- `id="login-via-sso"` is unchanged: it is upstream's published hook and sites
  target it.

One latent upstream bug fixed on the way past: `login_message` is a **filter**,
and upstream's callback echoes the link and returns nothing, so
`echo apply_filters( 'login_message', $message )` discarded whatever earlier
callbacks had put there. Core's own "check your email" notice was among the
casualties. This renderer appends and returns.

**VIP Dashboard config source (`src/dashboard.php`)**

An organization that has already configured SAML SSO for the VIP Dashboard has a working
identity provider on record. This module reads that record from the VIP Public API so a
WordPress site becomes a second service provider of the same trust root, instead of a
second, separately configured one. The customer configures Okta once.

- IdP entity ID, SSO URL, and signing certificates (primary and rotation secondary) sourced
  from the organization's `IdentityProvider`; `Organization.enforceSSOAccess` mirrored onto
  forced SSO for wp-admin.
- VIP organization roles (`admin`/`member`/`viewer`) and application roles
  (`admin`/`write`/`read`) mapped to WordPress roles, scoped to this site's app.
  `VIP_SAML_DASHBOARD_ROLE_SOURCE` chooses whether they defer to the IdP group map
  (`fallback`, the default) or replace it (`authoritative`). Fixed before release: with
  no `VIP_SAML_DASHBOARD_APP_ID` configured, application roles from every app the user
  can reach in the org are now excluded entirely rather than passed through unscoped -
  an unrelated app's `admin` role could otherwise grant WordPress Administrator here.
- `wp vip-sso sync` refreshes on demand; an hourly cron event does it unattended. Dashboard
  state is reported by `wp vip-sso status` and the status ability.

Three constraints the module is built around, each with tests that fail if it stops holding:

- **Authentication never depends on the Public API.** Every read on a login path uses a
  stored snapshot; the only code that opens a socket runs on cron or from WP-CLI. A Dashboard
  outage degrades authorization to last-known-good and leaves logins working. The snapshot is
  an option, not a transient, so it goes stale rather than evaporating.
- **Read-only.** Queries only, never mutations. WordPress is not a writer to an organization's
  identity records.
- **Below env, above the UI.** Precedence is now
  `kill switch > env/constants > VIP Dashboard > settings screens > defaults`.

A user with no VIP role assignment contributes nothing and keeps whatever the IdP mapping
gave them: an absent record is not evidence that somebody should be demoted, and a stale sync
must never be the reason an account loses access.

Requires `VIP_SAML_DASHBOARD_SYNC`, `VIP_SAML_DASHBOARD_TOKEN`, and
`VIP_SAML_DASHBOARD_ORG_ID`. Entirely inert without them.

## 0.1.0 — 2026-09-02

First release. Standalone WordPress plugin (not Integration Center bound), wrapping
`humanmade/wp-simple-saml` (vendored, pinned, never forked) with a VIP-hardening layer.

**Core SSO**
- SP-initiated login via the real `humanmade/wp-simple-saml` flow, config delivered through
  `VIP_SSO_CONFIG` (or per-key `VIP_SAML_*` constants), the wp-admin settings screen, or
  pasted IdP metadata, in that precedence order, kill switch aside.
- Role mapping from IdP group attributes to WordPress roles, including multisite network/per-site
  syntax and network superadmin grant/revoke.
- **Role re-sync on every login**, not just account creation — a group change at the IdP takes
  effect the next time the user signs in, without waiting for a new account to be provisioned. An
  explicit empty mapping (the group attribute was sent, nothing matched) revokes superadmin; a
  missing attribute revokes nothing, to avoid a lockout from an IdP misconfiguration.
- Kill switch (`VIP_SAML_KILL_SWITCH`) with no in-band bypass — recovery is an environment variable
  set outside WordPress, not a WordPress-side toggle.

**Security hardening**
- Assertion replay protection: every accepted assertion ID is recorded until its `NotOnOrAfter`; a
  repeat is refused with 403. Neither php-saml nor upstream tracks this on their own.
- Single logout, both directions and both bindings: HTTP-Redirect (the browser front channel) and
  SOAP (the server-to-server back channel Keycloak defaults to, and how an administrator ending a
  session from the IdP console reaches the SP). Upstream advertises the SLO endpoint in SP metadata
  but never implements it; this plugin does. A persistent NameID-to-account index backs the
  back-channel case, which carries no browser session to read a NameID from.
- Encrypted assertions: decrypted automatically once an SP key is configured; enforcement is
  opt-in via `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED`.
- Platform 2FA interplay: VIP's own forced-2FA code exempts an entire site from enforcement once
  this plugin has a working config. This plugin narrows that exemption to sessions that actually
  authenticated through SAML; password sessions on the same site are enforced exactly as they would
  be without this plugin.

**Diagnostics**
- `wp vip-sso status` WP-CLI command and a matching read-only Abilities API ability, both
  secret-free.
- Structured audit logging (login, provisioning, kill-switch state, replay/SLO rejections) and VIP
  Telemetry events, PII-free.

**Testing**
- 91 PHPUnit tests.
- 42 Playwright end-to-end specs against a real Keycloak IdP and six real WordPress instances,
  running VIP's actual platform mu-plugins (`Automattic/vip-go-mu-plugins-built`), not a stand-in
  for them — covering login, role re-sync, kill switch, force mode, multisite, replay, cross-site
  delegation, IdP-initiated login, live certificate rotation, encrypted assertions, single logout
  in both directions, real forced-2FA interplay, telemetry, and CLI/Abilities diagnostics.

**Packaging**
- `composer run build` produces a ready-to-install zip (`dist/vip-sso-<version>.zip`) for
  installing without git or Composer.

**Not covered:** the SAML artifact binding (neither php-saml nor this plugin supports it). A formal
VIP security review is still outstanding before positioning for Public Sector customers.
