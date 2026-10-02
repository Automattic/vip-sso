# Security self-review (2026-09-01, findings resolved same day)

**This is a code-level self-review, not the "mandatory security review before PubSec positioning" DESIGN.md's rollout plan requires.** That's a formal process this repo hasn't gone through - whoever runs it at VIP should treat this as a starting point (a shorter list to work from), not a substitute. Findings below, most to least concerning. Everything not listed - input escaping in `admin.php`, capability checks on the settings screens, secret handling (SP key never persisted, never logged), CSRF (nonce via `check_admin_referer`/core's Settings API) - was checked and is solid; only writing up what's actually worth a second look.

## Second pass (2026-09-22)

**Dashboard API token followed redirects (moderate).** `Dashboard\graphql()` sent `VIP_SAML_DASHBOARD_TOKEN` as `Authorization: Bearer` through `wp_remote_post()` with no `redirection` argument, so WordPress's default of five hops applied, and WordPress re-sends request headers to a redirect target across origins. The default target is VIP's own API; reaching it needs something able to shape that API's responses, or `VIP_SAML_DASHBOARD_API_URL` pointed at a redirector. What would leak is the token itself, which the query-only allow-list does not constrain. **Fixed:** `redirection => 0` and a named `api_redirected` refusal. `tests/DashboardCredentialRedirectTest.php`. This is the only outbound call in the VIP layer.

## Findings

### 1. Superadmin is not revoked if role mapping resolves to nothing (real edge case, inherited + now more relevant)

`Users\apply_mapped_roles()` (and upstream's original `map_user_roles()`, which this ports) returns early if the role-mapping filter produces an empty result:

```php
$roles = array_unique( array_filter( $roles ) );
if ( empty( $roles ) ) {
    return; // nothing happens - including no revocation
}
```

If a user was previously granted `superadmin` via an IdP group, and a later login resolves to *no* matched group and no `default_role` configured, superadmin is **not** revoked - the function just no-ops. This existed in upstream's logic before this session's work, but it mattered less when role mapping only ran once, at creation. Now that `reapply_roles_on_login()` re-runs this on every login (this session's fix for the creation-only gap), an admin has a reasonable expectation that removing someone from the superadmin-granting IdP group actually revokes it on their next login - and in this specific misconfiguration (no `default_role` set), it silently doesn't.

**Not a code bug to fix reflexively** - always revoking on empty-role-result would be a real behavior change from upstream's semantics, worth its own design decision, not a drive-by patch. **Recommendation:** document it. Anyone using group-based superadmin grants should always set an explicit non-superadmin `default_role`, so "no group matched" resolves to something rather than nothing. **Done, and then resolved in code:** the empty-result case now revokes superadmin when the IdP sent the group attribute and nothing mapped (`Users\revoke_superadmin_on_explicit_empty()`); an absent attribute still revokes nothing, deliberately. `docs/CONFIGURATION.md`, Step 4, documents the distinction.

### 2. The role-resync shim depends on `wpsimplesaml_match_user`'s *calling contract*, which the upstream-contract check doesn't verify

`bin/check-upstream-contract.php` confirms the hook name `wpsimplesaml_match_user` still exists textually in a new upstream version. It does **not** confirm upstream still calls it unconditionally on every authentication, with the same argument order, before the same set of things - i.e., the actual behavioral contract `Users\reapply_roles_on_login()` depends on. If a future upstream version changes when or how this filter fires (a legitimate thing to do, since as far as upstream's own contract is concerned it's a user-matching filter, not a role-resync hook), the role-resync shim could silently stop firing, or fire at the wrong time, without CI ever going red.

**Recommendation:** add a canary test that isn't just "does the hook exist" but "does calling `get_or_create_wp_user()` against a fixture SAML response for an *existing* user actually invoke `wpsimplesaml_match_user` with attributes, before deciding new-vs-existing." That's real behavioral coverage, not just a string-presence scan. **Done, partially:** `bin/check-upstream-contract.php` now requires `wpsimplesaml_match_user` and checks the two dispatch sites keep their order in `inc/namespace.php` (whitespace-tolerant, failing rather than passing when a site cannot be found). Still a static check, not the behavioural fixture test described above.

### 3. `VIP_SAML_ALLOWED_HOSTS` has no format validation

`Security\allowed_hosts()` split the env var on commas and merged it straight into the cross-site SSO delegation allowlist with no normalization, so a full URL pasted instead of a bare host silently never matched. **Done:** each entry is now normalized through `wp_parse_url( $entry, PHP_URL_HOST )`, with `tests/SecurityTest.php` covering it.

## What's solid (checked, not just assumed)

- **Secrets:** `VIP_SAML_SP_KEY` never touches the database or logs; `class-cli.php`'s `wp vip-sso status` reports presence (`sp_cert_configured: yes/no`) never values. `src/telemetry.php` sends counts and booleans only, explicitly no SAML attributes.
- **CSRF:** the non-network settings screen rides core's Settings API nonce; the network screen explicitly calls `check_admin_referer( 'siteoptions' )`.
- **Role escalation via the UI:** `sanitize_settings()` validates every submitted role against `array_keys( get_editable_roles_safe() )` - `get_editable_roles()` never returns the `superadmin` pseudo-role, so the point-and-click table structurally cannot be used to self-grant superadmin. Only the JSON/env/GOOP-config path can reach the multisite `network`/`sites` syntax that includes it - and that path is ops-controlled, not end-user-writable.
- **Trust boundary on `$attributes`:** every place `$attributes` (SAML attributes) flows into role/user decisions, it arrives after `process_response()`'s `$saml->isAuthenticated()` check has already passed - i.e., after php-saml's signature verification. Role mapping trusts the configured IdP, which is the correct trust boundary for an SSO plugin, not a gap.
- **Kill switch cannot be shadowed:** confirmed `VIP_SAML_KILL_SWITCH` is excluded from `config_key_map()`, so the new `VIP_SSO_CONFIG` single-constant delivery path (added this session) cannot accidentally override it. Traced the full `env()` call path to verify this, not just read the comment claiming it.
- **XSS:** every admin-screen output uses `esc_html`/`esc_attr`/`esc_url`; the one inline `<script>` block (`field_role_map()`'s add/remove-row JS) interpolates no server data into the script body.

## What this review did not cover

- The vendored `humanmade/wp-simple-saml` / `onelogin/php-saml` code itself - out of scope (never edited, contract-pinned; auditing it is Human Made's and the OSS community's job, not this repo's).
- Anything requiring a live IdP or running WordPress instance (this was static code review only).
- Formal threat modeling against the IC handoff / GOOP delivery path, since this repo has never actually run through that pipeline yet.

### 4. No assertion replay protection (upstream / php-saml)

**Finding:** php-saml checks signature, audience, `Destination` and the `NotBefore`/`NotOnOrAfter` window, but keeps no record of assertions it has already accepted, and upstream adds none. A `SAMLResponse` captured in transit (or from a browser's history/devtools) and posted again to the exact ACS URL within the assertion's validity window (Keycloak's default is minutes) was accepted a second time and opened a second session. The e2e replay test had been passing only because it posted to `/sso/verify/` with a trailing slash, which php-saml refused on the `Destination` check; posted to the real ACS URL the replay succeeded.

**Done, in code:** `Security\reject_replayed_assertion()` on `wpsimplesaml_match_user` at priority 5 (upstream applies that filter only after `processResponse()` succeeded, before any sign-in) records every accepted assertion ID until its `NotOnOrAfter` and dies with 403 on a repeat. An empty assertion ID fails closed.

**Revised 2026-09-24 after load testing.** The first implementation stored the record in a site transient, which had two holes, both measured by the load harness (`tests/load`, scenario S5):

- **Race:** it read and then wrote. When one response was posted 8 times at once, 62 to 97 of 100 responses were accepted more than once.
- **Eviction:** on VIP a site transient lives only in memcached. Under memory pressure 0 of 50 records survived, and all 50 old responses were accepted again.

The record is now claimed with `add_option()` in the main site's options table. The unique index on `option_name` means only the insert that created the row returns true, so concurrent copies can't all pass. The row is in the database, so no cache eviction can drop it. Expired records are removed hourly by core's `delete_expired_transients( true )`, and records from the old transient store are still honoured until they age out.

### 5. The platform exempts the whole site from forced 2FA once this plugin is configured

**Finding:** VIP's `two-factor.php` treats a truthy `\HumanMade\SimpleSaml\instance()` as "custom SSO in use" and skips forced two-factor for every request on the site, password logins included. Found by running the real mu-plugins in the e2e stack; the earlier fixture had modelled the opposite (a double challenge) from the public docs. `docs/2FA-INTERPLAY.md` was wrong and is rewritten.

**Done, in code:** `Security\custom_sso_for_platform_2fa()` on `wpcom_vip_use_custom_sso` exempts only sessions that authenticated through SAML (flag stored in the session token at sign-on); every other session gets the platform's normal enforcement. An earlier callback's decision passes through. Proven by `2fa-interplay.spec.js` against the real platform code: SAML administrator keeps full access, password administrator on the same site is downgraded, kill switch leaves enforcement to the platform, the documented off-switch still works.

### 6. Telemetry events were never accepted by the real Tracks layer

**Finding:** the platform's Tracks event validation rejects events with no user identity, and it derives identity from the current user. Both of this plugin's events fire during the SAML sign-on request, before a current user exists, so with the real library every event was silently dropped (the stub used until now accepted anything). Not a security finding as such, but the CVE playbook's "login telemetry" instrumentation did not exist in practice.

**Done, in code:** `Telemetry\record_as_user()` records each event under the user it concerns and restores the previous context. Proven by `telemetry.spec.js`, which now captures the real library's HTTP request to Tracks.

### 7. Single logout advertised, never handled (upstream)

**Finding:** upstream's SP configuration declares a `singleLogoutService` at `/sso/sls`, so every IdP configured from the SP metadata is told to send LogoutRequests there. Upstream registers no handler for the `sls` action; the request fell through to a normal page render. An IdP-side sign-out (the user logging out of Okta, Entra, or Keycloak, or an administrator terminating their session, which is nearly always a back-channel/SOAP call, not a browser redirect) left the WordPress session alive while the IdP recorded the session as ended.

**Done, in code:** `Security\action_sls()` serves the endpoint over the HTTP-Redirect binding: a LogoutRequest must carry a signature (refused with 400 otherwise, before php-saml parses it; php-saml validates a signature only when one is present), is validated against the IdP certificate, ends every session token of the user it names, and is answered with a LogoutResponse. A LogoutResponse closing an SP-initiated logout lands on the home page. `Security\single_logout_at_idp()` sends the IdP a LogoutRequest when a SAML session logs out of WordPress. With an SP key configured, logout messages are signed. Proven by `logout.spec.js` and `slo-idp-initiated.spec.js` against Keycloak, including a forged unsigned request.

**Done, in code (SOAP back channel added 2026-09-01):** php-saml itself has no SOAP support, and more significantly its own `LogoutRequest::isValid()` / `LogoutResponse::isValid()` only ever check a signature delivered as the HTTP-Redirect binding's detached query parameter - an embedded `<ds:Signature>`, which is how SOAP-bound messages are signed, is never checked by upstream's validation at all. `Security\process_soap_logout()` validates the embedded signature itself via `Utils::validateSign()` before anything else runs. **Amended (finding 8):** that first check verified the first signature anywhere in the message, not one bound to the `LogoutRequest`, which made it bypassable. Since the fix it verifies only a signature on the `LogoutRequest` root (`Security\verified_root_signature()`). **A real defect was caught building this**, worth recording: `validateSign()` returns `false` for a signature made with the wrong key rather than throwing (it throws only for structural problems - no Signature node, tampered content); an early version of this code only checked for a thrown exception and never inspected the boolean return, which would have accepted a LogoutRequest signed with any attacker-controlled keypair. A unit test signing with a deliberately wrong key catches this class of bug going forward. Since a back-channel request carries no browser session to fall back on, a persistent NameID-to-account index (`Security\index_name_id()`, hashed, populated at every SAML sign-on) resolves the account regardless of NameID Format. Proven against Keycloak's real SOAP client in `slo-backchannel.spec.js`: an administrator ending a session from the IdP side (the Keycloak admin API's own session-termination call, no browser involved) ends the WordPress session; a forged unsigned SOAP request is refused and ends nothing.

**Residual:** the SAML artifact binding is not supported (neither php-saml nor this plugin); an IdP requiring artifact resolution cannot use this SP. Session tokens are destroyed for the named user across all devices on any successful logout, front or back channel, which is the semantics the IdP asks for.

### 8. SOAP logout signature not bound to the LogoutRequest root (security review, 2026-10-01)

**Finding:** `Security\process_soap_logout()` called `Utils::validateSign()` with no XPath, so xmlseclibs verified the first `ds:Signature` anywhere in the message, and nothing checked that this signature covered the `samlp:LogoutRequest` that was then processed. php-saml's `LogoutRequest::isValid()` never checks an embedded signature (only the HTTP-Redirect binding's detached `Signature` parameter), so that unbound check was the only one. Any IdP-signed element can sit schema-validly in `samlp:Extensions` (`##other`), so an attacker could wrap the signed `saml:Assertion` from their own sign-in into a LogoutRequest they wrote. The endpoint treats any request whose body carries a SOAP envelope, whatever the method, as a SOAP logout, on every site with SSO configured, whether or not the IdP has a SOAP logout URL. Two findings, both confirmed with a proof of concept against the real vendored php-saml 3.8 and xmlseclibs 3.1.5:

- **Decryption oracle (critical).** With a root-level `saml:EncryptedID`, `isValid()` decrypted attacker-chosen ciphertext with the SP private key (php-saml forces RSA-1.5 key transport there), and its error text came back verbatim in the SOAP faultstring: 200 for well-formed ciphertext, 400 with a decryption error for a corrupted one, plus raw openssl and libxml warnings with `display_errors` on. Needs `VIP_SAML_SP_CERT` and `VIP_SAML_SP_KEY`.
- **Forced logout (high).** The same wrap with a plain `saml:NameID` of the attacker's choice ended every WordPress session of that user. No SP key needed.

**Affected:** 0.2.0, 0.3.0, 0.4.0, 0.4.1, 0.4.2 (`process_soap_logout()` landed in `1beeedd`, 2026-09-01). Not affected: the HTTP-Redirect logout (`action_sls_redirect()`, whose detached signature covers the whole message and is verified before php-saml parses it) and the sign-in screen (php-saml's root-bound `RESPONSE_SIGNATURE_XPATH`). **Fixed in:** 0.5.0. The fix was planned as a patch release and ships in 0.5.0 instead.

**Done, in code:**

- `Security\verified_root_signature( $dom, $root_xpath, $idp_data, &$failure )` accepts only a signature bound to the message root, in this order: the root is the expected element with a non-empty `ID` (`wrong_root`); exactly one `ds:Signature` is a direct child of the root (`no_root_signature`, `multiple_root_signatures`); its `SignedInfo` has exactly one `Reference`, whose `URI` is empty or `#` plus the root `ID` as xmlseclibs itself parses it (`reference_not_root`); no other element has `ID` or `Id` equal to the root `ID` (`duplicate_id`); then `Utils::validateSign()` with the root XPath returns strictly `true`, with certificate arguments built as php-saml's `Response::isValid()` builds them, rotation certificate included (`signature_invalid`, also for any exception). The first four steps do no RSA work. The root XPath is a parameter so the sign-in path can reuse it.
- Any XML Encryption element (`xmlenc` or `xmlenc11` namespace) or any `EncryptedID` in a SOAP logout is refused before signature work (`encrypted_name_id`). Nothing is decrypted on this path. This loses no working behavior: on 0.4.2 a genuine request with an `EncryptedID` returned success and ended nothing, because `end_sessions_named_in_request()` read the NameID without a key.
- Every refusal returns one SOAP fault (`SOAP_LOGOUT_REFUSED`, via `soap_logout_refused()`); the cause goes only to the audit log. All work runs under `libxml_use_internal_errors( true )` and a scoped error handler that counts and swallows warnings and notices (`php_warnings` in the audit line), restored in a `finally` block.
- With `wantMessagesSigned` on, php-saml refused every genuine SOAP logout because it looks only for the redirect binding's detached signature. `isValid()` now runs on a clone of the settings with that flag off, and only after the root-bound signature verified. The original settings object is untouched, and a tripwire test fails if php-saml's `Settings` changes shape.

**Regression tests:** `tests/SoapLogoutWrappingTest.php`, 29 tests on the real vendored libraries under strict settings: the proof-of-concept attacks inverted (wrapped assertion, signature moved to the root but still referencing the assertion, wrapped well-formed and corrupted `EncryptedID` with byte-identical replies and no SP key use), every `detail` value, the rotation certificate, `wantMessagesSigned`, no output with `display_errors` on, error handling restored, php-saml errors kept server-side, no NameID, ciphertext, or certificate in audit lines, and a 20,000-element padded request refused within 1 s. No end-to-end attack spec was added; `slo-backchannel.spec.js` still covers a genuine Keycloak SOAP logout.

**Residual:** an IdP that encrypts the NameID in SOAP logout requests gets a fault and must send a plain NameID or use the HTTP-Redirect binding. Decrypting an `EncryptedID` once a root-bound signature provably covers it is possible later, but needs a coverage proof for encrypted nodes, which this fix deliberately avoids.
