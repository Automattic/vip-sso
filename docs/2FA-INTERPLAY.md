# SSO and VIP's 2FA enforcement

What VIP's platform actually does when this plugin is installed, taken from the mu-plugins code (`two-factor.php` in `vip-go-mu-plugins`) and proven by the e2e suite, which runs that real code (`tests/e2e/specs/2fa-interplay.spec.js`). Not from the marketing docs. Since 0.17.0 the plugin can also require the second factor itself after a SAML sign-in (`VIP_SAML_REQUIRE_2FA`, off by default); that is the second half of this document. The customer-facing version is `docs/guides/two-factor.md`.

## The first answer: the IdP's MFA

Single sign-on moves authentication to the IdP, so MFA is the IdP's job, and for most sites it is enough: MFA on every sign-in to this application, with a method phishing cannot relay (security keys, passkeys). A stolen password then gets nobody in. Most "compromised SSO account" reports are a password with no MFA, or an application sign-on policy that skipped it, and the fix is at the IdP. This plugin does not check whether the IdP enforces MFA, and cannot: the authentication context in a response is whatever the IdP claims.

What the IdP's MFA does not cover, and what the opt-in WordPress second factor adds:

1. **A stolen IdP session.** The IdP issues fresh, valid assertions to every application with no new prompt. A WordPress factor is not in that session.
2. **IdP administration and help desk.** Whoever can reset or re-enroll a user's MFA at the IdP owns the account everywhere. The WordPress factor is held by WordPress.
3. **Policy gaps the site cannot see**: an app-level policy without MFA, a remembered-device or network-location exemption.
4. **Forged assertions** signed with a stolen IdP signing key. The WordPress factor is the only check left.

It is not phishing resistant (a real-time proxy can relay a TOTP code), it protects only users who have a factor, and it costs a second prompt at every SAML sign-in. Do not present it as a replacement for IdP-side MFA.

## How VIP enforces 2FA

- The Two Factor plugin is loaded on every VIP site. Enforcement applies to users who pass `wpcom_vip_two_factor_enforcement_cap` (default `manage_options`, so administrators and super admins; filterable), and customers commonly widen it with `add_filter( 'wpcom_vip_is_two_factor_forced', '__return_true' )`.
- A user in scope who has no second factor is **downgraded, not blocked**: `map_meta_cap` strips them to `read`, `level_0` and editing their own profile, and wp-admin shows the "Your account requires two-factor authentication" notice (`#vip-2fa-error`) until they set one up. Enforcement is "have a factor or be downgraded", never a challenge.
- Nobody is challenged after a SAML sign-in by the platform or by the Two Factor plugin. Two Factor's challenge hangs off the `wp_login` action, and upstream's sign-on calls `wp_set_auth_cookie()` directly and never fires `wp_login`. Turning the platform exemption off alone would downgrade unenrolled administrators and challenge nobody.
- Enforcement is off outside VIP environments unless `wpcom_vip_is_two_factor_local_testing` returns true (which is what the e2e fixture flips).

## What the platform does when this plugin is configured

`wpcom_vip_should_force_two_factor()` returns false when `wpcom_vip_use_custom_sso()` is true, and that function returns true whenever `\HumanMade\SimpleSaml\instance()` is truthy, which is exactly "wp-simple-saml has a working config". So **with this plugin configured, the platform exempts the entire site from forced 2FA: every session, including password logins when SSO is optional.** The problem is not a double challenge. It is a platform control silently switched off for the users the IdP never saw.

With the kill switch on, this plugin's callback below answers `false`, so the exemption disappears for every session and the platform enforces 2FA again. It does not leave the answer `null`: the platform would then fall back to `instance()`, which a `wpsimplesaml_config` filter at `PHP_INT_MAX` added after this plugin can still make truthy (the kill-switch config filter is best effort; see `docs/DESIGN.md`).

## What this plugin does about the exemption

`Security\custom_sso_for_platform_2fa()` answers `wpcom_vip_use_custom_sso` per session:

- while the kill switch is on, no session is exempt: an SSO session that started before the switch was flipped loses its exemption (it is not signed out), and so does a site-wide exemption from an earlier callback;
- a value decided by an earlier callback passes through, so a customer who wants the old site-wide exemption back can add `add_filter( 'wpcom_vip_use_custom_sso', '__return_true', 5 )` in client MU-plugins (revoked while the kill switch is on, like every other exemption). The plugin does not touch `wpcom_vip_is_two_factor_forced`, which stays the customer's own, visible lever;
- otherwise, with `VIP_SAML_REQUIRE_2FA` off: a session that authenticated through SAML is exempt (the IdP is the authentication chokepoint), and any other session (password login, application password, anonymous) is not, so the platform's enforcement applies to it exactly as on a site without SSO;
- otherwise, with `VIP_SAML_REQUIRE_2FA` on: **no session is exempt** (decision D9). A SAML session is treated like a password session. A user who passed the challenge has a factor, so the platform downgrades nothing. A setup session (below) has none, but the platform does not downgrade it or show its notice (`#vip-2fa-error`) either: the platform judges `current_user_can( 'manage_options' )` when the user is set, and the setup session's own `map_meta_cap` limit is already in force then, so the platform sees nobody to restrict. That is accepted: the plugin's limits are stricter than the platform's downgrade, and the user sees the plugin's own setup notice. This deviates from plan 3.3, which expected the platform to downgrade the setup session as well (verify 0.17.0 r1, V-09).

The SAML flag is stored in the WordPress session token at sign-on (`attach_session_information`), so it survives for the life of that session and cannot be claimed by a password login. The exemption answer, and the customer lever above, affect only the platform's downgrade, never the plugin's challenge.

## Two-factor after SAML sign-in (`VIP_SAML_REQUIRE_2FA`)

Opt-in, per site (network-wide in network mode). Code: `src/two-factor.php` (core, challenge, gate), `src/two-factor-setup.php` (setup sessions, setup pass), `src/class-two-factor-cli.php`. Settings: `VIP_SAML_REQUIRE_2FA` (Boolean, off), `VIP_SAML_2FA_SCOPE` (`all` or `admins`, default `all`), `VIP_SAML_2FA_UNENROLLED` (`refuse` or `enroll`, default `refuse`), each also as `WPVIP_SSO_*` and as a `VIP_SSO_CONFIG` key. A config source (`vip_simple_saml_config_source`) can turn the requirement on and set `all` and `refuse`, never the other values (`ONE_WAY_SOURCE_SETTINGS`).

### Mechanism: no WordPress session until the code passes

1. **At the ACS**, upstream's `action_verify()` calls `signon()`, which is `wp_set_auth_cookie( $user->ID, true, is_ssl() )`. `Security\attach_saml_session_flag()` (on `attach_session_information`) hands the session to `TwoFactor\hold_session()`, which decides the outcome for the user (table below) and, for a held outcome, marks the session `vip_saml_2fa_pending` and stores what the ACS would have written (NameID, format, SessionIndex) in a request global.
2. `TwoFactor\veto_pending_cookies()` on `send_auth_cookies` at `PHP_INT_MAX` destroys the token core just created and returns false, so no auth cookie is sent. The session row existed and the cookie actions had fired before this filter, so the destroy is the veto. `Security\audit_login()` and `Telemetry\track_login()` skip a held sign-in and write at completion; `Security\index_name_id()` keeps running.
3. Upstream then adds site membership and calls `wp_safe_redirect( $redirect_url )`. `TwoFactor\redirect_to_challenge()` on `wp_redirect` at `PHP_INT_MAX`, active only for a held sign-in, writes the challenge record (user meta `_vip_sso_2fa_challenge`: site, SHA-256 of the cookie secret, form and cancel tokens, expiry 600 seconds, the redirect upstream resolved from `redirect_to` or RelayState, the SAML data, the outcome), sets the challenge cookie and redirects to `wp-login.php?action=vip_sso_2fa`. A `refuse` outcome renders a 403 instead. If no record can be written, the sign-in fails closed. If upstream never reaches the redirect (a `wp_die()` during membership), nothing was written and no session exists.
4. **The challenge** (`login_form_vip_sso_2fa`, `TwoFactor\serve_challenge()`) is the plugin's own page over Two Factor's providers, not `login_html()`: its auto-submitting script fails WCAG 3.2.2. It loads the record by the cookie (`__Host-vip_sso_2fa_<blog ID>` on HTTPS, `vip_sso_2fa_<blog ID>` otherwise; `HttpOnly`, `SameSite=Lax`, `Path=/`, 10 minutes; value `<user ID>.<43 base64url characters>`), compares the secret with `hash_equals`, checks the site, the expiry, the kill switch, `required()` and `available()`, then on POST checks the one-use form token, spends it, takes one of the challenge's five attempts and calls `Two_Factor_Core::process_provider( $provider, $user, true )`, so Two Factor's rate limit and failure count stay its own. The token is spent by one `INSERT IGNORE` into the replay table (`Store\claim()`, kind `KIND_2FA_FORM`, keyed by user, challenge secret hash and token hash): exactly one request holding the token is claimed and goes on, every other is answered with the 400 page and leaves the challenge as it is. Each attempt takes the first free of five slots the same way (`KIND_2FA_ATTEMPT`, keyed by user, challenge secret hash and slot number), before the code is judged, so parallel requests cannot judge more than five codes between them. A fifth code that fails ends the challenge (one that passes completes it), and a request that finds no slot left ends it too: record and cookie deleted, `two_factor_refused` reason `too_many_attempts`, the 400 page. The counter belongs to the challenge, so a new challenge needs a new SAML assertion. If the store cannot say (table missing, query error) the request is refused with the `unavailable` page and nothing is judged. Both claim kinds expire with the challenge and are purged with the other replay rows.
5. **On success** `TwoFactor\complete()` deletes the record and cookie, adds a one-shot `attach_session_information` callback that writes `vip_saml`, `vip_saml_site`, the NameID data and `vip_saml_2fa`, `two-factor-login` and `two-factor-provider`, calls `wp_set_auth_cookie( $user_id, true, is_ssl() )`, fires `two_factor_user_authenticated` (D16), `vip_sso_two_factor_passed`, writes the `login` audit line with `two_factor` `true`, and redirects to the stored location through `wp_validate_redirect()` (fallback `admin_url()`).

The record, the cookie secret and the form token are ours, not Two Factor's usermeta nonce, so `wp-login.php?action=validate_2fa` knows nothing about them. Secrets are 32 random bytes, stored as SHA-256 only. The challenge uses no WordPress nonce (there is no user and no session); the form token is the CSRF control, and Cancel has its own token. The cookie name carries the blog ID and the record the site that wrote it, so a cookie from one site of a subdirectory network never completes on another.

### Outcome per user (`TwoFactor\outcome_for()`)

| User | Outcome |
|---|---|
| Two Factor missing, or any API method missing (`TwoFactor\REQUIRED_API_METHODS`) | `refuse`, reason `unavailable`. Fail closed, whatever the scope. (A user that cannot be loaded is `refuse` with reason `unenrolled`.) |
| Has an accepted factor (`challenge_providers()`: `accepted_providers()`, which is Two Factor's available providers less Email and Dummy, then `vip_sso_two_factor_accepted_providers`; in per-site mode on a `refuse` site also less the providers this site does not trust, below) | `challenge`, always, whatever the scope (parity with a password sign-in, D4). |
| No accepted factor, out of scope (`user_in_scope()`: scope `all`, or `admins` and `user_can( $user, wpcom_vip_two_factor_enforcement_cap )`, then `vip_sso_two_factor_user_in_scope`) | `none`: a normal SAML session marked `vip_saml_2fa_exempt`. |
| No accepted factor, in scope, mode `enroll` | `setup`. |
| No accepted factor, in scope, mode `refuse`, an active setup pass for this site | `setup`. |
| No accepted factor, in scope, mode `refuse`, no pass | `refuse`, reason `unenrolled`. |

Email is excluded because the code usually goes to the mailbox the attacker already has. The `vip_sso_two_factor_accepted_providers` result is intersected with the user's available providers, so a callback can add Email (or Dummy) back; that is site code and trusted (see accepted risks in `docs/SECURITY-REVIEW.md`).

### Per-site factor trust (`TwoFactor\note_enrollment()`, RT-P-02, PA-vip-sso-220)

Two Factor stores a user's enabled providers in network-wide user meta (`_two_factor_enabled_providers`), so a factor enabled on one site counts on every site of the network, whatever that site's own setting. In per-site mode a sibling where the option is off (or in `enroll` mode) therefore let the holder of an identity provider account enable an authenticator there and pass a `refuse` site's challenge with it, with no administrator acting (promises PoC 04). The first answer, a stamp on factors enabled without a code, could be laundered: a code passed with the stamped factor itself made the session look like one that passed a code, so removing and re-adding the factor cleared the stamp (verify r3, R3-01).

**Scope.** Tracking happens only in per-site mode on a network (`Security\is_per_site_mode()`). On a single site and in network mode there is one setting for every user of the site, so nothing is recorded and `challenge_providers()` is `accepted_providers()`; a factor set up while the option was off counts once it is on (R3-02).

**Facts kept (per-site mode).**

- User meta `_vip_sso_2fa_trust`, network-wide, one row per provider: `provider`, `sites` (site IDs that trust it) and `since` (when it was last enabled). A provider with no row was enabled before this was tracked and counts.
- Option `vip_sso_2fa_required_since` on each site: when the site entered `refuse` mode with the requirement on (`required()` and `unenrolled_mode() === 'refuse'` both true). The name is from before the rule changed. `TwoFactor\note_settings_added()` and `note_settings_updated()` (`add_option_` and `update_option_` of `vip_simple_saml_settings`) run `note_requirement_change()`, which judges the settings as they now stand, constants and environment included: in that state it adds the option (`add_option` never overwrites, so a site that stays there keeps its time); otherwise it deletes it. So `enroll` to `refuse` starts a new time, and `refuse` to `enroll` or requirement off clears it. A constant, `VIP_SSO_CONFIG` key, environment variable or config source has no save event, so `TwoFactor\sync_requirement()` runs on `init` (priority 0, every request kind) and compares the effective state (`refuse` or `off`) with the autoloaded per-site option `vip_sso_2fa_requirement_fp`: when they differ it records the time (`add_option`, first writer wins) or clears it, then stores the new state. An unchanged request reads that one autoloaded option and writes nothing. `required_since()` is a plain read and never stamps, so a time can no longer land after a factor enrolled on a weaker sibling (R4-04, PA-vip-sso-221); a failed write leaves the fingerprint unset so the next request retries, and a missing time counts no factor that has a trust row. Uninstall removes both options.

**The rule.** A site in `refuse` mode counts a provider (`challenge_providers()`, which `outcome_for()`, the challenge page, the grant check, the user-edit row, `wp vip-sso two-factor unenrolled` and `status --user` all read) if it has no row, this site's ID is in `sites`, or `since` is earlier than this site's `vip_sso_2fa_required_since`. The second rule is the roll-out grandfather: a factor enabled before the site entered `refuse` mode with the requirement on counts, including one enrolled while the site was in `enroll` mode. A factor enabled after that on a weaker sibling does not.

**Judging a write.** `enrollment_trusted_sites()` reads the sessions behind the request. A session with `vip_saml_2fa` and `vip_saml_site` equal to this site passed a code here with the provider it recorded at completion (`two-factor-provider`), and that record stands while the provider's meta is rewritten. It is not checked against the live enabled list, because Two Factor's "Reset authenticator app" disables the provider (one `update_user_meta()`), then enables it again (a second one), and in the filter of that second write its meta does not list the provider yet (R4-01). A session with only Two Factor's own login (`two-factor-login`) is judged on the enabled list, so a code from a provider this site does not count proves nothing. In both cases a session from another site trusts nothing.

**Writes.** `note_enrollment()` runs on the `update_user_metadata` and `add_user_metadata` filters (it never blocks or changes the write). For each provider newly enabled in the list (enabled or re-enabled) it replaces the row with `since` now and `sites` set by `enrollment_trusted_sites()`; for each provider removed it deletes the row.

| Sessions whose cookies authenticated the request (the tokens `Security\record_authenticating_cookie()` collected) | `sites` of a newly enabled provider |
|---|---|
| Every one passed a code on this site (`vip_saml_2fa`, or Two Factor's `two-factor-login`, with a provider that is set and not excluded) with a provider this site counts, judged before this request changes anything | this site |
| Every one is a setup session an administrator's pass allowed on this site (`vip_saml_2fa_setup_via` is `pass`) | this site (the pass is the administrator's decision) |
| Anything else: a code with a provider this site does not count, a setup session `enroll` mode allowed, a SAML session without a code, a session of another site, one that cannot be read, no session at all (WP-CLI, cron, an application password) | none |

Because the provider a code was passed with must itself be counted here, the attacker's own code from the untrusted factor proves nothing, and because a re-add is judged on the session and not on the row the removal just deleted, remove-and-add does not launder (R3-01 routes A and B). A re-add on a `refuse` site in a code session is trusted on that site only.

**Confirm.** The only other way a site is added to a row is `TwoFactorSetup\run_confirm()` (`admin-post.php?action=vip_sso_2fa_confirm`, nonce `vip_sso_2fa_confirm_<user>`), reachable only in a live pass setup session on this site (`confirmable_providers()`), for a provider this site does not count. The form carries a signed one-use token (HMAC over user, session and a random id; spent with `Store\claim( KIND_2FA_FORM )`, so replays and parallel posts lose), the session has `MAX_ATTEMPTS` code attempts in all (`Store\claim( KIND_2FA_ATTEMPT )`, taken before the code is judged), and the code is judged by `Two_Factor_Core::process_provider()`. A pass adds the site with a compare-and-swap on the stored row (`trust_add_site()`) and writes `two_factor_factor_confirmed`; a failure writes `two_factor_failed`. Any other path that adds trust from a code with an untrusted provider is a bug.

A site in `enroll` mode counts every accepted provider (trust on first use is that mode's decision) and a site with the option off counts none of this. The `two_factor` preflight check warns when per-site mode mixes `refuse` with an `enroll` or off site, because a user of a factor enabled there is unenrolled on the `refuse` site until an administrator allows setup there.

The `setup` outcome is decided again on the challenge page with today's facts (`TwoFactorSetup\serve_setup()`): a pass revoked or spent, a factor enrolled, or a scope change since the ACS ends the sign-in. Only a POST with the form token creates the session, so a prefetch cannot, and the pass is spent at that moment. The session is made by `complete()` with `vip_saml_2fa_setup` set to now plus one hour and an hour's `auth_cookie_expiration`; it carries no `vip_saml_2fa`, `two-factor-login` or `two-factor-provider`, and the `login` line has no `two_factor`.

### The setup session and the setup pass

- Capabilities (`TwoFactorSetup\restrict_setup_caps()`, `map_meta_cap` at priority 0): `read`, `level_0` and `edit_user` on oneself, by capability name exactly as the platform does, so `create_app_password` and every other capability return `do_not_allow` whatever the platform's filters do, a Super Admin included.
- `user_profile_update_errors` and `rest_pre_insert_user` refuse a new password and an email other than the account's own (`two_factor_setup_restricted`). `wp_is_application_passwords_available_for_user` is false. The profile page notice says the session ends in about N minutes and that the user signs out and in again.
- The limits read the session behind the cookie that authenticated the request: `Security\request_is_setup_session()` judges the tokens `record_authenticating_cookie()` collected on `auth_cookie_valid`, never `wp_get_session_token()`, which parses the unvalidated logged-in cookie (RT-P-01). Any validated token that is a live setup session makes the request one. A signed-in request with no validated token is one while its user holds a live setup session (a sign-in in progress is exempt). `Security\current_saml_session()` and the grant check (`session_is_two_factor()`) read the same tokens.
- A setup session is never upgraded: after the hour the gate refuses it (`setup_expired`), and nothing treats it as a two-factor session. It carries the site that started it (`vip_saml_site`) and the gate refuses it on any other site (`setup_site`, RT-P-07); a setup session with no site is refused everywhere.
- Nothing here asks who the current user is while core resolves it: `Security\user_is_resolving()` is true between the first and last `determine_current_user` callbacks, and `restrict_setup_caps()`, `request_is_setup_session()` and the application-password filter skip then (a recursion otherwise, verify r1 V-01, V-02). `restrict_setup_allcaps()` on `user_has_cap` at the last priority is a backstop: a later `map_meta_cap` callback cannot give a setup session a primitive capability back. The grant check counts `two-factor-login` only with a provider that is not excluded (Email is).
- The REST guard matches the route case-insensitively, as core does, and compares the email exactly (`strcmp`), as the profile guard does. Core dispatches each `/batch/v1` sub-request and each method-override request through `rest_request_before_callbacks`, so both reach the guard.
- The pass is user meta `_vip_sso_2fa_setup_pass` (`site`, `until`, `granted_by`): single use (`consume_pass()` deletes the exact stored value, so two concurrent sign-ins cannot both spend it), per site, 72 hours by default (`vip_sso_two_factor_setup_pass_hours`, clamped 1 to 168). Granting needs `edit_user` on the target, not oneself, and a granting session that is a two-factor session (`vip_saml_2fa` or Two Factor's `two-factor-login`); A grant by a person is also refused for a target with an accepted factor (`has_factor`) and while the site is in `enroll` mode (`enroll_mode`), as the user-edit row would not offer it; revoking needs only `edit_user`. WP-CLI (`wp vip-sso two-factor allow-setup`) acts as the environment (`by` is 0) and is held to neither rule. Refused grants write `two_factor_setup_pass_refused` with the reason.

### The session gate (second layer)

Not the control, a second layer. `Security\should_refuse_session()` is one function the four existing callers use (`determine_current_user` at 99, `set_current_user` at 99, the `init` catch-up at 0, and `auth_redirect` at 1); it asks the per-site forced-SSO rule and `TwoFactor\should_refuse_session()`. The second reads the tokens `record_authenticating_cookie()` collected and the session array core's cookie check already loaded, by design with no new query of its own (measured on `/wp-admin/` in the verify run of 2026-12-17: 51 queries with the option off and 51 with it on, so the gate adds none), and refuses, treating the request as signed out, a session that is `pending`, or SAML with no `vip_saml_2fa`, no live `vip_saml_2fa_setup` and no standing exemption (`unchallenged`), an expired setup session (`setup_expired`), a setup session on a site other than the one that started it (`setup_site`), and an exempt session whose user has since come into scope (`exempt_in_scope`). Consequences:

- Turning the option on ends every SAML session that never passed a code (D8), including sessions of users who are out of scope, who simply sign in again. Password sessions have no `vip_saml` and are never refused here.
- A SAML session from a per-site sibling where the option is off is refused on a site where it is on.
- Any session minted by a path this code missed is refused. The `init` catch-up no longer returns early on a single site while the option is on.

### Bypass surfaces

| Surface | How it is closed |
|---|---|
| wp-admin direct URL, REST with cookie and nonce, admin-ajax | No auth cookie exists until the challenge passes, and a REST nonce is tied to a session token that was destroyed. The gate refuses any pending or unchallenged SAML session. |
| XML-RPC | Not a SAML path. Closed under forced SSO; with SSO optional unchanged (Two Factor and VIP already refuse XML-RPC for users with a factor). Recommend forced SSO with this option. |
| Jetpack's WordPress.com sign-in and user tokens | Not SAML paths. Closed under forced SSO (`jetpack_sso_refused`, `jetpack_token_refused`); with SSO optional, the `vip_sso_refuse_jetpack_sso` filter and `VIP_SAML_REFUSE_JETPACK_USER_TOKENS` close them. Recommend forced SSO with this option. |
| Application passwords | Creating one needs a session; sessions need the challenge; setup sessions are refused `create_app_password`. Existing ones are a separate credential, unchanged (documented). |
| A second SAML sign-in | While pending, a new record replaces the old one (latest wins) and the old cookie no longer matches. While signed in, upstream redirects before reading the response. |
| Cookie reuse | Cookies from before the option are refused by the gate. The destroyed ACS token never had a cookie sent. The challenge cookie is not an auth cookie. |
| Single logout mid-challenge | `end_logout_sessions()` deletes the user's challenge record (per site when it narrows to `end_site_saml_sessions()`, by the record's `site`), so a code posted after the IdP logout finds none. |
| Kill switch | The challenge endpoint answers 503 (`two_factor_refused` reason `kill_switch`). No SAML sign-in happens, and records are inert. |
| Provisioning at the ACS | Account creation, role re-application, profile sync, site membership and first-login binding all happen before the challenge, from a valid assertion. Accepted: the IdP is authoritative for those. |

### Failure cases

- **Two Factor missing or its API changed** with the option on: every SSO sign-in is refused (403, "Two-factor authentication is required on this site and this sign-in could not be completed. Contact the site administrator." (the same text as for an account with no factor)), `two_factor_refused` reason `unavailable` (once per site per hour), the settings field shows an error, preflight `two_factor` fails. Recovery: the kill switch always works; `WPVIP_SSO_REQUIRE_2FA` set to `false` works only when no config key or constant decides (the preflight message names which applies, using `env_source()`).
- **Provider error**, such as the only factors being unavailable now: the user counts as having no accepted factor.
- **Expired, wrong cookie, wrong site, replayed or missing form token**: the record is deleted for an expired or replayed case, and the page says "This sign-in has expired. Sign in again." (400). A wrong cookie secret or site deletes nothing, so an anonymous request cannot void someone else's challenge. That holds with the kill switch on too: the cookie's user ID is acted on (record deleted, user named in the audit line and the action) only after its secret checks out (CH-01). A request that loses the race for a form token is answered the same page and deletes nothing, because the request that won is judging the code.
- **Lockout by failing codes on purpose**: Two Factor's backoff applies, and the challenge ends at its fifth attempt (`two_factor_refused` reason `too_many_attempts`). Two Factor's 30-failure reset (it resets the WordPress password and clears its counters, which means nothing to an SSO attacker) cannot be reached from one challenge. The cap is per challenge, so someone who holds the identity provider session can start a new challenge with a new sign-in and get five more attempts, paced by Two Factor's per-user backoff. A per-user cap across challenges is a follow-up.

### Recovery

All three work without a WordPress sign-in. The kill switch is the one that works whatever sets the requirement.

1. `WPVIP_SSO_REQUIRE_2FA=false` as a VIP Dashboard environment variable. A recognized value decides either way and locks the checkbox. **Precedence caveat:** `env()` reads `VIP_SSO_CONFIG` first, then the constant, then the environment variable, so a `require_2fa` key (which the Dashboard integration form delivers) or a `VIP_SAML_REQUIRE_2FA` constant beats the variable. Turn it off in whichever of those sets it.
2. The kill switch (`WPVIP_SSO_KILL_SWITCH`): SSO off, local login, challenge 503.
3. `wp vip-sso two-factor allow-setup <user>` for a user with no factor in `refuse` mode.

Removing one's own last factor is not blocked while the option is on; the setup pass is the recovery.

## What to tell a customer

1. **Start with the IdP.** MFA at the IdP on every sign-in, phishing resistant, is the first answer. Confirm the IdP actually enforces it; the plugin cannot.
2. **Force Redirect** (`VIP_SAML_FORCE`) with the option off: every session is a SAML session, so nobody on the site is challenged by the platform; MFA is the IdP's job.
3. **Display log-in link** (optional SSO) with the option off: SSO users are exempt; administrators who log in with a password are downgraded until they set up a second factor, as they would be on any VIP site. That is the intended behavior, not a regression to explain away.
4. **Users who had 2FA configured before SSO** are not challenged after SSO with the option off: enforcement is about having a factor, and the Two Factor plugin's own login interception runs on `wp_login`, which upstream's SAML sign-on never fires. **With the option on they are challenged**, always (scope does not matter for a user who has a factor).
5. **The option is not a silver bullet**: not phishing resistant, provisioning happens before the challenge, `enroll` mode is trust on first use, existing application passwords are untouched. Pair it with forced SSO.
6. The recurring support pattern behind this document (Zendesk #230602, "Two-factor requirement for admins when using external SSO + MFA") was a OneLogin-plugin-era report; with this plugin the platform code path is the `SimpleSaml` branch above.

## Still worth doing

If a customer widens the exemption back to the whole site, VIP's own caution applies: lock down XML-RPC (disable it, or "Elevated Security"), because removing an authentication layer without compensating elsewhere is a net regression.
