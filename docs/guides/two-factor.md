# SSO and two-factor authentication

Single sign-on (SSO) moves authentication to the identity provider (IdP), so multi-factor authentication (MFA) belongs there first. Require MFA at the IdP for every sign-in to this site, and prefer a method that phishing cannot relay, such as a security key or a passkey. Since 0.17.0, VIP SSO can also require WordPress two-factor authentication after the SSO sign-in, for the cases the IdP's MFA does not cover. It is off by default. This page covers both, and how VIP SSO works with the VIP Platform's own two-factor enforcement.

> **Prerequisites**
> - To change the settings, a user must have at minimum the WordPress Administrator role (the `manage_options` capability). On a multisite network in network mode, a user must have the Super Admin role (the `manage_network_options` capability).
> - To use the WP-CLI commands, a user must be able to run WP-CLI [through VIP-CLI](https://docs.wpvip.com/vip-cli/wp-cli-with-vip-cli/) for the environment.
> - To set VIP Dashboard environment variables, a user must have at minimum an [Org admin role or an App admin role](https://docs.wpvip.com/manage-user-access/vip-dashboard/org-roles/) for the application.

## Limitations

- VIP SSO does not check whether the identity provider enforces MFA. Confirm that with the identity provider administrator.
- Two-factor after SSO needs the Two Factor plugin, which the VIP Platform loads on every environment. While it is on and Two Factor is not available, VIP SSO refuses every SSO sign-in rather than skip the second factor. Read more in [Recover from a lockout](#recover-from-a-lockout).
- Two-factor after SSO protects only users who have a WordPress second factor, and refuses or restricts the ones who do not. It does not change password sign-ins, which the platform's own enforcement handles.
- The second factors that count are the Two Factor providers other than Email and Dummy. A one-time code from an authenticator app is not phishing resistant: a proxy that sits between the user and the site can relay it.
- The platform behavior described in the last sections of this page applies only on the VIP Platform, where the platform's two-factor enforcement runs.

## Start with your identity provider's MFA

For most sites, MFA at the identity provider is the right first answer, and it is enough on its own when both of these are true:

- The identity provider requires MFA on every sign-in to this application, with no exemption for a remembered device or a network location.
- That MFA is phishing resistant, such as FIDO2 security keys or passkeys.

A stolen password then gets nobody in. Most reports of a compromised SSO account are a password with no MFA, or an application sign-on policy that skipped MFA, and the fix for those is at the identity provider.

WordPress two-factor after SSO is defense in depth for what the identity provider's MFA does not cover:

1. **A stolen identity provider session.** Malware or a proxy that takes the session cookie after MFA gets fresh, valid assertions for every application with no new prompt. A WordPress second factor is not in that session, so the attacker stops at the challenge.
2. **Identity provider administration and the help desk.** Whoever can reset or re-enroll a user's MFA at the identity provider controls the account everywhere. The WordPress factor is held by WordPress, outside that chain.
3. **Policy gaps the site cannot see.** VIP SSO cannot tell whether the identity provider ran MFA. The authentication context in a response is whatever the identity provider claims.
4. **Forged assertions.** An attacker with the identity provider's signing key can sign an assertion for any user with no sign-in at all. The WordPress second factor is the only check left.

What it does not do, and what it costs:

- It is not phishing resistant either. A real-time proxy aimed at the WordPress challenge can relay an authenticator code.
- It adds a second prompt to every SSO sign-in. SSO sessions last as long as a WordPress "remember me" session, 14 days by default, so users see the prompt each time they sign in, not on every request.
- Enrollment and recovery of the second factor become the site's job, not the identity provider's.

If you are unsure, ask how the accounts in the incident were taken. A password-only compromise is fixed at the identity provider.

## Two-factor after SSO

With the option on, no WordPress session exists until the user passes a second factor from the Two Factor plugin. The session that the SSO sign-in creates is destroyed before the browser receives a cookie for it, so there is nothing to replay and no wp-admin, REST, or AJAX request is signed in while the challenge is open.

### How it works

1. The user signs in at the identity provider and the browser posts the response to the site, as without the option. VIP SSO checks the response, matches or creates the account, and applies role mapping, as always.
2. Instead of signing the user in, VIP SSO sends the browser to `wp-login.php?action=vip_sso_2fa` on the same site, and sets a short-lived cookie that ties the challenge to that browser. The challenge page sends no-cache headers.
3. The user enters a code from one of their Two Factor providers, on a page with a labeled field. Two Factor checks the code, with its own rate limit and failed-attempt handling, as for a password sign-in, and VIP SSO caps the attempts per challenge (below).
4. Only a passed code creates the WordPress session. It carries the same single logout data a normal SSO session has, so signing out and an identity provider sign-out request work as before. The browser goes to the page the user was heading to, such as a deep link in wp-admin that the sign-in started from.

Details:

- The challenge lasts 10 minutes from the sign-in. A user has one challenge at a time: a newer SSO sign-in replaces the older one.
- The challenge cookie is named `vip_sso_2fa_<site ID>`, with the prefix `__Host-` on HTTPS. It is `HttpOnly` and `SameSite=Lax`, and it lasts 10 minutes. It is not a login cookie and does nothing without a code. A browser that blocks cookies cannot complete the challenge and sees "This sign-in has expired. Sign in again."
- On a multisite network, the challenge runs on the site the user asked for, and the cookie and the challenge record belong to that site. The settings follow network mode or per-site mode like the other VIP SSO settings.
- Each challenge page carries a one-use form token, spent atomically: of several requests that carry the same token, at most one is checked and the others are refused, even when they arrive at the same moment. Submitting the same page twice, for example with the browser's back button, ends the challenge: the user signs in again.
- A challenge allows five code attempts, counted by VIP SSO itself on top of Two Factor's own limits. A fifth wrong code ends the challenge (a right one still signs the user in): the page says "This sign-in has expired. Sign in again.", the audit log gets a `two_factor_refused` line with the reason `too_many_attempts`, and the user needs a new sign-in at the identity provider for a new challenge. A code sent while Two Factor holds the user back after a wrong code is not checked and does not count (since 0.18.1): the page says "Too many attempts. Wait a few minutes and try again." (since 0.18.3 the same text every time, never the exact delay or a band, which would show how often the user mistyped recently), and the sign-in stays open. Two Factor's own reset after 30 wrong codes (it resets the password and clears its counters) does not end the challenge by itself, which is why this cap exists.
- **Cancel sign-in** on the challenge page ends the challenge and returns to the site's home page. It does not sign the user out of the identity provider.
- A user with more than one accepted second factor can switch between them under **Having problems?** on the challenge page.
- When the code passes, VIP SSO fires Two Factor's own `two_factor_user_authenticated` action, so logging and security plugins see the same event as a password sign-in. It then fires [`vip_sso_two_factor_passed`](hooks.md#vip_sso_two_factor_passed).
- Everything that SSO does at the response happens before the challenge: creating a new account, applying role mapping, updating names, adding the user to a network site, and binding the account to the identity. The `login` audit line and the `vip_simple_saml_login` Tracks event wait for the passed code, and the `login` line then carries `two_factor` set to `true`.

### Who is asked for a code

A user who has a second factor that counts is always asked for a code, whatever the scope. What happens to a user who has none depends on the scope and the mode:

| The user | Result |
|---|---|
| Has a second factor that counts | Challenged. |
| Has none, and is out of scope (scope `admins`, and the user is not an administrator) | Signs in as without the option. |
| Has none, is in scope, and the mode is `enroll` | Signs in to a one-hour setup session. |
| Has none, is in scope, the mode is `refuse`, and holds a setup pass for this site | Signs in to a one-hour setup session, and the pass is spent. |
| Has none, is in scope, the mode is `refuse`, and holds no pass | Refused. |

- **Scope `all`** (the default): everyone who signs in with SSO must have a second factor. **Scope `admins`**: only users who have the platform's two-factor enforcement capability on this site must. That is `manage_options` by default, so Administrators and Super Admins, and it follows the `wpcom_vip_two_factor_enforcement_cap` filter.
- The [`vip_sso_two_factor_user_in_scope`](hooks.md#vip_sso_two_factor_user_in_scope) filter can change the scope decision for a user who has no second factor.
- A user whose only second factors are of a kind that does not count, such as Email, or whose provider is not available now, counts as having none.
- With scope `admins`, a user who is out of scope when signing in is checked again on later requests. If the user becomes an administrator, the session is refused, as if signed out, and the user signs in again and is asked for a code.

### Which second factors count

Every provider Two Factor offers for the user counts except Email and Dummy. Email is excluded because the code usually goes to the mailbox that an attacker with the identity provider account already controls. Run `wp vip-sso two-factor status` to see the provider types counted on a site. The [`vip_sso_two_factor_accepted_providers`](hooks.md#vip_sso_two_factor_accepted_providers) filter changes the list. A filter can add Email back, so treat a callback that does as a decision about this risk. Read more in [Accepted risks](../SECURITY-REVIEW.md).

### Users without a second factor

Users who do not have a second factor yet are the hard part, because WordPress has nothing the person holding the identity provider account lacks. There are two modes, chosen with **Users without two-factor** on the settings screen or `VIP_SAML_2FA_UNENROLLED`:

- **`refuse`** (the default, and the recommended mode): the user is refused with "Two-factor authentication is required on this site and this sign-in could not be completed. Contact the site administrator." (the same text for every refusal, so it does not say whether the account has a factor). An administrator then allows setup for that one user, from the user's edit screen or with WP-CLI, and the user signs in once to set up a second factor.
- **`enroll`**: the user signs in to a setup session with no pass. This is trust on first use: whoever holds the identity provider account at that moment can enroll their own authenticator. Choose it only when you accept that.

**Per-site mode: which factors a `refuse` site counts.** Two Factor keeps a user's factors in network-wide user meta, so on a network where each site is its own service provider (per-site mode) a factor enabled on one site is held on every site. Without a rule, someone who holds the identity provider account could enable an authenticator on a sibling site that asks for no code and then pass a strict site's challenge with it. So in per-site mode only, a site in `refuse` mode counts a factor if either is true:

- this site trusts it: the user passed a code on this site, with a factor this site counts, when they enabled it; or an administrator's setup pass allowed the session in which they enabled it; or the user confirmed it on this site (below);
- it was set up on this site, in the setup session `enroll` mode gave, while this site read `enroll` (since 0.18.3: the factor carries this site's enroll mark, and a factor set up on a sibling site never does);
- it was enabled before this site entered `refuse` mode with the requirement on (the roll-out rule: people who set up a factor before you turned the option on, or while the site was in `enroll` mode, are not locked out).

Enabling or re-enabling a factor on any site resets who trusts it, and removing it forgets it, so removing a factor and adding it back does not make it trusted. Since 0.18.2 the same holds when a factor's secret is replaced: a new authenticator key, regenerated or added backup codes, a newly registered security key, or a new phone number for VIP's SMS provider (`_vip_two_factor_phone`) counts as setting the factor up again, judged on the session that did it, so a key set on a weaker sibling site is not trusted on a `refuse` site and the old code stops counting there. Using a backup code, a security key's counter update and a write of the same value change nothing. A provider you load yourself is watched only once you name its secret user meta on the [`vip_sso_2fa_secret_metas`](hooks.md#vip_sso_2fa_secret_metas) filter; until then a replaced secret of that provider keeps the trust the old one had, and `wp vip-sso preflight` warns about each such provider in per-site mode. Deleting a secret leaves a trust row that trusts no site, and a delete that removes nothing changes nothing. Each replacement or deletion of a secret is audited as `two_factor_secret_changed` (no secret in it), on every network mode. A factor enabled from WP-CLI or an application password session is trusted nowhere. The time that counts is when the site entered `refuse` mode with the requirement on. It is recorded when you save the settings. Since 0.18.1, for a constant, `VIP_SSO_CONFIG` key, environment variable or config source it is recorded on the first request of any kind after the change (front end, admin, cron, CLI or REST), not at someone's sign-in. Since 0.18.2 it is also recorded on the other sites of the network at the moment a user enables a factor or replaces a secret, so a change no request has reached yet is dated before the factor. That covers the sites the user is a member of first, then the other sites of the network in ID order, and stops at 100 sites in all: on a network with more, a strict site beyond that is not stamped ahead of its own first request. Only a site that reads `refuse` through the running request is stamped. A requirement that comes from a site's own code (a config source a theme or plugin registers, or a constant computed from the request) reads as off from another site, so it is left alone and judged on that site's own requests. For per-site trust to be judged on time, supply the requirement from the settings screen, a constant, `VIP_SSO_CONFIG` or a Dashboard variable.

**Switching modes.** Everyone who enrolled on this site while it was in `enroll` mode still counts after you move it back to `refuse`, because the factor they set up in that setup session carries this site's enroll mark. This holds whether you switch on the settings screen or with a constant, `VIP_SSO_CONFIG` key or environment variable, however short the `enroll` window was. A factor added on a weaker sibling, before or after the switch, carries no mark here and does not count. Moving it to `enroll` on the settings screen clears the time at once, and so does turning the requirement off there; entering `refuse` again starts a new one. Switch a site to `refuse` before the weaker sibling sites can add factors without a code, not after. If you change the mode with a constant, `VIP_SSO_CONFIG` key or environment variable, there is no save to record it. Since 0.18.1 the next request of any kind notices the change and records the time when the site enters `refuse` mode. Since 0.18.2 such a source clears the time on a move to off only after it has read the requirement as off for 24 hours without a break (the audit log gets `two_factor_requirement_off_pending` at the first off reading); a short gap, such as one request on an old container during a deploy, keeps the original time. Since 0.18.3 a move to `enroll` from such a source gets the same grace: the time is kept, the first `enroll` reading is recorded (audit line `two_factor_requirement_enroll_pending`), and the time is cleared only after the mode has read as `enroll` without a break for 24 hours, so one request that reads `enroll` (an old container during a deploy, or site code that picks the mode per request) does not move the time and a factor a sibling site added meanwhile stays refused here. The enroll mark is what keeps this site's own enrollments, so a window shorter than 24 hours loses none of them. One limit follows: the mark depends on the mode each request reads, not on how long the site has been in `enroll`. A site that has been in `refuse` for a long time can still mark one factor from a single stale `enroll` reading, when both the person's sign-in and the request in which they set up a factor within that setup hour read `enroll` (for example, an old container still serving during a deploy that changes the mode). That factor then counts here from then on, as any `enroll` enrollment does. The turn-on time is kept, and sibling sites get no mark. To keep the window closed, change the mode with one deploy. After a full day of `enroll` the time is cleared, and the move back to `refuse` starts a new one. Only a saved change on the settings screen clears it at once, including a save served by an old container during a rolling deploy: a save is an explicit administrator act, so it is not held back. Through 0.18.0 the time was set when a sign-in first read it, and a move away from `refuse` was noticed only at the next save of the settings screen. A user who resets their authenticator app in a session that signed in through Two Factor's own login (not SSO) keeps trust on this site when this site counted that factor at the reset. If it did not, the user sees a notice, the audit log gets `two_factor_enrollment_untrusted`, and the factor is trusted nowhere: allow setup and have them confirm it.

On a single site and in network mode nothing is tracked: every accepted factor counts, including one set up while the option was off. `wp vip-sso preflight` warns when per-site mode mixes `refuse` with sites where the option is off or in `enroll` mode, because those are the sites where a factor is added without a code; network mode avoids it.

**Confirm an existing authenticator for this site (per-site mode).** When a user has a factor this site does not count, an administrator allows setup for that user as below. In the setup session the profile lists each such factor under **Confirm an authenticator for this site**. The user enters one current code from it and selects **Confirm this authenticator for this site**. That one code, checked by Two Factor itself, adds this site to the factor's trust list. They do not remove or set up the factor again. The form works once per page load, the session allows five attempts in all (a wrong code counts), and each confirmation is audited as [`two_factor_factor_confirmed`](audit-log.md#audit-events). The user then signs out and signs in again, and is challenged with that factor.

#### Allow setup for one user

A setup pass lets one user sign in once, on one site, to set up a second factor. It is spent when the user selects **Continue to set up**, it expires after 72 hours by default (1 to 168 hours), and it is honored only on the site that granted it. Each grant and revoke is audited.

From WP Admin:

1. Open the user's edit screen (**Users**, then the user).
2. In **SSO two-factor setup**, select **Allow setup for 72 hours**. Select **Revoke** to take it back.

The screen then confirms the change with "Setup allowed. The user can now sign in once to set up two-factor authentication." or "Setup pass revoked." Since 0.18.2 that notice shows only to the administrator who made the change, on that user's screen, for that result and within five minutes; a link that carries the result in its address shows nothing on its own.

The row appears only while two-factor after SSO is on, on another user's edit screen, for a user who can edit that user. The button appears only when your own session passed a second factor, with VIP SSO's challenge or with Two Factor on a password sign-in (the Email provider does not count). A session without one sees "Your session did not use two-factor authentication, so you cannot allow setup. Sign in again with a code to do it." You cannot allow setup for yourself. The server refuses a grant the button would not offer: for a user who already has a second factor, and while the site is in `enroll` mode. Revoking needs only permission to edit the user, not a session that used a code. WP-CLI is not held to these two rules: it grants in both cases, and warns only about `enroll` mode. On a network, use the user's edit screen on the site, not in Network Admin.

With WP-CLI:

```
- Allow user 12 to sign in once to set up two-factor authentication, for the default 72 hours.
$ vip @example-app.production -- wp vip-sso two-factor allow-setup 12

- Allow it for 24 hours.
$ vip @example-app.production -- wp vip-sso two-factor allow-setup 12 --hours=24

- Take the pass back.
$ vip @example-app.production -- wp vip-sso two-factor revoke-setup 12
```

WP-CLI acts on the environment's own authority, so it works when nobody can sign in to WP Admin. Read more in [VIP SSO WP-CLI commands](wp-cli.md#wp-vip-sso-two-factor).

#### The setup session

A user who signs in to set up a second factor sees "Set up two-factor authentication to continue" and one button, **Continue to set up**. Only that button creates the session, so a browser that prefetches the page cannot.

The session lasts one hour and can only set up a second factor:

- It has the `read` and `level_0` capabilities and the right to edit the user's own profile, and no other capability. That includes creating an application password, editing other users, and every other capability, whatever role the user has.
- It cannot change the password or the email address, on the profile screen or through the REST API, including through a batch request or a method override header. An address that differs only in letter case counts as a change. A refusal writes a [`two_factor_setup_restricted`](audit-log.md#audit-events) line.
- The limits follow the session that authenticated the request, not the logged-in cookie, which WordPress does not validate. A browser that sends only the setup session's authentication cookie, or a forged logged-in cookie, is still in the setup session. A signed-in request whose session cannot be established is treated as a setup session while its user holds a live one.
- It is valid on the site that started it only. On another site of a network that shares the sign-in cookie it is treated as signed out.
- Application passwords are turned off for it.
- The user lands on their profile with a notice that says how many minutes are left (or that the session ends soon, when the time cannot be read), sets up an authenticator app or backup codes there, signs out, and signs in again. The second sign-in is a challenge.
- It is never upgraded. After an hour it ends, and a session that outlives its hour is treated as signed out.

### Turn it on

Turning it on ends every current SSO session on the site that has not passed a second factor, so users sign in again and are challenged. Do it at a quiet time, after the steps below. Password sessions are not affected.

1. Make sure the identity provider requires MFA, as described above.
2. Run `wp vip-sso two-factor status` and check that `two_factor_available` is `yes` and that the provider types counted include the ones you will ask people to use.
3. Ask users to set up a second factor first. While the option is off they can do it from their profile, under Two Factor options, after an ordinary SSO sign-in. On a single site and in network mode that factor counts when you turn the option on. In per-site mode it counts on a site if it was set up before that site turned the option on, so do this step on every site before any site turns it on, not after.
4. Run `wp vip-sso two-factor unenrolled`. It lists the users the scope puts under the requirement who have no second factor this site counts, with their roles and whether they hold a pass. Repeat until the list is empty, or decide who gets a setup pass. In per-site mode, a user listed here who does have a factor set up on another site after this one required two-factor is recovered with a setup pass and the confirm step above.
5. Confirm that the way back works before you rely on the option: read [Recover from a lockout](#recover-from-a-lockout), and check the recovery you plan to use is not pinned elsewhere.
6. Select **Require WordPress two-factor authentication after SSO sign-in** under **Two-factor after SSO** in [VIP SSO settings](settings.md#two-factor-after-sso), choose the scope and the mode, and save. Or set `VIP_SAML_REQUIRE_2FA` and the two choice settings. Read more in the [Configuration reference](configuration-reference.md#two-factor-after-sso).
7. Run `wp vip-sso preflight` and read the `two_factor` check. It fails when the option is on and Two Factor is not available.
8. Sign in with an account of your own and pass the challenge before you tell everyone.

Pair it with [forced SSO](force-sso.md). Application passwords, XML-RPC and Jetpack's WordPress.com sign-in are not SSO sign-in paths, and forced SSO closes them. Two-factor after SSO does not touch an application password that already exists: it is a separate credential that does not need a second factor. Creating one needs a signed-in session, and a session needs the challenge, but one that already exists keeps working.

### Recover from a lockout

Users are refused when Two Factor is missing, when a user lost the only second factor, or when an administrator removed it. Use the first of these that applies. Each works without a WordPress sign-in.

- **A user has no second factor (the default `refuse` mode).** Allow setup for that user with `wp vip-sso two-factor allow-setup <user>`, then ask them to sign in. This is the recovery for a lost phone with no backup codes, and for a user whose factor an administrator removed. Removing your own last factor is not blocked, so the same applies to you.
- **Turn the option off with an environment variable.** Only when no `VIP_SSO_CONFIG` key or constant sets it (see below). Set `WPVIP_SSO_REQUIRE_2FA` to `false` in the VIP Dashboard ([environment variables](https://docs.wpvip.com/infrastructure/environments/manage-environment-variables/)). A recognized value decides either way and locks the checkbox, so this works even when the settings screen says it is on. It takes effect on the next request and SSO sessions are accepted again. Two sources come before an environment variable: a `require_2fa` key in `VIP_SSO_CONFIG`, which is what the VIP Dashboard integration form delivers, and a `VIP_SAML_REQUIRE_2FA` constant. If one of them is set, turn it off there instead, because the environment variable is never read while they decide. Run `wp vip-sso two-factor status`: `require_2fa_source` says whether the requirement comes from the settings screen or from configuration, and the settings screen names the source that locks the checkbox.
- **Turn the [kill switch](kill-switch.md) on.** This is the recovery that always works, whichever source sets the requirement. It turns off every SSO behavior on the environment, restores the local login form, and the challenge page then answers `503`. Use it when SSO itself must stop. The platform's own two-factor enforcement applies again to every session.
- **The requirement is set to a value that is not on or off.** A `require_2fa` key, `VIP_SAML_REQUIRE_2FA` constant or `WPVIP_SSO_REQUIRE_2FA` variable that is not a recognized on or off value is ignored, and the **Two-factor after SSO** checkbox on the Settings screen decides (default off). The preflight message and the settings screen name the setting that holds the invalid value: correct or remove it.
- **Two Factor is not available.** Every SSO sign-in is refused with the same text ("Two-factor authentication is required on this site and this sign-in could not be completed. Contact the site administrator."). Restore the Two Factor plugin, or turn the option off as above. On the VIP Platform, the usual cause is a `wpcom_vip_enable_two_factor` filter that returns `false`.

Keep a local administrator account with a strong password and a second factor of its own, as the [roll-out checklist](roll-out.md) says. A password sign-in is not an SSO sign-in, so none of this applies to it.

### Settings and configuration names

Each setting has a `VIP_SAML_*` constant, a `WPVIP_SSO_*` VIP Dashboard environment variable, and a `VIP_SSO_CONFIG` key. A recognized value from any of them decides and locks the field. Read more in the [Configuration reference](configuration-reference.md#two-factor-after-sso).

| Constant | Environment variable | `VIP_SSO_CONFIG` key | Values | Default |
|---|---|---|---|---|
| `VIP_SAML_REQUIRE_2FA` | `WPVIP_SSO_REQUIRE_2FA` | `require_2fa` | Boolean | Off |
| `VIP_SAML_2FA_SCOPE` | `WPVIP_SSO_2FA_SCOPE` | `two_factor_scope` | `all` or `admins` | `all` |
| `VIP_SAML_2FA_UNENROLLED` | `WPVIP_SSO_2FA_UNENROLLED` | `two_factor_unenrolled` | `refuse` or `enroll` | `refuse` |

### What it does not cover

- **A second factor is a code, not a hardware key.** An attacker who relays the code in real time while the user types it gets in. Use a phishing-resistant method at the identity provider.
- **The account is created before the challenge.** A valid response creates the account, maps its roles, updates its names, adds it to the site and binds it to the identity before the challenge, as it does without the option. The identity provider is authoritative for those, and no session exists.
- **`enroll` mode is trust on first use**, as described above. A setup pass narrows the same window to an administrator's decision with an expiry, and `refuse` mode removes it for users who have no pass.
- **An existing application password is not affected.** Forced SSO closes application passwords. Without it, review and revoke the ones that exist.
- **Users who already have a second factor are always challenged**, even with scope `admins`, as they would be on a password sign-in.
- **Cancelling the challenge does not sign the user out of the identity provider.** Their identity provider session stays.
- **A provider that sends codes sends one each time the challenge page loads**, as Two Factor's own page does. Where VIP's SMS provider is configured, someone who holds the identity provider account can make it text the user repeatedly. The `vip_sso_two_factor_accepted_providers` filter can leave a provider out.
- **Site code is trusted.** A callback on `vip_sso_two_factor_accepted_providers` or `vip_sso_two_factor_user_in_scope` can narrow who is protected, and so can one on `wpcom_vip_two_factor_enforcement_cap` (who the `admins` scope covers) or on Two Factor's own `two_factor_providers`, `two_factor_providers_for_user` and `two_factor_enabled_providers_for_user` (which factors a user has). The `two_factor` check of `wp vip-sso preflight` lists such callbacks in `detail.site_filters`.
- **Per-site mode on a network.** A user's second factors are stored once for the whole network. VIP SSO limits which of them a `refuse` site counts (see above), but a site in `enroll` mode or with the option off still lets someone who holds the identity provider account enable a factor, and the strict sites will not count it until its owner confirms it there with a setup pass. The `two_factor` preflight check warns about the sibling sites; make every site require it in refuse mode, or use network mode.

### Check it

- `wp vip-sso two-factor status` shows the setting, where it comes from, the scope, the mode, whether Two Factor is available, and the provider types that count.
- The [`vip-sso/status` ability](status-ability.md) reports `require_2fa`, `two_factor_scope`, `two_factor_unenrolled` and `two_factor_available`.
- The `two_factor` check of [`wp vip-sso preflight`](wp-cli.md#wp-vip-sso-preflight) fails when the option is on and Two Factor is not available, and otherwise reports the scope and the mode.
- The [audit log](audit-log.md#audit-events) records each challenge, pass, failure, refusal, setup session and pass change, with user IDs only and never a code or a secret. Search the Runtime Logs for `vip-sso audit` and `two_factor`.

## How two-factor enforcement works on the VIP Platform

- The Two Factor plugin is loaded on every VIP site. Enforcement applies to users who have the capability named by the `wpcom_vip_two_factor_enforcement_cap` filter, which is `manage_options` by default: Administrators and Super Admins. The `wpcom_vip_is_two_factor_forced` filter can extend enforcement to every user.
- A user who must use two-factor authentication but has not set it up is restricted, not blocked. The user can read content and edit their own profile, and WP Admin shows the notice **Your account requires two-factor authentication** until a second factor is set up.

![The notice Your account requires two-factor authentication to be enabled, with Enable Two-factor Authentication and Learn More buttons.](images/two-factor-1-notice.png)

*Example screenshot of the platform's two-factor notice for an administrator who signed in with a password.*

## How VIP SSO changes it

The platform exempts a site from two-factor enforcement when it detects a working SSO configuration. On its own, that exemption would cover every session on the site, including password sign-ins while SSO is optional. VIP SSO answers the platform's `wpcom_vip_use_custom_sso` filter for each session instead:

- With two-factor after SSO off: a session that signed in through SSO is exempt, because the identity provider authenticated it. Any other session, such as a password sign-in or an application password request, is not exempt. The platform's enforcement applies as it would on a site without SSO.
- With two-factor after SSO on: no session is exempt. An SSO session gets the same platform enforcement as a password session. A user who passed the challenge has a second factor, so the platform restricts nothing. A user in a setup session has none, but the platform does not restrict that session or show its own notice: the setup session's limits, which are stricter than the platform's, already apply when the platform looks. The user sees VIP SSO's setup notice instead.

The SSO flag is stored in the WordPress session when the user signs in, so it lasts for the life of that session and a password sign-in cannot claim it.

While the [kill switch](kill-switch.md) is on, VIP SSO answers that no session is exempt, so the platform enforces two-factor authentication on every session. That includes an SSO session that started before the kill switch was turned on, and a site that restores the site-wide exemption as described below. The session is not signed out: an administrator without a second factor is restricted until the kill switch is off or a second factor is set up.

## What users experience

- **Force Redirect**: Every session signs in through SSO. With two-factor after SSO off, the platform does not ask anyone for a second factor, and MFA is the identity provider's responsibility. With it on, users are asked for a code after the identity provider sign-in.
- **Display log-in link**: With two-factor after SSO off, SSO users are exempt. Administrators who sign in with a password are restricted until they set up a second factor, as on any VIP site.
- **Users who set up two-factor authentication before SSO**: With two-factor after SSO off, they are not asked for a second factor when they sign in with SSO, because the Two Factor plugin's own sign-in check runs on the `wp_login` hook, which an SSO sign-in does not fire. With it on, they are asked for a code.

## Restore the site-wide exemption

A site that needs the platform's original behavior, which exempts every session once SSO is configured, can return `true` from `wpcom_vip_use_custom_sso` at a priority lower than `10`. VIP SSO keeps a value that an earlier callback already set, except while the kill switch is on, when it answers that no session is exempt. The challenge of two-factor after SSO does not depend on this filter: it is only the platform's restriction of users who have no second factor.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_exempt_all_sessions_from_2fa(): bool {
	return true;
}
add_filter( 'wpcom_vip_use_custom_sso', 'my_exempt_all_sessions_from_2fa', 5 );
```

> **Caution**
> Restoring the site-wide exemption removes the two-factor requirement from password sign-ins, application passwords, and XML-RPC on the site. Compensate elsewhere, for example by [forcing SSO](force-sso.md), which closes those methods, or by turning off XML-RPC.
