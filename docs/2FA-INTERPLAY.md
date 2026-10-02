# SSO and VIP's 2FA enforcement

What VIP's platform actually does when this plugin is installed, taken from the mu-plugins code (`two-factor.php` in `vip-go-mu-plugins`) and proven by the e2e suite, which runs that real code (`tests/e2e/specs/2fa-interplay.spec.js`). Not from the marketing docs.

## How VIP enforces 2FA

- The Two-Factor plugin is loaded on every VIP site. Enforcement applies to users who pass `wpcom_vip_two_factor_enforcement_cap` (default `manage_options`, so administrators and super admins; filterable), and customers commonly widen it with `add_filter( 'wpcom_vip_is_two_factor_forced', '__return_true' )`.
- A user in scope who has no second factor is **downgraded, not blocked**: `map_meta_cap` strips them to `read`, `level_0` and editing their own profile, and wp-admin shows the "Your account requires two-factor authentication" notice (`#vip-2fa-error`) until they set one up.
- Enforcement is off outside VIP environments unless `wpcom_vip_is_two_factor_local_testing` returns true (which is what the e2e fixture flips).

## What the platform does when this plugin is configured

`wpcom_vip_should_force_two_factor()` returns false when `wpcom_vip_use_custom_sso()` is true, and that function returns true whenever `\HumanMade\SimpleSaml\instance()` is truthy, which is exactly "wp-simple-saml has a working config". So **with this plugin configured, the platform exempts the entire site from forced 2FA: every session, including password logins when SSO is optional.** There is no double challenge. The problem is the opposite one: a platform control silently switched off for the users the IdP never saw.

With the kill switch on, this plugin's callback below answers `false`, so the exemption disappears for every session and the platform enforces 2FA again. It does not leave the answer `null`: the platform would then fall back to `instance()`, which a `wpsimplesaml_config` filter at `PHP_INT_MAX` added after this plugin can still make truthy (the kill-switch config filter is best effort; see `docs/DESIGN.md`).

## What this plugin does about it

`Security\custom_sso_for_platform_2fa()` answers `wpcom_vip_use_custom_sso` per session:

- a session that authenticated through SAML is exempt (the IdP is the authentication chokepoint; enforce MFA there);
- any other session (password login, application password, anonymous) is not, so the platform's enforcement applies to it exactly as on a site without SSO;
- while the kill switch is on, no session is: an SSO session that started before the switch was flipped loses its exemption (it is not signed out), and so does a site-wide exemption from an earlier callback.

The SAML flag is stored in the WordPress session token at sign-on (`attach_session_information`), so it survives for the life of that session and cannot be claimed by a password login. A value decided by an earlier callback on `wpcom_vip_use_custom_sso` passes through, so a customer who wants the old site-wide exemption back can add `add_filter( 'wpcom_vip_use_custom_sso', '__return_true', 5 )` in client MU-plugins (revoked while the kill switch is on, like every other exemption); the plugin does not touch `wpcom_vip_is_two_factor_forced`, which stays the customer's own, visible lever.

## What to tell a customer

1. **Force Redirect** (`VIP_SAML_FORCE`): every session is a SAML session, so nobody on the site is challenged by the platform; MFA is the IdP's job. Confirm the IdP actually enforces it.
2. **Display log-in link** (optional SSO): SSO users are exempt; administrators who log in with a password are downgraded until they set up a second factor, as they would be on any VIP site. That is the intended behaviour, not a regression to explain away.
3. **Users who had 2FA configured before SSO** are not challenged twice: enforcement is about having a factor, and the Two-Factor plugin's own login interception runs on `wp_login`, which upstream's SAML sign-on never fires.
4. The recurring support pattern behind this document (Zendesk #230602, "Two-factor requirement for admins when using external SSO + MFA") was a OneLogin-plugin-era report; with this plugin the platform code path is the `SimpleSaml` branch above.

## Still worth doing

If a customer widens the exemption back to the whole site, VIP's own caution applies: lock down XML-RPC (disable it, or "Elevated Security"), because removing an authentication layer without compensating elsewhere is a net regression.
