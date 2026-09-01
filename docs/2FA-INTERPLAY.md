# SSO and VIP's 2FA enforcement

VIP enforces its own Two-Factor Authentication requirement independently of whatever this plugin does - the two systems don't know about each other by default, and that's what causes the double-challenge DESIGN.md flags as a known limitation. This documents what actually happens and what to tell a customer, grounded in [VIP's own docs](https://docs.wpvip.com/security-controls/wordpress/sso/) rather than guessed.

## What VIP does by default

The Two-Factor Authentication plugin is active on every VIP site and enforced for Editor, Administrator, and Super Admin roles, regardless of how those users authenticate. This is unrelated to vip-simple-saml - it's a platform-wide control, on before this plugin is ever configured.

## What happens if you don't touch it

A user logs in through this plugin's SSO flow, lands back in wp-admin authenticated - and if their role is Editor or above, VIP's 2FA enforcement still triggers a second challenge on top of whatever their IdP already required. This is the "double-challenge" DESIGN.md names. It is not a bug in this plugin; it's two independent auth layers that happen to stack.

This is a real, recurring support pattern, not a hypothetical - Zendesk #230602 ("Two-factor requirement for admins when using external SSO + MFA (Duo)") is one instance of a customer hitting exactly this and not understanding why.

## The fix, and its tradeoff

VIP's documented mechanism to stop the double-challenge:

```php
add_filter( 'wpcom_vip_is_two_factor_forced', '__return_false' );
```

Added in client MU-plugins (or, once this integration graduates to a real VIP Integration, wherever the platform class places it). This disables 2FA enforcement **site-wide**, not per-SSO-user - there's no VIP-documented way to say "only skip 2FA for users who authenticated via SAML this session." If a non-SSO local-login path still exists (SSO Status = "Display log-in link" rather than "Force Redirect"), those users lose 2FA enforcement too.

**VIP's own security caution applies:** if you disable 2FA enforcement site-wide, lock down XML-RPC (disable it, or set it to "Elevated Security" to keep Jetpack's necessary calls while blocking the rest). Removing one auth layer without compensating elsewhere is a net security regression, not a neutral config change.

## What to actually tell a customer

1. **If SSO Status is "Force Redirect"** (this plugin's `force` setting / `VIP_SAML_FORCE`): there is no local-login path left for privileged users to abuse even without the filter, which meaningfully narrows the site-wide-disable concern above. Still recommend the XML-RPC hardening regardless - it's a good idea independent of this decision.
2. **If SSO Status is "Display log-in link"** (optional SSO, local login still works): think harder before disabling 2FA enforcement site-wide. A user who never touches SSO still gets to skip 2FA. Recommend the customer's IdP itself enforces MFA (Okta/Entra-side, not WordPress-side) as the real control in this case - which is also just generally the better architecture: the IdP is the one authentication chokepoint everyone actually goes through.
3. **Existing users who already had 2FA configured before the filter is added** keep being challenged twice until they manually turn it off in their own Profile settings. This isn't automatic - warn the customer's admin to tell their users, or it reads as "SSO is broken" when it's actually "SSO worked, then 2FA also ran because nobody's turned it off yet."

## What this plugin does NOT do

vip-simple-saml does not touch `wpcom_vip_is_two_factor_forced` and won't - that's a platform-wide, security-relevant toggle that belongs in the customer's own MU-plugins layer (or the platform class, post-graduation) as an explicit, visible, per-deployment decision, not something a plugin silently flips as a side effect of being configured. This mirrors the same reasoning as the kill switch design: a security-relevant control should be a first-class, visible lever, not a side effect buried in unrelated config.
