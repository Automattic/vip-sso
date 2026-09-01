# Upstream PR: role re-sync on login

Status: **drafted and tested locally, not yet forked/pushed/opened against `humanmade/wp-simple-saml`.**

## What this closes

The one functional gap blocking the pilot (per [docs/DESIGN.md](../DESIGN.md) and the [SAML SSO build plan](../../../../Obsidian/SecondBrain/Plans/vip-saml-sso-plugin-build-plan-2026-09-01.md)): role mapping currently only applies at user creation (`wpsimplesaml_user_created`), so a user whose IdP groups change afterward keeps their original WP role(s) until manually removed and re-provisioned.

## The patch

`0001-add-user-login-hook-for-role-resync.patch`, one file (`inc/namespace.php`), built and tested against upstream `master` (== tag `0.5.5`, the version currently vendored here — no drift).

- Adds a new `wpsimplesaml_user_login` action, fired for every successful SSO authentication — both a newly created user and one matched to an existing account.
- Moves the `map_user_roles` binding from `wpsimplesaml_user_created` to the new hook, so role mapping re-applies on every login.
- `wpsimplesaml_user_created` keeps firing exactly as it did before, for anything else hooked to it (e.g. new-account side effects). This is additive, not a behavior change for existing consumers of that hook.

Verified: `php -l` clean. No upstream test suite exists to run (PHPCS only, via `humanmade/coding-standards`, not installed in this scratch clone).

## PR body (draft)

> **Re-apply role mapping on every login, not only at account creation**
>
> `map_user_roles()` currently only runs off `wpsimplesaml_user_created`, which fires once when a new WordPress user is provisioned from a SAML response. If an admin later changes a user's IdP group membership, the plugin has no way to notice — the user keeps whatever WP role they were given the first time they signed in, indefinitely, until someone manually removes and re-provisions the account.
>
> This adds a new `wpsimplesaml_user_login` action that fires on every successful SSO authentication (new or existing user) and moves the role-mapping call onto it. `wpsimplesaml_user_created` is untouched and keeps firing at the same point for anything else that hooks it.
>
> We're WordPress VIP; we run this plugin as a thin filter-only layer (`vip-simple-saml`) in front of a few enterprise SSO deployments, and this is the one gap standing between "plugin adequately handles day-one provisioning" and "plugin actually reflects IdP-side access changes." Happy to add a test or adjust the hook name/shape if you'd rather do this differently.

## Before actually opening this

This touches a public, third-party repo under someone else's maintenance — forking, pushing, and opening the PR is a distinct step from writing and testing the patch, and needs an explicit go before it happens (which GitHub identity opens it, whether the PR body above is the final wording, etc.). Ask Chris first.

## After it's open

Track the PR URL here. Once merged and released, bump `humanmade/wp-simple-saml` past `0.5.5` in `../../composer.json`, add `wpsimplesaml_user_login` to the required-hooks list in `../../bin/check-upstream-contract.php`, and remove the "drafted, not merged" caveat from `../DESIGN.md`.
