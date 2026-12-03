# Okta end-to-end tests

An opt-in Playwright suite that runs the real VIP SSO sign-in flows against Okta, on the local Docker WordPress sites. The Keycloak suite in `tests/e2e` covers the same modes with Keycloak. This suite exists because Okta gives each SAML app its own issuer, SSO URL, and signing certificate, which Keycloak's single realm does not show.

## Opt-in, and what it sends

- It makes outbound requests, to Okta only: `https://$OKTA_ORG_HOST`, through the Okta Management API in `bin/okta.mjs` and through the browser during sign-in. It refuses any host that does not end in `.okta.com` or `.oktapreview.com`. It is the only test code in the repository allowed to make an outbound request.
- It never runs in `composer test`, in `tests/e2e/run.sh`, or in CI. Nothing starts it unless you run it.
- It creates objects in the Okta org, all named `vip-sso-e2e-*`, and `teardown` deletes them. It touches no other object.
- Use a developer org that is yours. Never point it at a customer's org or a production org.

## Prerequisites

- An Okta developer org, with a Management API token that can create apps, groups, users, and policies. The maintainer creates the org.
- Bitwarden Secrets entries named `OKTA_API_TOKEN` (the API token) and `OKTA_ORG_HOST` (the org's host, for example `dev-0000000.okta.com`), readable with `bw-secret value NAME`.
- What the Keycloak suite needs: Docker with Docker Compose, Node.js with npm, `composer install` run, and Playwright's browser installed.
- No Keycloak. This suite starts its own Docker Compose project, `e2e-okta`, on its own ports.

## Run it

1. Load the Okta host and token into the shell. The wrapper reads both from Bitwarden Secrets with `bw-secret`, so neither is typed or written to a file:

   ```bash
   source tests/e2e-okta/bin/env.sh
   ```

   `okta.mjs` refuses to run when `OKTA_ORG_HOST` or `OKTA_API_TOKEN` is missing.

2. Create the SP key pair, then the Okta fixtures. The key pair comes first because `setup` sends the certificate to Okta:

   ```bash
   bash tests/e2e-okta/run.sh --gen-sp
   node tests/e2e-okta/bin/okta.mjs setup
   ```

   `--gen-sp` writes `tests/e2e-okta/.state/sp.crt` and `sp.key` (mode 0600, gitignored) and exits. `setup` creates the SAML 2.0 apps `vip-sso-e2e-single`, `vip-sso-e2e-network`, `vip-sso-e2e-site-a`, and `vip-sso-e2e-site-b`, the groups for the admin, editor, and super roles, the test users `vip-sso-e2e-<role>@example.test` with random passwords, a fourth user `vip-sso-e2e-unassigned@example.test` who is in no group and assigned to no app, and an authentication policy for the apps. It prints names and ids only. Running it again reuses and updates the same objects.

   When `sp.crt` exists, `setup` sends it to every app as the SP certificate (`settings.signOn.spCertificate.x5c`) together with the single logout block (`settings.signOn.slo`), because Okta refuses single logout without an SP signing certificate. So all four apps get single logout. For `single` only, it also asks for assertion encryption (`settings.signOn.assertionEncryption`; see below). On an existing app it prints every setting it changes before it sends the update (certificates as a short fingerprint), so a setting you made by hand is never overwritten silently. If Okta answers 400, it retries without encryption, then without single logout, and prints a note saying what was dropped.

   Every app also sends the user's first and last name as the attribute statements `firstName` (`user.firstName`) and `lastName` (`user.lastName`), the plugin's default attribute map, and registers the ACS, recipient, and destination as `<base>/sso/verify` with no trailing slash (the canonical form since 0.12.1). `setup --acs-slash` registers the slash form on every app instead. After an upgrade of the suite, run `setup` again on an existing org: it prints each setting it changes (the two attribute statements, and the ACS if it was registered with a slash) before it sends the update. `refresh` does not add them.

   It writes `tests/e2e-okta/.state/okta.json`, which is gitignored and mode 0600. For each app it holds the issuer, SSO URL, single logout URL, and signing certificates. For each user it holds the login and password. Treat the file as a secret: do not commit it, paste it, or attach it to a ticket.

3. Run the suite:

   ```bash
   bash tests/e2e-okta/run.sh
   ```

   The script requires `OKTA_ORG_HOST` and the state file, starts only the WordPress sites it needs, wires each site's identity provider from the state file, and runs the specs. A spec skips with a reason when the state file lacks what it needs.

4. When you are done, remove the fixtures:

   ```bash
   node tests/e2e-okta/bin/okta.mjs teardown
   ```

   This deletes every `vip-sso-e2e-*` app, group, user, and policy, and the state file. `node tests/e2e-okta/bin/okta.mjs status` lists what exists.

## What it checks

| Mode | Checks |
|---|---|
| Single site | Sign-in with an Okta user creates the account with the role mapped from the Okta group. A second sign-in after a group change re-syncs the role. A signature that covers the assertion (on the Response or the Assertion) is required and accepted. With `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` and Okta assertion encryption on, sign-in works. With `VIP_SAML_REJECT_UNSOLICITED` on, two clicks on the login link before signing in send two different AuthnRequests (the 0.15.0 default: `vip_sso_reuse_sign_in_start` is false) and the Okta sign-in then completes; with the reuse filter on (the `e2e_reuse_sign_in_start` option of the env-override fixture, deleted afterwards) the second click sends the same AuthnRequest and the sign-in completes too. Sign-out ends the WordPress session, and the Okta session when Okta single logout is set up. A response from the `site-a` app posted to the single-site ACS is refused. |
| Network multisite | One Okta app. Sign-in on the main site. A sign-in started on `sub.localhost` is verified at the main-site ACS and lands on the subsite. The super group grants Super Admin, and leaving it revokes on the next sign-in. |
| Per-site multisite | Site A trusts the app `site-a`, site B trusts `site-b`, each with its own issuer, SSO URL, and certificate. Each site signs in its own users. A user assigned to both apps and bound through site A is refused on site B (`identity_refused`, `mismatch` `idp`). Site B configured with site A's values fails on the signature or issuer check with the uniform refusal message. |
| Rotation | `okta.mjs rotate single generate` sets the new certificate as `VIP_SAML_IDP_CERT_NEW`. After `activate`, sign-in still works. An instance with only the old certificate refuses with a signature code. `restore` runs in `finally`. |
| Network logout | Sign-out from the main site and from `sub.localhost:8194` each completes: a LogoutRequest to the app's Okta single logout URL, the LogoutResponse POSTed to the main-site `/sso/sls`, the home page, both sessions gone, and Okta's sign-in form shown again. |
| Per-site logout | Sign-out on site A and on site B each completes against its own app. In one browser holding both host-only sessions, signing out of site A (editor) leaves site B's session (admin) alone. |
| Unassigned user | The user `vip-sso-e2e-unassigned@example.test` signs in at Okta and ends on Okta's own error page. The request never reaches the ACS, and no WordPress account appears. The exact Okta message is recorded in the test annotation `okta-message`. |
| Dashboard launch | IdP-initiated sign-in: sign in to Okta directly, then open the `single` app's launch link (`_links.appLinks[0].href`, stored as `launchUrl`). With `VIP_SAML_REJECT_UNSOLICITED` off the user lands signed in on wp-admin. With it on, the ACS answers 400 and the audit reason is `unsolicited`. |
| Forced SSO | On the single site with `VIP_SAML_FORCE` on (the env-override fixture; cleared afterwards): `wp-login.php` goes straight to Okta with an AuthnRequest and shows no local form, the Okta sign-in completes, and a direct password POST to `wp-login.php` with the local fixture administrator's credentials sets no auth cookie and redirects nowhere but Okta. A control POST with forcing off signs in, so the refusal is the forcing. |
| Existing administrator | A local administrator whose email is the Okta admin user's address: the first SSO sign-in is refused (`identity_refused`, `unbound_privileged`, 400, uniform message, nothing written). The settings screen shows the unbound-administrators notice (count from the preflight `identity_binding` check, the two commands, a guide link, no names, axe clean). After `wp vip-sso bind <user> --next-sign-in` the same sign-in succeeds as administrator and binds the account (`identity_bound`, source `approved`), and the notice count drops by one (the notice is gone when it was the last). The spec binds the instance's own `e2e-admin` to a NameID nobody asserts first, so the count can reach zero, and unbinds it at the end. |
| Name sync | The Okta user's first and last name are changed through the Users API (restored in `afterAll`). An account with no names and a default display name gets the new names and a "First Last" display name at the next sign-in, with one `profile_updated` audit line that names fields and no values. A hand-edited display name is kept while the names update. A sign-in with nothing to change writes no `profile_updated` line. Skips when the state file says the app does not send the name attributes. |
| ACS slash | The `single` app is registered without, then with, a trailing slash on the ACS (`okta.mjs acs single noslash\|slash`). Both sign in, Okta posts to the registered form, and no `recipient_mismatch` or other refusal is logged. The canonical form is restored in `afterAll`. |
| SP metadata before the IdP | On the per-site instance with no IdP stored, `/sso/metadata/` of site A and site B answers 200 as `text/xml` with an SP descriptor, no IdP descriptor, the entity ID and canonical ACS the apps are registered with, and the SP certificate. `/sso/login/` does not send the browser to an IdP. With the IdP stored, the entity ID and ACS are the same. No Okta request. |
| Metadata during rotation | After `rotate single generate` and before `activate`, the app's metadata fetched without `kid` is recorded in the annotation `metadata-lists-inactive-certificate`: does it list the inactive certificate? `restore` runs in `finally`. |

The logout cases skip with a reason when the state file has no `sloUrl` for the app. The dashboard case skips when Okta asks for more than a password at its own sign-in (an org-level policy on the Okta Dashboard app) and when there is no `launchUrl`; run `okta.mjs refresh` to fill it.

After you change an app by hand in Okta (for example turning on single logout), run:

```bash
node tests/e2e-okta/bin/okta.mjs refresh
```

`refresh` re-reads every app's metadata (issuer, SSO URL, single logout URL, signing certificates) into the state file. It only reads from Okta and changes nothing there. Do not run `setup` for this: it updates the apps and overwrites the settings you made by hand.

Rotate by hand with `node tests/e2e-okta/bin/okta.mjs rotate <app> generate|activate|restore`. `restore` returns the app to its original signing key.

Switch an app's ACS form by hand with `node tests/e2e-okta/bin/okta.mjs acs <app> slash|noslash`. It changes only the ACS, recipient, and destination of that app, prints each change, and records the form in the state file (`acsSlash`). `setup` puts every app back on the canonical form without a slash.

## The 0.12.1 specs (10 to 14)

| Spec | Needs |
|---|---|
| `10-forced-sso` | State file (single, editor). The env-override fixture on the single site, already mounted. No Okta API token. |
| `11-existing-admin-bind` | State file (single, admin). No API token. Creates the local user `okta-bind-admin` with the Okta admin user's address and removes it afterwards. |
| `12-name-sync` | State file with `nameAttributes` true for `single` (run `setup` again on an org created before 0.12.1), and `OKTA_API_TOKEN` (it changes the Okta editor user's names and restores them). |
| `13-acs-slash` | State file and `OKTA_API_TOKEN` (it re-registers the `single` app's ACS and restores it). |
| `14-metadata-before-idp` | Nothing from Okta. It resets the per-site instance to unconfigured, so run it with the stack from `run.sh`. |

Run order for an org that already has fixtures: `source tests/e2e-okta/bin/env.sh`, `bash tests/e2e-okta/run.sh --gen-sp` (a no-op when the key pair exists), `node tests/e2e-okta/bin/okta.mjs setup` (adds the name attributes and moves the ACS to the canonical form), then `bash tests/e2e-okta/run.sh`. Spec 10 to 14 run after 01 to 09 and each leaves its instance as it found it.

These specs were written while the 0.12.1 code (PA-vip-sso-152, 153, 154) was still on its own branches. They assume, and a failure in these places means the assumption or the code is wrong:

- 152: `/sso/metadata/` answers 200 `text/xml` with an SP descriptor and no IdP descriptor before any IdP is stored; the ACS it advertises is `<base>/sso/verify`; the Recipient check accepts the configured ACS with or without one trailing slash.
- 153: first and last name are read from the attributes `firstName` and `lastName`; `display_name` follows only while it equals `user_login`, the email, the NameID, or the previous "First Last"; the audit event is `profile_updated` with `user_id` and the changed field names (spelled `first_name`, `last_name`, `display_name`), never the values.
- 154: on Settings > General, a `.notice.notice-warning` reading "N administrator-level account(s)" with the two `wp vip-sso bind` forms in `<code>` and a link, shown for strict binding with SSO configured, N equal to the preflight `identity_binding` `unbound_count`, gone at zero.

## Assertion encryption and single logout

Okta needs the site's SP certificate on an app before it turns on single logout or assertion encryption. `setup` does this for you when `.state/sp.crt` exists (see step 2), and `run.sh` hands the same key pair to all three WordPress sites (single, network, per-site), so each signs its LogoutRequest and can decrypt.

Single logout uses the documented Apps API fields (`settings.signOn.spCertificate.x5c` and `settings.signOn.slo`). Assertion encryption is the uncertain part: Okta's public Apps API reference does not list a field for it, so `setup` sends `settings.signOn.assertionEncryption` (`enabled`, `encryptionAlgorithm` `AES256_GCM`, `keyTransportAlgorithm` `RSA_OAEP`, `x5c`) as a best effort and reads the app back. The state file records the result as `assertionEncryption` for each app, and `setup` prints a note when Okta did not keep it. In that case turn it on by hand once:

1. In the `vip-sso-e2e-single` app, upload `sp.crt` as the **Encryption Certificate** (and the **Signature Certificate**). Set **Assertion Encryption** to **Encrypted** (AES256-GCM, RSA-OAEP).
2. Run `node tests/e2e-okta/bin/okta.mjs refresh`, so the state file picks up the setting and the launch link. `refresh` only reads.
3. Run the suite. The encrypted-assertion case runs when the state file says encryption is on for `single`, or when you set `OKTA_ENCRYPTION_ON=1`:

   ```bash
   bash tests/e2e-okta/run.sh
   ```

Okta accepted `http://localhost` single logout URLs in the earlier hand-made setup.

## Okta behavior the suite is meant to confirm

The Okta setup guide in `docs/guides/configure-identity-provider.md` marks statements about Okta's behavior that no run has proven with "to be confirmed by the Okta suite". After a green run, remove each mark whose spec passed and leave the others. The first run (2026-10-30) removed the marks for single logout needing the SP certificate, Okta answering by POST, and assertion encryption with AES256-GCM and RSA-OAEP. Runs 7 and 8 (2026-10-30) removed the marks for the unassigned user's message ("User is not assigned to this application.") and for the app's metadata during rotation, which does not list the inactive certificate. The location of the metadata link on the **Sign On** tab stays marked.

## Secrets

- The API token and the test users' passwords never appear in output, logs, traces, or screenshots. The specs read passwords from the state file at run time, and Playwright trace capture of form fills is disabled or redacted.
- If the API answers 401 or 403, `okta.mjs` prints "token rejected or lacks permission" and never the token.
- If the Okta plan forbids the authentication policy the script wants, it prints a note and continues. Sign in by hand to those apps with the test users.
