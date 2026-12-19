# Sign in with SSO

Signing in with **single sign-on (SSO)** lets a user access the WordPress Admin dashboard (WP Admin) of a site that uses VIP SSO with the account their organization already manages, such as an Okta, Microsoft Entra ID, or other corporate account. The organization's sign-in page checks the user's credentials, then returns the user to WordPress signed in.

> **Prerequisites**
> - VIP SSO is configured on the site by a site administrator.
> - The user has an account in the organization's identity provider (IdP) with access to the WordPress application.

## Limitations

- A WordPress password is not used for SSO sign-in. Accounts created by SSO receive a random WordPress password that is never shown. Password resets and account lockouts are handled by the organization's identity provider, not by WordPress.
- A site administrator decides whether SSO is optional or required. The steps on this page depend on that choice.

## Sign in when SSO is optional

When SSO is optional, the WordPress login screen shows an SSO button above the **Username or Email Address** field. The button's label is set by the site. It reads **SSO Login** unless the site has changed it.

1. Navigate to the site's `/wp-admin/` path, for example `https://example.com/wp-admin/`.
2. Select the SSO button above the login form.
3. Sign in on the organization's sign-in page, including any multi-factor authentication (MFA) prompt the organization requires.

The organization's sign-in page returns the user to WordPress, signed in, on the page the user originally requested. If no page was requested, the user lands on the WP Admin dashboard.

The **Username or Email Address** and **Password** fields below the SSO button are for accounts that do not use SSO, if the site has any.

![The WordPress login screen with an SSO Login button above the Username or Email Address and Password fields. The button is marked as step 2.](images/sign-in-with-sso-1-login-button.png)

*Example screenshot of the WordPress login screen with the SSO Login button.*

![A sign-in page at the identity provider with Username or email and Password fields and a Sign In button, marked as step 3.](images/sign-in-with-sso-2-idp-sign-in.png)

*Example screenshot of an example identity provider sign-in page. Each organization's sign-in page looks different.*

> **Note**
> If the site does not show an SSO button, a site administrator may have hidden it. The SSO sign-in is still available at the site's `/sso/login/` path, for example `https://example.com/sso/login/`.

## Sign in when SSO is required

When a site administrator has turned on forced SSO, the WordPress login form is not shown. Any visit to the site's `/wp-admin/` path or to the WordPress login screen sends the user directly to the organization's sign-in page.

1. Navigate to the site's `/wp-admin/` path, for example `https://example.com/wp-admin/`.
2. Sign in on the organization's sign-in page when it appears.

If the user is already signed in to the organization's identity provider in the same browser, the identity provider can return the user to WordPress without asking for credentials again.

![The browser address shows the identity provider instead of WordPress, and the identity provider sign-in form is marked as step 2.](images/sign-in-with-sso-3-forced-redirect.png)

*Example screenshot of the example identity provider sign-in page that opens in place of the WordPress login form when SSO is required.*

## Sign in when the site has more than one identity provider

Since 0.18.0, a site can accept accounts from more than one organization. The login screen then shows one button for each, such as **Sign in with Example Partners**, and a visit to the site's `/sso/login/` path shows a page, **Choose how to sign in**, with one link for each. Select the one for the organization that manages your account, which is usually the one that matches your email address. If a site has a link that goes straight to your organization, use that link.

If you choose the wrong one, you can still sign in at the organization's page, but VIP SSO refuses the sign-in afterward because your email address does not belong to it. Go back and choose the other one. Read more in [Troubleshoot SSO sign-in](troubleshoot-sign-in.md).

## If you start a sign-in twice

Select the SSO button once and finish the sign-in in that tab. On a site that accepts only responses to sign-ins it started (`VIP_SAML_REJECT_UNSOLICITED`), a second click, or a second tab, starts a new sign-in (since 0.15.0), and only the newer one can finish: if the first tab shows an error, start again there. A site's administrator can turn on sending the same request again within 3 minutes of the first, which most identity providers accept but one with a replay cache refuses with an error: close that tab and finish in the first one. If a site shows "Sign-in is busy", it is receiving a very large number of sign-ins at the moment: wait a minute, then select **Try signing in again**. Read more in [Troubleshoot SSO sign-in](troubleshoot-sign-in.md#sign-in-is-busy).

## First sign-in and account creation

A user does not need a WordPress account before the first SSO sign-in. On the first sign-in, VIP SSO creates the WordPress account automatically:

- **Email address**: The email address sent by the identity provider. WordPress uses this address to recognize the user on every later sign-in.
- **Username**: The email address sent by the identity provider, or the identity provider's user identifier if no email attribute is sent.
- **First name** and **Last name**: The names sent by the identity provider.
- **Identity link**: The account is tied to the identity you signed in with, so a later sign-in with a different identity is refused.
- **Role**: Assigned by the site's role settings. Read more about how roles are assigned in [SSO roles and access](roles-and-access.md).

![A WordPress profile after a first SSO sign-in. First Name, Last Name, and Email are filled in from the identity provider.](images/sign-in-with-sso-4-first-sign-in.png)

*Example screenshot of the profile of an account created on a first SSO sign-in.*

The names stay current on later sign-ins. When the sign-in response carries a first name or a last name that differs from the WordPress profile, VIP SSO updates the profile. A missing or empty attribute never blanks a name. Each name is sanitized and cut to 100 characters. The display name changes to the new first and last name only while it is still a default: the username, the email address, the NameID, or the previous first and last name ("First Last"). A display name that someone edited by hand is kept. VIP Support accounts are never updated. Each update writes a [`profile_updated`](audit-log.md#audit-events) audit line that names the fields changed and never their values. A site developer can turn the update off with the [`vip_sso_sync_profile_names`](hooks.md#vip_sso_sync_profile_names) filter. A user or a site administrator can still edit the name on the user's WordPress profile, but only the display name is protected: an edited display name is kept, while an edited first or last name is overwritten at the next sign-in whose attribute differs from the profile.

> **Caution**
> WordPress finds returning users by email address. If a user's email address changes in the identity provider, the next SSO sign-in does not match the existing account. WordPress either creates a new account or stops the sign-in with an error if the username is already taken. Ask a site administrator to update the email address on the existing WordPress account before the change takes effect in the identity provider.

## Your account is tied to your identity

The first time you sign in, VIP SSO ties your WordPress account to the identity the organization's sign-in page gave it (the NameID). From then on, the account accepts only that identity. If the organization later gives you a different identity, for example after it changes its sign-in system, the site refuses the sign-in with "This sign-in could not be matched to an account." and a site administrator has to update the link.

The same message appears when:

- You have an account with administrator access that existed before SSO was switched on. A site administrator has to link it to your identity first, and then you sign in again. Ask a site administrator to link the account, and sign in right after they tell you to.
- Someone else's identity carries your email address. The site refuses it, and tells that person nothing about your account.

The message is the same for every cause, and does not say which. Contact a site administrator. Read more in [Troubleshoot SSO sign-in](troubleshoot-sign-in.md#this-sign-in-could-not-be-matched-to-an-account).

## Sign out

1. In WP Admin, select the account name at the upper right of the toolbar.
2. Select **Log Out**.

WordPress ends the user's session on the site. If the site and the identity provider both support single logout, WordPress also ends the user's other WordPress sessions first (since 0.12.0), the same ones a sign-out started by the organization ends: every session for that user on every device, on every network site of a multisite network in network mode, with the per-site exception described under [Sign-outs started by the organization](#sign-outs-started-by-the-organization). WordPress then sends the user to the identity provider, which ends the identity provider session too, and returns the user to the site's home page. The identity provider can return the user by redirect or by form POST; both end on the home page. The next SSO sign-in asks for credentials again.

![The account menu at the upper right of the WP Admin toolbar is open. The account name is marked as step 1 and Log Out as step 2.](images/sign-in-with-sso-5-sign-out.png)

*Example screenshot of the account menu in the WP Admin toolbar with the Log Out link.*

If single logout is not set up, or the session did not start with an SSO sign-in, WordPress ends only the WordPress session and returns the user to the site's home page. The identity provider session stays active, so the next SSO sign-in in the same browser can complete without a credentials prompt. To end the identity provider session in that case, sign out at the organization's sign-in portal as well.

### Sign-outs started by the organization

When single logout is set up, the organization can end a user's WordPress sessions from the identity provider (over the back channel only when the identity provider metadata lists a SOAP single logout service; read more in [Configure the identity provider](configure-identity-provider.md)), for example when the user signs out of the organization's portal or when an identity provider administrator ends the user's session. This ends every WordPress session for that user on every device, not only the current browser. One exception: on a multisite network where each site has its own identity provider, a sign-out from a site's identity provider for an account that is not bound to that identity provider ends only the sessions that an SSO sign-in on that site started. Read more in [Multisite](multisite.md#limitations).
