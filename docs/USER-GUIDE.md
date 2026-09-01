# User's guide

For editors, authors, and site administrators on a site using VIP single sign-on (SSO). No technical background assumed.

## Logging in

Your site uses your organization's regular login (the same one as your email, Okta, or Microsoft account). One of two things happens at `/wp-admin/`:

- **You are redirected automatically** to your organization's sign-in page. Sign in as usual (including any two-factor prompt your organization uses) and you land back in WordPress, logged in. This is "forced SSO" and is the common setup.
- **You see the normal WordPress login screen with an "SSO Login" link.** Click the link to sign in through your organization. The username/password boxes are for the few accounts excluded from SSO, if any.

There is no separate WordPress password to remember, and password reset emails from WordPress do not apply to SSO accounts. Forgot your password? That is handled by your organization's IT, not by WordPress.

## Your first login

Your WordPress account is created automatically the first time you sign in. Your name and email come from your organization's directory. Your permissions (role) are assigned automatically based on your team/group membership in the directory, or set to the site's default.

Wrong name or email? Fix it in your organization's directory (HR/IT), not in WordPress; the directory is the source of truth.

## Permissions

What you can do in WordPress (write, edit, publish, administer) is your **role**. On SSO sites, roles usually come from directory groups: for example, members of the `CMS-Editors` group become Editors.

Two things to know:

- If you can log in but cannot do your job (missing menus, cannot publish), you are probably in the wrong directory group or got the default role. Ask a site administrator to check your role, and IT to check your groups.
- Role changes in the directory apply to **new** accounts only. If your groups changed after your first login, a site administrator needs to update your WordPress role manually (or remove your account and let SSO re-create it on your next login).

## On networks with multiple sites

Sign in once, and you are signed in across the network's sites. Depending on how the network is configured, visiting a site you have never used either adds you automatically with basic access, or requires an administrator to add you first.

## Logging out

Log out of WordPress from the admin bar as usual. Note: this ends your WordPress session, but you remain signed in to your organization's account. On a shared computer, also sign out of your organization account (or use a private window to begin with).

## When something goes wrong

| Symptom | What it means | Who to contact |
|---|---|---|
| Redirect loop or error page at your organization's sign-in | Your directory account lacks access to the WordPress app | Your IT / IdP administrator |
| "Invalid SSO settings. Contact your administrator." | The site's SSO configuration is broken | Site administrator |
| Signed in, but as the wrong role / missing permissions | Group/role mapping issue | Site administrator + IT |
| Normal login form appears where SSO used to be | SSO is temporarily disabled (maintenance or an incident); use the emergency access your admin provides | Site administrator |
| Two-factor prompt from your organization | Normal; complete it | Nobody, it is working |
| "Your account requires two-factor authentication" banner after a **password** login, with most menus missing | VIP enforces two-factor for administrators who do not sign in through SSO; set it up from your Profile, or use the SSO login instead | Nobody, it is working; site administrator if it appears after an SSO login |
| "This sign-in response has already been used. Start the login again." | The browser re-sent an old sign-in response (back button, a reloaded tab, a bookmarked in-progress page). Go to the login page and start again | Nobody, unless it repeats on a fresh login |

Site administrators: your first diagnostic stop is Settings -> General -> SSO Config validation, and the [configuration guide](CONFIGURATION.md). For emergencies (nobody can log in), the kill switch procedure is in the same guide.
