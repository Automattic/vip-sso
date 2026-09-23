# SSO roles and access

A user's **role** decides what that user can do in the WordPress Admin dashboard (WP Admin), such as write posts, publish, or manage the site. On a site that uses VIP SSO for single sign-on (SSO), roles can be assigned from the user's groups in the organization's identity provider (IdP), so that access follows the organization's directory.

## How roles are assigned

A site administrator chooses whether VIP SSO manages roles.

**When role management is on**, VIP SSO sets the user's role on every SSO sign-in, not only when the account is created:

1. If the user belongs to identity provider groups that the site maps to WordPress roles, the user receives every matched role. For example, members of a `CMS-Editors` group can receive the Editor role.
2. If the site follows the organization's VIP Dashboard roles, the role that matches the user's VIP Dashboard assignment is used either only when no group matched, or in place of the group mapping, depending on how the site administrator set it up.
3. If nothing matches, the user receives the site's default role.

Because roles are applied on every sign-in, a change to the user's groups in the identity provider takes effect the next time the user signs in with SSO. A role that a site administrator changes by hand in WordPress is replaced by the mapped role on the user's next SSO sign-in.

A site administrator can see the role that SSO assigned on the user's profile, in **Users** > **All Users** > the user's name, and in the **Role** column of the **Users** list.

![A user's profile in WP Admin with the Role field, set to Editor from the user's CMS-Editors group, marked as step 1.](images/roles-and-access-1-user-role.png)

*Example screenshot of the Role field on the profile of a user who signed in with SSO.*

![The Users list in WP Admin with the Role column of an SSO user, which shows Editor, marked as step 2.](images/roles-and-access-2-users-list.png)

*Example screenshot of the Users list with a role assigned by SSO.*

**When role management is off**, VIP SSO does not change roles. A new account receives the role that the site gives new users, and a site administrator manages roles by hand in WordPress after that.

> **Note**
> A user who can sign in but cannot do their job, for example because menus are missing or the **Publish** button is not available, most likely has the wrong role. Ask a site administrator to check the user's role in WordPress, and ask the organization's IT team to check the user's groups in the identity provider.

## Access on a multisite network

On a [WordPress multisite](https://docs.wpvip.com/wordpress-on-vip/multisites/) network, one SSO configuration usually covers every site in the network.

- **Signing in**: Network sites that share a domain share one WordPress sign-in. A network site on a different domain sends the user through SSO again. If the identity provider session is still active, that second sign-in usually completes without a credentials prompt.
- **Visiting a network site for the first time**: Depending on the network's settings, WordPress either adds the user to that network site automatically with the site's default role for new users, or does not add the user. If the user is not added, a network administrator must add the user to the site.
- **Mapped roles**: When role management is on, a mapped role that applies to the whole network is set on every site in the network. A role mapping can also list specific network sites, in which case the user is removed from network sites that the mapping does not list.

## Application passwords and XML-RPC under forced SSO

When a site requires SSO for every sign-in (forced SSO), VIP SSO also closes the sign-in methods that bypass the identity provider:

- **Application passwords**: The **Application Passwords** section is not available on user profiles, and existing application passwords stop working. Tools that use an application password to call the WordPress REST API, such as publishing integrations or scripts, are refused.
- **XML-RPC**: XML-RPC is turned off. Tools that use XML-RPC, such as some desktop and mobile publishing apps, cannot sign in.

Existing application passwords are not deleted. They work again if forced SSO is turned off.

A site administrator can reopen these methods for a site with a reviewed need. Ask a site administrator before connecting a tool that uses an application password or XML-RPC to a site with forced SSO.
