# Configure the identity provider

Configuring the **identity provider (IdP)** connects a site that uses VIP SSO to the organization's identity provider, such as Okta, Microsoft Entra ID, Active Directory Federation Services (AD FS), or OneLogin. The site administrator and the identity provider administrator exchange metadata once. After that, users can sign in to the site with single sign-on (SSO) over Security Assertion Markup Language (SAML) 2.0.

> **Prerequisites**
> - VIP SSO is [installed](install.md) and deployed to the environment.
> - To configure VIP SSO on a single site, a user must have at minimum the WordPress Administrator role.
> - To configure VIP SSO on a multisite network, a user must have the Super Admin role.
> - An identity provider administrator is available to create a SAML application for the site.

## Limitations

- Each environment has its own settings. Configuring SSO on the develop environment does not configure it on the production environment.
- The identity provider must sign the assertion. The site rejects a response in which only the response, or nothing, is signed. Read more in [Signature policy options](certificates.md#signature-policy-options).
- The site supports the HTTP-POST binding for sign-in responses and the HTTP-Redirect binding for sign-in requests and single logout. Single logout requests from the identity provider can also use the SOAP binding.
- A single logout request sent over the SOAP binding must be signed on the `LogoutRequest` element itself, with one signature that is a direct child of that element and references its `ID`. A signature on the SOAP envelope, or only on an embedded assertion, is refused. Keycloak, for example, signs SOAP single logout requests this way.
- A single logout request sent over the SOAP binding must carry a plain NameID. A SOAP request with an encrypted NameID, or any other encrypted content, is refused. To encrypt the NameID in single logout requests, use the HTTP-Redirect binding, which accepts encrypted NameIDs when the site has an [SP certificate and key](certificates.md#add-an-sp-certificate-and-key).
- Every refused SOAP single logout request gets the same SOAP fault. The reason is written to the [audit log](audit-log.md#back-channel-sign-out-refusals).
- Each back-channel (SOAP) single logout request `ID` is accepted once. A second request with the same `ID`, including an identity provider's retry of a request the site already accepted, gets the SOAP fault. A request without a `NotOnOrAfter` time is remembered for one day, and is refused once its `IssueInstant` is older than that (23 hours 56 minutes, which leaves room for clock drift) or more than three minutes in the future. Keep the identity provider's clock in sync, and send the request when it is issued.
- The same holds for an HTTP-Redirect single logout request: its `ID` is accepted once, the signed URL cannot be used again, and a request without a `NotOnOrAfter` time is subject to the same `IssueInstant` limits. Refused requests are written to the [audit log](audit-log.md#front-channel-sign-out-refusals).
- A single logout response from the identity provider must answer a single logout request the site sent, and the response must carry `InResponseTo`. The site remembers each request it sends for one hour and accepts one response to it. A response without `InResponseTo`, one that answers a request the site did not send, and a second delivery of the same response are refused with HTTP 400 instead of landing on the home page. The user's WordPress session has already ended at that point. An identity provider that leaves `InResponseTo` out of its logout responses, or that keeps the user longer than an hour before it responds, shows the user that refusal after every sign-out.

## Access

On a single site:

1. In WP Admin, select **Settings** from the sidebar navigation.
2. Select **General** from the submenu.
3. Scroll to the **SSO Configuration** section. The **VIP SSO** section is directly above it.

![The WP Admin sidebar with Settings marked as step 1 and its General submenu item marked as step 2, next to the General Settings screen.](images/settings-1-access-menu.png)

*Example screenshot of the Settings menu in WP Admin with General selected.*

On a multisite network in network mode, which is the default:

1. In the Network Admin dashboard, select **Settings** from the sidebar navigation.
2. Scroll to the **SSO Configuration** section. The **VIP SSO** section is directly above it.

![The Network Admin sidebar with Settings marked as step 1, next to the Network Settings screen.](images/multisite-1-network-settings-menu.png)

*Example screenshot of the Settings menu in the Network Admin dashboard.*

Read more about each field in [VIP SSO settings](settings.md).

## Give the service provider details to the identity provider administrator

The site is the service provider (SP). Give the identity provider administrator these values. Replace `example.com` with the site's domain. On a multisite network in network mode, use the main site's domain.

| Value | Example |
|---|---|
| SP metadata URL | `https://example.com/sso/metadata/` |
| SP entity ID | `https://example.com/` |
| Assertion consumer service (ACS) URL | `https://example.com/sso/verify` |
| Single logout service URL | `https://example.com/sso/sls` |
| NameID format | Email address (`urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`) |

Most identity providers can read every value from the SP metadata URL. The SP metadata URL returns XML only after the identity provider's metadata is added to the site in the next section. Until then, give the values by hand.

The SP metadata URL and an ACS URL are also listed at the bottom of the **VIP SSO** section, in the **Environment overrides** row. If an identity provider needs the exact ACS URL, copy the `acs_url` value from the `wp vip-sso status` command after configuration. Read more about [`wp vip-sso status`](wp-cli.md).

Ask the identity provider administrator to send these attributes in each sign-in response:

| Attribute | Default attribute name | Purpose |
|---|---|---|
| Email address | `email` | Matches the user to a WordPress account. Also used as the WordPress username for new accounts. |
| First name | `firstName` | Copied to new accounts. |
| Last name | `lastName` | Copied to new accounts. |
| Groups | `groups` | Optional. Used by [role mapping](role-mapping.md). AD FS usually sends `memberOf`. |

If the identity provider uses different attribute names, set them in the **Profile attributes** and **Group attribute** fields of the **VIP SSO** section.

Ask the identity provider administrator for the identity provider's **metadata XML**. It is a public XML document that contains the identity provider's entity ID, sign-in URL, and signing certificate. It contains no secrets.

## Requirements for the email address

An existing WordPress account is matched to a sign-in by the email address in the sign-in response, and nothing else. Whoever the identity provider says has an address signs in to the account that has that address, administrators included. The identity provider administrator must make sure that the email address in the sign-in response is:

- **Unique to one person.** No two identity provider users can have the same address.
- **Controlled by the organization.** The address is on a domain the organization owns, and the organization decides who holds it.
- **Not editable by the user.** Turn off self-service editing of the email address, and do not take the address from a profile field that users can change or from self-registration.
- **Verified.** The identity provider has confirmed that the user can receive mail at the address.

Users who sign in to the identity provider through another provider (a social or OpenID Connect login brokered by Okta Identity Providers, Microsoft Entra External Identities, or Keycloak identity brokering) need extra care. Require the other provider to assert a verified email address (`email_verified` set to true) before the identity provider passes the address on, and do not turn on automatic linking of a brokered identity to an existing identity provider user by email address alone. Otherwise a user who registers with an outside provider using an administrator's address can arrive at the site as that administrator.

VIP SSO adds one check of its own. A sign-in is refused, with HTTP 400 and an `identity_refused` audit line, unless the address in the sign-in response is the matched account's address after lowercasing and trimming whitespace. The database treats some different addresses as equal, such as `admin@example.com` and an address with an accented letter in it, and without this check the second would sign in to the first one's account. Differences in capital letters are not refused: `Admin@Example.com` and `admin@example.com` are the same address. This check does not stop two different identity provider users whose addresses differ only in capital letters, so the requirements above still apply.

Addresses with a non-ASCII character (internationalized addresses) are refused for an existing account unless the site opts in. To accept them, return `true` from the `vip_sso_allow_non_ascii_email` filter in a file in the [`client-mu-plugins/` directory](https://docs.wpvip.com/wordpress-skeleton/client-mu-plugins-directory/). The address still has to equal the account's address after lowercasing and trimming.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

add_filter( 'vip_sso_allow_non_ascii_email', '__return_true' );
```

Parameters:

- `$allow` (bool): `false` by default. Only a return value of `true` turns it on.

## Add the identity provider metadata

1. Open the settings screen described in the Access section.
2. In the **SSO Configuration** section, paste the identity provider's metadata XML into the **SSO IdP Metadata** field.
3. For **SSO Status**, select **Display log-in link**. Do not select **Force Redirect** yet.
4. Select **Save Changes**.

The **SSO Config validation** row in the **SSO Configuration** section reports whether the metadata was read and whether the resulting configuration is valid. **Valid config** shows **Yes** when the configuration is valid. If it shows an error, the pasted metadata is incomplete or is not valid XML.

![The SSO Configuration section with SSO IdP Metadata marked as step 2, SSO Status marked as step 3, and SSO Config validation showing Valid config: Yes.](images/configure-identity-provider-1-sso-configuration.png)

*Example screenshot of the SSO Configuration section with a valid configuration.*

> **Note**
> When the identity provider is configured in code, the **SSO IdP Metadata** field shows **Managed via code** for a metadata file, or is overridden by identity provider values set in constants. Read more in the [configuration reference](configuration-reference.md).

## Test the first sign-in

1. Open a private browser window.
2. Navigate to the site's `/wp-admin/` path.
3. Select the **SSO Login** button above the login form.
4. Sign in at the identity provider.

The identity provider returns the browser to the site, signed in. A WordPress account is created for a first-time user with the email address, first name, and last name from the identity provider. If role mapping is not set up, the user receives the site's default role for new users.

![The WordPress login screen with the SSO Login button above the login form marked as step 3.](images/configure-identity-provider-2-test-sign-in.png)

*Example screenshot of the SSO Login button used to test the first sign-in.*

If the sign-in fails, read [Troubleshoot VIP SSO](troubleshooting.md).

## Next steps

- [Map identity provider groups to roles](role-mapping.md).
- Set up [single logout](settings.md#single-logout-url) if the pasted metadata does not include a single logout URL.
- After a pilot group has signed in successfully, [force SSO](force-sso.md) for every sign-in.
