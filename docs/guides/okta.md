# Set up Okta as the identity provider

This guide connects a site that uses VIP SSO to Okta, step by step, with a SAML 2.0 app integration in the Okta Admin Console. It covers the sign-in, the groups that set WordPress roles, single logout, and how to check each part. Okta changes its screens from time to time; if a label differs, look for the setting of the same name.

> **Prerequisites**
> - VIP SSO is installed and active on the site. Read [Install VIP SSO](install.md).
> - You can create apps in the Okta Admin Console.
> - To paste the metadata, you have the WordPress Administrator role on a single site, or the Super Admin role on a multisite network. Read [VIP SSO settings](settings.md).

Okta gives every SAML app its own issuer, sign-in URL, and signing certificate. Use the values of the app you create for this site, never those of another app. Read [Configure Okta](configure-identity-provider.md#configure-okta) for how many apps a multisite network needs, and for assertion encryption and certificate rotation.

## Get the site's values

Open the site's SP metadata at `https://<site>/sso/metadata`. It is served before the site has any identity provider settings. Keep it open: steps 2 and 4 copy values from it.

| Value | Where it is in the SP metadata | Example |
|---|---|---|
| Entity ID (the audience) | The `entityID` of the `EntityDescriptor` | `https://example.com/` |
| ACS URL | The `Location` of the `AssertionConsumerService` | `https://example.com/sso/verify` |
| Single logout URL | The `Location` of the `SingleLogoutService` | `https://example.com/sso/sls` |
| Signing certificate | The `KeyDescriptor` whose `use` is `signing` | A base64 block |

The signing certificate is the one VIP SSO makes for you the first time the metadata is requested, so open the metadata before you set up single logout. Read [The managed SP signing key](certificates.md#the-managed-sp-signing-key).

## 1. Create the app

1. In the Okta Admin Console, select **Applications** > **Applications** > **Create App Integration**.
2. Select **SAML 2.0** and select **Next**.

> **Caution**
> Create the app with **Create App Integration** and **SAML 2.0**. An app made with the newer **Integration Wizard** app type has no single logout setting, so single logout cannot be turned on for it later. Create a new app instead of trying to convert it.

3. Enter an **App name**, for example the site's name, and select **Next**.

## 2. Set the SAML settings

In **SAML Settings**, set:

| Okta field | Value |
|---|---|
| **Single sign-on URL** | The ACS URL, for example `https://example.com/sso/verify`. Keep **Use this for Recipient URL and Destination URL** selected. |
| **Audience URI (SP Entity ID)** | The entity ID from the SP metadata, for example `https://example.com/`. Copy it character for character. |
| **Name ID format** | **EmailAddress**. Read [Choose the NameID](configure-identity-provider.md#choose-the-nameid) before you choose **Persistent**. |
| **Application username** | **Email**. |

Under **Show Advanced Settings**, set:

| Okta field | Value |
|---|---|
| **Response** | **Signed**. |
| **Assertion Signature** | **Signed**. The site refuses an assertion that is not signed. |
| **Signature Algorithm** | **RSA-SHA256**. |
| **Digest Algorithm** | **SHA256**. |

The site refuses RSA-SHA1 and SHA-1 digests. Read [Signing, encryption, and certificate rotation](certificates.md).

## 3. Add the attribute and group statements

Under **Attribute Statements**, add these three:

| Name | Value |
|---|---|
| `email` | `user.email` |
| `firstName` | `user.firstName` |
| `lastName` | `user.lastName` |

Under **Group Attribute Statements**, add one statement:

| Field | Value |
|---|---|
| **Name** | `groups` |
| **Filter** | **Matches regex**, with the expression `.*` |

A blank filter sends no groups, so a user arrives with no groups and gets the default role. The expression `.*` sends every group the user belongs to. VIP SSO matches only the group names in your role mapping, so extra groups do no harm. To send fewer groups, use a narrower filter, for example **Starts with** `wp-`. The statement's name must match the **Group attribute** setting, which is `groups` by default. Read [Map identity provider groups to roles](role-mapping.md).

Select **Next**, then **Finish**.

Then assign the app to the people or groups that may sign in, on the app's **Assignments** tab. Read [Assign people and groups](configure-identity-provider.md#assign-people-and-groups).

## 4. Set up single logout

Single logout makes signing out of WordPress also end the Okta session. Skip this step if you do not want that.

1. Open the app's **General** tab, find **SAML Settings**, and select **Edit**. Select **Next** to reach the SAML settings, then **Show Advanced Settings**.
2. Under **SP Issuer**, enter the entity ID from the SP metadata. Upload the site's signing certificate from the SP metadata (the `KeyDescriptor` whose `use` is `signing`) as the **Signature Certificate**. Save the certificate as a `.crt` or `.pem` file with the usual `BEGIN CERTIFICATE` and `END CERTIFICATE` lines.
3. Select **Allow application to initiate Single Logout**. The checkbox stays disabled until a certificate is uploaded, so if it is greyed out, upload the certificate first.
4. Set **Single Logout URL** to the site's single logout URL from the SP metadata, `https://<site>/sso/sls`.
5. Select **Next**, then **Finish**.
6. Download Okta's metadata again (step 5 below) and paste it again. The metadata Okta made before you turned on single logout has no `SingleLogoutService`, and the site can only send a sign-out request to Okta when it knows Okta's single logout URL.

Okta's sign-out answer is a POST to `https://<site>/sso/sls`. The site accepts it. Read [Single logout over HTTP-POST](audit-log.md#http-post-sign-out-refusals).

## 5. Paste the metadata into the site

1. In Okta, open the app's **Sign On** tab. Open the **Metadata URL** link, or in **SAML Signing Certificates** select **Actions** > **View IdP metadata**.
2. Copy the raw XML file. Save the file from the browser, or select all and copy it from the plain text view of the file.

   > **Caution**
   > Do not copy from the browser's rendered view of the XML. That view drops the namespace declarations (`xmlns:md` and `xmlns:ds`), and the site cannot read the result. The XML must start with an `EntityDescriptor` element that declares its namespaces.

3. In WP Admin, open the **SSO Configuration** section of the settings screen, as in [Add the identity provider metadata](configure-identity-provider.md#add-the-identity-provider-metadata), and paste the XML into **SSO IdP Metadata**.
4. Select **Save Changes**. Check that the status block shows **Valid config** as **Yes**.
5. For **SSO Status**, select **Display log-in link** and save. Do not select **Force Redirect** until the checks below pass.

The site reads Okta's single logout URL from the metadata. The **Identity provider single logout URL** field in the **VIP SSO** section is needed only when the metadata has no `SingleLogoutService`. It takes Okta's URL, never the site's own `/sso/sls`. Read [VIP SSO settings](settings.md).

If **Valid config** says **No**, the **Errors** line of the status block gives the reason. Read [Troubleshooting](#troubleshooting).

## 6. Multisite

In network mode, which is the default, the main site is the only service provider: create one Okta app, with the main site's values, for the whole network. Every row of the **Role mapping** table applies to every site in the network, so a group mapped to a role sets that role on each network site. To limit a group to some sites, choose the sites in the **Sites** column of its row, or use a `sites` mapping in `VIP_SAML_ROLE_MAP`. Read [Multisite role mapping](role-mapping.md#multisite-role-mapping) and [VIP SSO on multisite](multisite.md).

In per-site mode (`VIP_SAML_NETWORK_MODE` set to `false`), create one Okta app for each site, and paste each app's metadata on its own site.

## 7. Verify

1. Open a private browser window, go to the site's login screen, and select the SSO login link. Sign in at Okta with an assigned user.
2. Search the environment's Runtime Logs for `vip-sso audit`. For a user's first sign-in, expect these lines:

   | Audit line | Meaning |
   |---|---|
   | `user_provisioned` | SSO created the WordPress account. |
   | `identity_bound` | The account is bound to the user's NameID (`source` is `created`). |
   | `login` | The user signed in. |

   Read [Audit log](audit-log.md) for the fields of each line. A refused sign-in writes `sign_in_response_refused` with a reason instead. Read [Sign-in refusal codes](audit-log.md#sign-in-refusal-codes).
3. In WP Admin, check that the user has the role their group maps to.
4. Sign out of WordPress. With single logout set up, you land on the site's home page, and the Okta session is gone: opening the app from Okta asks you to sign in again.
5. In the Okta Admin Console, open **Reports** > **System Log** and search for `user.authentication.slo`. A sign-out the site started shows an event of that type.
6. Run `wp vip-sso preflight`. Fix every failure before you turn on [forced SSO](force-sso.md).

## Troubleshooting

| What you see | Likely cause | What to do |
|---|---|---|
| `/sso/verify`, `/sso/metadata` or `/sso/sls` answers 404 | The site's rewrite rules do not include the `/sso/` endpoints. On a multisite network before 0.15.2, this followed network activation. | Update to 0.15.2 or later. On an earlier version, or if a cache serves stale rules, save **Settings** > **Permalinks** or run `wp rewrite flush`. Read [/sso/metadata returns a 404 error](troubleshooting.md#ssometadata-returns-a-404-error). |
| **Valid config** says **No** after you paste the metadata | The pasted text is not metadata the site can use. The usual cause is the browser's rendered view, which drops the namespace declarations. Others are an empty paste, text cut off before the end, metadata of an app with no signing certificate, or no sign-in URL. | Read the reason on the **Errors** line of the status block. Paste the raw XML file again, as in step 5. From 0.15.2 the status block names the reason. Read [Why pasted metadata is invalid](troubleshooting.md#why-pasted-metadata-is-invalid). |
| Users sign in but get the default role, or the role mapping does nothing | Okta sent no groups. The **Group Attribute Statements** filter is blank, or the statement's name differs from the **Group attribute** setting. | Set the filter to **Matches regex** `.*`, or a filter that matches your group names, and check the name is `groups`. Read [Map identity provider groups to roles](role-mapping.md). |
| **Allow application to initiate Single Logout** is greyed out | No signature certificate is uploaded to the app, or the app was made with the **Integration Wizard** app type. | Upload the site's signing certificate, as in step 4. If the app is an **Integration Wizard** app, create a new app with **SAML 2.0**. |
| Signing out of WordPress leaves the Okta session in place | The site has no Okta single logout URL: single logout was turned on after the metadata was pasted. | Download Okta's metadata again and paste it again, as in step 5. Check with `wp vip-sso preflight`. |
| Okta shows "User is not assigned to this application." | The user is not assigned to the app. The request never reaches the site, so the audit log has no line. | Assign the user or their group on the app's **Assignments** tab. |
| Sign-in fails with "The sign-in response could not be accepted." | The response does not match the site's settings: the audience, the signature, or the app's values were copied from another app. | Read [Sign-in refusal codes](audit-log.md#sign-in-refusal-codes) and compare the entity ID, ACS URL, and certificate with the app's. |
