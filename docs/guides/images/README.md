# Screenshots for the VIP SSO guides

Every PNG in this directory is produced by `tests/docs-screenshots/capture.js`. Do not edit the images by hand. Re-run the script instead.

## Conventions

- File names follow `<page>-<n>-<slug>.png`, where `<page>` is the guide that first uses the image.
- Viewport 1280 by 800, device scale factor 2, cropped to the relevant region with padding.
- The script injects the annotations before each capture: a 3px outline in `#9A6014` (5.2:1 contrast on white) with a white halo, and a numbered badge (white number on `#9A6014`) that matches the step number in the text. An outline without a badge marks the part of a screen a paragraph describes.
- The **SSO IdP Metadata** field is covered by a solid box, because it holds certificate data. On the SP metadata page, every certificate value is covered the same way.
- Avatars are off. Query Monitor output and the WordPress update notice are hidden.
- In a guide, each image is followed by an italic caption that starts with "Example screenshot of", and has alt text that is a full sentence of 155 characters or fewer.

## Re-shoot against the e2e stack

```
composer docs:screenshots:stack
composer docs:screenshots
docker compose -f tests/e2e/docker-compose.yml down -v
```

`docs:screenshots:stack` runs `tests/e2e/run.sh --no-tests`, which starts Keycloak and the WordPress instances (`tests/e2e/README.md` lists the ports) without running the test suite. The capture script then seeds what it needs: two fictional identity provider users (Alex Rivera and Casey Nguyen), and pasted identity provider metadata on the 8095 instance. Keycloak stands in for an identity provider, and the captions call it an example identity provider.

Set `DOCS_ONLY` to a comma-separated list of screenshot name prefixes to capture only some images, for example `DOCS_ONLY=role-mapping,settings-2 composer docs:screenshots`.

If `pngquant` or `oxipng` is installed, the script optimizes the images after capture.

## Re-shoot against a "My Org" test app

Point the script at the test app with environment variables. Seeding through Docker is turned off whenever `DOCS_BASE_URL` is not the e2e default.

| Variable | Purpose | e2e default |
|---|---|---|
| `DOCS_BASE_URL` | Site with SSO Status set to **Display log-in link** and no settings pinned in code. | `http://localhost:8095` |
| `DOCS_OVERRIDES_URL` | Site with settings pinned in code, for locked fields and **Environment overrides**. | `http://localhost:8090` |
| `DOCS_FORCED_URL` | Site with forced SSO. | `http://localhost:8092` |
| `DOCS_KILLSWITCH_URL` | Site with the kill switch on. | `http://localhost:8093` |
| `DOCS_NETWORK_URL` | Main site of a multisite network in network mode. | `http://localhost:8094` |
| `DOCS_SIGNED_URL` | Site with an SP certificate and key set. | `http://localhost:8096` |
| `DOCS_USER`, `DOCS_PASS` | Local administrator, or Super Admin on the network. | `e2e-admin` |
| `DOCS_IDP_USER`, `DOCS_IDP_PASS` | Identity provider account for the sign-in images. | `docs-user` |
| `DOCS_IDP_HOST` | Host of the identity provider sign-in page. | `localhost:8091` |
| `DOCS_IDP_USER_FIELD`, `DOCS_IDP_PASS_FIELD`, `DOCS_IDP_SUBMIT`, `DOCS_IDP_FORM` | CSS selectors on the identity provider sign-in page. | Keycloak's |
| `DOCS_E2E_SETUP` | `1` seeds the e2e stack, `0` skips seeding. | `1` |
| `DOCS_OUT_DIR` | Output directory. | this directory |

Set any site variable to `skip` to leave out the images that need that site. These images need the e2e seeding and are skipped otherwise:

- The role assigned by SSO on a profile and in the Users list, which sets a role map on 8095 for the capture only.
- The restyled login button, which copies `tests/docs-screenshots/fixtures/docs-login-button.php` (the two filters from the login button guide) into `client-mu-plugins/` on 8095 and removes it afterwards.
- The two-factor notice, which switches on the e2e fixture `tests/e2e/fixtures/client-mu-2fa-switch.php` on 8090 for the capture only.
- The invalid configuration in the troubleshooting guide, which pastes truncated metadata on 8095 and restores the Keycloak metadata afterwards.
- The settings screen error in the troubleshooting guide, which saves a role mapping row without a role on 8095 and deletes the VIP SSO settings afterwards.
- The **Sites** column of the role mapping table, which creates the e2e flag file `wp-content/e2e-role-map-unlocked` on 8094 so its `VIP_SAML_ROLE_MAP` constant does not lock the table, fills in two rows in the browser without saving, and deletes the flag afterwards.

Pass the credentials in the environment of the shell that runs the script. Never commit them. Review every new image for customer data, personal data, and secrets before committing it.
