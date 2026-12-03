# Test VIP SSO locally

A developer can run VIP SSO against a real SAML identity provider (IdP) on their own computer, without a customer identity provider and without a hosted site. This page covers two ways, plus an opt-in suite for maintainers that runs against Okta: the Keycloak test stack that ships in the plugin repository, and a minimal setup with the VIP Local Development Environment or `wp-env` and any SAML IdP you can run locally. It also shows how to run `wp vip-sso preflight` against either.

> **Prerequisites**
> - A local copy of the VIP SSO repository, with its dependencies installed (`composer install`).
> - PHP 8.2 or later and WordPress 6.9 or later, as for [installation](install.md).
> - For the Keycloak test stack: Docker with Docker Compose, Git, Node.js with npm, Python 3, and `curl`.
> - For the minimal setup: the [VIP Local Development Environment](https://docs.wpvip.com/vip-local-development-environment/) or [`wp-env`](https://developer.wordpress.org/block-editor/reference-guides/packages/packages-env/), and an IdP that you run locally.

## Limitations

- Test only against local services, with one exception: the [Okta suite](#run-the-okta-suite) sends requests to a test Okta org. Do not point a local site at an identity provider that belongs to a customer or to a hosted environment, and do not copy a customer's metadata onto a local site.
- The user names and passwords on this page belong to the test stack. They are fixtures committed to the repository. Never use them anywhere else.
- The first run of the Keycloak test stack downloads container images, a pinned copy of the VIP mu-plugins from GitHub, and a Playwright browser, so it needs network access. Later runs reuse them. The plugin makes no outbound request of its own to the identity provider.
- The test stack proves VIP SSO against Keycloak. The commands for the VIP Local Development Environment and `wp-env` on this page are the standard commands of those tools. The plugin repository does not test them.

## Run the Keycloak test stack

The repository's end-to-end tests run a real Keycloak identity provider and a set of real WordPress sites with VIP SSO active, one site for each configuration the tests need. The stack is also a ready-made local setup for trying VIP SSO by hand.

1. From the root of the repository, install the dependencies:

   ```
   composer install
   ```

2. Start the stack. Choose one of these:

   ```
   bash tests/e2e/run.sh --no-tests
   ```

   Starts the stack and stops before the test suite, leaving it running.

   ```
   bash tests/e2e/run.sh --keep
   ```

   Starts the stack, runs the whole Playwright suite, and leaves the stack running afterward.

   Without a flag, `run.sh` runs the suite and then tears the stack down.

3. When the script finishes, the stack is running. The script reads the Keycloak signing certificates and sign-in URL when it starts, because Keycloak regenerates its realm keys on every import, so start the stack with `run.sh` and not with `docker compose up` alone.

To stop the stack and delete its data:

```
docker compose -f tests/e2e/docker-compose.yml down -v
```

### Addresses and ports

Each WordPress site is its own container, because the configuration is set in constants and each variation needs its own. Every address is on `localhost`.

| Address | What it is |
|---|---|
| `http://localhost:8090` | The default site. SSO is optional (the SSO login button is shown), and the identity provider is set in constants. Start here. |
| `http://localhost:8091` | Keycloak. The admin console takes `admin` as the user name and `admin` as the password. The test realm is `vip-e2e`. |
| `http://localhost:8092` | A site with forced SSO. |
| `http://localhost:8093` | A site with the kill switch on. |
| `http://localhost:8094` | A subdomain multisite network, with a subsite at `http://sub.localhost:8094`. |
| `http://localhost:8095` | A site with no identity provider configured, to try the paste-metadata path on the settings screen. |
| `http://localhost:8096` | A site with a service provider certificate, signed requests, and encrypted assertions. |
| `http://localhost:8098` | A site configured through `VIP_SSO_CONFIG`. |

The file `tests/e2e/README.md` in the repository lists every site, the ports of the rest, and what each end-to-end test checks.

### Sign in to the default site

1. Open `http://localhost:8090/wp-login.php`.
2. Select **SSO Login**.
3. At Keycloak, sign in as `editor-user` with the password `editor-pass`.

Keycloak returns the browser to the site, signed in as a new account with the Editor role. The default site maps the `CMS-Editors` group to the `editor` role. Every realm user has the password `editor-pass`:

| User | Realm group | Role on the default site |
|---|---|---|
| `editor-user` | `CMS-Editors` | Editor |
| `reviewer-flow-user` | `CMS-Editors` | Editor |
| `ui-mapped-user` | `CMS-Reviewers` | Subscriber |

The default site also maps `CMS-Admins` to Administrator, and the realm has more users that individual tests use. `tests/e2e/README.md` lists all of them. An Administrator-level account that already exists is refused by SSO until an operator binds it, so use a new account, as in this example. Read more in [Configure the identity provider](configure-identity-provider.md#bind-accounts-to-the-identity-provider).

### Reach WP Admin directly

The stack installs WordPress with a local administrator that does not use SSO. Open `http://localhost:8090/wp-admin/` and sign in as `e2e-admin` with the password `e2e-admin-pass`. The same administrator exists on every site in the stack. The user name is not `admin`, because the VIP platform code refuses sign-ins for that user name.

On the default site, the settings screen is at **Settings** > **General**. Read more in [VIP SSO settings](settings.md).

### Run preflight against the stack

Each site has a WP-CLI container next to it. The container for the default site is `cli`. Run the command from the `tests/e2e/` directory:

```
cd tests/e2e
docker compose exec -T cli wp --path=/var/www/html --allow-root vip-sso preflight
```

Add `--format=json` for one JSON object. The command exits with status `1` when a check fails. The end-to-end tests check that the default site reports `ready` as true. The other sites have WP-CLI containers of their own, named in `tests/e2e/docker-compose.yml`. A container for the multisite network also needs `--url`.

Read more about the checks in [VIP SSO WP-CLI commands](wp-cli.md#wp-vip-sso-preflight).

## Use any SAML IdP with a local WordPress site

Use this when you want to try VIP SSO with the identity provider your customer uses in production, or with another one, without the test stack. Run the identity provider locally, for example as a Keycloak or SimpleSAMLphp container.

### Start a local site with the plugin

**VIP Local Development Environment.** Create and start an environment for a local copy of a site repository that contains VIP SSO, installed as described in [Install VIP SSO](install.md):

```
vip dev-env create
vip dev-env start
```

Run `vip dev-env create --help` for the options. Run WP-CLI commands in the environment with `vip dev-env exec`, as in `vip dev-env exec -- wp plugin activate vip-sso`.

**`wp-env`.** From the root of a VIP SSO checkout whose dependencies are installed, add a `.wp-env.json` file:

```json
{
	"phpVersion": "8.2",
	"plugins": [ "." ]
}
```

Start the site and activate the plugin. The site is at `http://localhost:8888`:

```
npx @wordpress/env start
npx @wordpress/env run cli wp plugin activate vip-sso
```

A `wp-env` site has no VIP mu-plugins, so it does not exercise code that depends on the VIP platform, such as the platform two-factor enforcement or the VIP Support sign-in path. The VIP Local Development Environment and the Keycloak test stack do.

### Connect the identity provider

1. In the identity provider, register the site as a service provider. Use the values the site serves, with the scheme, host, and port exactly as you open the site. The assertion consumer service URL must match exactly, because the SAML library refuses a response with any other destination.

   | Value | Example for `http://localhost:8888` |
   |---|---|
   | SP metadata URL | `http://localhost:8888/sso/metadata` |
   | SP entity ID | `http://localhost:8888/` |
   | Assertion consumer service (ACS) URL | `http://localhost:8888/sso/verify` |
   | Single logout service URL | `http://localhost:8888/sso/sls` |

   The SP metadata URL returns XML only after the identity provider's metadata is added to the site. Until then, give the identity provider the values by hand. Read more in [Configure the identity provider](configure-identity-provider.md#give-the-service-provider-details-to-the-identity-provider-administrator).

2. Make the identity provider send the `email`, `firstName`, and `lastName` attributes, and optionally `groups`. Sign the response or the assertion with RSA-SHA256, because VIP SSO requires a signature that covers the assertion and refuses RSA-SHA1 by default.
3. Export the identity provider's metadata XML and paste it into the **SSO IdP Metadata** field of the **SSO Configuration** section of **Settings** > **General**. For **SSO Status**, select **Display log-in link**, then select **Save Changes**. **SSO Config validation** shows **Yes** when the configuration is valid.

   To set the identity provider in code instead, use the `VIP_SAML_IDP_*` constants or `VIP_SSO_CONFIG` described in the [configuration reference](configuration-reference.md).
4. Open the login screen in a private window, select **SSO Login**, and sign in with a new test user. Read more in [Configure the identity provider](configure-identity-provider.md#test-the-first-sign-in).

### Run preflight

Run the command in the site's WP-CLI environment:

```
vip dev-env exec -- wp vip-sso preflight
```

or, with `wp-env`:

```
npx @wordpress/env run cli wp vip-sso preflight
```

Preflight reads the configuration the way WP-CLI builds it. It sends no request to the identity provider. Run it after each change to the configuration, and read the message of each check that warns or fails. A local site can warn about conditions that only matter in production. Read more in [Roll out VIP SSO](roll-out.md#run-the-preflight) and [VIP SSO WP-CLI commands](wp-cli.md#wp-vip-sso-preflight).

## Test against a Shibboleth IdP and the look-alike identity providers

Since 0.15.0 the end-to-end stack has two more kinds of identity provider, both local containers that make no outbound request while they run:

- **A real Shibboleth IdP 5.2.3** (WordPress on port 8104, the IdP on 8105), the InCommon Trusted Access Platform image with its out-of-the-box relying party settings. It proves a default Shibboleth signs people in: signed response, assertion encrypted to the managed SP key, transient NameID, OID attribute names, a pairwise ID as the stable subject. The image is pulled once, by digest, with `bash tests/e2e/shibboleth/pull.sh` (it needs network access that once). `bash tests/e2e/shibboleth/run-alone.sh` runs the Shibboleth specs on a stack of their own. Details are in the end-to-end `README.md`, in the "Shibboleth IdP instance" section.
- **Four look-alike identity providers** on one SimpleSAMLphp container (port 8220): Entra-like (8210), AD FS-like (8211), Google-like (8212) and Auth0-like (8213). Each is set up as the vendor documents its defaults, to prove VIP SSO's side. The container is built, not pulled, from a pinned SimpleSAMLphp release whose checksum the build verifies (`docker compose build idp-lookalike`, which needs network access once). A look-alike does not prove what the real product does. Read [Identity provider compatibility and setup](identity-provider-compatibility.md#how-to-read-the-matrix).

`bash tests/e2e/run.sh` starts both, with Keycloak, and runs their specs with the rest of the suite.

## Run the Okta suite

Maintainers can run the sign-in flows against a real Okta org, where each SAML app has its own issuer, SSO URL, and certificate. The Keycloak stack above cannot show that. The suite is opt-in:

- It makes outbound requests to Okta only, to `https://$OKTA_ORG_HOST`, and to nothing else. The host must end in `.okta.com` or `.oktapreview.com`.
- It never runs in `composer test`, in the default `run.sh`, or in CI.
- It writes fixtures to the Okta org, all named `vip-sso-e2e-*`, and `teardown` removes them.

Read the full steps, the prerequisites, and what each spec checks in `tests/e2e-okta/README.md` in the repository. In short, with the maintainer's Okta org and its API token stored in Bitwarden Secrets:

```
source tests/e2e-okta/bin/env.sh
node tests/e2e-okta/bin/okta.mjs setup
bash tests/e2e-okta/run.sh
node tests/e2e-okta/bin/okta.mjs teardown
```

After you change an app by hand in Okta, `node tests/e2e-okta/bin/okta.mjs refresh` re-reads the apps' metadata without changing Okta. To run the assertion encryption and single logout cases, generate the SP key pair with `bash tests/e2e-okta/run.sh --gen-sp`, upload `sp.crt` to the single-site app as both the encryption and the signature certificate, and run with `OKTA_ENCRYPTION_ON=1`.

For the Okta settings the suite creates, read [Configure Okta](configure-identity-provider.md#configure-okta). Do not use a customer's org, a production org, or a real person's account.

## Test the plugin code without a stack

The unit tests need no identity provider, no WordPress site, and no containers:

```
composer test:unit
```

## Next steps

- [Hooks reference](hooks.md): The filters and actions to change VIP SSO's behavior in code.
- [Roll out VIP SSO](roll-out.md): Take a site from installation to forced SSO.
- [Troubleshoot VIP SSO](troubleshooting.md): Fix common configuration errors.
