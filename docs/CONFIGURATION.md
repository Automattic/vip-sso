# Configuration guide

Everything here is point-and-click in wp-admin. Environment variables exist as an optional override layer for organizations that require configuration in code; if you are not that organization, ignore them entirely.

## Where the settings live

- **Single site:** Settings -> General, scroll to the **SSO Configuration** section, with the **VIP SSO** section directly below it.
- **Multisite:** Network Admin -> Settings, same two sections. One configuration covers the whole network (users log in once and are recognized on every site). Per-site configuration is possible but unusual; it requires the `VIP_SAML_NETWORK_MODE=false` override.

You need the `manage_options` capability (administrator), or `manage_network_options` on multisite.

## Step 1: Exchange details with your IdP administrator

SSO is a two-sided handshake. Give your identity provider administrator (the person who runs Okta, Microsoft Entra ID, AD FS, OneLogin, etc.) these two URLs, shown at the bottom of the VIP SSO section:

| What | Value |
|---|---|
| SP metadata | `https://<your-site>/sso/metadata/` |
| ACS URL (reply URL) | `https://<your-site>/sso/verify/` |

Most IdPs can consume the metadata URL directly and configure themselves. Also tell them:

- NameID format: **email address**
- Attributes to send: email, first name, last name, and (if you want automatic roles) a group attribute

Ask them for their **IdP metadata XML**. It is a plain XML file or URL; it contains no secrets.

## Step 2: Paste the IdP metadata

In **SSO Configuration**:

1. **SSO IdP Metadata:** paste the metadata XML from your IdP administrator.
2. **SSO Status:** set to **Display log-in link**. This adds an "SSO Login" link to the normal login screen without changing anything else. Do not use Force Redirect yet.
3. Save.

The **SSO Config validation** row on the same screen shows whether the metadata parsed and the configuration is valid, and links your SP metadata.

## Step 3: Test a login

Open a private browser window, go to `/wp-admin/`, click **SSO Login**. You should bounce to your IdP, authenticate, and land back in WordPress logged in.

First-time SSO users are created automatically (email, first name, last name from the IdP). If role mapping (below) is not configured, they get the default role.

## Step 4: Map IdP groups to WordPress roles (optional)

In **VIP SSO**:

- **Group attribute:** the SAML attribute carrying group names. `groups` for Okta and Entra ID, `memberOf` for AD FS. Your IdP admin knows.
- **Role mapping:** add rows pairing an IdP group name with a WordPress role, e.g. `CMS-Editors -> Editor`, `CMS-Admins -> Administrator`. A user matching several rows gets all matched roles.
- **Default role:** what users get when no row matches. Leave on "Site default" or pick something explicit (Subscriber is the safe choice).

Role mapping re-applies on every login, not just when the user is first created - if you change someone's IdP groups, they get the new WordPress role(s) the next time they sign in.

**Superadmin granted via a multisite group mapping (env/JSON syntax only - not reachable from this table) is revoked on the next login once the user's groups no longer map to it**, provided the IdP still sends the group attribute. If the attribute is absent from an assertion entirely (IdP misconfiguration), nothing is revoked: stripping superadmins because one assertion lacked an attribute would be a lockout, not a correction. Setting an explicit Default Role is still recommended so users who match nothing land on a known role.

## Step 5: Tune the remaining options

In **VIP SSO**:

- **Profile attributes:** only touch these if your IdP sends nonstandard attribute names (validation errors on login will say so).
- **Multisite access** (multisite only): whether SSO users are automatically added to network sites they visit. Uncheck on large networks that manage membership explicitly.
- **Login screen:** hide the SSO link if you want SSO available at `/sso/login/` but unadvertised.
- **Single logout URL:** only needed if your IdP's pasted metadata does not already include one. Enables the front-channel logout described below without hand-editing metadata.

## Step 6: Force SSO (when ready)

Once a pilot group has logged in successfully, set **SSO Status** to **Force Redirect** in SSO Configuration. From then on `/wp-admin/` goes straight to the IdP; the WordPress password form is no longer reachable.

Before forcing, confirm with your VIP contact that the operational break-glass is understood (below). Forcing SSO with a misconfigured IdP locks everyone out of wp-admin until an env var is flipped.

## Emergencies: the kill switch

If the IdP breaks (expired certificate, outage, bad metadata) and logins fail, anyone with access to the VIP Dashboard, which authenticates independently of WordPress, can set the environment variable:

```
VIP_SAML_KILL_SWITCH=true
```

This disables all SSO behavior and restores the normal WordPress login immediately. A red banner in wp-admin shows while it is active. There is deliberately no in-WordPress bypass; that is a security feature, not an oversight.

## The override layer (for regulated / config-as-code organizations)

Every setting above, plus a few that never get a UI (private keys do not belong in a database), can be pinned via environment variables in the VIP Dashboard or constants in `vip-config.php`. A pinned value shows as **Locked: managed by environment variable** on the settings screen, and the "Environment overrides" row lists everything currently pinned.

Precedence, highest first: **kill switch > constants / env vars > VIP Dashboard > settings screens > defaults**. The VIP Dashboard tier only exists when the sync below is switched on; without it the order is the familiar four.

| Variable | Overrides |
|---|---|
| `VIP_SAML_KILL_SWITCH` | Everything; disables SSO entirely |
| `VIP_SAML_FORCE` | SSO Status force toggle (true or false, both win over the UI) |
| `VIP_SAML_IDP_METADATA_XML_PATH` | IdP metadata paste box (path to XML committed in the repo) |
| `VIP_SAML_IDP_ENTITY_ID` / `VIP_SAML_IDP_SSO_URL` / `VIP_SAML_IDP_CERT` | IdP metadata, as explicit values |
| `VIP_SAML_IDP_CERT_NEW` | Second IdP cert during rotation windows |
| `VIP_SAML_SP_ENTITY_ID` | SP entity ID |
| `VIP_SAML_SP_CERT` / `VIP_SAML_SP_KEY` | SP cert pair; enables signed AuthnRequests. Key goes in an env var, never the repo, never the database |
| `VIP_SAML_NAMEID_FORMAT` | NameID format |
| `VIP_SAML_ROLE_ATTRIBUTE` / `VIP_SAML_ROLE_MAP` / `VIP_SAML_DEFAULT_ROLE` | Role mapping (map is JSON, e.g. `{"CMS-Editors":"editor"}`; supports upstream's multisite network/sites syntax) |
| `VIP_SAML_ATTRIBUTE_MAP` | Profile attributes (JSON) |
| `VIP_SAML_MANAGE_ROLES` | Role management on/off regardless of map presence |
| `VIP_SAML_ADD_USERS_TO_SITE` | Multisite access checkbox |
| `VIP_SAML_HIDE_LOGIN_LINK` | Login screen checkbox |
| `VIP_SAML_ALLOW_VIP_SUPPORT` | VIP Support access checkbox (default on). While SSO is forced, lets active, verified VIP Support accounts sign in with a password through the Automattic proxy; any other password login is refused. `false` locks VIP Support out of wp-admin under forced SSO |
| `VIP_SAML_ALLOWED_HOSTS` | Extra cross-site delegation hosts (CSV), appended to the UI list |
| `VIP_SAML_NETWORK_MODE` | Network vs per-site configuration on multisite (default: network) |
| `VIP_SAML_SIGN_REQUESTS` / `VIP_SAML_WANT_ASSERTIONS_SIGNED` / `VIP_SAML_WANT_MESSAGES_SIGNED` | Signature policy when SP certs are configured |
| `VIP_SAML_IDP_SLO_URL` | Single logout URL field on the settings screen. IdP single logout URL (HTTP-Redirect binding, the browser front channel). With it, logging out of WordPress also ends the IdP session, and IdP-initiated front-channel logouts end the WordPress session at `/sso/sls`. Pasted IdP metadata supplies it automatically if present; the settings screen field only fills the gap when metadata does not. `/sso/sls` also accepts SOAP back-channel logout requests (no browser involved) with no configuration needed on the WordPress side - point your IdP's back-channel/SOAP logout URL at the same `/sso/sls` path. | (none) |
| `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` | Refuse assertions that are not encrypted to the SP certificate. Decryption itself needs no switch: it happens whenever an SP key is configured. | `false` |

Anything not covered: the `vip_simple_saml_settings` PHP filter adjusts the final php-saml settings array.

## Following the VIP Dashboard's identity provider (optional)

If your organization already signs in to the **VIP Dashboard** with your own identity provider, this site can follow that same configuration instead of being set up separately. You configure Okta (or Entra, or whatever you use) once, in the Dashboard, and wp-admin becomes a second application behind it.

To be clear about what this is: the Dashboard is not an identity provider, and WordPress does not log in "through" it. Both are service providers of *your* IdP. This sync copies the IdP's details and your team's role assignments across so you are not typing them twice.

**Turning it on**

| Variable | Required | Purpose |
|---|---|---|
| `VIP_SAML_DASHBOARD_SYNC` | yes | `true` to switch the sync on |
| `VIP_SAML_DASHBOARD_TOKEN` | yes | VIP Public API token. Read-only use; keep it in an environment variable, never the repo |
| `VIP_SAML_DASHBOARD_ORG_ID` | yes | Your VIP organization ID |
| `VIP_SAML_DASHBOARD_APP_ID` | no | This site's VIP application ID. Without it, only organization-level roles are read |
| `VIP_SAML_DASHBOARD_IDP_ID` | only if ambiguous | Identity provider ID or slug. Needed only when your organization has more than one active provider |
| `VIP_SAML_DASHBOARD_ROLE_MAP` | no | JSON overriding the VIP role to WP role defaults |
| `VIP_SAML_DASHBOARD_ROLE_SOURCE` | no | `fallback` (default) or `authoritative` — see below |
| `VIP_SAML_DASHBOARD_API_URL` | no | Defaults to `https://api.wpvip.com/graphql` |

Then run `wp vip-sso sync` once to populate it. After that an hourly job keeps it current.

**What gets copied**

- The IdP entity ID, SSO URL, and signing certificate (plus the second certificate during a rotation window)
- Whether your organization enforces SSO access, which becomes forced SSO for wp-admin
- Every organization member's VIP roles, mapped to WordPress roles

**Default role mapping**

| VIP role | WordPress role |
|---|---|
| Organization admin | `administrator` |
| Organization member | `editor` |
| Organization viewer | `subscriber` |
| Application admin | `administrator` |
| Application write | `editor` |
| Application read | `subscriber` |

Override any of it with `VIP_SAML_DASHBOARD_ROLE_MAP`, for example `{"org:member":"contributor","app:read":"contributor"}`. Keys are namespaced `org:` and `app:` because both scopes have an `admin` and they do not mean the same thing.

**`fallback` vs `authoritative`**

- `fallback` (the default) uses VIP roles only when your IdP group mapping matched nothing. Existing group mappings keep working exactly as before.
- `authoritative` lets VIP roles replace the group-mapped result. Choose this if the VIP Dashboard is where you want access decided.

In both modes, someone with no VIP role assignment is left alone. A missing record never demotes an account — that would turn a stale sync into a lockout.

**What this never does**

- **It never blocks a login.** Everything read during sign-in comes from a stored snapshot. If the VIP API is down, unreachable, or your token has expired, logins keep working on the last data that synced successfully. The snapshot does not expire on its own; it goes stale, and `wp vip-sso status` tells you how stale.
- **It never writes anything back.** Only read queries are issued. WordPress does not change roles, providers, or membership in your VIP organization.
- **It never overrides your own code.** Anything set as an environment variable or constant still wins. If you have pinned `VIP_SAML_IDP_SSO_URL`, that is the value used, sync or no sync.
- **It never overrides the kill switch.** `VIP_SAML_KILL_SWITCH` stays environment-only and stops the sync along with everything else.

**Checking on it**

```
wp vip-sso status
```

shows the connected identity provider, how many members are indexed, when the last sync ran, and when the next one is due. It warns when the snapshot is over a day old, or when your organization has more members than one sync run will page through.

## The single config constant (Integration Center delivery)

When this integration is activated through the VIP Integrations Center rather than configured by hand, VIP can deliver every setting above at once as one PHP constant instead of many:

```
VIP_SSO_CONFIG
```

A plain associative array, keyed the same as the table above but lowercased and without the `VIP_SAML_` prefix (`force`, `idp_entity_id`, `role_map`, and so on - the full key list is in `integration.json`'s `config.keys`). It takes precedence over every individual `VIP_SAML_*` constant/env var, which in turn still take precedence over the settings screens. `VIP_SAML_KILL_SWITCH` is never part of it; the kill switch stays an independent env var so it is flippable even when this constant's value is itself the problem.

**Valid, fully-configured example:**

```php
define( 'VIP_SSO_CONFIG', [
	'idp_entity_id' => 'https://idp.example.gov/metadata',
	'idp_sso_url'   => 'https://idp.example.gov/sso',
	'idp_cert'      => 'MIICtest...',
	'force'         => true,
	'role_attribute' => 'groups',
	'role_map'      => [ 'CMS-Editors' => 'editor', 'CMS-Admins' => 'administrator' ],
	'default_role'  => 'subscriber',
] );
```

**Incomplete example (missing an IdP value):** the plugin does not fatal - it just falls through per-key to the next precedence layer (individual constant, then env var, then the settings screen), so a partially-delivered config degrades gracefully instead of breaking SSO entirely.

```php
define( 'VIP_SSO_CONFIG', [
	'idp_entity_id' => 'https://idp.example.gov/metadata',
	// idp_sso_url and idp_cert intentionally absent: this org still manages
	// them from the settings screen (or hasn't finished handoff yet).
	'force' => false,
] );
```

## Diagnostics

- Settings screen: **SSO Config validation** row (upstream) and **Environment overrides** row (VIP SSO).
- CLI: `vip cli @<app>.<env> -- wp vip-sso status` prints the effective state, valid or not, without exposing secrets.
- Logins and user provisioning emit `vip-sso audit` lines to VIP logs.

## IdP certificate rotation

When your IdP rotates its signing certificate: add the new cert via `VIP_SAML_IDP_CERT_NEW` (or update the pasted metadata, which usually includes both during rotation), let the IdP switch, then remove the old value. Zero-downtime.
