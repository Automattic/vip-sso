# Configure VIP SSO from the VIP Dashboard

On the VIP Platform, VIP SSO can be turned on and configured from the VIP Dashboard instead of from code. The platform loads the plugin from its own bundle, and the settings saved in the Dashboard reach the site as the `VIP_SSO_CONFIG` array. Nothing has to be committed to the site's repository.

This page covers the Dashboard route. To configure VIP SSO in code or on the settings screens instead, read [Configuration reference](configuration-reference.md) and [VIP SSO settings](settings.md).

## Before you start

- The VIP SSO integration has to be available to your organization in the VIP Dashboard.
- If the site's repository already has a copy of VIP SSO (in `plugins/` or `client-mu-plugins/`), the platform sees it and does not load a second copy. The copy in the repository is then the one that runs, so keep it up to date or remove it. Every VIP SSO release defines `VIP_SSO_LOADED`, which is how the platform tells.
- Do not also define `VIP_SSO_CONFIG` in `vip-config/vip-config.php`. When the constant is already defined, the platform leaves it alone, so the Dashboard settings are ignored without a warning. The individual `VIP_SAML_*` constants can stay; the Dashboard settings take precedence over them.

## Turn it on

1. In the VIP Dashboard, open the organization, then **Integrations**, then **VIP SSO**, and activate it for the organization.
2. Open the environment, then **Integrations**, then **VIP SSO**.
3. Fill in the settings and select **Save**. Save before you activate.
4. Activate the integration for the environment.

The next request to the site loads VIP SSO with the saved settings. Run `wp vip-sso preflight` to check that sign-in is ready before you force SSO.

## What the Dashboard can set

The Dashboard form has a field for every setting in the [Configuration reference](configuration-reference.md) except these, which stay in code or in environment variables on purpose:

| Setting | Why it is not in the form |
|---|---|
| `VIP_SAML_KILL_SWITCH` | It has to work when the delivered configuration is itself the problem. Set it as a Dashboard environment variable (`WPVIP_SSO_KILL_SWITCH`). |
| `VIP_SAML_IDP_METADATA_XML_PATH` | A path to a file in the site's repository, not a value. Paste the metadata on the settings screen instead, or fill in the identity provider fields. |
| `VIP_SAML_ALLOW_SHA1`, `VIP_SAML_ALLOW_MISSING_AUDIENCE`, `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`, `VIP_SAML_SUBJECT_ATTRIBUTE` | Escape hatches that lower a protection. Turning one on should take a reviewed code change, not a checkbox. |

Fields left empty are not set, so the next source in the order of precedence applies. A checkbox is always set: unchecked means off. The form's defaults match the plugin's own (**Allow VIP Support password sign-in**, **Sign sign-in requests** and **Network mode** start on).

**Extra sign-in hosts** is a list in the form, one host per entry. In code it is still a comma-separated string.

## Multisite

The environment's settings apply to every network site. A network site's page in the Dashboard can override any of them for that site, and its values win over the environment's.

With **Network mode** on (the default), the network has one identity provider and one settings screen. Set the identity provider, the certificates and the sign-in behavior on the environment only. Use per-site values only with **Network mode** off, where each site can have its own identity provider.

## The service provider private key

**Service provider private key** is a secret field. The platform stores it encrypted, shows it masked in the Dashboard, and writes it into the site's configuration so VIP SSO can read it from `VIP_SSO_CONFIG`. VIP SSO never writes it to the database, the audit log, or status output.

If you would rather not keep the key in the Dashboard, leave the field empty and use the managed key instead (`wp vip-sso sp-key`), or set the key as an environment variable.

## Where the setting came from

The settings screen lists every setting the Dashboard delivered under **Environment overrides**, each named by its `VIP_SSO_CONFIG` key (for example `VIP_SSO_CONFIG[force]`), and the fields it controls are locked.
