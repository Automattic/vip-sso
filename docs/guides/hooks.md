# VIP SSO hooks reference

VIP SSO adds a small set of WordPress filters and one action for developers, and it keeps most of the hooks of the bundled WP Simple SAML plugin working. This page lists both: every filter and action VIP SSO adds, with its signature, default, and security notes, and every WP Simple SAML hook, with how VIP SSO treats it and what to use instead.

> **Prerequisites**
> - The code examples on this page go in a file in the [`client-mu-plugins/` directory](https://docs.wpvip.com/wordpress-skeleton/client-mu-plugins-directory/), or in a plugin.
> - Familiarity with WordPress [filters and actions](https://developer.wordpress.org/plugins/hooks/).

## Limitations

- Most settings need no code. Use the [settings screen](settings.md), the [configuration constants](configuration-reference.md), or `VIP_SSO_CONFIG` first, and a hook only for what they do not cover. A constant, `VIP_SSO_CONFIG` key, or environment variable is applied by VIP SSO itself, so it is easier to review than a hook. Pinning a value makes VIP SSO read it before the settings screen and before a `vip_simple_saml_config_source` filter. It does not stop code that runs later from filtering the result: for example, a `wpsimplesaml_force` callback above priority 20, a `wpsimplesaml_config` callback above priority 20, and a `vip_simple_saml_settings` callback can still change what VIP SSO uses. Each filter below says what it can change.
- VIP SSO adds filters, and three actions: [`vip_sso_two_factor_passed`](#vip_sso_two_factor_passed) and [`vip_sso_two_factor_refused`](#vip_sso_two_factor_refused) since 0.17.0, for the optional two-factor step after SSO sign-in, and [`vip_sso_idp_choice_needed`](#vip_sso_idp_choice_needed) since 0.18.0, a notification that lets the chooser page take a sign-in start and changes no decision.
- Register every hook on this page from a client-mu-plugin or a plugin, not from a theme. Some of them are read before themes load. For example, Jetpack checks the signature of a request at `plugins_loaded` priority 2, and a callback that a theme adds on `after_setup_theme` or later is too late for it. The page for [forced SSO](force-sso.md#jetpack-connection-requests) describes the same rule.
- The [kill switch](kill-switch.md) refuses every `/sso/` request before any of the sign-in hooks run, so none of them can bring SSO back while it is on.
- This page covers the hooks of WP Simple SAML version 0.5.5, the version VIP SSO bundles. The WP Simple SAML [Hooks wiki](https://github.com/humanmade/wp-simple-saml/wiki/Hooks) can describe other versions.

## Hooks that VIP SSO adds

| Hook | Purpose | Related |
|---|---|---|
| [`vip_simple_saml_settings`](#vip_simple_saml_settings) | Change the final php-saml settings array. | [Configuration reference](configuration-reference.md#customize-the-final-saml-settings) |
| [`vip_simple_saml_config_source`](#vip_simple_saml_config_source) | Supply a setting from a source other than a constant or environment variable. | [Configuration reference](configuration-reference.md) |
| [`vip_simple_saml_mapped_roles`](#vip_simple_saml_mapped_roles) | Add a source of WordPress roles to role mapping. | [Map identity provider groups to roles](role-mapping.md) |
| [`vip_sso_allow_alt_auth_when_forced`](#vip_sso_allow_alt_auth_when_forced) | Keep password-based sign-in paths open while SSO is forced. | [Force SSO](force-sso.md#allow-application-passwords-and-xml-rpc-under-forced-sso) |
| [`vip_sso_allow_jetpack_user_token`](#vip_sso_allow_jetpack_user_token) | Keep one user's Jetpack requests working while they are refused. | [Force SSO](force-sso.md#jetpack-connection-requests) |
| [`vip_sso_refuse_jetpack_sso`](#vip_sso_refuse_jetpack_sso) | Refuse Jetpack's WordPress.com sign-in on a site that is not forced. | [Force SSO](force-sso.md#refuse-jetpacks-wordpresscom-sign-in-without-forcing-sso) |
| [`vip_sso_allow_non_ascii_email`](#vip_sso_allow_non_ascii_email) | Accept non-ASCII email addresses from the identity provider. | [Configure the identity provider](configure-identity-provider.md#requirements-for-the-email-address) |
| [`vip_sso_identity_is_privileged`](#vip_sso_identity_is_privileged) | Mark more accounts as administrator-level for account binding. | [Configure the identity provider](configure-identity-provider.md#which-accounts-are-administrator-level) |
| [`vip_sso_network_roles_inline_seconds`](#vip_sso_network_roles_inline_seconds) | Change how long a sign-in spends applying network-wide roles. | [Map identity provider groups to roles](role-mapping.md) |
| [`vip_sso_sync_profile_names`](#vip_sso_sync_profile_names) | Turn off the update of first and last names at each sign-in. | [Sign in with SSO](sign-in-with-sso.md) |
| [`vip_sso_login_button_classes`](#vip_sso_login_button_classes) | Change the classes of the SSO login button. | [Style the SSO login button](login-button.md) |
| [`vip_sso_sign_in_start_client_budget`](#vip_sso_sign_in_start_client_budget) | Change the per-client sign-in start budget (120 a minute). | [Configure the identity provider](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for) |
| [`vip_sso_sign_in_start_client_key`](#vip_sso_sign_in_start_client_key) | Key the per-client sign-in start budget on something other than `REMOTE_ADDR`. | [Configure the identity provider](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for) |
| [`vip_sso_reuse_sign_in_start`](#vip_sso_reuse_sign_in_start) | Turn on sending an outstanding sign-in request again on a second click (off by default since 0.15.0). | [Configure the identity provider](configure-identity-provider.md#refuse-sign-in-responses-the-site-did-not-ask-for) |
| [`vip_sso_offered_idps`](#vip_sso_offered_idps) | Remove identity providers from the ones a site offers (since 0.18.0). | [Use more than one identity provider](multiple-idps.md#which-idps-a-site-offers) |
| [`vip_sso_sign_in_idp`](#vip_sso_sign_in_idp) | Choose the identity provider for a sign-in start that names none (since 0.18.0). | [Use more than one identity provider](multiple-idps.md#the-vip_sso_sign_in_idp-filter) |
| [`vip_sso_idp_choice_needed`](#vip_sso_idp_choice_needed) | Action: a sign-in start named no identity provider and nothing chose one (since 0.18.0). | [Use more than one identity provider](multiple-idps.md#the-login-screen-and-the-chooser) |
| [`vip_sso_two_factor_accepted_providers`](#vip_sso_two_factor_accepted_providers) | Change which Two Factor providers count as a second factor after SSO sign-in. | [SSO and two-factor authentication](two-factor.md#which-second-factors-count) |
| [`vip_sso_2fa_secret_metas`](#vip_sso_2fa_secret_metas) | Name the user meta that holds a provider's secret, so replacing it resets the provider's trust (per-site mode). | [SSO and two-factor authentication](two-factor.md#which-second-factors-count) |
| [`vip_sso_two_factor_user_in_scope`](#vip_sso_two_factor_user_in_scope) | Change which users who have no second factor must have one to sign in. | [SSO and two-factor authentication](two-factor.md#who-is-asked-for-a-code) |
| [`vip_sso_two_factor_setup_pass_hours`](#vip_sso_two_factor_setup_pass_hours) | Change how long a setup pass lasts. | [SSO and two-factor authentication](two-factor.md#allow-setup-for-one-user) |
| [`vip_sso_two_factor_passed`](#vip_sso_two_factor_passed) | Action: a user passed the second factor after SSO sign-in. | [SSO and two-factor authentication](two-factor.md#how-it-works) |
| [`vip_sso_two_factor_refused`](#vip_sso_two_factor_refused) | Action: the two-factor requirement refused or ended a sign-in. | [Audit log](audit-log.md#audit-events) |

### vip_simple_saml_settings

```php
apply_filters( 'vip_simple_saml_settings', array $settings ): array
```

- **Default:** the php-saml settings array that VIP SSO built from every source and hardened: strict mode on, debug off, the signature mode (`wantAssertionsSigned` is false in the default `covering` mode and true in the `assertion` mode), and the service provider certificate pair when one is set.
- **When it runs:** each time VIP SSO builds the SSO configuration, which includes sign-in, the SP metadata page, and WP-CLI commands. It runs last in VIP SSO's own `wpsimplesaml_config` callback, at priority 20.
- **Example:** see [Customize the final SAML settings](configuration-reference.md#customize-the-final-saml-settings).
- **Security notes:** the filter has the last word on the php-saml options, except two. It cannot turn off `security.wantAssertionsEncrypted` or `security.wantMessagesSigned` once `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED` (with the SP certificate and key) or `VIP_SAML_WANT_MESSAGES_SIGNED` turned them on: VIP SSO puts the key back and writes a [`config_value_refused`](audit-log.md) audit line with the setting and the layer `vip_simple_saml_settings`, and preflight names the layer. A callback may still turn either on. Everything else is not one-way. Turning off signed assertions writes an [`assertion_signing_disabled`](audit-log.md) audit line and turning off strict mode writes a `strict_mode_disabled` line. Turning on debug makes the `signature_policy` check of [`wp vip-sso preflight`](wp-cli.md#wp-vip-sso-preflight) fail. Leave `strict` and `debug` alone. Do not make the callback depend on the request: preflight does not see request-dependent behavior.

### vip_simple_saml_config_source

```php
apply_filters( 'vip_simple_saml_config_source', mixed $value, string $name ): mixed
```

- **Default:** `null`, meaning no source has a value.
- **When it runs:** when VIP SSO reads a setting that no `VIP_SSO_CONFIG` key, constant, or environment variable pins. A value from this filter is used before the settings screen value and after those three.
- **Parameters:**
  - `$value` (mixed): The value an earlier callback supplied, or `null`. Return it unchanged when it is not `null`.
  - `$name` (string): The setting, by its `VIP_SAML_*` constant name, such as `VIP_SAML_DEFAULT_ROLE`.
- **Return:** a value for the setting, or `null` for none. An empty string counts as none.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_config_source( $value, string $name ) {
	if ( null !== $value ) {
		return $value;
	}

	if ( 'VIP_SAML_DEFAULT_ROLE' === $name ) {
		return 'subscriber';
	}

	return null;
}
add_filter( 'vip_simple_saml_config_source', 'my_config_source', 10, 2 );
```

- **Security notes:** a config source is one-way for nine settings only. It can still change other settings, some of them in a way that lowers protection.
  - The filter is never asked for `VIP_SAML_KILL_SWITCH`, `VIP_SAML_ALLOW_UNAUTHENTICATED_CBC`, `VIP_SAML_IDENTITY_BINDING`, `VIP_SAML_ALLOW_MISSING_AUDIENCE`, `VIP_SAML_SUBJECT_ATTRIBUTE`, or `VIP_SAML_ALLOW_SHA1`. Only a constant, `VIP_SSO_CONFIG`, or an environment variable can set them.
  - It cannot supply `VIP_SAML_NETWORK_MODE`, in either direction. On a multisite a sourced `false` would move every read to the per-site options and lift forced SSO, the application password and XML-RPC lockdown, the password gate and Super Admin revocation. The filter is still called for this name so an attempt can be recorded, but its answer is ignored, a [`config_value_refused`](audit-log.md) line is written with the name only, and `wp vip-sso preflight` warns in `config_sources`. Only a constant, `VIP_SSO_CONFIG`, or an environment variable can set it.
  - It can turn on `VIP_SAML_WANT_ASSERTIONS_SIGNED`, `VIP_SAML_FORCE`, `VIP_SAML_REJECT_UNSOLICITED`, `VIP_SAML_REFUSE_JETPACK_USER_TOKENS`, `VIP_SAML_SIGN_REQUESTS`, `VIP_SAML_WANT_MESSAGES_SIGNED`, `VIP_SAML_WANT_ASSERTIONS_ENCRYPTED`, and `VIP_SAML_REQUIRE_AES_GCM`, or keep them on, but never turn them off. `VIP_SAML_ALLOW_VIP_SUPPORT` is one-way the other way: it can turn it off but never on. A value that would lower protection is ignored and a [`config_value_refused`](audit-log.md) audit line is written, then the setting falls to the next place VIP SSO looks: the settings screen value or the built-in default.
  - The refusal applies to the filter's final value, not to each callback. Every `vip_simple_saml_config_source` callback runs and the filter hands VIP SSO only the last value returned. If an earlier callback returned the protective value (for example `true` for `VIP_SAML_REQUIRE_AES_GCM`) and a later one returns the lowering value (`false`), VIP SSO sees only `false`, refuses it, and writes one `config_value_refused` line. The earlier callback's value is not kept: the setting ends at the settings screen value or the built-in default, which for `VIP_SAML_REQUIRE_AES_GCM` and the other settings that default to off is off. So one-way means a lowering value is never used as given. It does not mean an earlier callback's protective value survives a later callback. To keep a setting on, set it as a constant, in `VIP_SSO_CONFIG`, or as an environment variable, or make sure no later callback returns the lowering value. The `config_sources` check of preflight reports the refusal.
  - The same rule applies in the other direction to `VIP_SAML_ALLOW_VIP_SUPPORT`, where off is the protective value. In the example below, the filter hands VIP SSO only `true`, VIP SSO refuses it and writes one `config_value_refused` line, and the first callback's `false` is lost. The setting falls to **Allow WordPress VIP Support to sign in while SSO is forced** on the settings screen, which is checked by default, so VIP Support access ends on. To keep it off, uncheck that setting, or set `VIP_SAML_ALLOW_VIP_SUPPORT` to `false` as a constant, in `VIP_SSO_CONFIG`, or as an environment variable.

    ```php
    // Plugin A, priority 5: turns VIP Support access off.
    add_filter( 'vip_simple_saml_config_source', function ( $value, string $name ) {
    	return 'VIP_SAML_ALLOW_VIP_SUPPORT' === $name ? false : $value;
    }, 5, 2 );

    // Plugin B, priority 20: returns true. VIP SSO refuses it, and A's false is not kept.
    add_filter( 'vip_simple_saml_config_source', function ( $value, string $name ) {
    	return 'VIP_SAML_ALLOW_VIP_SUPPORT' === $name ? true : $value;
    }, 20, 2 );
    ```
  - Every other setting that VIP SSO reads through the same lookup is asked, and the value is used as given, with no refusal and no `config_value_refused` line. That includes `VIP_SAML_MANAGE_ROLES` (a `false` turns role mapping off, so roles are not re-synced at sign-in), `VIP_SAML_ALLOWED_HOSTS` (adds hosts that a multisite sign-in response may be forwarded to), `VIP_SAML_DEFAULT_ROLE` (can set a more privileged role), and the `VIP_SAML_IDP_*` values (change which identity provider the site trusts). A constant, `VIP_SSO_CONFIG` key, or environment variable for the same setting is read first, and the source is not asked. Treat any plugin that adds this filter as trusted code.
  - The `config_sources` check of [`wp vip-sso preflight`](wp-cli.md#wp-vip-sso-preflight) reports refused values.
  - The filter runs during every configuration build, including sign-in. Keep the callback fast and make no remote request in it.
  - Register it from a client-mu-plugin or a plugin, because settings such as `VIP_SAML_REFUSE_JETPACK_USER_TOKENS` are read before themes load.
- **Related:** [Configuration reference](configuration-reference.md) lists the order in which sources apply.

### vip_simple_saml_mapped_roles

```php
apply_filters( 'vip_simple_saml_mapped_roles', array $roles, array $attributes, int $user_id, ?WP_User $user ): array
```

- **Default:** the WordPress roles that the identity provider group map gave this user, which can be empty.
- **When it runs:** while role mapping applies roles, at account creation and at every later sign-in, after the group map and before the default role. It runs only while role management is on, which it is when a role map exists or `VIP_SAML_MANAGE_ROLES` is `true`. The roles of all of the user's groups are combined first, in role-mapping order, so the filter does not depend on the order the identity provider lists the groups. When a group uses the multisite `network` and `sites` syntax, `$roles` is the combined value in that shape instead of a flat list. When none of the user's matched groups has a mapping VIP SSO recognizes (each is an object with neither a `network` nor a `sites` key, or an empty list), that value is returned without the filter. A value keyed by bare site IDs without `sites` (`{"2":["editor"]}`) is returned wrapped as `['unrecognized' => value]`; any other unrecognized object is returned as it is.
- **Parameters:**
  - `$roles` (array): Role slugs from the group map. May be empty. When any matched group uses the multisite syntax, an array with a `network` list and/or a `sites` map (site ID to role slugs).
  - `$attributes` (array): The SAML attributes of this sign-in.
  - `$user_id` (int): The user's ID, or `0` when there is no account.
  - `$user` (WP_User|null): The user. Check it before use.
- **Return:** a flat list of role slugs. An empty list falls through to the default role. A value in the multisite `network` and `sites` shape is passed on untouched, not flattened.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_mapped_roles( array $roles, array $attributes ): array {
	// The multisite network/sites shape: this callback does not handle it, so leave it unchanged.
	if ( isset( $roles['network'] ) || isset( $roles['sites'] ) ) {
		return $roles;
	}

	$departments = isset( $attributes['department'] ) ? (array) $attributes['department'] : array();

	if ( in_array( 'Newsroom', $departments, true ) ) {
		$roles[] = 'author';
	}

	return $roles;
}
add_filter( 'vip_simple_saml_mapped_roles', 'my_mapped_roles', 10, 2 );
```

- **Security notes:** the roles returned are applied to the account on every sign-in. Return only roles the site defines, and never build a role from a value the identity provider sends without checking it against a list you own. An administrator-level role granted here counts when VIP SSO decides whether a new account is administrator-level for [account binding](configure-identity-provider.md#bind-accounts-to-the-identity-provider).
- **Related:** [Map identity provider groups to roles](role-mapping.md).

### vip_sso_allow_alt_auth_when_forced

```php
apply_filters( 'vip_sso_allow_alt_auth_when_forced', bool $allow ): bool
```

- **Default:** `false`.
- **When it runs:** whenever VIP SSO decides whether to close a non-SSO way in while SSO is forced: application passwords, XML-RPC, a password sign-in through `wp_authenticate()`, Jetpack's WordPress.com sign-in, Jetpack requests signed for a user's linked WordPress.com account, and the per-site check that a forced site accepts only sessions that a SAML sign-in on that site started. It is asked only while SSO is forced and the kill switch is off.
- **Example:** see [Allow application passwords and XML-RPC under forced SSO](force-sso.md#allow-application-passwords-and-xml-rpc-under-forced-sso).
- **Security notes:** any truthy value reopens all of those paths for every user on the site, and none of them goes through the identity provider or its multi-factor authentication. It does not apply when SSO is not forced. Register it from a client-mu-plugin or a plugin.

### vip_sso_allow_jetpack_user_token

```php
apply_filters( 'vip_sso_allow_jetpack_user_token', bool $allow, int $user_id ): bool
```

- **Default:** `false`.
- **When it runs:** for each Jetpack request signed for a user's linked WordPress.com account, while those requests are refused (SSO is forced, or `VIP_SAML_REFUSE_JETPACK_USER_TOKENS` is on). It is not asked for the Jetpack connection owner or for requests signed for the site itself. The `jetpack_connection` check of preflight asks it too, to list the users that stay allowed.
- **Parameters:** `$allow` (bool) is whether to keep the user's requests, and `$user_id` (int) is the user the request acts as.
- **Example:** see [Jetpack connection requests](force-sso.md#jetpack-connection-requests).
- **Security notes:** a user kept by this filter can act on the site through WordPress.com without the identity provider and without its multi-factor authentication, including after the identity provider disables the account. Register it from a client-mu-plugin or a plugin.

### vip_sso_refuse_jetpack_sso

```php
apply_filters( 'vip_sso_refuse_jetpack_sso', bool $refuse ): bool
```

- **Default:** `false`.
- **When it runs:** when a visitor starts Jetpack's **Log in with WordPress.com** sign-in on the login screen (`wp-login.php?action=jetpack-sso`), and when preflight checks the `jetpack_sso` setting. While SSO is forced, the sign-in is already refused and the filter is not asked, unless `vip_sso_allow_alt_auth_when_forced` reopened it.
- **Example:** see [Refuse Jetpack's WordPress.com sign-in without forcing SSO](force-sso.md#refuse-jetpacks-wordpresscom-sign-in-without-forcing-sso).
- **Security notes:** returning `true` can only add a refusal. It does nothing while the kill switch is on. The refusal is recorded as `jetpack_sso_refused`.

### vip_sso_allow_non_ascii_email

```php
apply_filters( 'vip_sso_allow_non_ascii_email', bool $allow ): bool
```

- **Default:** `false`.
- **When it runs:** at sign-in, when the email address in the response matches an existing account in the database. An address with a non-ASCII character is accepted only when the filter returns exactly `true`, and only if it is also the account's address once case and surrounding spaces are ignored. Otherwise the sign-in is refused with the `email_mismatch` reason.
- **Example:** see [Requirements for the email address](configure-identity-provider.md#requirements-for-the-email-address).
- **Security notes:** only the boolean `true` opens it. Without it, an address with a non-ASCII character is refused for an existing account, because the database can treat such an address as equal to a plain one. With it, the address must still equal the account's address after lowercasing and trimming. Turn it on only when the identity provider sends internationalized addresses.

### vip_sso_group_overage_attributes

```php
apply_filters( 'vip_sso_group_overage_attributes', string[] $names ): string[]
```

- **Default:** `array( 'http://schemas.microsoft.com/claims/groups.link' )`, the attribute Microsoft Entra sends in place of the groups claim for a user in more than 150 groups.
- **When it runs:** at sign-in, when role management is on and the response has no group attribute.
- **Parameters:** `$names` (string[]) is the list of attribute names that mean the identity provider dropped the group list.
- **Security notes:** a response that carries one of these attributes and no group attribute is refused with the `group_overage` reason, so the user is not given the default role by accident. Adding a name widens the refusal. Returning an empty list turns it off for the site; a value that is not a list is ignored.

### vip_sso_identity_is_privileged

```php
apply_filters( 'vip_sso_identity_is_privileged', bool $privileged, WP_User $user ): bool
```

- **Default:** the built-in test of whether the account is administrator-level: it holds an administrator-level capability on the current site, is a Super Admin on a multisite, or holds an administrator role on another site.
- **When it runs:** each time account binding asks whether an account is administrator-level, which decides whether an unbound account must be bound by an operator first.
- **Parameters:** `$privileged` (bool) is the built-in result, and `$user` (WP_User) is the account.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_identity_is_privileged( bool $privileged, WP_User $user ): bool {
	return $privileged || in_array( 'site_publisher', (array) $user->roles, true );
}
add_filter( 'vip_sso_identity_is_privileged', 'my_identity_is_privileged', 10, 2 );
```

- **Security notes:** one-way. The filter can add accounts to the administrator-level set (for a custom role VIP SSO does not recognize) but not remove any. A callback that returns `false` is ignored and only the boolean `true` counts, so a mistake cannot let an administrator bind on first sight.
- **Related:** [Which accounts are administrator-level](configure-identity-provider.md#which-accounts-are-administrator-level), `VIP_SAML_IDENTITY_BINDING` in the [configuration reference](configuration-reference.md).

### vip_sso_network_roles_inline_seconds

```php
apply_filters( 'vip_sso_network_roles_inline_seconds', float $seconds ): float
```

- **Default:** `3.0`.
- **When it runs:** on a multisite network in network mode, when a sign-in applies network-wide roles to sites. The sign-in applies roles to sites in order for up to this many seconds, and WordPress cron finishes the rest. A value below `0` counts as `0`.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_network_roles_inline_seconds( float $seconds ): float {
	return 1.0;
}
add_filter( 'vip_sso_network_roles_inline_seconds', 'my_network_roles_inline_seconds' );
```

- **Security notes:** none beyond timing. A longer budget slows the sign-in, and a shorter one leaves more sites to cron, so a user's roles on those sites arrive later. Each deferral is recorded as `network_roles_deferred`.
- **Related:** [Map identity provider groups to roles](role-mapping.md), [VIP SSO on multisite](multisite.md).

### vip_sso_sync_profile_names

```php
apply_filters( 'vip_sso_sync_profile_names', bool $sync, WP_User $user ): bool
```

- **Default:** `true`.
- **When it runs:** at each successful SSO sign-in of an existing account, after the identity checks pass and at the point where role mapping runs. When the filter returns `true` and the sign-in response carries a non-empty first name or last name that differs from the profile, VIP SSO updates `first_name` or `last_name`. Each name is sanitized and cut to 100 characters. It updates the display name to the new first and last name only while the display name is still a default: equal to the username, the email address, the NameID, or the previous first and last name ("First Last"). A display name edited by hand is kept. VIP Support accounts are never updated. A missing or empty attribute never blanks a field, and no change means no write.
- **Hooks that fire:** since 0.12.1 the first and last name are written as user meta, not through `wp_update_user()`. A sign-in that changes only a name fires the user meta hooks (`update_user_meta`, `updated_user_meta`, or `added_user_meta` for a name that was never stored) and does not fire WordPress's `profile_update` action or the other `wp_update_user()` hooks. Those fire only when the display name changes too, with only that field in the update. Code that reacts to a name change at sign-in should hook the user meta actions for `first_name` and `last_name`, or read the `profile_updated` audit line.
- **Parameters:** `$sync` (bool) is the default. `$user` (`WP_User`) is the account signing in, so a site can turn the sync off for some accounts only.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

add_filter( 'vip_sso_sync_profile_names', '__return_false' );
```

- **Security notes:** the values are sanitized like WordPress profile fields and capped in length, and the filter changes only names, never the email address, username or role. WordPress stores `first_name`, `last_name` and the display name once for the whole network, so on a multisite the update shows on every network site, whichever site the user signs in on. That is why, in per-site mode, only a network administrator can change **First name attribute** and **Last name attribute** (read more in [Identity provider trust in per-site mode](multisite.md#identity-provider-trust-in-per-site-mode)): a site administrator who could repoint them could copy any attribute the identity provider releases, such as an email address or a department, into the names of accounts on every site. Each update writes a `profile_updated` audit line that names the fields and never their values.
- **Related:** [Sign in with SSO](sign-in-with-sso.md), [Audit log](audit-log.md#audit-events), [Map profile attributes](role-mapping.md#map-profile-attributes).

### vip_sso_login_button_classes

```php
apply_filters( 'vip_sso_login_button_classes', string[] $classes ): string[]
```

- **Default:** `button`, `button-large`, and `vip-sso-login-button`.
- **When it runs:** when the login screen renders the SSO login button. Each class is passed through `sanitize_html_class()`.
- **Example:** see [Change the button classes](login-button.md#change-the-button-classes).
- **Security notes:** none. The filter changes only the classes of the button.

### vip_sso_offered_idps

```php
apply_filters( 'vip_sso_offered_idps', string[] $keys, int $site_id ): string[]
```

- **Default:** the keys of every loaded identity provider that the site offers: the primary, and each additional one that is enabled and, in network mode, lists the site or lists no sites.
- **When it runs:** whenever VIP SSO decides which identity providers a site offers: the login screen buttons, the chooser, the start of a sign-in and the `wp vip-sso idp list` output.
- **Parameters:** `$keys` (string[]) are the offered keys, and `$site_id` (int) is the site being decided.
- **Example:** `add_filter( 'vip_sso_offered_idps', fn( array $keys, int $site_id ): array => 12 === $site_id ? array_values( array_diff( $keys, array( 'partner' ) ) ) : $keys, 10, 2 );`
- **Security notes:** the filter can only remove keys. A key that it adds, or that is not a loaded identity provider, is dropped, and a return value that is not an array leaves the list as it was. It does not change which identity providers can verify a response: a response from an identity provider that is loaded is judged by that identity provider's own certificates whether or not the site offers it. Offering is not a session boundary. Roles are.

### vip_sso_sign_in_idp

```php
apply_filters( 'vip_sso_sign_in_idp', string $key, string[] $offered, string $redirect ): string
```

- **Default:** an empty string, which shows the chooser.
- **When it runs:** at the start of a sign-in that names no identity provider with the `vip_sso_idp` argument, on a site that offers more than one. It does not run when one is offered, or when the request names one.
- **Parameters:** `$key` (string) is the empty default, `$offered` (string[]) are the offered keys, and `$redirect` (string) is where the person lands after the sign-in.
- **Example:** `add_filter( 'vip_sso_sign_in_idp', fn( string $key, array $offered, string $redirect ): string => in_array( 'partner', $offered, true ) && str_contains( $redirect, '/partners/' ) ? 'partner' : $key, 10, 3 );` sends a sign-in that is headed to a partners page straight to the identity provider with the key `partner`.
- **Security notes:** return one of `$offered` to choose it, or an empty string. Any other value is ignored and the chooser shows. The choice only decides where the sign-in starts. The response is still verified by the identity provider whose entity ID is the response's `Issuer`, and an account from a domain that identity provider does not serve is refused. The login screen still lists every offered identity provider, whatever this filter returns. Treat the choice as a convenience for the visitor, never as a security decision.

### vip_sso_idp_choice_needed

```php
do_action( 'vip_sso_idp_choice_needed', string $redirect )
```

- **Default:** VIP SSO hooks its own chooser redirect here.
- **When it runs:** since 0.18.0, at a sign-in start that names no identity provider, on a site that offers more than one, when no `vip_sso_sign_in_idp` callback chose one, just before the start is refused. The built-in callback redirects to the chooser page (`wp-login.php?action=vip-sso-choose`), on sites that force SSO too, so on a normal site the request ends there.
- **Parameters:** `$redirect` (string) is where the person lands after the sign-in.
- **Security notes:** the built-in callback does not redirect, and the start is refused with HTTP 400, while the kill switch is on, for a posted sign-in response, for a login form submission with credentials, and for a signed-in user who did not ask to re-authenticate. A callback that ends the request itself takes over the page. A callback that returns lets the start be refused as `sign_in_start_refused`.

### vip_sso_sign_in_start_client_budget

```php
apply_filters( 'vip_sso_sign_in_start_client_budget', int $budget ): int
```

- **Default:** `120`.
- **When it runs:** since 0.13.1, at each sign-in start that would write rows while `VIP_SAML_REJECT_UNSOLICITED` is on, and since 0.15.1 also at each start that sends a browser's outstanding request again when the managed SP signing key signs it (with no managed signing key, such a start is not counted). With `VIP_SAML_REJECT_UNSOLICITED` off (the default) there is no start budget and the filter does not run; that path refuses prefetches and requests that are not top-level navigations with the 409 page instead.
- **Parameters:** `$budget` (int) is how many such starts one client (one `REMOTE_ADDR`, or the key `vip_sso_sign_in_start_client_key` returns) may make in a minute before it gets the 429 "Sign-in is busy" page.
- **Example:** `add_filter( 'vip_sso_sign_in_start_client_budget', fn() => 300 );` for a site whose people sign in through a few busy egress addresses.
- **Security notes:** return a positive integer (an int, or a string of digits). Any other value, such as `0`, a negative number, a float or text, is ignored and 120 applies, so a mistake can neither turn the budget off nor refuse everyone. The site-wide ceiling of 6,000 a minute still bounds the rows whatever the budget.

### vip_sso_sign_in_start_client_key

```php
apply_filters( 'vip_sso_sign_in_start_client_key', string $key, string $remote_addr ): string
```

- **Default:** the IPv4 address in `REMOTE_ADDR`, or its /56 for an IPv6 address (by its /64 through 0.13.1; the IPv4 address for an IPv4-mapped one, `::ffff:a.b.c.d`); `unknown` when `REMOTE_ADDR` is not an IP address.
- **When it runs:** since 0.13.1, at each sign-in start the budget counts while `VIP_SAML_REJECT_UNSOLICITED` is on (one that would write rows, and since 0.15.1 one that sends a request again signed by the managed SP signing key), to choose the per-client budget (120 starts a minute, or `vip_sso_sign_in_start_client_budget`) it counts against.
- **Parameters:** `$key` (string) is the default key, and `$remote_addr` (string) is `REMOTE_ADDR` as received.
- **Security notes:** return a value the visitor cannot choose. A header that any client can send, such as `X-Forwarded-For`, lets one client spread its starts over as many budgets as it likes; read a client-address header only when your own proxy sets it and strips the visitor's copy. On the VIP Platform, prefer VIP's [request header verification](https://docs.wpvip.com/reverse-proxy/configure/request-header-verification/), which puts the visitor's address in `REMOTE_ADDR` and needs no filter. Anything but a non-empty string keeps the default. The key is hashed before it is stored in the object cache and is never written to an audit line.

### vip_sso_reuse_sign_in_start

```php
apply_filters( 'vip_sso_reuse_sign_in_start', bool $reuse ): bool
```

- **Default:** `false` since 0.15.0 (`true` in 0.13.1 and 0.14.0).
- **When it runs:** at each sign-in start while `VIP_SAML_REJECT_UNSOLICITED` is on, from a browser that has a sign-in request outstanding.
- **Example:** `add_filter( 'vip_sso_reuse_sign_in_start', '__return_true' );` for an identity provider you know accepts a repeated request ID. Leave it off for an identity provider with a replay cache, such as Shibboleth IdP, which shows "message replay" or "stale request" when a second click sends the same request again.
- **Security notes:** `false`, the default, gives the 0.13.0 behavior: every start makes a new request, which replaces the browser's record, so the newer start wins and a response to the older one is refused. The start budgets apply either way, and a start that another site caused still gets the "Sign-in already in progress" page.

### vip_sso_two_factor_accepted_providers

```php
apply_filters( 'vip_sso_two_factor_accepted_providers', string[] $keys, WP_User $user ): string[]
```

- **Default:** the keys of the Two Factor providers that are available for the user, less `Two_Factor_Email` and `Two_Factor_Dummy`.
- **When it runs:** while [two-factor after SSO](two-factor.md#two-factor-after-sso) is on, each time VIP SSO decides whether a user has a second factor that counts: at the SSO sign-in, on the challenge page, and on the user's edit screen. `wp vip-sso two-factor unenrolled` runs it for each user it checks.
- **Parameters:** `$keys` (string[]) is the default list of provider keys, the class names Two Factor uses. `$user` (`WP_User`) is the user signing in.
- **Result:** keys that are not available for this user are dropped from what you return, so a callback can remove a provider or add one the user has, never invent one. A user left with no key counts as having no second factor, and the unenrolled rules apply.
- **Example:** `add_filter( 'vip_sso_two_factor_accepted_providers', fn( $keys ) => array_diff( $keys, array( 'Two_Factor_Backup_Codes' ) ) );` to stop backup codes counting as a factor on their own.
- **Security notes:** Email is left out by default because the code goes to a mailbox that is often the same account an attacker already holds. A callback that adds `Two_Factor_Email` back accepts that. Site code on this filter decides who is protected, so the `two_factor` check of `wp vip-sso preflight` lists its callbacks in `detail.site_filters`.

### vip_sso_2fa_secret_metas

```php
apply_filters( 'vip_sso_2fa_secret_metas', array $metas ): array
```

- **Default:** the user meta keys of the secrets VIP SSO already watches, each mapped to its Two Factor provider key: `_two_factor_totp_key` (`Two_Factor_Totp`), `_two_factor_backup_codes` (`Two_Factor_Backup_Codes`), `_two_factor_fido_u2f_registered_key` (`Two_Factor_FIDO_U2F`) and `_vip_two_factor_phone` (`Two_Factor_SMS`, the VIP Platform's SMS provider).
- **When it runs:** on every write or delete of user meta, on a network in per-site mode, to decide whether the meta holds a provider's secret.
- **Parameters:** `$metas` (array) maps a user meta key to a provider key. Entries that are not a non-empty string pair are dropped.
- **Result:** replacing the secret of an enabled provider named here is a new enrollment of it: the trust the old secret had on a `refuse` site is reset and one `two_factor_secret_changed` audit line is written.
- **Example:** `add_filter( 'vip_sso_2fa_secret_metas', fn( $metas ) => $metas + array( '_acme_phone' => 'Acme_Provider' ) );`
- **Security notes:** a provider that counts as a factor and is not mapped here keeps its trust when its secret changes, so `wp vip-sso preflight` warns about it. Site code on this filter is trusted and listed in `detail.site_filters` of the `two_factor` check.

### vip_sso_two_factor_user_in_scope

```php
apply_filters( 'vip_sso_two_factor_user_in_scope', bool $in_scope, WP_User $user ): bool
```

- **Default:** `true` for the scope `all`. For the scope `admins`, whether the user has the capability that the `wpcom_vip_two_factor_enforcement_cap` filter returns, `manage_options` by default.
- **When it runs:** for a user with no second factor that counts, while two-factor after SSO is on: at the SSO sign-in, when the setup session starts, in `wp vip-sso two-factor unenrolled`, and on the requests of a session that began out of scope (to notice when the user comes into scope), so keep the callback cheap. A user who has a second factor is asked for it whatever this returns.
- **Parameters:** `$in_scope` (bool) is the scope decision. `$user` (`WP_User`) is the user, with the roles as just mapped at the sign-in.
- **Result:** `true` means the user must have a second factor: refused, or sent to setup, depending on the mode. `false` means the user signs in as without the requirement.
- **Security notes:** returning `false` lets a user with no second factor sign in with the identity provider's authentication alone. The `two_factor` check of `wp vip-sso preflight` lists the callbacks in `detail.site_filters`.

### vip_sso_two_factor_setup_pass_hours

```php
apply_filters( 'vip_sso_two_factor_setup_pass_hours', int $hours ): int
```

- **Default:** `72`.
- **When it runs:** when a setup pass is granted from a user's edit screen, when `wp vip-sso two-factor allow-setup` has no `--hours` option, and when `wp vip-sso two-factor status` and the edit screen button show the length.
- **Result:** hours, cast to an integer and kept between `1` and `168`. A `--hours` option on the command replaces the filter's value.
- **Example:** `add_filter( 'vip_sso_two_factor_setup_pass_hours', fn() => 24 );` for a one-day pass.
- **Security notes:** a longer pass leaves the window in which whoever holds the identity provider account can enroll their own second factor open for longer. The pass is spent on first use and works only on the site that granted it.

### vip_sso_two_factor_passed

```php
do_action( 'vip_sso_two_factor_passed', WP_User $user, string $provider_key )
```

- **When it runs:** after a user passes the second factor at the challenge after SSO sign-in, once the WordPress session exists. It runs after Two Factor's own `two_factor_user_authenticated` action, which VIP SSO also fires, with the provider object, so logging and security plugins see the event they see for a password sign-in. It does not run for a setup session, which passes no code.
- **Parameters:** `$user` (`WP_User`) is the user who signed in. `$provider_key` (string) is the key of the provider that passed, such as `Two_Factor_Totp`.
- **Related:** the `two_factor_passed` and `login` [audit lines](audit-log.md#audit-events).

### vip_sso_two_factor_refused

```php
do_action( 'vip_sso_two_factor_refused', WP_User|null $user, string $reason )
```

- **When it runs:** each time the requirement refuses or ends a sign-in, including when the matching `two_factor_refused` audit line is skipped because one was already written in the last hour.
- **Parameters:** `$user` (`WP_User` or `null`) is the user when known. `$reason` (string) is `unenrolled` (no second factor that counts, and no setup pass), `unavailable` (Two Factor or a method VIP SSO calls on it is missing), `expired` (the challenge is missing, wrong, past its 10 minutes, or already used), `kill_switch` (the challenge page was requested while the [kill switch](kill-switch.md) is on), or `too_many_attempts` (the challenge's five code attempts are used). For `kill_switch`, `$user` is `null` unless the request carried the challenge's real cookie.
- **Related:** the `two_factor_refused` [audit line](audit-log.md#audit-events).

## WP Simple SAML hooks

VIP SSO bundles WP Simple SAML without modifying it and attaches to its public hooks. Every `wpsimplesaml_*` hook that WP Simple SAML applies or fires is listed below, with one of these treatments:

- **Honored:** your callback works as it does in WP Simple SAML. Where VIP SSO also acts on the hook, the entry says how.
- **Extended:** your callback works, and VIP SSO adds a callback of its own that adds to the result.
- **Overridden:** VIP SSO's callback replaces or constrains what your callback returns, at the priority shown. A callback of yours at a higher priority number runs after it and decides the final value.
- **Refused:** VIP SSO refuses the behavior the hook would otherwise allow, in the cases shown.

In every row, "prefer" names what to use on VIP, which is easier to review than a filter.

| Hook | Type | Treatment | Prefer |
|---|---|---|---|
| [`wpsimplesaml_idp_metadata_xml_path`](#wpsimplesaml_idp_metadata_xml_path) | Filter | Honored; a configured path wins | `VIP_SAML_IDP_METADATA_XML_PATH` |
| [`wpsimplesaml_idp_metadata_xml`](#wpsimplesaml_idp_metadata_xml) | Filter | Honored; VIP SSO fills it from `VIP_SAML_IDP_*` when empty, and sets aside unreadable or empty XML from a late callback when those settings are complete | The **SSO IdP Metadata** field, or `VIP_SAML_IDP_*` |
| [`wpsimplesaml_idp_metadata`](#wpsimplesaml_idp_metadata) | Filter | Overridden by `VIP_SAML_IDP_*` (10) | `VIP_SAML_IDP_*` |
| [`wpsimplesaml_config`](#wpsimplesaml_config) | Filter | Honored, then hardened (20) | `VIP_SAML_*` settings, then `vip_simple_saml_settings` |
| [`wpsimplesaml_force`](#wpsimplesaml_force) | Filter | Overridden, add-only (20) | `VIP_SAML_FORCE`, or **SSO Status** |
| [`wpsimplesaml_log_in_link`](#wpsimplesaml_log_in_link) | Filter | Overridden (20) | **Login screen**, or `VIP_SAML_HIDE_LOGIN_LINK` |
| [`wpsimplesaml_log_in_text`](#wpsimplesaml_log_in_text) | Filter | Honored | This filter |
| [`wpsimplesaml_network_activated`](#wpsimplesaml_network_activated) | Filter | Overridden on multisite (10) | `VIP_SAML_NETWORK_MODE` |
| [`wpsimplesaml_attribute_mapping`](#wpsimplesaml_attribute_mapping) | Filter | Overridden for three fields (20) | **Profile attributes**, or `VIP_SAML_ATTRIBUTE_MAP` |
| [`wpsimplesaml_manage_roles`](#wpsimplesaml_manage_roles) | Filter | Overridden (20) | **Role mapping**, or `VIP_SAML_MANAGE_ROLES` |
| [`wpsimplesaml_map_role`](#wpsimplesaml_map_role) | Filter | Overridden (20); your value becomes the fallback | **Role mapping**, or `VIP_SAML_ROLE_MAP` |
| [`wpsimplesaml_add_users_to_site`](#wpsimplesaml_add_users_to_site) | Filter | Overridden (20) | **Multisite access**, or `VIP_SAML_ADD_USERS_TO_SITE` |
| [`wpsimplesaml_match_user`](#wpsimplesaml_match_user) | Filter | Honored between VIP SSO's checks | Account binding, which needs no code |
| [`wpsimplesaml_user_data`](#wpsimplesaml_user_data) | Filter | Honored | This filter |
| [`wpsimplesaml_user_created`](#wpsimplesaml_user_created) | Action | Honored; upstream's own role callback is removed | **Role mapping** |
| [`wpsimplesaml_allowed_hosts`](#wpsimplesaml_allowed_hosts) | Filter | Extended (20); forwarding refused in per-site mode | `VIP_SAML_ALLOWED_HOSTS` |
| [`wpsimplesaml_redirection_url`](#wpsimplesaml_redirection_url) | Filter | Honored | This filter |
| [`wpsimplesaml_action_{action}`](#wpsimplesaml_action_action) | Action | Honored; VIP SSO adds callbacks to four endpoints | None |
| [`wpsimplesaml_invalid_endpoint`](#wpsimplesaml_invalid_endpoint) | Action | Honored | None |
| [`wpsimplesaml_cross_sso_form_inputs`](#wpsimplesaml_cross_sso_form_inputs) | Action | Extended | None |

WP Simple SAML also fires `rri_flush_rules` when it flushes rewrite rules. That is a VIP platform hook, not a VIP SSO or WP Simple SAML setting, and VIP SSO does nothing with it.

### Identity provider and SAML configuration

#### wpsimplesaml_idp_metadata_xml_path

```php
apply_filters( 'wpsimplesaml_idp_metadata_xml_path', string $path ): string
```

- **Treatment:** honored. WP Simple SAML reads the identity provider metadata from the file the filter returns. VIP SSO's callback, at priority 10, replaces the value with the path in `VIP_SAML_IDP_METADATA_XML_PATH` (or `VIP_SSO_CONFIG['idp_metadata_xml_path']`) when that path is an existing local file, and otherwise returns your value. A callback at a higher priority number than 10 decides the final value. While a path is set, the settings screen shows **Managed via code** in place of the **SSO IdP Metadata** field. The file at the final path also decides whether `/sso/sls` accepts back-channel (SOAP) logout: only when it lists a SOAP `SingleLogoutService`.
- **Prefer:** `VIP_SAML_IDP_METADATA_XML_PATH`, or the `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, and `VIP_SAML_IDP_CERT` constants.
- **Security notes:** a path that is a URL or a stream wrapper (`https://`, `phar://`, and similar) in `VIP_SAML_IDP_METADATA_XML_PATH` is ignored. A path your own callback returns is not checked that way, so return only a path to a file in the repository.
- **Related:** [Configuration reference](configuration-reference.md), [Configure the identity provider](configure-identity-provider.md).

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_idp_metadata_xml_path( string $path ): string {
	return __DIR__ . '/idp-metadata.xml';
}
add_filter( 'wpsimplesaml_idp_metadata_xml_path', 'my_idp_metadata_xml_path' );
```

#### wpsimplesaml_idp_metadata_xml

```php
apply_filters( 'wpsimplesaml_idp_metadata_xml', string $xml ): string
```

- **Treatment:** honored. WP Simple SAML uses it when no path is set. Its own callback returns the XML pasted in the **SSO IdP Metadata** field. VIP SSO's callback runs at priority 11 (10 through 0.12.0), after WP Simple SAML's own and after a callback of yours at priority 10 or lower. It returns a non-empty value unchanged, and when the value is empty builds a minimal metadata document from the `VIP_SAML_IDP_*` settings, if they are set. Since 0.12.1 it also replaces a value that cannot be parsed as metadata with that minimal document, when `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL` and `VIP_SAML_IDP_CERT` are all set, and writes a `config_value_ignored` audit line. A callback of yours at priority 12 or higher decides the final value for every document that can be parsed. Since 0.13.1 VIP SSO has one more callback on this filter, at `PHP_INT_MAX`, that looks at the final value last. When `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL` and `VIP_SAML_IDP_CERT` are all set and the value is text that cannot be parsed as metadata, or is empty because a callback at priority 12 or higher returned `''`, it replaces the value with the same minimal document built from those settings and writes a `config_value_ignored` audit line with `name` `wpsimplesaml_idp_metadata_xml`, the name of this hook. The `config` check of `wp vip-sso preflight` warns and lists the same name in `detail.metadata_set_aside`. An empty value is left alone while a metadata file is in use, that is while the `wpsimplesaml_idp_metadata_xml_path` filter returns a path (which `VIP_SAML_IDP_METADATA_XML_PATH` sets), because WP Simple SAML then reads the file and never this value. Without the three settings nothing is replaced, and both ends of a sign-in refuse, as before. A document that can be parsed is never touched. The identity provider that signs in is the one the settings name whatever the document says, so the trust root does not change. Through 0.13.0, with the settings complete, such a callback made `/sso/login` go to the identity provider and `/sso/verify` then refuse every response as `invalid_config`. A callback you add at `PHP_INT_MAX` after VIP SSO has loaded, from a theme or on `init` for example, runs after that last look, so its broken XML is not set aside and behaves as it did through 0.13.0: register it at a lower priority. The final XML also decides whether `/sso/sls` accepts back-channel (SOAP) logout: only when it lists a SOAP `SingleLogoutService`. The minimal document built from the settings never does.
- **Prefer:** the **SSO IdP Metadata** field, or the `VIP_SAML_IDP_*` settings.
- **Security notes:** the back-channel logout check runs this filter's callbacks in the same order as sign-in does, with WP Simple SAML's own callback replaced in its place by a direct read of the same pasted field, so your callback, at any priority and added at any time, decides the document both read. In 0.9.2 a callback at priority 10 added after `plugins_loaded` (from a theme or on `init`) could make the check read the pasted metadata while sign-in used the callback's; registering it at another priority, the 0.9.2 workaround, still works and is no longer needed. Signature verification always uses the metadata sign-in uses. Since 0.13.1 the **SSO Config validation** row on the settings screen runs this chain with WP Simple SAML's callback replaced in its place by a pass-through, so your callbacks run in the order sign-in uses, and the row describes the chain a sign-in uses. Through 0.13.0 it removed WP Simple SAML's callback and added it back, which moved it behind a priority 10 callback of yours registered after it for the rest of that settings request.
- **Related:** [Configure the identity provider](configure-identity-provider.md), [Configuration reference](configuration-reference.md).

#### wpsimplesaml_idp_metadata

```php
apply_filters( 'wpsimplesaml_idp_metadata', array $settings ): array
```

- **Treatment:** overridden. WP Simple SAML passes the parsed metadata through it. VIP SSO's callback, at priority 10, replaces the `idp` part with the values of `VIP_SAML_IDP_ENTITY_ID`, `VIP_SAML_IDP_SSO_URL`, and `VIP_SAML_IDP_CERT` (and `VIP_SAML_IDP_CERT_NEW` during a rotation) when they are set, keeping the single logout URL from pasted metadata when the settings carry none. When they are not set, the parsed metadata is used, with a configured `VIP_SAML_IDP_SLO_URL` filling in a missing single logout URL. A callback at a higher priority number than 10 decides the final value.
- **Prefer:** `VIP_SAML_IDP_*`.
- **Related:** [Configuration reference](configuration-reference.md), [Signing, encryption, and certificate rotation](certificates.md).

#### wpsimplesaml_config

```php
apply_filters( 'wpsimplesaml_config', array $config ): array|WP_Error
```

- **Treatment:** honored, then hardened. WP Simple SAML's own callback, at priority 10, builds the php-saml settings from the settings screen and replaces whatever an earlier callback returned. VIP SSO then acts by priority:

  | Priority | What happens |
  |---|---|
  | Below 10, or 10 registered before WP Simple SAML's | Replaced by WP Simple SAML's own build. |
  | 10 registered after WP Simple SAML's, and 11 to 19 | Used as the input to VIP SSO's hardening. |
  | 20 | VIP SSO's `finalize` callback. It builds the whole configuration from the `VIP_SAML_*` settings when the settings screen is empty. It sets strict mode on and debug off, applies the service provider identity, the SP certificate pair, and the signature policy, then runs `vip_simple_saml_settings`. A `security` key in the incoming configuration wins over the signature defaults, and turning signing off that way is audited. It cannot turn off `wantAssertionsEncrypted` or `wantMessagesSigned` when the matching setting turned it on: the key is put back and a `config_value_refused` line names the layer `wpsimplesaml_config`. |
  | Above 20 | Used as written. VIP SSO's hardening does not apply to it. Turning off signed assertions or strict mode here writes an audit line named `wpsimplesaml_config_late`. Turning off `wantAssertionsEncrypted` or `wantMessagesSigned` that a setting turned on is undone by VIP SSO's last callback and writes `config_value_refused` with the layer `wpsimplesaml_config_late`, unless the callback runs after it at `PHP_INT_MAX`. |

  With the kill switch on, VIP SSO's last callback, at `PHP_INT_MAX`, returns an empty configuration, and every `/sso/` request is refused before any configuration is built.
- **Prefer:** the `VIP_SAML_*` settings, then [`vip_simple_saml_settings`](#vip_simple_saml_settings) for php-saml options no setting covers. Use `wpsimplesaml_config` only to read the configuration.
- **Security notes:** a configuration supplied above priority 20 when VIP SSO built none is not hardened. VIP SSO writes one [`config_supplied_after_finalize`](audit-log.md) audit line, and the `config` check of preflight warns. Strict mode off and signed assertions off are recorded as `strict_mode_disabled` and `assertion_signing_disabled`.
- **Related:** [Configuration reference](configuration-reference.md), [Roll out VIP SSO](roll-out.md).

### Sign-in and login screen

#### wpsimplesaml_force

```php
apply_filters( 'wpsimplesaml_force', bool $force ): bool
```

- **Treatment:** overridden, and add-only. VIP SSO's callback runs at priority 20. The kill switch returns `false`. A recognized `VIP_SAML_FORCE` value (`true`, `1`, `yes`, `on`, `false`, `0`, `no`, `off`) decides in either direction. Otherwise SSO is forced when an earlier callback returned `true` or when **SSO Status** is **Force Redirect**, and a `false` from an earlier callback never turns forcing off. A callback at a higher priority number than 20 decides the final value. WP Simple SAML's own callback returns `false` for a proxied request or for a request with an `sso_debug` cookie. VIP SSO ignores that, so neither lifts forcing.
- **Prefer:** `VIP_SAML_FORCE`, or **SSO Status** on the settings screen.
- **Security notes:** forced SSO closes more than the login form. It also closes application passwords, XML-RPC, password sign-in through `wp_authenticate()`, and Jetpack user-token requests, and every one of those checks asks this filter. A callback that returns `false` late can turn all of that off, so review such a callback as a security change. The kill switch overrides a late callback.
- **Related:** [Force SSO](force-sso.md), [Kill switch](kill-switch.md).

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

add_filter( 'wpsimplesaml_force', '__return_true' );
```

#### wpsimplesaml_log_in_link

```php
apply_filters( 'wpsimplesaml_log_in_link', bool $show ): bool
```

- **Treatment:** overridden. VIP SSO replaces WP Simple SAML's link with its own button and asks this filter before rendering it. VIP SSO's callback, at priority 20, returns `false` while the kill switch is on. A recognized `VIP_SAML_HIDE_LOGIN_LINK` value decides next (an empty or unrecognized one is ignored since 0.12.1), then the **Login screen** setting, and otherwise your value stands. A callback at a higher priority number than 20 decides the final value.
- **Prefer:** the **Login screen** setting, or `VIP_SAML_HIDE_LOGIN_LINK`.
- **Related:** [VIP SSO settings](settings.md), [Style the SSO login button](login-button.md).

#### wpsimplesaml_log_in_text

```php
apply_filters( 'wpsimplesaml_log_in_text', string $text ): string
```

- **Treatment:** honored. VIP SSO's button uses the filter's result as its label, with the default `SSO Login`.
- **Related:** [Change the button label](login-button.md#change-the-button-label).

#### wpsimplesaml_redirection_url

```php
apply_filters( 'wpsimplesaml_redirection_url', string $redirect ): string
```

- **Treatment:** honored. VIP SSO adds no callback. WP Simple SAML uses the result as the page the user lands on after signing in, and VIP SSO's login button and its cross-site checks read the same value. WordPress's safe redirect rules apply to where the user is sent after sign-in, and a host other than the current site also needs to be allowed for cross-site forwarding (see [`wpsimplesaml_allowed_hosts`](#wpsimplesaml_allowed_hosts)).
- **Related:** [VIP SSO on multisite](multisite.md).

#### wpsimplesaml_network_activated

```php
apply_filters( 'wpsimplesaml_network_activated', bool $network ): bool
```

- **Treatment:** overridden on a multisite. VIP SSO's callback, at priority 10, ignores the incoming value and returns `VIP_SAML_NETWORK_MODE`, which defaults to `true`. On a single site it returns the incoming value. WP Simple SAML's README suggests `add_filter( 'wpsimplesaml_network_activated', '__return_true' )` for a plugin activated in code. VIP SSO does not need it, because a multisite is in network mode by default.
- **Prefer:** `VIP_SAML_NETWORK_MODE`.
- **Security notes:** VIP SSO asks this filter in many places, including the per-site checks on the identity provider settings and the cross-site forwarding refusal. A callback that changes the value after VIP SSO's changes how all of them behave. Use `VIP_SAML_NETWORK_MODE` instead.
- **Related:** [VIP SSO on multisite](multisite.md).

### Accounts, attributes, and roles

#### wpsimplesaml_attribute_mapping

```php
apply_filters( 'wpsimplesaml_attribute_mapping', array $map ): array
```

- **Treatment:** overridden for three keys. The default map is `user_login` and `user_email` from `email`, `first_name` from `firstName`, and `last_name` from `lastName`. VIP SSO's callback, at priority 20, merges the **Email attribute**, **First name attribute**, and **Last name attribute** fields over the incoming map, and then `VIP_SAML_ATTRIBUTE_MAP` over that. For those keys, your callback at a lower priority number than 20 is replaced when the setting is set. A callback at a higher priority number than 20 decides the final map.
- **Prefer:** the **Profile attributes** fields, or `VIP_SAML_ATTRIBUTE_MAP`.
- **Security notes:** `user_email` decides which account a sign-in matches. On a multisite in per-site mode, only a Super Admin can change the **Email attribute** field.
- **Related:** [Map identity provider groups to roles](role-mapping.md#map-profile-attributes), [VIP SSO settings](settings.md).

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_attribute_mapping( array $map ): array {
	$map['user_login'] = 'uid';
	$map['user_email'] = 'email';

	return $map;
}
add_filter( 'wpsimplesaml_attribute_mapping', 'my_attribute_mapping' );
```

#### wpsimplesaml_manage_roles

```php
apply_filters( 'wpsimplesaml_manage_roles', bool $manage, WP_User $user ): bool
```

- **Treatment:** overridden. VIP SSO's callback, at priority 20, returns `VIP_SAML_MANAGE_ROLES` when it is set. Otherwise it returns `true` when a role map exists, and your value stands when it does not. Role mapping applies roles at account creation and on every later sign-in only while this is true.
- **Prefer:** the **Role mapping** table, or `VIP_SAML_MANAGE_ROLES` and `VIP_SAML_ROLE_MAP`.
- **Related:** [Map identity provider groups to roles](role-mapping.md).

#### wpsimplesaml_map_role

```php
apply_filters( 'wpsimplesaml_map_role', string|array $default, array $attributes, int $user_id, WP_User $user ): string|array
```

- **Treatment:** overridden, with your value as the fallback. VIP SSO's callback, at priority 20, builds the roles from the role map, passes them through [`vip_simple_saml_mapped_roles`](#vip_simple_saml_mapped_roles), and uses the result when it is not empty. Otherwise it returns `VIP_SAML_DEFAULT_ROLE`, then the default role from the settings screen, then the incoming `$default` that your earlier callbacks set. A callback at a higher priority number than 20 decides the final roles. When none of the user's matched groups is recognized and one is keyed by bare site IDs without `sites`, the value VIP SSO's callback returns is wrapped as `['unrecognized' => value]`, so a callback after priority 20 can receive that key. Return it unchanged.
- **Prefer:** the **Role mapping** table and **Default role**, or `VIP_SAML_ROLE_MAP` and `VIP_SAML_DEFAULT_ROLE`. To add a role source in code, use `vip_simple_saml_mapped_roles`.
- **Security notes:** the roles that this filter returns are applied to the account. A callback after priority 20 bypasses the role map.
- **Related:** [Map identity provider groups to roles](role-mapping.md).

#### wpsimplesaml_add_users_to_site

```php
apply_filters( 'wpsimplesaml_add_users_to_site', bool $add, WP_User $user ): bool
```

- **Treatment:** overridden. This filter decides whether a user who signs in on a network site they do not belong to is added to it with the default role. VIP SSO's callback, at priority 20, returns `VIP_SAML_ADD_USERS_TO_SITE` when it is set, then the **Multisite access** setting when it is saved, and otherwise your value. A callback at a higher priority number than 20 decides the final value.
- **Prefer:** the **Multisite access** setting, or `VIP_SAML_ADD_USERS_TO_SITE`.
- **Related:** [VIP SSO on multisite](multisite.md#add-users-to-network-sites).

#### wpsimplesaml_match_user

```php
apply_filters( 'wpsimplesaml_match_user', null|false|WP_User $user, string $email, array $attributes, string $name_id ): null|false|WP_User
```

- **Treatment:** honored, between VIP SSO's own checks. WP Simple SAML applies the filter after the response is verified and before it looks an account up by email or creates one. A callback that returns a user matches the sign-in to that account. VIP SSO's callbacks run around yours:

  | Priority | Check |
  |---|---|
  | 1 | Notes that the sign-in went through SAML, for the platform's two-factor enforcement. |
  | 2 | The assertion must name this site as its audience and carry a bearer recipient equal to the ACS URL. |
  | 5 | A response already used is refused (replay protection). |
  | 6 | A sign-in to a VIP Support account is refused. |
  | 7 | The email address must be the matched account's address. |
  | 8 | Account binding is checked for the account upstream's own lookup finds. A first sign-in is not bound yet. |
  | 10 | Your callback, at the default priority. |
  | 18 | The VIP Support refusal runs again for an account that your callback at priority 10 returned. An account the check at 6 tested and cleared is not tested twice. Any other account is tested, whatever priority or order the callback that returned it used. |
  | 19 | An account that is not yet bound is bound here, to the account the sign-in will use after your callback. An account that a callback at priority 10 swapped in is checked here. |
  | 20 | Role mapping is applied again for an existing account. |

- **Security notes:** the audience and recipient check and replay protection judge the response, not the account, so a matcher cannot skip them. The VIP Support refusal (6) and the email check (7) run before your callback. If your callback, at any priority, returns an account other than the one the check at 6 tested and cleared, the VIP Support refusal runs again for it at priority 18, with the same refusal and audit line as at 6, and account binding runs again at 19. A callback that returns the account the early checks already cleared adds no second audit line and no extra queries. The email check (7) is not run again: it guards the collation of WP Simple SAML's own email lookup, so a matcher that selects by another key, such as an employee ID or a NameID, may return an account whose email differs from the asserted one. The email check does not test an account that a callback returned, so a matcher must never return an account the asserted identity does not own. Checks run in priority order, and callbacks at the same priority run in the order they were added, which puts a client-mu-plugin ahead of a plugin. So a matcher at priority 20 or later, and one at priority 19 that is added after VIP SSO's own, runs after the second binding pass (19) and the VIP Support refusal (18). The account it returns is not checked for binding to the identity provider identity that signed in, or for being a VIP Support account, so it can sign in as an account that is bound to a different identity. A matcher at priority 18 that is added after VIP SSO's own escapes the VIP Support refusal the same way. Role mapping (20) is applied to the account that a matcher added before VIP SSO's own at priority 20 returned, but not to the account that a matcher added after it returned. Register every matcher at priority 17 or lower, and return only the account the asserted identity owns. Each refusal is an [audit log](audit-log.md) line.
- **Related:** [Configure the identity provider](configure-identity-provider.md#bind-accounts-to-the-identity-provider), [Troubleshoot SSO sign-in](troubleshoot-sign-in.md).

#### wpsimplesaml_user_data

```php
apply_filters( 'wpsimplesaml_user_data', array $user_data, array $attributes ): array
```

- **Treatment:** honored. It filters the data WP Simple SAML passes to `wp_insert_user()` for a new account. VIP SSO's callback, at the last priority, changes nothing: it marks the start of account creation, so that the first error WordPress raises is recorded as `upstream_code` on a refused account creation.
- **Security notes:** the data creates an account that can sign in. A callback that changes `user_email` or `user_login` changes which account is created and what later sign-ins match, so keep both as the identity provider sent them.
- **Related:** [VIP SSO audit log and Tracks events](audit-log.md).

#### wpsimplesaml_user_created

```php
do_action( 'wpsimplesaml_user_created', WP_User $user, array $attributes )
```

- **Treatment:** honored. The action fires after SSO creates an account. WP Simple SAML's own callback that maps roles is removed, and VIP SSO's callbacks run at these priorities:

  | Priority | Callback |
  |---|---|
  | 1 | Closes the account-creation error window. |
  | 10 | Applies role mapping. Records the account creation in the audit log. |
  | 11 | Binds the new account to the identity provider identity that created it. Whether the account is administrator-level is decided here, from the roles the mapping applied. |
  | 20 | Records the Tracks usage event. |

- **Prefer:** the **Role mapping** table for roles. Use this action for your own post-creation work.
- **Security notes:** a role you grant after priority 11 is not part of the administrator-level decision for the new account. Grant roles through role mapping instead.
- **Related:** [Map identity provider groups to roles](role-mapping.md), [VIP SSO audit log and Tracks events](audit-log.md).

### Endpoints and multisite forwarding

#### wpsimplesaml_allowed_hosts

```php
apply_filters( 'wpsimplesaml_allowed_hosts', string[] $allowed_hosts, string $host, string $url ): string[]
```

- **Treatment:** extended. On a multisite network, WP Simple SAML forwards a sign-in response to the host named in the redirect, if the host is allowed. VIP SSO's callback, at priority 20, adds the hosts of `VIP_SAML_ALLOWED_HOSTS` to the list. Two refusals apply before and around the filter:
  - With `VIP_SAML_NETWORK_MODE` set to `false` (per-site mode), VIP SSO refuses every forward of a sign-in response to another site or host, whatever this filter returns.
  - Outside local development, a host that ends in `.local` is no longer allowed implicitly. It must be listed by this filter, `VIP_SAML_ALLOWED_HOSTS`, or the settings screen.
  Both refusals answer with the uniform 400 sign-in refusal and a `sign_in_response_refused` audit line.
- **Prefer:** `VIP_SAML_ALLOWED_HOSTS`.
- **Security notes:** a host on this list can receive a valid sign-in response that has not been used yet. Allow only hosts that belong to the same SSO deployment.
- **Related:** [VIP SSO on multisite](multisite.md).

#### wpsimplesaml_action_{action}

```php
do_action( 'wpsimplesaml_action_' . $action )
```

- **Treatment:** honored. WP Simple SAML serves `/sso/<action>/` by firing the action of that name: `login`, `verify`, and `metadata` are its own, and VIP SSO adds the `sls` single logout handler. VIP SSO also hooks `login` and `verify` before and after WP Simple SAML's own handlers (priority 10), to screen and refuse bad requests and, for the kill switch, first of all. A callback you add at the default priority runs after the screening. You can add your own `<action>` the same way.
- **Security notes:** with the kill switch on, every `/sso/` request is refused first, including an action you added. A callback at the default priority on `verify` runs after VIP SSO has screened the sign-in response.
- **Related:** [Kill switch](kill-switch.md), [Troubleshoot VIP SSO](troubleshooting.md).

#### wpsimplesaml_invalid_endpoint

```php
do_action( 'wpsimplesaml_invalid_endpoint', string $action )
```

- **Treatment:** honored. WP Simple SAML fires it when no callback handled the `/sso/<action>/` request, just before it redirects to the home page. VIP SSO adds no callback.

#### wpsimplesaml_cross_sso_form_inputs

```php
do_action( 'wpsimplesaml_cross_sso_form_inputs' )
```

- **Treatment:** extended. It fires inside the auto-submitting form that forwards a sign-in response to another site on a network. VIP SSO's callback adds a visible status line and a **Continue** button, so a visitor whose browser does not run the script can still continue. VIP SSO also wraps the page in a full HTML document with a language and a title. A callback you add can add more form inputs.
- **Related:** [VIP SSO on multisite](multisite.md).
