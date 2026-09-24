# Style the SSO login button

VIP SSO adds an **SSO login button** to the WordPress login screen while single sign-on (SSO) is optional. The button uses WordPress Core's own button classes and no colors of its own, so it takes on the styling of the login screen, including a theme's custom login styles. This page lists the markup, classes, and filters for changing it.

> **Prerequisites**
> - The code examples on this page go in a file in the [`client-mu-plugins/` directory](https://docs.wpvip.com/wordpress-skeleton/client-mu-plugins-directory/).

## Limitations

- The button appears only while **SSO Status** is not **Force Redirect**, the **Login screen** setting does not hide it, and the kill switch is off.
- The button's markup cannot be replaced. Its label, classes, and visibility can be filtered.

By default, the button is an outlined WordPress button labeled **SSO Login**.

![The WordPress login screen with the default SSO Login button, an outlined button above the login form.](images/login-button-1-default.png)

*Example screenshot of the default SSO login button.*

## Markup

The button is added to the login screen's message area, above the login form:

```
<p class="vip-sso-login">
	<a href="https://example.com/sso/login/?redirect_to=..." id="login-via-sso" class="button button-large vip-sso-login-button">SSO Login</a>
</p>
```

| Selector | Purpose |
|---|---|
| `.vip-sso-login` | The paragraph that wraps the button. |
| `#login-via-sso` | The button. The same ID as in the WP Simple SAML plugin, so existing styles keep working. |
| `.vip-sso-login-button` | A stable class for site styles. |
| `.button`, `.button-large` | WordPress Core button classes. |

VIP SSO adds only layout styles: a `16px` top margin on `.vip-sso-login`, and full width, block display, and centered text on the button. Styles that a theme enqueues on the `login_enqueue_scripts` hook load after these and can override them.

## Change the button label

The `wpsimplesaml_log_in_text` filter sets the label. The default is `SSO Login`.

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_sso_login_text( string $text ): string {
	return 'Sign in with Example Corp';
}
add_filter( 'wpsimplesaml_log_in_text', 'my_sso_login_text' );
```

Parameters:

- `$text` (string): The button label.

## Change the button classes

The `vip_sso_login_button_classes` filter sets the button's classes. The default is `button`, `button-large`, and `vip-sso-login-button`. For example, add `button-primary` to present SSO as the main way to sign in:

client-mu-plugins/example-file.php

```php
<?php
declare( strict_types = 1 );

function my_sso_login_button_classes( array $classes ): array {
	$classes[] = 'button-primary';

	return $classes;
}
add_filter( 'vip_sso_login_button_classes', 'my_sso_login_button_classes' );
```

Parameters:

- `$classes` (string[]): The class names. Each is sanitized with `sanitize_html_class()`.

With both examples on this page in place, the button reads **Sign in with Example Corp** and uses the primary button style:

![The WordPress login screen with a filled primary button labeled Sign in with Example Corp above the login form.](images/login-button-2-restyled.png)

*Example screenshot of the SSO login button with a filtered label and the button-primary class.*

## Show or hide the button

The `wpsimplesaml_log_in_link` filter decides whether the button appears. VIP SSO's own settings are applied to this filter at priority `20`: the kill switch and `VIP_SAML_HIDE_LOGIN_LINK` hide the button, then the **Login screen** setting. To hide the button without code, check **Hide the "SSO Login" link on the WordPress login screen** in the **VIP SSO** section. Read more in [VIP SSO settings](settings.md#login-screen).

Parameters:

- `$show` (bool): Whether to show the button. Default `true`.
