# Changelog

All notable changes to this module are documented in this file.

## [Unreleased]

- Show a readable error instead of the raw exception message if the login
  button cannot fetch the discovery document of the provider (#30)
- Add a login URL for each provider to start the login from the application
  portal of the identity provider (#24)
- Fix the login if the discovery document of the provider has no
  `scopes_supported` (#33)
- Show a readable error instead of an internal server error if the OIDC login
  fails (#20)
- Fix the login if the provider sends the groups as a string instead of an array
  (#12)
- Redirect to the originally requested URL after the OIDC login (#13)
- Fix the logout after the first token refresh if the provider doesn't rotate the
  refresh token (#18)

## [1.0.0] - 2026-06-26

- Initial release

[Unreleased]: https://github.com/Icinga/icinga-sso-web/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/Icinga/icinga-sso-web/releases/tag/v1.0.0
