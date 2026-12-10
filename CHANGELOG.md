# Changelog

All notable changes to this module are documented in this file.

## [Unreleased]

- Fix the login if the discovery document of the provider has no
  `scopes_supported` (#38)
- Fix the login if the provider sends the groups as a string instead of an array (#36)
- Fix the logout after the first token refresh if the provider doesn't rotate the
  refresh token (#35)

## [1.0.0] - 2026-06-26

- Initial release

[Unreleased]: https://github.com/Icinga/icinga-sso-web/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/Icinga/icinga-sso-web/releases/tag/v1.0.0
