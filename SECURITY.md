# Security Policy

## Supported versions
Only the latest release receives fixes.

## Reporting a vulnerability
Please do not open a public issue. Use GitHub's private "Report a vulnerability" option on the Security tab of this repository. Include the plugin version, your IdentityIQ version, and steps to reproduce. You will get a reply within a few days.

## Notes for operators
- The plugin reads keystores and the SAML configuration. It never sends certificate private keys anywhere.
- The `cacerts password` setting accepts an IIQ-encrypted value (`1:ACP:...`). Prefer that over plain text.
- Access is limited to users holding the `SSLCertInventoryRight` right.
- Reminder emails go through IdentityIQ's own mail settings. Restrict recipients with the "Allowed app team email domains" setting.
