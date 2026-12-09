# Contributing

Thanks for helping improve SSL Certificate Manager.

## Before you start
- Open an issue first for anything bigger than a small fix, so we agree on the approach.
- Target SailPoint IdentityIQ 9.x (Jakarta). The code uses `jakarta.ws.rs` and `jakarta.faces`.

## Build and test locally
1. Set `iiq.home` in `build.properties` to your IdentityIQ web app folder.
2. Run `ant dist` (JDK 17 or later). The plugin zip is written to `dist/`.
3. Install the zip under Global Settings > Plugins. Every upload needs a higher `version` in `manifest.xml` and `build.properties`.
4. Open the page from the navbar padlock and try your change against a real keystore.

## Pull requests
- Keep each PR to one change, with a short description of what and why.
- Follow the existing style. The UI must keep the IdentityIQ look: plain text, no emoji or decorative icons, and the colours in `ui/css/sslcerts.css`.
- Never commit passwords, keystores or real certificate private keys.
- Update `README.md` if you change settings or behaviour.

By contributing you agree your work is released under the MIT license.
