# Trinetra browser companion (retired)

> **Retired as of Trinetra v0.3.0.** This extension and its native host are no longer shipped or
> used by the app; the source is kept for reference. To remove a previously installed companion,
> see [docs/INSTALL.md](../docs/INSTALL.md#removing-a-previously-installed-browser-companion).

One shared extension for Firefox (Manifest V2) and for Chrome, Edge, Brave and Chromium
(Manifest V3), on Windows, Linux and macOS. Safari is not supported yet
(see the v0.2.0 compatibility notes).

Reports, per tab, which host names the browser loaded and from which server address, to the
Trinetra app on this computer (native messaging). No URLs, paths, query strings,
cookies, titles or page content; private windows are excluded.

## Install

1. In Trinetra: About → *Show the welcome guide* → **Allow browsers to connect**. This
   registers the small helper (`trinetra-browser-host`) for the current user only: on Windows in
   `HKCU\Software\…\NativeMessagingHosts\trinetra`; on Linux and macOS as `trinetra.json` in
   each browser's per-user native messaging folder. The helper reaches the app through a socket
   in a folder only you can open.
2. Build the extension folders: `powershell -ExecutionPolicy Bypass -File build.ps1` (Linux,
   macOS: `sh build.sh`) →
   `dist\firefox` and `dist\chromium` (one shared `companion.js`; the app does all attribution).
3. Firefox: install the signed `.xpi` (below). For development: `about:debugging` → *Load Temporary
   Add-on…* → `dist\firefox\manifest.json` (removed when Firefox restarts).
4. Chrome, Edge, Brave, Chromium: open `chrome://extensions` (`edge://extensions`, `brave://extensions`) →
   *Developer mode* → *Load unpacked* → `dist\chromium`. The manifest's public key fixes the ID
   `hpihkdnccobogdkjdecplgbceiolknjm`, which the helper allows. Unpacked extensions stay installed
   across restarts; the Chrome Web Store / Edge Add-ons are needed only for one-click installs.

## Permanent installation: signing is required

Release and Beta Firefox install only extensions signed by Mozilla; an unsigned extension can
only be loaded temporarily as above. Options:

- **Self-distributed (unlisted) signing — recommended.** Needs a free Mozilla account. Create API
  credentials at addons.mozilla.org → Developer Hub → *Manage API Keys*, then in this folder run
  `sign-firefox.ps1` (reads `AMO_JWT_ISSUER` / `AMO_JWT_SECRET` from the environment). The package
  passes `web-ext lint` with no errors or warnings.
  Mozilla signs it after an automated review (a manual review is possible); the result is a
  `.xpi` in `web-ext-artifacts/`. Install it from `about:addons` → gear → *Install Add-on From
  File…*. It stays installed across restarts. Each new version must be signed again with a
  higher `version` in `manifest.json`. The extension ID (`companion@trinetra.app`) must
  not change, or the native host's `allowed_extensions` must be updated.
- **Firefox Developer Edition, Nightly or unbranded builds** can set
  `xpinstall.signatures.required` to `false` in `about:config` and install the unsigned folder
  zipped as `.xpi`. This setting has no effect in release Firefox (including the Microsoft Store
  version).
- **Enterprise policy** (`ExtensionSettings` with `installation_mode: force_installed`) can install
  it automatically for every profile, but release Firefox still requires the file to be signed.

Signing uploads the extension's source files to Mozilla; it doesn't involve any user data.
