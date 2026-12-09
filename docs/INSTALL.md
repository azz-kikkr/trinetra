# Installing Trinetra

The public beta is [v0.4.0-rc.1](https://github.com/azz-kikkr/trinetra/releases/tag/v0.4.0-rc.1).
The stable release, marked *Latest* on GitHub, is
[v0.2.0](https://github.com/azz-kikkr/trinetra/releases/tag/v0.2.0); its files are named
`Trinetra_0.2.0_…` and install the same way.
What each platform supports and how it was validated: [`COMPATIBILITY.md`](COMPATIBILITY.md).

| Platform | Download | Status |
|---|---|---|
| Windows 10/11 x64 | `Trinetra_0.4.0-rc.1_x64-setup.exe`, portable `Trinetra_0.4.0-rc.1_x64-portable.zip` | Beta: every view used on one Windows 11 laptop |
| Linux x64 (Ubuntu 24.04 and similar) | `Trinetra_0.4.0-rc.1_amd64.deb`, `Trinetra_0.4.0-rc.1_amd64.AppImage` | Beta: collectors validated on a real machine; desktop session not yet tested |
| macOS 12+ | `Trinetra_0.4.0-rc.1_aarch64.dmg` (Apple Silicon), `Trinetra_0.4.0-rc.1_x64.dmg` (Intel) | Experimental: CI virtual machines only (Intel build not launched); not signed or notarized |

## Verify the download

Every file is listed in `SHA256SUMS.txt` on the release page.

- **Windows (PowerShell):** `Get-FileHash .\Trinetra_0.4.0-rc.1_x64-setup.exe -Algorithm SHA256`
- **Linux:** `sha256sum -c SHA256SUMS.txt --ignore-missing`
- **macOS:** `shasum -a 256 Trinetra_0.4.0-rc.1_aarch64.dmg`

Compare the result with the line for that file. None of the packages is code-signed.

## Windows

1. Install **Npcap** from [npcap.com](https://npcap.com/#download). Trinetra cannot bundle it; the
   default options are fine. (If Wireshark is installed, you already have it.)
2. Run `Trinetra_0.4.0-rc.1_x64-setup.exe`. It installs for your account only, into
   `%LOCALAPPDATA%\Trinetra`, without administrator rights. SmartScreen may warn that the
   publisher is unknown, because the installer is not code-signed: choose *More info → Run anyway*.
3. Start Trinetra. A short guide checks capture.

The interface uses the Microsoft Edge WebView2 Runtime, included in Windows 11. On Windows 10
the installer downloads it if it is missing.

**Portable:** unzip `Trinetra_0.4.0-rc.1_x64-portable.zip` anywhere and run `trinetra.exe`. It
still needs Npcap, and stores its data in the same per-user folder as the installed app.

**Upgrading:** run the new installer. History is kept.

**Exact identification of very short connections** needs kernel events (ETW), which Windows only
allows to administrators: right-click Trinetra → *Run as administrator*. Everything else works
without it.

**Uninstall:** *Settings → Apps → Installed apps → Trinetra → Uninstall*. History stays in
`%LOCALAPPDATA%\app.trinetra.desktop` until you delete that folder (or use *History → Delete all
history* first). If you used the retired browser companion, see
[Removing a previously installed browser companion](#removing-a-previously-installed-browser-companion).

## Linux (x64)

1. `sudo apt install ./Trinetra_0.4.0-rc.1_amd64.deb`
2. `sudo usermod -aG trinetra-capture $USER`, then sign out and back in.
3. Start Trinetra from the application menu. Do not run it with `sudo`: it never needs root.

The package installs two small helpers in `/usr/lib/trinetra/`. Only members of
`trinetra-capture` can run them, and they hold the only privileges: `trinetra-capture`
(`CAP_NET_RAW`) and `trinetra-ebpf` (`CAP_BPF`, `CAP_PERFMON`). Exact app identification needs a
kernel with BTF (`ls /sys/kernel/btf/vmlinux`), standard on Ubuntu, Debian and Fedora.
Traceroute needs the `traceroute` package.

**AppImage:** runs without installing (`chmod +x`, then run it), but packet capture needs the
DEB's helpers, because an AppImage cannot carry file capabilities.

**Uninstall:** `sudo apt remove trinetra` removes the app and helpers;
`sudo apt purge trinetra` also deletes the `trinetra-capture` group. History stays in
`~/.local/share/app.trinetra.desktop` until you delete it. If you used the retired browser companion, see
[Removing a previously installed browser companion](#removing-a-previously-installed-browser-companion).

## macOS 12+ (Apple Silicon) — experimental

1. Open the DMG and drag Trinetra to Applications.
2. Allow packet capture once, then sign out and back in:
   `sudo sh /Applications/Trinetra.app/Contents/Resources/capture-access.sh install`
   This gives the `access_bpf` group read access to the capture devices, the arrangement
   Wireshark's ChmodBPF uses. If ChmodBPF is installed, this is already done.
3. The app is **not signed or notarized**. Open it once, then allow it in
   *System Settings → Privacy & Security → Open Anyway*. Do not disable Gatekeeper or SIP.

Intel Macs: use `Trinetra_0.4.0-rc.1_x64.dmg`. It is cross-compiled and hasn't been launched on
an Intel Mac yet; reports welcome.

**Uninstall:** `sudo sh /Applications/Trinetra.app/Contents/Resources/capture-access.sh uninstall`,
then drag Trinetra to the Bin. History stays in
`~/Library/Application Support/app.trinetra.desktop`.

## Removing a previously installed browser companion

The browser companion is retired as of v0.3.0 and no longer shipped. Trinetra v0.3.0 removes
the browser registration an earlier version made for your account the first time it starts.
Remove the extension itself from each browser:

- **Firefox:** `about:addons` → find *Trinetra Companion* → *Remove*. (A temporary add-on is
  already gone after a restart.)
- **Chrome, Edge, Brave, Chromium:** open the extensions page (`chrome://extensions`,
  `edge://extensions`, `brave://extensions`) → *Trinetra Companion* → *Remove*.

If Trinetra is no longer installed, delete the registration by hand (only Trinetra's entries):

- **Windows** (registry, current user): the `trinetra` key under
  `HKCU\Software\Mozilla\NativeMessagingHosts`, `HKCU\Software\Google\Chrome\NativeMessagingHosts`,
  `HKCU\Software\Microsoft\Edge\NativeMessagingHosts` and
  `HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts`.
- **Linux:** `trinetra.json` in `~/.mozilla/native-messaging-hosts/`,
  `~/.config/google-chrome/NativeMessagingHosts/`, `~/.config/microsoft-edge/NativeMessagingHosts/`,
  `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/` and
  `~/.config/chromium/NativeMessagingHosts/`.
- **macOS:** `trinetra.json` in these folders under `~/Library/Application Support/`:
  `Mozilla/NativeMessagingHosts/`, `Google/Chrome/NativeMessagingHosts/`,
  `Microsoft Edge/NativeMessagingHosts/`, `BraveSoftware/Brave-Browser/NativeMessagingHosts/` and
  `Chromium/NativeMessagingHosts/`.
