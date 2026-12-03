# Troubleshooting

If something here doesn't match what you see, please
[open an issue](https://github.com/azz-kikkr/trinetra/issues/new/choose) with your platform,
version and the message shown in the app. Remove addresses, host names and other private data
from screenshots and logs.

## No traffic appears

**Windows — "Npcap is not installed".** Install Npcap from [npcap.com](https://npcap.com/#download)
and reopen Trinetra. If Npcap is installed but nothing appears, reinstall it with the default
options. The *Restrict Npcap driver's access to Administrators only* option must stay **off**, or
only an administrator can capture.

**Linux — capture is off and the app asks you to join `trinetra-capture`.**
Run `sudo usermod -aG trinetra-capture $USER`, then sign out and back in (a new terminal is not
enough). Check with `id -nG | grep trinetra-capture`. The app shows the same message when the
helpers are missing, which is the case with the AppImage alone: install the DEB.

**macOS — "macOS allows packet capture only to members of the access_bpf group".**
Run `sudo sh /Applications/Trinetra.app/Contents/Resources/capture-access.sh install`, then sign
out and back in.

**Traffic over a VPN or a second network adapter is missing.** Trinetra captures only the
adapter that carries the default route. Loopback, virtual adapters and other interfaces are not
captured separately.

## Many connections show as "Unidentified apps"

Some connections end before Trinetra can match them to an app.

- **Windows:** without administrator rights, apps are matched through Windows' list of open
  connections. Start Trinetra as administrator for exact identification of very short
  connections (kernel network events).
- **Linux:** outgoing TCP is identified exactly through eBPF. If the app says eBPF is unavailable,
  check that you're in `trinetra-capture` and that `/sys/kernel/btf/vmlinux` exists. UDP (for
  example a quick DNS lookup) and incoming connections are matched through the socket list and
  may stay unidentified; their service and network are still shown.
- **macOS:** apps are matched through the socket list only, so very short connections may stay
  unidentified.
- **Other users' apps** (and, on Linux and macOS, system services running as another user) can't
  be identified by a normal account.

## A service is shown as "inferred" or "not identified"

Expected. Trinetra shows *seen in the connection* only when the name was in the traffic itself
(TLS or QUIC server name). Names from DNS answers or the browser companion are *inferred*.
Encrypted DNS and Encrypted Client Hello hide names entirely; such traffic is *not identified*
rather than guessed. The browser companion improves naming for browser traffic.

## Browser companion doesn't connect

1. Make sure you clicked *Allow browsers to connect* in Trinetra (About → *Show the welcome
   guide*), and that Trinetra is running.
2. Load the extension folder that matches the browser: `chromium` for Chrome, Edge, Brave and
   Chromium; `firefox` for Firefox.
3. **Firefox:** temporary add-ons are removed when Firefox restarts. Load it again from
   `about:debugging`.
4. **Chromium browsers:** the extension ID must be `hpihkdnccobogdkjdecplgbceiolknjm` (shown on
   the extensions page). A different ID means the folder was modified; download it again.
5. Reports start once the extension is running. Requests made while the browser is still
   starting may not be reported.
6. Private and incognito windows are never reported, by design.

## Routing lookup or traceroute fails

Both need internet access. Routing lookups contact RIPEstat (`stat.ripe.net`); a firewall or
proxy may block them. On Linux install the `traceroute` package. Some networks drop traceroute
probes, so hops can show as no reply.

## Windows: SmartScreen blocks the installer

The installer isn't code-signed. Check its hash against `SHA256SUMS.txt`
([how](INSTALL.md#verify-the-download)), then choose *More info → Run anyway*.

## macOS: "Trinetra can't be opened"

The app isn't signed or notarized. Open it once, then go to *System Settings → Privacy &
Security* and choose *Open Anyway*. Don't disable Gatekeeper or SIP.

## Linux: the window is blank or doesn't open

Trinetra uses WebKitGTK. On a DEB install, `sudo apt install libwebkit2gtk-4.1-0` covers a
missing library. Running the app under `sudo` is not supported and isn't needed. The Linux
desktop session hasn't been widely tested yet, so please report what you see, including your
desktop environment and whether it's Wayland or X11.

## No tray icon, or closing the window quits (Glance)

- **Linux:** the tray needs a StatusNotifier/AppIndicator host. KDE, Xfce, Cinnamon, MATE and
  Ubuntu's GNOME have one; stock GNOME needs the *AppIndicator and KStatusNotifierItem Support*
  extension. Without a tray, closing the window quits, as in earlier versions.
- **Windows 11:** new tray icons go into the overflow area (^). Drag Trinetra's icon onto the
  taskbar to keep it visible.
- **The hotkey does nothing:** another app may already use it. Trinetra reports this in its
  Glance settings; choose another shortcut. On Wayland, global hotkeys may not work.
- The HUD and widget can't appear over exclusive-fullscreen games. Use borderless-windowed mode.

## Packet Laboratory shows no packets

- Nothing is kept per packet in *Everyday* mode. Switch to *Header investigation* or start a
  *Full packet capture*. Packets from before that can't be shown.
- A capture filter that matches nothing hides everything. Clear it.
- If the status bar shows drops, the capture buffer or Trinetra's queue was full during a burst.
  The counts are shown; nothing is invented to fill the gap.
- Full capture stops by itself at its duration limit, or when free disk space falls below the
  limit. The status bar says why.

## Trinetra stops responding or stops updating

Please report it. Attach `diag.log` from the data folder (paths under *Resetting history*
below). It records only responsiveness anomalies, with no traffic data:

- **"main thread unresponsive"** means every Trinetra window froze;
- **"page event loop stalled"** means one page was busy;
- **"IPC call … pending"** means the backend was slow to answer;
- **"long lock hold"** means an internal lock was held for seconds;
- **"capture delivered no update"** means capture stopped (for example after sleep or a network
  change) while the interface stayed responsive.

## Resetting history

*History → Delete all history* removes saved totals. Or close Trinetra and delete the data
folder: `%LOCALAPPDATA%\app.trinetra.desktop` (Windows), `~/.local/share/app.trinetra.desktop`
(Linux), `~/Library/Application Support/app.trinetra.desktop` (macOS).
