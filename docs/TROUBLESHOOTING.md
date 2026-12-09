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
(TLS or QUIC server name). Names from DNS answers are *inferred*.
Encrypted DNS and Encrypted Client Hello hide names entirely; such traffic is *not identified*
rather than guessed.

## "Not recording since…" or a gap after changing network or VPN
Trinetra records the interface that carries your default route. When Wi-Fi, Ethernet or a VPN
changes that route, it switches to the new interface within about 4 seconds, and the sidebar
shows the gap (from, to, and why) for 30 minutes. Apps and services aren't recorded during a
gap; interface totals in *History → Bandwidth* keep counting. Gaps are listed for the current
session only.

Some VPN adapters can't be captured by Npcap or libpcap. Trinetra then shows "Can't capture on …"
and retries every 5 seconds. Traffic inside the tunnel is still counted by interface totals, and
its outer, encrypted packets are recorded on the physical interface when the VPN routes only
some traffic.

## Bindu or the planet look plain, or the planet is a flat map
The Living Earth needs WebGL. Without it (no GPU acceleration, remote desktop, some virtual
machines) Networks shows the flat world map with the same figures. On a software renderer the
planet is shown but doesn't spin on its own. *Lighter drawing* (in Bindu's tools and under the
planet) draws fewer filaments, stops the eye's rays and halves the glow; Trinetra turns it on by
itself when frames take too long. Reduced motion in your system settings stops the spin and
the eye's animation.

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
