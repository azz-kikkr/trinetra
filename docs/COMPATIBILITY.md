# Platform compatibility (v0.4.0-rc.1, public beta)

> v0.4.0-rc.1 is the public beta; v0.2.0 is the stable release. The capture, attribution and browser rows below were
> validated on v0.2.0 and are carried over. Later features are listed under
> [v0.3 surfaces](#v03-surfaces), [Trinetra Glance](#trinetra-glance) and
> [v0.4 surfaces](#v04-surfaces), and are **not validated** until stated otherwise. Open
> issues: [KNOWN-ISSUES.md](KNOWN-ISSUES.md). Release-gate checks:
> [VALIDATION-v0.4.md](VALIDATION-v0.4.md).

**Release status:** Windows **stable** · Linux **beta** · macOS **experimental**. The browser
companion is retired as of v0.3.0 ([below](#browser-companion-retired)).

**Validated** = exercised on a real system with real traffic and checked. **Limited** = works,
with the limitation stated. **Not validated** = implemented and built, but not yet exercised on
that platform. **Unavailable** = not provided. Compiling is not validation.

Validation sources:
- **Windows**: the founder's Windows 11 laptop (live end-to-end test and daily use of v0.1.0).
- **Linux**: (1) a real Ubuntu 24.04.5 machine (kernel 6.8, Wi-Fi, no IPv6 route), with the DEB
  installed and the tests run over SSH as an ordinary member of `trinetra-capture`; (2) the
  Ubuntu 24.04 GitHub-hosted VM (kernel 7.0). Both are headless: the collectors were validated,
  the desktop window was not used on a real desktop session. The real machine ran a v0.2.0
  development build. The two helper fixes made after it (the eBPF close event's source port, and
  helpers exiting with the app) were validated on the CI VM with the release build.
- **macOS**: macOS 15 Apple Silicon GitHub-hosted VM, real network, run as an ordinary user. No
  interactive testing on a real Mac yet.

| Capability | Windows 10/11 x64 | Linux (Ubuntu 24.04 x64) | macOS 12+ (Apple Silicon; Intel x86_64 builds not validated) |
|---|---|---|---|
| Live traffic per app | Validated | Validated (real machine, CI VM) | Validated (CI VM) |
| Interface monitoring | Validated: default-route interface only | Validated (CI VM): default-route interface only | Validated (CI VM): default-route interface only |
| Process attribution, socket table | Validated | Validated (CI VM): own user's processes only | Validated (CI VM): own user's processes only |
| Process attribution, kernel-confirmed | Validated: ETW, only when started as administrator | Validated (real machine, CI VM): eBPF, outgoing TCP only; UDP and incoming connections use the socket table | Unavailable: no supported kernel event source without a system extension |
| Short-lived connections | Limited: needs administrator rights (ETW) | Validated (real machine, CI VM): outgoing TCP; short UDP exchanges show as unidentified | Limited: may show as unidentified |
| Service attribution (DNS, TLS SNI, QUIC) | Validated | Validated (real machine, CI VM) | Validated (CI VM) |
| ASN intelligence (offline DB-IP Lite) | Validated | Validated (real machine, CI VM) | Validated (CI VM) |
| BGP information, RPKI (RIPEstat, on request) | Validated | Not validated (platform-independent code) | Not validated (platform-independent code) |
| Traceroute (on request) | Validated: `tracert` | Not validated: needs the `traceroute` package | Not validated: system `traceroute` |
| Historical usage | Validated | Validated (real machine, CI VM): written and read back | Validated (CI VM): written and read back |
| IPv4 and IPv6 | Validated | IPv4 validated; IPv6 not validated (no IPv6 route on either test machine) | IPv4 validated (CI VM); IPv6 not available on the runner |
| Capture privileges | Npcap, installed by the user; the app runs as a normal user | `trinetra-capture` helper holds only `CAP_NET_RAW`; `trinetra-ebpf` only `CAP_BPF` and `CAP_PERFMON`. Both are limited to members of the `trinetra-capture` group; the app holds none | Read access to `/dev/bpf*` for the `access_bpf` group (ChmodBPF pattern), set up once with `capture-access.sh` |
| Packages (portable zip, Intel DMG) | NSIS installer and a **portable zip** (`trinetra.exe`, README) built by CI; portable not validated | DEB and AppImage as in v0.2, plus the tray library dependency | DMG for Apple Silicon and for Intel x86_64 (cross-compiled on the Apple Silicon runner); Intel build not launched anywhere yet |
| Packages | NSIS installer (per user) validated: the CI-built installer upgraded v0.1.0 in place on the founder's laptop, keeping history | DEB validated: installed on a clean CI VM, which checked the group, 0750 ownership and capabilities, and launched the installed app. AppImage built, not validated; capture needs the DEB's helpers | DMG / .app built; app launched on the CI VM; **not signed or notarized** |
| Interface | Validated | Rendered by the installed DEB on a virtual display (CI VM); not tested on a real desktop session | Rendered on the CI VM's desktop session |

## v0.3 surfaces

The interface is the same web UI on every platform; the data comes from the same backend.
**Validated (Windows)** = exercised in the installed RC on the founder's Windows 11 laptop with
real traffic. Linux and macOS: built and launched by CI only (the CI live jobs cover capture,
attribution and history, not these pages), so they are **not validated** there yet.

| Surface | Windows | Linux | macOS |
|---|---|---|---|
| Network Metro (home) | Validated: apps → services → networks, observed / inferred / unknown, overflow groups, click-through | Not validated | Not validated |
| Packet River | Validated: per-app lanes, 10 s–24 h, longer ranges from 5-minute history (stated), filters, interval details | Not validated | Not validated |
| Internet Atlas, offline (map, countries, ASNs, prefixes) | Validated | Not validated | Not validated |
| Atlas, on request: RDAP, WHOIS, DNS, RIPEstat routing, routing history, AS neighbours, traceroute | Validated: RDAP (1.1.1.1 → APNIC, abuse contact), RIPEstat routing and RPKI; WHOIS, DNS, neighbours by the live test; routing history can time out (15 s) for large networks | Platform-independent code, not validated | Platform-independent code, not validated |
| Packet Laboratory, header investigation | Validated: 460 packets decoded, 0 dropped; DNS, TLS, QUIC, TCP flags and options; payload discarded (unit-tested) | Not validated: packets arrive through the capture helper, as for monitoring | Not validated |
| Full capture, rotation, limits | Validated: 1 MiB segments rotated inside a 3 MiB ring during a 10 MB download; saving beyond the saved-captures limit refused with a reason; files read by TShark 4.6 | Not validated | Not validated |
| Wireshark / TShark integration | Validated: TShark detected and used (dissection, conversations) | Not validated | Not validated |
| IPv6 | Not validated: no IPv6 route on the test network (unit tests cover IPv6 decoding) | Not validated | Not validated |
| Loopback traffic | Not captured on any platform (default-route interface only) | Same | Same |

Measured overhead on the founder's laptop (16 cores, installed RC, 60 s each): backend about
1.3 s of CPU per minute and 44 MiB; whole app with Metro open 21% of one core, River 23%,
Packets 28% (each mostly the web view), closed to the tray with the HUD 2.8%. Capture queue
drops: 0 during the tests. With whole-frame capture (snapshot length 65535, needed for packet
evidence) a 10 MB download showed frames above the MTU: Windows receive offload coalesces
segments before capture.

## v0.4 surfaces

| Feature | Windows | Linux | macOS |
|---|---|---|---|
| Bindu, Sigils (Apps), Services field, Living Earth (Networks) | Validated on one laptop: RTX 4080, and the Radeon 780M integrated GPU | Built; launches in CI; not used on a real desktop | Built; launches in CI (Apple Silicon); not used on a real Mac |
| No drawing or polling while minimized, hidden or in the tray | Validated | Not validated | Not validated |
| Capture follows a change of default route, with gaps recorded | **Not validated** (no route change tested) | **Not validated** | **Not validated** |
| IPv6 evidence parsing | Automated tests only | Automated tests only | Automated tests only |

## Bandwidth accounting (interface counters)

| | Windows | Linux | macOS |
|---|---|---|---|
| Counter source | `GetIfTable2`, 64-bit; NDIS filter rows skipped | `/sys/class/net/*/statistics`; slaves of a physical master (e.g. Hyper-V VF) excluded | `NET_RT_IFLIST2` `if_data64` |
| End-to-end live test (collector → store → report vs independent counter readings) | Validated on the founder's laptop: report equal to the counter delta to the byte (20.5 MB run) | CI VM: see the rc.3 release notes | CI VM: see the rc.3 release notes |
| Restart recovery | Validated: 20 MB downloaded while closed recovered as 20,154,144 B (OS: 20,117,634 B quit→relaunch, 20,380,073 B quit→first sample) | Unit-tested only | Unit-tested only |
| Reboot, sleep, clock change, counter reset | Unit-tested (engine), not exercised on a machine | Same | Same |
| Start at login | Implemented (per-user Run entry); not exercised across a real login | Implemented (XDG autostart); not exercised | Implemented (LaunchAgent); not exercised |
| Overhead | 1.16 s CPU per minute for the whole backend in the tray, 43 MiB (unchanged from before accounting); database about 0.6 MB after the tests | Not measured | Not measured |

## Trinetra Glance

**Single instance.** Opening Trinetra again brings the running instance's window forward, or
recreates it if it was closed to the tray. It never starts a second copy. Only one process per
user records history and bandwidth: the instance holding an OS lock on `writer.lock` in the data
folder, which the OS releases on exit or crash. Windows was validated on the founder's laptop and
runs in CI: 20 relaunches, 5 simultaneous cold starts, close and minimize then relaunch, a login
start while running, crash-stop and Quit then relaunch. Linux has a CI check with 3 relaunches of
the installed DEB. macOS is compiled only.

Tray / menu-bar graph, flyout, pinned widget, HUD, global hotkey and close-to-tray. All use
standard window mechanisms only (frameless, always-on-top, skip-taskbar windows; the OS tray
API). Nothing is injected into Explorer, games or other processes, and no graphics API is hooked.

| Capability | Windows 10/11 | Linux | macOS |
|---|---|---|---|
| Tray / menu-bar icon with live mini graph | Implemented; the icon is created, but its rendering wasn't visually checked (Windows 11 places new icons in the overflow area) | Implemented, not validated: needs a StatusNotifier/AppIndicator host (KDE, Xfce, Cinnamon, MATE, Ubuntu's GNOME; stock GNOME only with the AppIndicator extension) | Implemented, not validated: menu-bar extra, template image (follows light/dark menu bar) |
| Tooltip with download/upload rates | Implemented, not validated | Unavailable: AppIndicator has no tooltips (rates are in the flyout) | Implemented, not validated |
| Flyout on tray click | Opened and dismissed with the hotkey and Esc on the founder's laptop; tray click not exercised | Limited: AppIndicator reports no clicks; a click opens the menu, *Show Glance* opens the flyout | Implemented, not validated: opens below the icon |
| Pinned widget (always on top, draggable, remembered position) | Validated on the founder's laptop: live rates, 60 s graph, today's totals; position remembered | Implemented, not validated: always-on-top and position depend on the window manager (Wayland compositors may ignore both) | Implemented, not validated |
| HUD (always on top, draggable, remembered position) | Validated on the founder's laptop (restored at start-up); covered by exclusive-fullscreen games (borderless-windowed games show it) | Implemented, not validated: as the widget | Implemented, not validated: not shown over other apps' native fullscreen spaces |
| Global hotkey (default Ctrl+Alt+Shift+T, configurable) | Validated on the founder's laptop: toggles the flyout | Limited, not validated: uses X11 key grabs; in Wayland sessions it may work only while an XWayland window has focus, or not at all | Implemented, not validated: Cmd+Option+Shift+T |
| Close to tray (no renderer kept while closed) | Validated on the founder's laptop: the main web view is destroyed, monitoring continues (2.8% of one core, HUD open), reopening lands on the requested section | Implemented, not validated: only when a tray host is detected; otherwise closing quits | Implemented, not validated; clicking the Dock icon reopens the window |

Notes:
- Closing the main window destroys its web view; capture, history and the tray graph continue in
  the backend. The first time, a short message says Trinetra keeps monitoring in the tray.
  *Quit Trinetra* (tray menu or flyout) exits and stops the capture helpers.
- The tray graph shows the last ~28 seconds, newest on the right, scaled to the visible peak
  (minimum scale 4 KB/s). Columns without a measurement stay blank; paused monitoring shows a
  pause sign and an unavailable capture a dotted line, never a flat zero graph.
- The hotkey and window positions are stored in `glance.json` in the app's local data folder. A
  shortcut another application already holds is reported in the settings, not silently ignored.
- On Linux the tray icon image is written to a private temporary folder (one file at a time,
  replaced on change), because AppIndicator loads icons from files.

## Platform notes

### Linux
- Without group membership the app still starts. It shows how to enable capture and never asks
  to run as root.
- With eBPF, an outgoing TCP connection is confirmed from its establishment for about 30 seconds
  and again when it closes. Long-lived flows in between fall back to the socket table (inferred).
- Without eBPF (helper missing or without its capabilities), attribution falls back to the
  socket table and the app says so. Without group membership, capture is off and the app shows
  why. Both were checked on the CI VM.
- UDP and incoming connections are matched only through the socket table, so a DNS lookup that
  finishes before the next table read shows as unidentified traffic (its service and network
  are still shown).
- Loopback traffic is not captured: only the default-route interface is monitored.
- Overhead measured on the real machine during a quiet minute: the app about 1.4 s of CPU per
  minute (about 2% of one core) and 53 MiB resident; each of the two capture helpers about
  0.5 s per minute and 11 MiB; the eBPF helper under 0.1 s and 3 MiB. A 50 MB download at
  30 MB/s was counted at 1.047 times its payload size (packet headers are included).
- Quitting the app stops its helpers; a helper whose app has gone also exits by itself
  (checked on the CI VM).
- Requires kernel BTF (`/sys/kernel/btf/vmlinux`), which Ubuntu, Fedora and Debian kernels
  provide.
- Firefox installed as a snap reaches the native host through the WebExtensions portal.
- Network namespaces, VPN and virtual interfaces are not captured separately.

### macOS
- Process attribution uses the socket list for the user's own processes. Exact kernel
  attribution would need a Network Extension, which needs Apple entitlements and a separately
  approved system extension. It is not implemented.
- Two DMGs: `aarch64` (Apple Silicon) and `x64` (Intel, macOS 12+). Download the one matching
  *About This Mac → Chip/Processor*. The Intel build is cross-compiled and has not been launched
  on an Intel Mac.
- The app is not signed or notarized: Gatekeeper blocks the first launch until it is allowed in
  *System Settings → Privacy & Security*. Signing and notarization need an Apple Developer
  Program membership (USD 99/year).

## Browser companion: retired

The optional Firefox / Chromium companion extension and its native-messaging host are retired
as of v0.3.0. They are no longer shipped, the app no longer listens for them (unless a developer
sets `TRINETRA_BROWSER_COMPANION=1`), and the welcome guide no longer offers them. On first
start, v0.3.0 removes the native-messaging registration an earlier version made for the current
user. The browser tests (`browser_host_live`, `browser_end_to_end_live`) are no longer release
requirements; their last results are in the v0.2.0 version of this document. Shortly before
retirement, the Linux real-browser test had started failing on GitHub's Ubuntu runner after a
runner image and Firefox 161 update (the unchanged v0.2.0 code failed the same way); that was
not investigated further. Browser traffic is now named from network evidence only (DNS, TLS and
QUIC server names, addresses and ASNs); what can't be confirmed is shown as *inferred* or *not
identified*. Removal steps: [INSTALL.md](INSTALL.md#removing-a-previously-installed-browser-companion).
The source remains in `browser/` and in the project history.
