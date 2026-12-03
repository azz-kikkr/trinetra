# Platform compatibility (v0.3.0-rc.1)

> v0.3.0-rc.1 is a release candidate. The capture, attribution and browser rows below were
> validated on v0.2.0 and are carried over until the consolidated v0.3 validation; new v0.3
> features are listed under [Trinetra Glance](#trinetra-glance) and are **not validated** until
> stated otherwise.

**Release status:** Windows **stable** · Linux **beta** · macOS **experimental**. Browser
companion: Firefox, Chrome, Edge, Brave and Chromium, installed manually (not in stores yet);
Safari not supported.

**Validated** = exercised on a real system with real traffic and checked. **Limited** = works,
with the limitation stated. **Not validated** = implemented and built, but not yet exercised on
that platform. **Unavailable** = not provided. Compiling is not validation.

Browser checks use `browser_end_to_end_live`: a real browser with a temporary profile, the
companion, the native host and the app's listener. They also check that reports are never
applied to another browser.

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
| Browser companion | See [Browser companion by platform](#browser-companion-by-platform) | See below | See below |
| ASN intelligence (offline DB-IP Lite) | Validated | Validated (real machine, CI VM) | Validated (CI VM) |
| BGP information, RPKI (RIPEstat, on request) | Validated | Not validated (platform-independent code) | Not validated (platform-independent code) |
| Traceroute (on request) | Validated: `tracert` | Not validated: needs the `traceroute` package | Not validated: system `traceroute` |
| Historical usage | Validated | Validated (real machine, CI VM): written and read back | Validated (CI VM): written and read back |
| IPv4 and IPv6 | Validated | IPv4 validated; IPv6 not validated (no IPv6 route on either test machine) | IPv4 validated (CI VM); IPv6 not available on the runner |
| Capture privileges | Npcap, installed by the user; the app runs as a normal user | `trinetra-capture` helper holds only `CAP_NET_RAW`; `trinetra-ebpf` only `CAP_BPF` and `CAP_PERFMON`. Both are limited to members of the `trinetra-capture` group; the app holds none | Read access to `/dev/bpf*` for the `access_bpf` group (ChmodBPF pattern), set up once with `capture-access.sh` |
| Packages (v0.3) | NSIS installer and a **portable zip** (`trinetra.exe`, `trinetra-browser-host.exe`, README) built by CI; portable not validated | DEB and AppImage as in v0.2, plus the tray library dependency | DMG for Apple Silicon and for Intel x86_64 (cross-compiled on the Apple Silicon runner); Intel build not launched anywhere yet |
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

## Trinetra Glance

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

### Safari: blocked
Safari can't use the Firefox/Chromium companion unchanged:
1. A Safari Web Extension must ship inside a signed macOS app. Its native messaging goes to that
   app's extension handler, not to a registered stdio host. Reaching the Trinetra app needs an
   App Group entitlement, which needs an Apple Developer Program team ID.
2. The companion's core evidence is the server address of each request (`webRequest`
   `details.ip`). Developer reports indicate Safari does not provide it. This has to be confirmed
   on a real Mac before a Safari companion could be designed.
3. There is no real Mac to validate on yet.

What it needs: an Apple Developer Program membership (paid; not created without approval) and
interactive access to a Mac.

## Browser companion by platform
One shared companion: the same extension code for every browser, a Firefox and a Chromium
manifest, and one native host. **Tested** means `browser_end_to_end_live` passed: a real
browser with a temporary profile, the unpacked companion, native messaging registration, the
native host, and the app's listener. The test also checks that the report is attributed only
to the browser that made it. Branded Chrome, Edge and Brave ignore `--load-extension`, so the
test loads the unpacked companion over DevTools (`browser/test/cdp-launch.mjs`), as a developer
would load it from *Load unpacked*.

| Browser | Windows 10/11 | Linux | macOS |
|---|---|---|---|
| Firefox | Tested: Firefox 161 (Microsoft Store build), founder's laptop | Tested: Firefox 161 (CI VM, virtual display) | Tested: Firefox (CI VM) |
| Google Chrome | Tested: Chrome 158, founder's laptop | Tested: Chrome (CI VM, virtual display) | Tested: Chrome (CI VM) |
| Microsoft Edge | Tested: Edge 158, founder's laptop | Tested: Edge (CI VM, virtual display) | Tested: Edge (CI VM) |
| Brave | Tested: Brave 158, founder's laptop | Implemented, not tested (not available on the test machines) | Implemented, not tested |
| Chromium | Tested: Chrome for Testing 158 (reports as Chromium) | Tested: Chrome for Testing 158 (CI VM) | Tested: Chrome for Testing (CI VM) |
| Safari | n/a | n/a | Unavailable (see Safari below) |

For every browser above except Safari:
- **Implemented and built:** yes. CI builds both extension folders (`browser/build.sh`) and the native host on all three platforms.
- **Signed:** no. The Firefox add-on is not yet signed by Mozilla, so release Firefox loads it only as a temporary add-on. Chromium-engine browsers load the unpacked folder in developer mode.
- **Available through an official store:** no (see store distribution below).
- **Available through manual installation:** yes, as an unpacked or temporary extension (README, *Browser companion*). The app labels it as unpacked.

Reconnection (`browser_host_live`, all three platforms): the native host stays up while the app
isn't running and reaches the app once it starts. Reports made while the app was absent are
dropped, not queued. If the browser ends the host, the companion starts a new one within 10
seconds; that path is implemented but not exercised by a test. The tests use fresh browser
profiles, not a profile in daily use.

## Browser companion limits (all platforms)
- Requests a browser makes while it is still starting, before the companion's background script
  runs, are not reported (seen with Chromium's Manifest V3 service worker on macOS). Those
  connections fall back to DNS and TLS evidence.
- Per-tab byte counts are not exact: browsers share connections between tabs (HTTP/2, HTTP/3),
  so shared bytes are shown as shared.

## Browser store distribution
| Store | Status | Requirement |
|---|---|---|
| Mozilla Add-ons (unlisted signing) | Prepared (`sign-firefox.ps1`, passes `web-ext lint`); not published | Free AMO account and API keys from the founder |
| Chrome Web Store (also serves Brave) | Not published | Developer registration, USD 5 one-time fee (needs approval) |
| Microsoft Edge Add-ons | Not published | Free Partner Center developer account |
| Safari | Blocked | See above |

Until then, extensions are installed unpacked (Chromium browsers, developer mode) or as a
temporary add-on (Firefox). The app labels them as such.
