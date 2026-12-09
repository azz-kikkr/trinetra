<p align="center">
  <img src="resources/logos/trinetra/trinetra.svg" width="112" alt="Trinetra logo">
</p>

<h1 align="center">Trinetra</h1>

<p align="center"><strong>See beyond the connection.</strong> · त्रिनेत्र</p>

Trinetra is a local-first network observatory for Windows, Linux and macOS. See which applications are
communicating, how much traffic they generate, which services they reach, and which networks
carry or host their observed destinations.

Built for curious users, developers and network engineers. No mandatory cloud service. No
account. No advertising.

> **v0.4.0-rc.1 is a release candidate for live testing.** The latest stable release is
> [v0.2.0](https://github.com/azz-kikkr/trinetra/releases/tag/v0.2.0). Features are frozen while the RC
> is validated on real machines. Help test it with the [live-testing checklist](docs/TESTING.md).
> Open issues: [docs/KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md).

**[Download](https://github.com/azz-kikkr/trinetra/releases)**

| Platform | Package | Status |
|---|---|---|
| Windows 10/11 x64 | Installer (`.exe`) or portable `.zip`; needs [Npcap](https://npcap.com/#download) | **Stable** (v0.2); v0.4 RC validated on one laptop |
| Linux x64 (Ubuntu 24.04 and similar) | `.deb`, `.AppImage` | **Beta**: capture and app identification validated on a real machine; desktop session not yet tested |
| macOS 12+ Apple Silicon and Intel | `.dmg` (`aarch64`, `x64`), not signed or notarized | **Experimental**: CI virtual machines only |

What each platform supports, and how it was validated: [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

![Bindu, the observatory](docs/screenshots/bindu-live.gif)

| | |
|---|---|
| ![Apps with sigils](docs/screenshots/apps-sigils.png) | ![Living Earth](docs/screenshots/living-earth.gif) |
| ![Services](docs/screenshots/services.png) | ![Network Metro](docs/screenshots/metro.png) |

## Why Trinetra instead of Task Manager

Task Manager tells you an app used the network. Trinetra tells you **what it talked to and who
operates it**: the services and websites it reached, the autonomous systems (ASNs) behind those
addresses, the packets themselves if you want them. It also tells you how sure it is about each
answer.

## What it does

- **Network Metro**, the home screen: a transit-map view of apps → services → destination
  networks. Line width is traffic. Moving markers mean real current activity. Solid, dotted and
  dashed lines mean observed, inferred and unknown. Click anything to investigate. A list view
  is one click away. The map shows relationships, not the physical forwarding path.
- **Bindu** (v0.4), the observatory: the third eye at the centre, your apps, services and
  networks on three rings, joined by filaments of light drawn from the same live relationships as
  Metro. The eye opens with traffic. Solid light is observed, broken light inferred, dotted
  unknown. Click a body to focus its flows; fullscreen, a table view and a lighter drawing mode
  are one key away.
- **Sigils** (v0.4): each app's icon sits in a small fractal drawn from its own last four hours of
  traffic: rhythm folds into symmetry, bursts into smoke, download is cool blue, upload ember.
  The shape changes only when the behaviour does. Apps, Services and app pages use them.
- **Living Earth** (v0.4), in Networks: a slowly turning planet with day and night, where
  countries glow with the traffic Trinetra estimated for them (country precision, offline
  DB-IP data). No arcs, no invented routes; traffic it couldn't place is counted beside it. Drag,
  zoom, pick a country. Without WebGL it falls back to the flat map.
- **Packet River**: a scrolling timeline with one lane per app, download above and upload below.
  Windows from 10 s to 24 h, filters by app, service, network and protocol, and drag-to-select
  an interval to see its connections.
- **Trinetra Glance**: a live mini-graph in the tray or menu bar, a flyout on click or hotkey,
  an optional pinned widget and an always-on-top HUD. You can check your network without opening
  the main window. Closing the window keeps monitoring in the tray.
- **Internet Atlas**: an offline world map and traffic by country and ASN. For any IP, prefix,
  ASN or domain, and only when you ask: RDAP/WHOIS registration with abuse contacts, DNS, BGP
  origin, RPKI, AS paths, routing history, AS neighbours and traceroute. See
  [`docs/INTELLIGENCE.md`](docs/INTELLIGENCE.md).
- **Packet Laboratory**: header investigation with payload discarded before storage, or full
  capture to rotating, size-limited pcap files with your consent. It has a protocol tree, a hex
  view, TCP handshake, retransmission and window analysis, display and capture filters, and
  Wireshark/TShark integration when installed. See [`docs/CAPTURE.md`](docs/CAPTURE.md).
- **Service attribution and explicit confidence**: services are named from evidence on your own
  machine (TLS and QUIC server names, DNS answers, addresses and ASNs). Every name is
  *seen*, *inferred* or *not identified*. Unknown traffic is shown as unknown, never guessed.
- **Copy anything, investigate anything**: hover any value to copy it, right-click an address or
  ASN for actions, and search with Ctrl+K.
- **Bandwidth accounting** (vnStat-style): every interface's bytes from the operating system's
  counters, recorded in the background (also at login, optionally). Daily, weekly, monthly and
  yearly totals, an internet estimate that never adds VPN or virtual adapters on top of physical
  ones, and honest labels for measured, recovered and unrecorded periods. Needs no capture and
  is kept apart from the per-app history. See [`docs/ACCOUNTING.md`](docs/ACCOUNTING.md).
- **Detailed history** of totals per app, service and network from packet capture, kept locally
  with retention you choose.

| | |
|---|---|
| ![Packet River](docs/screenshots/river.png) | ![Internet Atlas](docs/screenshots/atlas.png) |
| ![Atlas routing](docs/screenshots/atlas-routing.png) | ![Packet Laboratory](docs/screenshots/packet-lab.png) |

Glance widget and HUD:

![Glance widget](docs/screenshots/glance-widget.png) ![Glance HUD](docs/screenshots/glance-hud.png)

Screenshots are from the release candidate on Windows 11. The local address, MAC addresses and
one personal domain were redacted.

## Install

Full instructions, checksums and uninstalling: [`docs/INSTALL.md`](docs/INSTALL.md).

- **Windows:** install [Npcap](https://npcap.com/#download) (Trinetra can't bundle it), then run
  `Trinetra_0.4.0-rc.1_x64-setup.exe` (or unzip the portable `…_x64-portable.zip`). It
  installs for your account only, without administrator rights. The installer is **not code-signed**, so SmartScreen may warn about an unknown
  publisher (*More info → Run anyway*).
- **Linux:** `sudo apt install ./Trinetra_0.4.0-rc.1_amd64.deb`, then
  `sudo usermod -aG trinetra-capture $USER` and sign out and back in. The AppImage runs without
  installing, but capture needs the DEB's helpers.
- **macOS (experimental):** `…_aarch64.dmg` for Apple Silicon, `…_x64.dmg` for Intel. Drag
  Trinetra to Applications, run
  `sudo sh /Applications/Trinetra.app/Contents/Resources/capture-access.sh install` once and sign
  out and back in. The app is **not signed or notarized**: allow it once in *System Settings →
  Privacy & Security → Open Anyway*.

Verify every download against `SHA256SUMS.txt` on the release page.

## Privileges

Trinetra's interface never runs as root or administrator and holds no special privileges.

- **Windows:** capture runs as a normal user through Npcap. Without administrator rights, apps are
  matched to connections through Windows' list of open connections; very short connections may
  show as *Unidentified apps*. Started as administrator, Trinetra uses kernel network events (ETW)
  for exact attribution.
- **Linux:** two small helpers hold the only privileges, and only members of the
  `trinetra-capture` group can run them: `trinetra-capture` (`CAP_NET_RAW`, packet capture) and
  `trinetra-ebpf` (`CAP_BPF`, `CAP_PERFMON`, one read-only eBPF program reporting which process
  opened each outgoing TCP connection). Neither takes options, and each drops its capabilities
  once started. Other traffic is matched with the list of open sockets.
- **macOS:** members of the `access_bpf` group may read the packet capture devices (the same
  arrangement Wireshark uses). Apps are matched with the list of open sockets; very short
  connections may show as unidentified. macOS offers exact attribution only to signed Network
  Extensions, which Trinetra does not have.

## Browser companion: retired

The optional browser extension of v0.1–v0.2 is retired as of v0.3.0 and no longer shipped.
Services are identified from network evidence (DNS answers, TLS and QUIC server names,
addresses and ASNs), and anything Trinetra can't confirm is marked *inferred* or *not
identified*. Trinetra removes its old browser registration automatically; to remove the
extension, see [docs/INSTALL.md](docs/INSTALL.md#removing-a-previously-installed-browser-companion).
The source stays in `browser/` and in the project history.

## Privacy and local storage

Details: [`docs/PRIVACY.md`](docs/PRIVACY.md).

Everything is analysed on your computer. Trinetra has no account, telemetry or analytics. History
holds only traffic totals. Packet payloads are stored only if you start a full packet capture,
which asks for consent each time. Internet lookups happen **only when you click them**, never
for private addresses, and each button says what it sends: RDAP and WHOIS (the registry), DNS
(your configured resolver), routing (RIPEstat), traceroute (probes to the target) and the
optional City Lite download (DB-IP).

On Windows, the interface's Microsoft WebView2 runtime contacts Microsoft 365 servers at startup on its own
([WebView2Feedback#5760](https://github.com/MicrosoftEdge/WebView2Feedback/issues/5760)); Trinetra
does not request this and shows that traffic like any other.

## Known limitations

- Only the network interface carrying the default route is captured; VPN, virtual adapters and
  loopback traffic are not shown separately.
- App identification differs by platform (see Privileges and
  [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md)).
- **macOS is experimental**: automated validation on CI virtual machines only, no interactive
  testing on a real Mac yet. **Linux** capture and identification were validated on a real
  machine, but the desktop window has not been tested on a real desktop session.
- Byte counts are traffic as seen by the host, including protocol headers.
- Service identification is often *inferred*: encrypted DNS and Encrypted Client Hello hide names
  from the network. Shared infrastructure (one address serving several services) is labelled as
  shared, not split.
- ASN data comes from the bundled DB-IP Lite database and can be out of date.
- **Public BGP information is not the path your packets took.** Routing views show what route
  collectors elsewhere observed; only traceroute is measured from your computer, and the networks
  between your provider and a destination are not observed.
- Your internet provider is not identified locally.
- The browser companion is retired in v0.3 (see above): browser traffic is named from network
  evidence only, so more of it shows as *inferred* or *not identified*.
- The macOS app is not signed or notarized; Linux packages are not signed.
- **v0.4 release candidate:** all views were validated on one Windows 11 laptop only. That
  includes Bindu, Sigils and Living Earth, also on its integrated GPU. On Linux and macOS they
  are built and launch in CI, but haven't been used on a real desktop. Not yet validated
  anywhere:
  - capture following a change of the default network interface or a full-tunnel VPN;
  - live IPv6 traffic;
  - sleep and reboot with v0.4;
  - battery use.

  Glance's tray needs a tray host on Linux (stock GNOME needs the AppIndicator extension). The
  Intel macOS build has not been launched. Full list:
  [docs/KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md).

## Documentation

- [Installing](docs/INSTALL.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) ·
  [Privacy](docs/PRIVACY.md) · [Platform and browser compatibility](docs/COMPATIBILITY.md)
- [Bandwidth accounting](docs/ACCOUNTING.md) · [Capture modes and retention](docs/CAPTURE.md) · [Internet Atlas sources](docs/INTELLIGENCE.md) ·
  [Live-testing checklist](docs/TESTING.md) · [Native validation checklist](docs/VALIDATION-v0.4.md) ·
  [Known issues](docs/KNOWN-ISSUES.md)
- [Contributing](CONTRIBUTING.md) ·
  [Security policy](SECURITY.md)

Tried Trinetra on a Linux desktop or a Mac? A
[test report](https://github.com/azz-kikkr/trinetra/issues/new?template=test_report.yml) helps a
lot.

## Build from source

`.github/workflows/build.yml` builds and tests all three platforms and is the reference.

**Windows:** Rust (stable, MSVC), Visual Studio C++ build tools with the Windows SDK, Node.js 20+,
Npcap and the [Npcap SDK](https://npcap.com/#download).

```powershell
# from a "x64 Native Tools" prompt, with the Npcap SDK's Lib\x64 on LIB
set LIB=%LIB%;C:\path\to\npcap-sdk\Lib\x64
cd desktop
npm install
npx tauri build          # installer in target\release\bundle\nsis
```

**Linux** (Ubuntu 24.04): install `clang libelf-dev zlib1g-dev pkg-config libpcap-dev
libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev
libfontconfig1-dev libasound2-dev`, then
`cargo build --release -p trinetra-capture -p trinetra-ebpf` and
`cd desktop && npm install && npx tauri build` (DEB and AppImage).

**macOS:** Xcode command line tools, Rust and Node.js 20+; then
`cd desktop && npm install && npx tauri build`
(app and DMG).

`cargo test -p sniffnet --lib` runs the engine and backend tests. Live checks on a real machine
are the ignored tests `monitor_live`, `field_validation` and `packets::tests::live_header_mode`.

## License and acknowledgments

MIT — see [`LICENSE`](LICENSE). Trinetra is built on
[Sniffnet](https://github.com/GyulyVGC/sniffnet) by Giuliano Bellini and contributors. IP to ASN
and country data: **IP Geolocation by [DB-IP](https://db-ip.com)** (CC BY 4.0). Packet capture by
[Npcap](https://npcap.com) (installed separately). Full details in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

Built by [Yuvdeep Singh](https://yuvdeep.com/).

*Trinetra* (त्रिनेत्र), the third eye: seeing beyond ordinary perception.
