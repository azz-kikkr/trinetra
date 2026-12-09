<p align="center">
  <img src="resources/logos/trinetra/trinetra.svg" width="112" alt="Trinetra logo">
</p>

<h1 align="center">Trinetra</h1>

<p align="center"><strong>See beyond the connection.</strong> · त्रिनेत्र</p>

<p align="center">
  <a href="https://github.com/azz-kikkr/trinetra/releases/tag/v0.4.0-rc.1"><strong>Download the public beta (v0.4.0-rc.1)</strong></a>
  · <a href="https://github.com/azz-kikkr/trinetra/releases/tag/v0.2.0">Stable v0.2.0</a>
  · <a href="docs/KNOWN-ISSUES.md">Known issues</a>
  · <a href="docs/VALIDATION-v0.4.md">Help validate it</a>
</p>

Trinetra is a local-first, personal network observatory for Windows, Linux and macOS. It shows
which applications on your computer are talking to the network, what services they reach, and
which networks own the addresses on the other end. It keeps a lasting record of how much data
each interface moves. It also turns the same live data into slow, generative artwork.

Everything is analysed on your computer. There is no account, no telemetry, no cloud service.

![Bindu: live traffic as light around the third eye](docs/screenshots/bindu.gif)

*Bindu, recorded from the installed public beta on Windows 11. Every body and filament is a real
connection from that minute: here a `curl` download from kernel.org and debian.org (through
Fastly) next to everyday desktop traffic.*

## Status: public beta

**v0.4.0-rc.1 is a public beta.** Features are frozen while it is validated on real machines.
**[v0.2.0](https://github.com/azz-kikkr/trinetra/releases/tag/v0.2.0) remains the stable
release**, marked *Latest* on GitHub, until that validation is complete.

| Platform | Download (v0.4.0-rc.1) | Status |
|---|---|---|
| Windows 10/11 x64 | [Installer `.exe`](https://github.com/azz-kikkr/trinetra/releases/download/v0.4.0-rc.1/Trinetra_0.4.0-rc.1_x64-setup.exe) (12 MB) · [portable `.zip`](https://github.com/azz-kikkr/trinetra/releases/download/v0.4.0-rc.1/Trinetra_0.4.0-rc.1_x64-portable.zip) (19 MB). Needs [Npcap](https://npcap.com/#download). | Beta: every view used on one Windows 11 laptop |
| Linux x64 (Ubuntu 24.04 and similar) | [`.deb`](https://github.com/azz-kikkr/trinetra/releases/download/v0.4.0-rc.1/Trinetra_0.4.0-rc.1_amd64.deb) (20 MB) · [`.AppImage`](https://github.com/azz-kikkr/trinetra/releases/download/v0.4.0-rc.1/Trinetra_0.4.0-rc.1_amd64.AppImage) (97 MB) | Beta: capture validated on a real machine; the v0.4 desktop is untested on a real desktop |
| macOS 12+ | [Apple Silicon `.dmg`](https://github.com/azz-kikkr/trinetra/releases/download/v0.4.0-rc.1/Trinetra_0.4.0-rc.1_aarch64.dmg) · [Intel `.dmg`](https://github.com/azz-kikkr/trinetra/releases/download/v0.4.0-rc.1/Trinetra_0.4.0-rc.1_x64.dmg) (18 MB each) | Experimental: CI virtual machines only; Intel build never launched |

**None of the packages is code-signed.** Windows SmartScreen will warn about an unknown
publisher, and macOS Gatekeeper will block the app until you allow it. Verify every download
against [`SHA256SUMS.txt`](https://github.com/azz-kikkr/trinetra/releases/download/v0.4.0-rc.1/SHA256SUMS.txt):

<details>
<summary>SHA-256 checksums (v0.4.0-rc.1)</summary>

```
b061b1907fe902c7c061afa75599a0549dac41a8c459c34e1e3d016904cc3748  Trinetra_0.4.0-rc.1_x64-setup.exe
3f4455231a309e2219ae19248122da25acad7121a00284b1ab7c5c7c34fb2975  Trinetra_0.4.0-rc.1_x64-portable.zip
9a2667adc4caff209e6c00bd39226cd5df370f94e8ea11013790aa3fd6df3b92  Trinetra_0.4.0-rc.1_amd64.deb
ab4488b6954337b96e503cc1c0094970826d8c2f1e34bbb6fb8eaafd89148db8  Trinetra_0.4.0-rc.1_amd64.AppImage
5070b12f4696f19831e1873a104f95688f1d3e9f34a46552a5a22a7cdc0ac34a  Trinetra_0.4.0-rc.1_aarch64.dmg
b90caa9c28ae4d2170dd8bcf85a0a9ec255c0abc49c8a8f4dcffd315d44ae2ab  Trinetra_0.4.0-rc.1_x64.dmg
```

Windows: `Get-FileHash .\Trinetra_0.4.0-rc.1_x64-setup.exe -Algorithm SHA256` ·
Linux: `sha256sum -c SHA256SUMS.txt --ignore-missing` · macOS: `shasum -a 256 <file>`
</details>

## What it shows

### Bindu, the observatory

Your computer is the eye at the centre. Apps, the services they reached and the networks that
carried them sit on three rings, joined by filaments drawn from real bytes. The eye opens with
activity. A solid filament was **seen** in the connection, a broken one was **inferred**, a
dotted one is **unknown**. Click a body to follow its paths. A table view, full screen and a
lighter drawing mode are one key away.

| Quiet minute | Busy minute |
|---|---|
| ![Bindu, quiet](docs/screenshots/bindu-quiet.png) | ![Bindu, busy](docs/screenshots/bindu-busy.png) |

### Network Metro and Packet River

**Metro**, the home screen, draws apps → services → networks as a transit map. Line width is
traffic, and moving markers are current activity. **River** gives each app a lane over time:
download above the line, upload below, from 10 seconds to 24 hours. Hatched stretches were not
recorded.

| Network Metro | Packet River |
|---|---|
| ![Network Metro](docs/screenshots/metro.png) | ![Packet River](docs/screenshots/river.gif) |

### Apps with Sigils, and Services

Each app's icon sits inside a small fractal **sigil** drawn from its own last four hours of
traffic. Rhythm folds into symmetry, download is cool, upload is ember. The shape changes only
when the behaviour does. **Services** names what apps reached, from evidence on your own machine
(DNS answers, TLS and QUIC server names, addresses, ASNs). Every service is marked *seen*,
*inferred* or *not identified*.

| Apps | Services |
|---|---|
| ![Apps with sigils](docs/screenshots/apps-sigils.png) | ![Services](docs/screenshots/services.png) |

### Living Earth and Internet Atlas

**Living Earth** is a slowly turning planet with the real day and night. Countries glow with the
traffic estimated for them from offline DB-IP data, at country precision. It draws no arcs and
invents no routes. **Internet Atlas** breaks traffic down by country and by network (ASN). For
any address, prefix, ASN or domain, and only when you click, it looks up registration
(RDAP/WHOIS), DNS, BGP origin and RPKI, routing history and traceroute.

![Living Earth, sped up](docs/screenshots/living-earth.gif)

*Living Earth time-lapse: one real turn (4 minutes) played in about 7 seconds.*

| Living Earth | Internet Atlas |
|---|---|
| ![Living Earth](docs/screenshots/living-earth.png) | ![Internet Atlas](docs/screenshots/atlas.png) |

### Bandwidth history, Packet Laboratory and Glance

**Bandwidth** accounting, vnStat-style, reads every interface's byte counters from the operating
system, in the background. It needs no packet capture. It keeps daily, monthly and yearly
totals and an internet estimate that doesn't add VPN or virtual adapters on top of physical ones.
Periods are labelled honestly as measured, recovered while Trinetra wasn't sampling, or not
recorded. **Packet Laboratory** decodes headers with payload discarded before storage, or writes
a full capture to size-limited pcap files with your consent each time. **Glance** keeps a live
graph in the tray or menu bar, with a flyout, an optional widget and a HUD.

| Bandwidth history | Packet Laboratory |
|---|---|
| ![Bandwidth history](docs/screenshots/bandwidth-history.png) | ![Packet Laboratory](docs/screenshots/packet-lab.png) |

<img src="docs/screenshots/glance.png" width="316" alt="Glance flyout from the tray">

*All screenshots and recordings come from the installed v0.4.0-rc.1 Windows package on one
laptop, showing real traffic. The busy shots used a rate-limited `curl` download from public
mirrors so the activity is generic. In Packet Laboratory the source and destination addresses
are blurred.*

## What has been validated, and what hasn't

Validated on one Windows 11 laptop (Ryzen with Radeon 780M and an RTX 4080, Wi-Fi) with the
installed release:

- every view above with real traffic, including Bindu, Sigils and Living Earth on the integrated
  GPU;
- a 30-minute soak: Trinetra itself stays near 50 MB, and 290–410 MB including the WebView2
  processes; no hangs;
- the tray releases all WebView processes (about 51 MB in total), and a minimized window draws
  and polls nothing;
- bandwidth accounting continuity and database integrity across restarts and a VPN
  (Tailscale) reconnect;
- single-instance behaviour, no listening sockets, no debugging port;
- release checksums, from a fresh download.

**Not validated yet:**

- capture following a change of the default network interface (Wi-Fi ↔ Ethernet, a full-tunnel
  VPN): it is implemented but untested;
- live IPv6 traffic;
- sleep, wake and reboot with v0.4;
- battery use, and older hardware;
- Bindu, Sigils, Living Earth and the desktop session on a real Linux desktop or a real Mac;
- the Intel macOS build.

Details, workarounds and security advisories: [docs/KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md).
Per-platform matrix: [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md). If you have a Linux desktop,
a Mac or a different Windows machine, the
[native validation checklist](docs/VALIDATION-v0.4.md) takes about an hour, and a
[test report](https://github.com/azz-kikkr/trinetra/issues/new?template=test_report.yml) helps a
lot.

## Install

Full steps, upgrading and uninstalling: [docs/INSTALL.md](docs/INSTALL.md).

- **Windows:** install [Npcap](https://npcap.com/#download) first (Trinetra can't bundle it),
  then run the installer. It installs for your account only, without administrator rights. For
  the SmartScreen warning, choose *More info → Run anyway*.
- **Linux:**
  ```sh
  sudo apt install ./Trinetra_0.4.0-rc.1_amd64.deb
  sudo usermod -aG trinetra-capture $USER   # then sign out and back in
  ```
  The AppImage runs without installing, but capture needs the DEB's helpers.
- **macOS (experimental):** drag Trinetra to Applications, then run
  `sudo sh /Applications/Trinetra.app/Contents/Resources/capture-access.sh install` once and sign
  out and back in. Allow the unsigned app once in *System Settings → Privacy & Security → Open
  Anyway*.

## Privacy and privileges

- No account, telemetry, analytics or crash reporting. History holds traffic totals, not content.
- Internet lookups happen only when you click them, never for private addresses, and each button
  says what it sends and where. The artwork is drawn locally from the same data and sends
  nothing.
- Packet payloads are stored only in a full capture that you start, with a warning each time.
- The interface never runs as root or administrator. Capture uses Npcap on Windows, two small
  group-restricted helpers on Linux, and the `access_bpf` group on macOS.
- On Windows, Microsoft's WebView2 runtime contacts Microsoft servers at startup on its own
  ([WebView2Feedback#5760](https://github.com/MicrosoftEdge/WebView2Feedback/issues/5760)).
  Trinetra shows that traffic like any other.

Details: [docs/PRIVACY.md](docs/PRIVACY.md) and [docs/CAPTURE.md](docs/CAPTURE.md).

## Limitations worth knowing

- Only the interface carrying the default route is captured.
- App identification depends on the platform. Very short connections can show as
  *Unidentified apps* without administrator rights on Windows, and on macOS.
- Service names are often *inferred*: encrypted DNS and Encrypted Client Hello hide names from
  the network. Unknown traffic is shown as unknown, never guessed.
- Country and ASN data come from the bundled DB-IP Lite database and are estimates of where an
  address is used, not where a server or person is.
- **Public BGP data is not the path your packets took.** Only traceroute is measured from your
  computer.

## Documentation

[Install](docs/INSTALL.md) · [Architecture](docs/ARCHITECTURE.md) · [Privacy](docs/PRIVACY.md) ·
[Compatibility](docs/COMPATIBILITY.md) · [Known issues](docs/KNOWN-ISSUES.md) ·
[Validation checklist](docs/VALIDATION-v0.4.md) · [Testing guide](docs/TESTING.md) ·
[Troubleshooting](docs/TROUBLESHOOTING.md) · [Bandwidth accounting](docs/ACCOUNTING.md) ·
[Capture modes](docs/CAPTURE.md) · [Atlas sources](docs/INTELLIGENCE.md) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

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
`cd desktop && npm install && npx tauri build` (app and DMG).

`cargo test -p sniffnet --lib` runs the engine and backend tests. Live checks on a real machine
are the ignored tests `monitor_live`, `field_validation` and `packets::tests::live_header_mode`.

## The name

*Trinetra* (त्रिनेत्र) means "three-eyed", a name of Shiva, whose third eye sees what ordinary
sight does not. The project borrows that idea with respect and modesty. It is a quiet way to see
what your own computer's connections are doing, which is usually hidden from view.

## License and acknowledgments

MIT, see [`LICENSE`](LICENSE). Trinetra's capture engine is built on
[Sniffnet](https://github.com/GyulyVGC/sniffnet) by Giuliano Bellini and contributors (MIT or
Apache-2.0). IP to ASN and country data: **IP Geolocation by [DB-IP](https://db-ip.com)**
(CC BY 4.0). Earth imagery: NASA Blue Marble; borders: Natural Earth. Packet capture by
[Npcap](https://npcap.com) (installed separately). Full details in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

Built by [Yuvdeep Singh](https://yuvdeep.com/).
