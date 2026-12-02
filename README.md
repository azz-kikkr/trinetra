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

**[Download the latest release](https://github.com/azz-kikkr/trinetra/releases/latest)** ·
Windows 10/11 (x64, needs [Npcap](https://npcap.com/#download)) · Linux (x64, DEB / AppImage) ·
macOS 12+ (Apple Silicon, unsigned DMG). What each platform supports, and how it was validated:
[`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

![Overview](docs/screenshots/overview.png)

## Why Trinetra instead of Task Manager

Task Manager tells you an app used the network. Trinetra tells you **what it talked to and who
operates it**: the services and websites it reached, the autonomous systems (ASNs) behind those
addresses, how that changed over the day — and how sure it is about each of those answers.

## What it does

- **Live and historical traffic per application**, with real application names and icons.
- **Service attribution**: identifies services such as YouTube, Reddit or ChatGPT from evidence
  seen on your own machine — TLS and QUIC server names, DNS answers and, optionally, your browser.
- **ASN intelligence**: traffic grouped by the networks that host or carry it (for example
  Valve Corporation, TELUS, Cloudflare), from a bundled offline database.
- **Relationship maps**: app → this computer → your provider → destination networks → services.
- **Network intelligence on demand**: announced BGP prefix, origin ASN, RPKI validity and AS paths
  from public route collectors (RIPEstat), plus a traceroute measured from your computer.
- **Explicit confidence**: every identification is *seen in the connection*, *inferred* or *not
  identified*. Unknown traffic is shown as unknown, never guessed.
- **History** saved locally as totals per app, service and network, with retention you choose,
  pause, and delete-all.

![Networks](docs/screenshots/networks.png)

![App detail](docs/screenshots/app-detail.png)

## Install

### Windows

1. Install **Npcap** from [npcap.com](https://npcap.com/#download) (Trinetra cannot bundle it;
   default options are fine).
2. Download `Trinetra_0.2.0_x64-setup.exe` from the
   [latest release](https://github.com/azz-kikkr/trinetra/releases/latest) and run it. It installs
   for your Windows account only (no administrator rights needed) into
   `%LOCALAPPDATA%\Trinetra`. Verify the download against `SHA256SUMS.txt`.
3. Start Trinetra. A short guide checks capture, explains app identification and offers the
   browser companion.

The installer is **not code-signed**: Windows SmartScreen may warn that the publisher is unknown
(choose *More info → Run anyway*). The interface uses the Microsoft Edge WebView2 Runtime that
ships with Windows 11 (the installer can fetch it on Windows 10).

**Uninstall:** *Settings → Apps → Installed apps → Trinetra → Uninstall*. Your history stays in
`%LOCALAPPDATA%\app.trinetra.desktop` until you delete it (or use *History → Delete all history*
first). If you connected browsers, remove them first in the app or delete the
`HKCU\Software\…\NativeMessagingHosts\trinetra` keys.

### Linux (Ubuntu 24.04 and similar, x64)

1. Install the package: `sudo apt install ./Trinetra_0.2.0_amd64.deb`.
2. Allow your account to capture: `sudo usermod -aG trinetra-capture $USER`, then sign out and
   back in.
3. Start Trinetra from the application menu.

The AppImage runs without installation, but capture then needs the helpers from the DEB (an
AppImage can't carry file capabilities). Exact app identification needs a kernel with BTF
(standard on Ubuntu, Debian and Fedora).

### macOS (12 or later, Apple Silicon)

1. Open `Trinetra_0.2.0_aarch64.dmg` and drag Trinetra to Applications.
2. Allow capture once:
   `sudo sh /Applications/Trinetra.app/Contents/Resources/capture-access.sh install`, then sign
   out and back in. (If Wireshark's ChmodBPF is installed, this is already done.)
3. The app is **not signed or notarized**. The first time, open it, then allow it in
   *System Settings → Privacy & Security → Open Anyway*.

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

## Browser companion (optional)

Browsers encrypt the names of the sites they visit. The companion extension (Firefox, Chrome,
Edge, Brave and Chromium on Windows, Linux and macOS) tells Trinetra which host names your tabs loaded from which server addresses — never
page addresses, content, cookies or passwords, and only to the local app. Trinetra uses this as
*inferred* evidence for that browser's own connections, never another browser's. Safari is not
supported yet (see [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md#safari-blocked)).

The companion is **not published in browser stores yet**. Firefox release builds only keep
Mozilla-signed extensions, so for now it is loaded as a temporary add-on (removed when Firefox
restarts); Chromium browsers load it unpacked in developer mode. See
[`browser/README.md`](browser/README.md).

## Privacy and local storage

Everything is analysed on your computer. Trinetra has no account, telemetry or analytics and does
not resolve host names over the network. Packet payloads are never stored; history holds only
traffic totals. Two features contact the internet **only when you click them**: routing lookups
(sends the selected address to the RIPE NCC's RIPEstat) and traceroute (sends probes to it).

On Windows, the interface's Microsoft WebView2 runtime contacts Microsoft 365 servers at startup on its own
([WebView2Feedback#5760](https://github.com/MicrosoftEdge/WebView2Feedback/issues/5760)); Trinetra
does not request this and shows that traffic like any other.

## Known limitations

- Only the network interface carrying the default route is captured; VPN, virtual adapters and
  loopback traffic are not shown separately.
- App identification differs by platform (see Privileges and
  [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md)). macOS has had automated validation on a
  virtual machine only, not interactive testing on a real Mac yet.
- Byte counts are traffic as seen by the host, including protocol headers.
- Service identification is often *inferred*: encrypted DNS and Encrypted Client Hello hide names
  from the network. Shared infrastructure (one address serving several services) is labelled as
  shared, not split.
- ASN data comes from the bundled DB-IP Lite database and can be out of date.
- **Public BGP information is not the path your packets took.** Routing views show what route
  collectors elsewhere observed; only traceroute is measured from your computer, and the networks
  between your provider and a destination are not observed.
- Your internet provider is not identified locally.
- The browser companion is not store-signed (see above). Safari is not supported.
- The macOS app is not signed or notarized; Linux packages are not signed.

## Build from source

`.github/workflows/build.yml` builds and tests all three platforms and is the reference.

**Windows:** Rust (stable, MSVC), Visual Studio C++ build tools with the Windows SDK, Node.js 20+,
Npcap and the [Npcap SDK](https://npcap.com/#download).

```powershell
# from a "x64 Native Tools" prompt, with the Npcap SDK's Lib\x64 on LIB
set LIB=%LIB%;C:\path\to\npcap-sdk\Lib\x64
cargo build --release -p trinetra-browser-host
cd desktop
npm install
npx tauri build          # installer in target\release\bundle\nsis
```

**Linux** (Ubuntu 24.04): install `clang libelf-dev zlib1g-dev pkg-config libpcap-dev
libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev
libfontconfig1-dev libasound2-dev`, then
`cargo build --release -p trinetra-browser-host -p trinetra-capture -p trinetra-ebpf` and
`cd desktop && npm install && npx tauri build` (DEB and AppImage).

**macOS:** Xcode command line tools, Rust and Node.js 20+; then
`cargo build --release -p trinetra-browser-host` and `cd desktop && npm install && npx tauri build`
(app and DMG).

`cargo test -p sniffnet --lib` runs the engine and backend tests. Live checks on a real machine
are the ignored tests `monitor_live`, `browser_host_live` and `browser_end_to_end_live`. The
browser extensions are assembled with `browser\build.ps1` (Windows) or `browser/build.sh`.

## License and acknowledgments

MIT — see [`LICENSE`](LICENSE). Trinetra is built on
[Sniffnet](https://github.com/GyulyVGC/sniffnet) by Giuliano Bellini and contributors. IP to ASN
and country data: **IP Geolocation by [DB-IP](https://db-ip.com)** (CC BY 4.0). Packet capture by
[Npcap](https://npcap.com) (installed separately). Full details in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

*Trinetra* (त्रिनेत्र), the third eye: seeing beyond ordinary perception.
