# Platform compatibility (v0.2.0)

**Validated** = exercised on a real system with real traffic and checked. **Limited** = works,
with the limitation stated. **Not validated** = implemented and built, but not yet exercised on
that platform. **Unavailable** = not provided. Compiling is not validation.

Browser checks use `browser_end_to_end_live`: a real browser with a temporary profile, the
companion, the native host and the app's listener. They also check that reports are never
applied to another browser.

Validation sources:
- **Windows**: the founder's Windows 11 laptop (live end-to-end test and daily use of v0.1.0).
- **Linux**: Ubuntu 24.04 GitHub-hosted VM (kernel 7.0), real network. Helpers are installed as
  the DEB installs them, and the tests run as an ordinary user. This is headless: no interactive
  desktop session.
- **macOS**: macOS 15 Apple Silicon GitHub-hosted VM, real network, run as an ordinary user. No
  interactive testing on a real Mac yet.

| Capability | Windows 10/11 x64 | Linux (Ubuntu 24.04 x64) | macOS 12+ (Apple Silicon) |
|---|---|---|---|
| Live traffic per app | Validated | Validated (CI VM) | Validated (CI VM) |
| Interface monitoring | Validated: default-route interface only | Validated (CI VM): default-route interface only | Validated (CI VM): default-route interface only |
| Process attribution, socket table | Validated | Validated (CI VM): own user's processes only | Validated (CI VM): own user's processes only |
| Process attribution, kernel-confirmed | Validated: ETW, only when started as administrator | Validated (CI VM): eBPF, outgoing TCP only; UDP and incoming connections use the socket table | Unavailable: no supported kernel event source without a system extension |
| Short-lived connections | Limited: needs administrator rights (ETW) | Validated (CI VM): outgoing TCP | Limited: may show as unidentified |
| Service attribution (DNS, TLS SNI, QUIC) | Validated | Validated (CI VM) | Validated (CI VM) |
| Browser companion | See [Browser companion by platform](#browser-companion-by-platform) | See below | See below |
| ASN intelligence (offline DB-IP Lite) | Validated | Validated (CI VM) | Validated (CI VM) |
| BGP information, RPKI (RIPEstat, on request) | Validated | Not validated (platform-independent code) | Not validated (platform-independent code) |
| Traceroute (on request) | Validated: `tracert` | Not validated: needs the `traceroute` package | Not validated: system `traceroute` |
| Historical usage | Validated | Not validated (same SQLite code; CI tests pass) | Not validated (same SQLite code; CI tests pass) |
| IPv4 and IPv6 | Validated | IPv4 validated (CI VM); IPv6 not available on the runner | IPv4 validated (CI VM); IPv6 not available on the runner |
| Capture privileges | Npcap, installed by the user; the app runs as a normal user | `trinetra-capture` helper holds only `CAP_NET_RAW`; `trinetra-ebpf` only `CAP_BPF` and `CAP_PERFMON`. Both are limited to members of the `trinetra-capture` group; the app holds none | Read access to `/dev/bpf*` for the `access_bpf` group (ChmodBPF pattern), set up once with `capture-access.sh` |
| Packages | NSIS installer (per user) validated: the CI-built installer upgraded v0.1.0 in place on the founder's laptop, keeping history | DEB validated: installed on a clean CI VM, which checked the group, 0750 ownership and capabilities, and launched the installed app. AppImage built, not validated; capture needs the DEB's helpers | DMG / .app built; app launched on the CI VM; **not signed or notarized** |
| Interface | Validated | Rendered by the installed DEB on a virtual display (CI VM); not tested on a real desktop session | Rendered on the CI VM's desktop session |

## Platform notes

### Linux
- Without group membership the app still starts. It shows how to enable capture and never asks
  to run as root.
- With eBPF, an outgoing TCP connection is confirmed from its establishment for about 30 seconds
  and again when it closes. Long-lived flows in between fall back to the socket table (inferred).
- Requires kernel BTF (`/sys/kernel/btf/vmlinux`), which Ubuntu, Fedora and Debian kernels
  provide.
- Firefox installed as a snap reaches the native host through the WebExtensions portal.
- Network namespaces, VPN and virtual interfaces are not captured separately.

### macOS
- Process attribution uses the socket list for the user's own processes. Exact kernel
  attribution would need a Network Extension, which needs Apple entitlements and a separately
  approved system extension. It is not implemented.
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
