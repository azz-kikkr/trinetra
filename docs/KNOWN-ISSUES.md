# Known issues and limitations (v0.4.0-rc.1)

The public beta (release candidate) [v0.4.0-rc.1](https://github.com/azz-kikkr/trinetra/releases/tag/v0.4.0-rc.1)
is built from commit `19fa250`. The stable release is
[v0.2.0](https://github.com/azz-kikkr/trinetra/releases/tag/v0.2.0). This page lists what is
unresolved or unvalidated. Features are frozen while the RC is validated on real machines
([checklist](VALIDATION-v0.4.md)).

## Unresolved or unvalidated behaviour

| Area | Status |
|---|---|
| **Following a change of the default network interface** (Wi-Fi ↔ Ethernet, a full-tunnel VPN or exit node) | Implemented, but not exercised on any machine. No automated test covers the route watcher or the gap records. A Tailscale reconnect on Windows, which didn't move the default route, continued without a false gap. That doesn't validate a route change. Workaround if capture doesn't follow: quit and reopen Trinetra. |
| **Capture gaps** | Kept for the current session only. Bandwidth accounting keeps its own gap records permanently. |
| **IPv6** | IPv6 parsing has automated tests. IPv6 traffic hasn't been seen live: the test machine has no public IPv6. |
| **Sleep, reboot, clock changes** | Accounting handles them in unit tests. Not checked across a real sleep or reboot for v0.4. |
| **Start at login** | Checked by running the login command line, not across a real sign-in. |
| **Tray CPU** | 1.2–1.4 s of CPU per minute in the tray, against 0.9 s for rc.4, on the Windows test laptop. Not profiled. The new 4-second route check is the likely cause. |
| **Minimized window** | Nothing is drawn or polled, but WebView2 stays loaded (about 310 MB). Closing to the tray releases it (about 51 MB in total). |
| **Memory while the window is open** | 300–420 MB across Trinetra and WebView2. Trinetra itself is about 50 MB; the WebView2 GPU process is the largest part. See the release notes for the breakdown. |
| **Battery** | Not measured. Tests ran on mains power. |
| **Older hardware** | Not tested. Only a Radeon 780M stood in for an integrated GPU. |
| **Linux** | Built and launched in CI (DEB on a virtual display). Bindu, Sigils, Living Earth and the desktop session are untested on a real Ubuntu desktop. The tray needs a tray host (stock GNOME: the AppIndicator extension). |
| **macOS** | Built and launched in CI (Apple Silicon). Not used on a real Mac. The Intel build has never been launched. Not signed or notarized. |
| **Accounting data from rc.3** | If two rc.3 copies ran at once, some periods were counted twice. Trinetra doesn't rewrite recorded data. See [ACCOUNTING.md](ACCOUNTING.md#known-issue-in-rc3-two-instances-could-record-at-once). |
| **Rare live-display pauses** (0.25–1.3 s, seen with rc.2) | Not reproduced since rc.3. If they return, `diag.log` names the slow phase. |

## Security limitations

| Item | Exposure |
|---|---|
| `quick-xml` 0.39 (RUSTSEC-2026-0194, RUSTSEC-2026-0195), via `picon` | **Windows only.** `picon` reads a local `AppxManifest.xml` beside a running program, to find its icon. It never parses network data. **RUSTSEC-2026-0195:** `picon` doesn't use the affected `NsReader`. **RUSTSEC-2026-0194:** a crafted manifest on your own disk could slow the icon thread. Fixing it needs a `picon` release with `quick-xml` 0.41 or later. |
| Unmaintained crates: `chrono`, `paste`, `rustybuzz`, `ttf-parser` (advisory warnings) | No known vulnerability. These come in through dependencies, mostly the legacy GUI. |
| Unsigned packages | The Windows installer and Linux packages aren't signed. The macOS app isn't signed or notarized. Verify downloads with `SHA256SUMS.txt`. |
| Capture privileges | Windows: Npcap. Linux: two helpers with file capabilities, runnable only by the `trinetra-capture` group. macOS: read access to `/dev/bpf*` for `access_bpf`. The app itself never runs as root or administrator. |

The security fixes in this RC: `etherparse` 0.21.1 (RUSTSEC-2026-0596, an out-of-bounds read on
crafted IPv6 extension headers in captured traffic) and the bundled SQLite (RUSTSEC-2026-0459).

## Tests not run

- **13 live-network tests** are ignored by default. They need capture rights and run in the CI
  live jobs.
- **`test_full_path`** fails when the `HOME` variable is set, as under Git Bash on Windows. It
  isn't affected by this release and is unchanged.
- **The single-instance test's Quit step** isn't executed on the Windows CI runner, because
  WebView2 ignores the DevTools setting there. It runs on real machines.
