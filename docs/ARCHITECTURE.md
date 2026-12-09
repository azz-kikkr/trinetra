# Architecture

Trinetra is one desktop process with a Rust backend and a web interface drawn by the system
WebView. Nothing runs on a server.

```
 network adapter ──► capture (Npcap / libpcap via helper / BPF)
                        │  headers only, per frame
                        ▼
  ┌─────────────────── Rust backend (crate `sniffnet`, src/) ───────────────────┐
  │ networking/   capture loop, packet parsing (from Sniffnet)                   │
  │ backend/      Monitor: connections → apps → services → networks (evidence)   │
  │   activity    per-connection samples for Metro, Bindu, River, Sigils        │
  │   services, names, evidence, quic   service attribution (seen/inferred)     │
  │   intel, atlas/   offline ASN/country (DB-IP Lite); on-request RDAP, WHOIS, │
  │                   DNS, RIPEstat, traceroute — with guards for private addrs │
  │   packets/    Packet Laboratory: header decode, ring, filters, pcap capture │
  │   history     5-minute totals per app/service/network (history.sqlite)      │
  │   accounting/ OS interface counters → accounting.sqlite (no capture needed) │
  │   diag        bounded responsiveness log (diag.log)                         │
  └──────────────────────────────┬───────────────────────────────────────────────┘
                                 │ Tauri commands (desktop/src-tauri/src/cmd_*.rs)
                                 ▼
  React + TypeScript interface (desktop/src/), one WebView per window:
    main window  metro/ bindu/ river/ atlas/ lab/ history/ apps.tsx, cosmos/ (Earth, Sigils, Services)
    flyout, hud  glance/ (tray graph, flyout, widget, HUD)
```

## Components

- **Capture.** The engine comes from [Sniffnet](https://github.com/GyulyVGC/sniffnet). It captures
  the adapter that carries the default route and checks the route every few seconds. Windows uses
  Npcap. Linux uses the `trinetra-capture` helper (`capture-helper/`, `CAP_NET_RAW` only). macOS
  reads `/dev/bpf*` through the `access_bpf` group.
- **App attribution.** Each connection is matched to its process from the OS socket table. Where
  available, kernel events confirm it: ETW on Windows when run as administrator, and on Linux a
  read-only eBPF program in the `trinetra-ebpf` helper (`linux-ebpf/`).
- **Evidence.** Service names come from DNS answers, TLS and QUIC server names, addresses and
  ASNs seen on this machine. Each one carries *seen*, *inferred* or *unknown* through to the UI,
  where it is drawn as solid, broken or dotted lines.
- **Storage.** All local SQLite, in the per-user data folder (see [PRIVACY.md](PRIVACY.md)).
  `history.sqlite` holds totals from capture. `accounting.sqlite` holds interface byte counters
  with explicit gap records. It is a separate measurement, and the two are never added together.
- **Interface.** Tauri 2 with React. The generative views (Bindu, Living Earth, Sigils) draw on
  canvas or WebGL from the same aggregated data as the plain views. Sigils render in a Web Worker.
  Animation is paced, stops when the window is hidden or minimized, and respects reduced motion.
  Closing to the tray unloads the main WebView.
- **Single instance.** A second launch focuses the running one, so only one writer touches the
  databases.

## Boundaries

- The interface never runs as root or administrator. Privileges live only in the capture helpers.
- No payload is stored unless the user starts a full capture. Header mode discards payload before
  storage.
- No network request leaves the app unless the user clicks for it, and never for a private or
  special address. The backend enforces this, not only the UI.
- Every queue, cache, ring, file and subprocess output is bounded, and every wait has a timeout.

## Repository layout

| Path | What |
|---|---|
| `src/` | Rust crate `sniffnet`: capture engine and Trinetra backend (`src/backend/`) |
| `lib/` | Packet parser and interface-counter crates |
| `desktop/src-tauri/` | Tauri shell and the `trinetra` binary |
| `desktop/src/` | React interface |
| `capture-helper/`, `linux-ebpf/` | Linux privileged helpers |
| `packaging/` | Windows and macOS packaging scripts |
| `browser/` | Retired browser companion (not shipped since v0.3.0; kept for reference) |
| `resources/` | Logos, offline data |
