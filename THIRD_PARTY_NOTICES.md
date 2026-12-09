# Third-party notices

Trinetra's own code is licensed under the MIT License (see `LICENSE`). Trinetra includes or
depends on the following third-party material, each under its own terms.

## Sniffnet
Trinetra's capture engine, packet parser (`lib/sniffnet-packet-parser`) and much of `src/` are
derived from [Sniffnet](https://github.com/GyulyVGC/sniffnet), copyright (c) 2022 - Bellini
Giuliano and contributors, dual-licensed MIT OR Apache-2.0. Trinetra uses it under the MIT
License; the Sniffnet copyright notice is retained in `LICENSE`.

## DB-IP Lite databases (`resources/DB/dbip-*.mmdb`)
IP to ASN and IP to country data: **IP Geolocation by [DB-IP](https://db-ip.com)**, licensed under
the [Creative Commons Attribution 4.0 International License](https://creativecommons.org/licenses/by/4.0/).
Bundled databases: DB-IP Lite ASN and Country, December 2026 release, unmodified.

## Npcap (not bundled)
Packet capture on Windows uses [Npcap](https://npcap.com), which users install themselves from
npcap.com. Npcap's free license does not permit redistribution, so Trinetra does not include it.

## libpcap (Linux, macOS; not bundled)
Packet capture on Linux and macOS uses the system's [libpcap](https://www.tcpdump.org) (BSD
3-clause), installed as a package dependency (Linux) or part of macOS.

## libbpf (Linux helper `trinetra-ebpf`)
`trinetra-ebpf` statically links [libbpf](https://github.com/libbpf/libbpf) through the
`libbpf-sys` / `libbpf-rs` crates, used under the BSD 2-Clause License (they are dual-licensed
LGPL-2.1 OR BSD-2-Clause). Its eBPF program (`linux-ebpf/src/bpf/connect.bpf.c`) is Trinetra's own
code, licensed MIT OR GPL-2.0 so that the Linux kernel accepts it ("Dual MIT/GPL"). The
connection-lifecycle technique follows BCC/libbpf-tools `tcplife` (no code copied).

## Sarasa Mono SC font (`resources/fonts/`)
[Sarasa Gothic](https://github.com/be5invis/Sarasa-Gothic) by Belleve Invis, licensed under the
SIL Open Font License 1.1. Used only by the classic (Iced) interface, which is not part of the
Windows installer.

## Photograph (`resources/backgrounds/kulshan-hero.jpg`)
Mount Baker (Kulshan) photograph supplied by the Trinetra project founder for use in Trinetra.

## Internet Atlas data (v0.3)
- **IANA RDAP bootstrap files** (`resources/atlas/{asn,ipv4,ipv6,dns}.json`): from
  https://data.iana.org/rdap/, fetched 2026-12-03, unmodified; IANA registry data, published
  without restriction. Refreshed only when the user asks.
- **World map** (`desktop/src/atlas/world.ts`): Natural Earth 1:110m Admin 0 – Countries,
  v5.1.2, public domain. Reprojected (Natural Earth I), simplified to SVG paths; only ISO codes,
  names and label points kept.
- **DB-IP IP to City Lite** (optional, not bundled): downloaded by the user on request into the
  app data folder; CC BY 4.0, attribution "IP Geolocation by DB-IP" shown wherever it is used.

## Living Earth (v0.4)
- **NASA Blue Marble** (`desktop/src/assets/earth/albedo.jpg`): "The Blue Marble: Land Surface,
  Shallow Water, and Shaded Topography", 2002, NASA Earth Observatory / Goddard Space Flight Center
  (Reto Stöckli, Robert Simmon). Public domain (NASA imagery is not subject to copyright in the
  US). Downscaled to 2048×1024 and re-encoded as JPEG; otherwise unmodified.
- **Country map** (`desktop/src/assets/earth/meta.png`, `countries.json`): rasterised from the same
  Natural Earth 1:110m Admin 0 – Countries data (public domain) as the world map; one country index
  and a land mask per pixel.

## Wireshark tools (not bundled)
Packet Laboratory can use TShark, dumpcap and Wireshark (GPL-2.0-or-later) when the user has
installed them separately. Trinetra only starts them as separate programs; no Wireshark code is
linked, copied or distributed.

## Rust crates
The binaries statically link about 600 crates from crates.io. Their licenses are MIT,
Apache-2.0, BSD-2-Clause/BSD-3-Clause, ISC, Zlib, Unicode-3.0, BSL-1.0, 0BSD, CC0-1.0, Unlicense
or combinations of these, except:

- **MPL-2.0** (file-level copyleft; unmodified source available on crates.io): `cssparser`,
  `cssparser-macros`, `selectors`, `dtoa-short`, `option-ext`, `symphonia`, `symphonia-core`,
  `symphonia-metadata`, `symphonia-bundle-mp3`.
- `self_cell` is used under Apache-2.0 (dual-licensed Apache-2.0 OR GPL-2.0-only).

Notable direct dependencies: `pcap`, `etherparse`, `tauri` (MIT OR Apache-2.0), `rusqlite` and
bundled SQLite (MIT; SQLite is public domain), `ring` (ISC-style and others), `tls-parser`,
`simple-dns`, `maxminddb`, `interprocess`, `psl`, `pelite`, `ferrisetw`, `sysinfo`, `reqwest`,
`hickory-resolver`, `flate2`, `tauri-plugin-global-shortcut` (MIT OR Apache-2.0);
on Linux also `libbpf-rs` (LGPL-2.1 OR BSD-2-Clause, used under BSD-2-Clause) and `caps`
(MIT OR Apache-2.0).
The complete list with versions is reproducible with `cargo metadata`.

## Frontend packages (bundled into the app's interface)
React and React DOM (MIT), `@tauri-apps/api` (Apache-2.0 OR MIT).

## System web views
The interface is rendered by the platform's web view, which Trinetra does not bundle: on Windows
the Microsoft Edge WebView2 Runtime (installed with Windows 11; the installer can download it if
missing) under Microsoft's terms; on Linux WebKitGTK (LGPL-2.1; a package dependency of the DEB, and included in the AppImage with
its GTK libraries as linuxdeploy bundles them); on macOS
WKWebView (part of macOS).

## Test data (`resources/test/synthetic_*.mmdb`)
Synthetic databases generated by `resources/test/make_synthetic_mmdb.py` from documentation
address ranges (RFC 5737, RFC 3849) and AS numbers (RFC 5398); no third-party data.
