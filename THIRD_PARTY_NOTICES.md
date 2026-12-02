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

## Sarasa Mono SC font (`resources/fonts/`)
[Sarasa Gothic](https://github.com/be5invis/Sarasa-Gothic) by Belleve Invis, licensed under the
SIL Open Font License 1.1. Used only by the classic (Iced) interface, which is not part of the
Windows installer.

## Photograph (`resources/backgrounds/kulshan-hero.jpg`)
Mount Baker (Kulshan) photograph supplied by the Trinetra project founder for use in Trinetra.

## Rust crates
The Windows binaries statically link about 600 crates from crates.io. Their licenses are MIT,
Apache-2.0, BSD-2-Clause/BSD-3-Clause, ISC, Zlib, Unicode-3.0, BSL-1.0, 0BSD, CC0-1.0, Unlicense
or combinations of these, except:

- **MPL-2.0** (file-level copyleft; unmodified source available on crates.io): `cssparser`,
  `cssparser-macros`, `selectors`, `dtoa-short`, `option-ext`, `symphonia`, `symphonia-core`,
  `symphonia-metadata`, `symphonia-bundle-mp3`.
- `self_cell` is used under Apache-2.0 (dual-licensed Apache-2.0 OR GPL-2.0-only).

Notable direct dependencies: `pcap`, `etherparse`, `tauri` (MIT OR Apache-2.0), `rusqlite` and
bundled SQLite (MIT; SQLite is public domain), `ring` (ISC-style and others), `tls-parser`,
`simple-dns`, `maxminddb`, `interprocess`, `psl`, `pelite`, `ferrisetw`, `sysinfo`, `reqwest`.
The complete list with versions is reproducible with `cargo metadata`.

## Frontend packages (bundled into the app's interface)
React and React DOM (MIT), `@tauri-apps/api` (Apache-2.0 OR MIT).

## Microsoft WebView2
The interface is rendered by the Microsoft Edge WebView2 Runtime, installed with Windows 11
(the installer can download it if missing) under Microsoft's terms.
