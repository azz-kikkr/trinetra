# Internet Atlas — third-party components and data

For the lead to merge into `THIRD_PARTY_NOTICES.md`.

## Crates (root `Cargo.toml`, `[dependencies]`)

| Crate | Version | Licence | Use | Modifications |
|---|---|---|---|---|
| `hickory-resolver` (with `hickory-proto`, `hickory-net`, `moka`) | 0.26.4 | MIT OR Apache-2.0 | Forward/reverse DNS through the system's configured resolvers (default features: `system-config`, `tokio`) | None |
| `flate2` | 1.1.11 (already in the dependency tree) | MIT OR Apache-2.0 | Decompressing the optional DB-IP City Lite download | None |

Evaluated and not used: `icann-rdap-client` 1.0.1 (MIT OR Apache-2.0) — reads RDAP responses
without a size cap and adds two JSONPath engines, `chrono`, `cidr`, `strum`, `buildstructor`;
RDAP is implemented as a small bounded client (`src/backend/atlas/rdap.rs`) instead.
`whois-rust` — uses its own server list rather than IANA referrals.

## Data

| Asset | Source | Version / date | Licence | Size | Modifications |
|---|---|---|---|---|---|
| `resources/atlas/asn.json` | https://data.iana.org/rdap/asn.json | publication 2026-06-01T20:00:01Z, fetched 2026-12-03 | IANA registry data (public; no restrictions) | 4.4 KB | None |
| `resources/atlas/ipv4.json` | https://data.iana.org/rdap/ipv4.json | publication 2019-06-07T19:00:02Z, fetched 2026-12-03 | as above | 5.6 KB | None |
| `resources/atlas/ipv6.json` | https://data.iana.org/rdap/ipv6.json | publication 2024-11-01T22:00:01Z, fetched 2026-12-03 | as above | 1.5 KB | None |
| `resources/atlas/dns.json` | https://data.iana.org/rdap/dns.json | publication 2026-12-02T20:00:03Z, fetched 2026-12-03 | as above | 71.5 KB | None |
| `desktop/src/atlas/world.ts` | Natural Earth 1:110m Cultural Vectors, Admin 0 – Countries (`ne_110m_admin_0_countries.geojson`, github.com/nvkelso/natural-earth-vector @ ca96624, v5.1.2) | 2022-06-02 | Public domain | 102 KB | Projected to the Natural Earth I projection (1000 × 520 box), coordinates rounded to 0.1 and delta-encoded as SVG paths; only ISO_A2(_EH), NAME and LABEL_X/Y kept |
| DB-IP IP to City Lite (optional, not bundled) | https://download.db-ip.com/free/dbip-city-lite-YYYY-MM.mmdb.gz | downloaded by the user on request into the app data folder | CC BY 4.0 — attribution "IP Geolocation by DB-IP (db-ip.com)" shown wherever its data appears | ~120 MB compressed | None (decompressed only) |

The bundled DB-IP Country Lite and ASN Lite databases (`resources/DB/`) were already present and
are reused unchanged; their attribution is shown on every Atlas view that uses them.
