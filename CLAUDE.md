# Trinetra — engineering notes for agents

Trinetra is a local-first **network** observability and packet investigation app (Rust engine
from Sniffnet + Tauri 2 + React). CPU/GPU/RAM/AI monitoring is out of scope for shipped builds; AI
observability is developed only on `experimental/ai-observability` behind the `ai` feature (see Branches).
v0.4.0-rc.1 is published (tag at `19fa250`) as the public beta; v0.2.0 stays Latest. Never move or delete release tags.

## Branches
- `main`: the public beta. Changes only through a reviewed pull request.
- `dev/v0.4`: maintenance of the beta. **Features are frozen:** real-world validation
  (`docs/VALIDATION-v0.4.md`) and confirmed-defect fixes only. Open issues: `docs/KNOWN-ISSUES.md`.
- `experimental/ai-observability`: AI observability (network AI activity, OpenTelemetry, agent telemetry,
  hardware). Research prototypes stay under `experiments/`. Engine integration is permitted inside `src/`
  on this branch only, behind the cargo feature `ai`, which is **disabled by default**: a build without
  the feature must behave exactly like the shipped app (changes outside `#[cfg(feature = "ai")]` limited to
  visibility or naming). Optional extras (eBPF, browser extensions) stay optional; no mandatory
  privileged collector, vendor SDK or cloud dependency; cloud answer detection stays off by default;
  unknown is never reported as zero. Commits and pushes to this branch are permitted; merging into
  `main` or publishing a release needs the owner's explicit approval. CI does not build `experimental/*` pushes.

## Layout
- `src/backend/` — the one authoritative backend (`Monitor`). Child modules may add
  `impl Monitor` blocks in their own files (they can read `State`'s private fields).
- `src/networking/parse_packets.rs` — capture loop; calls `backend::packets::tap` per frame.
- `desktop/src-tauri/src/` — Tauri shell; one command module per workstream.
- `desktop/src/` — React UI. `nav.ts` (routes), `ui/` (shared interaction parts).
- `browser/` — companion extension + native host. `linux-ebpf/`, `capture-helper/` — Linux helpers.

## Ownership (do not edit files you don't own; ask the lead)
| Workstream | Owns |
|---|---|
| Lead | `nav.ts`, `ui/target.ts`, `App.tsx`, `main.tsx`, `api.ts`, `src/backend/mod.rs`, `parse_packets.rs` hook, `main.rs` (except your handler block), `Cargo.toml` (root), `CLAUDE.md`, `THIRD_PARTY_NOTICES.md` |
| UX | `desktop/src/{metro,river,glance}/`, `ui/CopyValue.tsx`, `ui/ContextMenu.tsx`, `ui/Search.tsx`, `styles.css`, `src/backend/activity.rs` (+ new `src/backend/metro.rs`), `desktop/src-tauri/src/cmd_ux.rs` |
| Internet intelligence | `desktop/src/atlas/`, `Intel.tsx`, `src/backend/atlas/`, `src/backend/intel.rs`, `cmd_atlas.rs`, `resources/atlas/` |
| Packet engineering | `desktop/src/lab/`, `src/backend/packets/`, `cmd_lab.rs` |
| Platform | `desktop/src-tauri/src/glance.rs`, `tauri*.conf.json`, `capabilities/`, `desktop/src-tauri/Cargo.toml`, `.github/workflows/`, `browser/`, `packaging/`, `linux-ebpf/`, `capture-helper/`, `docs/COMPATIBILITY.md` |

Each workstream registers its Tauri commands only inside its own marked block in
`desktop/src-tauri/src/main.rs`, and defines its TS bindings in its own folder (`<ws>/api.ts`),
not in `desktop/src/api.ts`. New dependencies: add them to your own crate section if possible;
root `Cargo.toml` changes go in your final report for the lead to merge, with licence.

## Shared interfaces
- Navigation: `useNav()` from `nav.ts` — `investigate(target, tab?)`, `filterRiver(filter)`,
  `inspectPackets(filter, startCapture?)`, `openApp`, `openService`, `push`, `go`, `back`.
- `TrafficFilter` (nav.ts): app, service, asn, protocol, address, port, from, to.
- `Target` (ui/target.ts): `{kind: "ip"|"asn"|"prefix"|"domain", value}`; `parseTarget`,
  `isPrivateOrSpecial`.
- `<CopyValue value target? label?>` for every copyable value; `<ContextTarget target>` for
  right-click actions. Mount points (`ContextMenuHost`, `SearchHost`) are in `App.tsx`.
- Windows: `main` (App), `flyout` (`index.html#/flyout`), `hud` (`index.html#/hud`).
- Backend hooks: `activity::Activity::record(Sample)` once per connection per tick;
  `packets::init(data_dir)`; `packets::tap(header, data, link_type)` per captured frame.

## Non-negotiable rules
- No telemetry, no cloud backend, no external request unless the user explicitly asks; never on
  hover; never for private/special addresses (enforce in the backend, not only the UI). Every
  external action names its source and what is sent.
- No payload retention by default. Header mode parses and discards payload before storage.
  Full capture only after explicit consent with a privacy warning. Nothing unbounded: queues,
  caches, rings, files, subprocess output — all capped.
- Never fabricate data: no invented packets, relationships or locations. Unknown ≠ zero.
  Observed / inferred / unknown stays visible. BGP data is not the forwarding path.
  IP registration country ≠ geolocation ≠ server location.
- The UI never runs as root/admin; no new privileges, no TLS interception, no process memory
  access, no Explorer/game injection or graphics hooks.
- GPL tools (Wireshark, TShark, dumpcap) are only invoked as separate, user-installed programs
  with safe argument lists, timeouts and bounded output. No GPL code linked or copied.
- Every wait, request, subprocess and test has a timeout and a failure path. No indefinite
  polling or silent retries.
- Rust: `unsafe` is forbidden in the main crate; clippy clean (`cargo clippy --all-targets`).
  TS: `npx tsc --noEmit` clean. Respect reduced motion; stop animations when hidden.

## Build and test
- Windows, from Git Bash: `export PATH="$PATH:/c/Windows/System32"` (append, never prepend).
- `cargo check -p sniffnet --lib`, `cargo test -p sniffnet --lib <filter>`,
  `cargo check -p trinetra`; frontend `cd desktop && npx tsc --noEmit`.
- Test only what you changed; deterministic fixtures for parsers; one consolidated
  cross-platform validation happens at integration.

## Local model (optional, for mechanical work)
`python <local-llm-worker>/worker.py task.json --root <repo> --out <dir>` (path given in your
task brief) — see its `RUNBOOK.md`. One task at a time (shared GPU). Give it excerpts, a scope, an output format and a
timeout. Treat its output as untrusted; never delegate security, concurrency or privileged code.
Log each task (id, tokens, seconds, accepted/reworked) in your final report.

## Commits
`git -c user.name=azz-kikkr -c user.email=azz-kikkr@users.noreply.github.com commit`, message
ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Never push, except to
`experimental/ai-observability` (see Branches); otherwise the lead integrates. Never put personal data, private addresses or machine names in the repo.
