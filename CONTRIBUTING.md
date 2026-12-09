# Contributing to Trinetra

Thanks for your interest. The most useful contributions right now are **test reports from real
machines**, especially Linux desktops and Macs, and **bug reports**. v0.4.0-rc.1 is a public
beta with features frozen: the [native validation checklist](docs/VALIDATION-v0.4.md) lists
what still needs checking, and [KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md) what is already known.
New features wait until it is validated.

## Reporting a bug or a test result

[Open an issue](https://github.com/azz-kikkr/trinetra/issues/new/choose) and include:

- your operating system and version, and Trinetra's version (*About*);
- what you did, what you expected and what happened, with any message shown in the app;
- for identification problems: the app, and whether it was *seen*, *inferred* or *not
  identified*.

Remove IP addresses, host names, browsing activity and other private data from screenshots and
logs. Security problems: see [`SECURITY.md`](SECURITY.md) instead.

## Changing code

1. Open an issue first for anything beyond a small fix, so we can agree on the approach.
2. Build and test as described in [Build from source](README.md#build-from-source).
   `.github/workflows/build.yml` is the reference for all three platforms.
3. Before sending a pull request, run:
   - `cargo fmt --all --check`
   - `cargo clippy --all-targets` (no new warnings)
   - `cargo test -p sniffnet --lib`
   - `cd desktop && npx tsc --noEmit`
4. Keep pull requests focused. Describe what changed and how you checked it on which platform.

## Principles every change must keep

- **Local-first.** Nothing about the user's traffic leaves the computer unless they click for it,
  and the interface says what is sent and where.
- **Least privilege.** The interface never runs as root or administrator. Privileges stay in the
  smallest possible helper.
- **Honest evidence.** An identification is *seen in the connection*, *inferred* or *not
  identified*. Don't raise apparent coverage by weakening evidence, and don't invent network
  relationships. Public BGP data is not the path packets took.
- **No payload storage.** History holds totals, not content.

## Licensing

Trinetra is MIT-licensed and builds on [Sniffnet](https://github.com/GyulyVGC/sniffnet)
(MIT or Apache-2.0). By contributing you agree that your contribution is licensed under MIT.
New dependencies, data or artwork must have compatible licenses and be added to
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
