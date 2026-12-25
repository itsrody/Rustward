# Rustward

Rustward generates `Rustward.txt`: a deduplicated, classified, rewritten, and verified unified
filter list for [`adblock-rust`](https://github.com/brave/adblock-rust) engines. It compiles many
third-party sources into one **engine-native, index-friendly** list whose load time, flatbuffer
size, and match throughput target a hand-maintained single-source list.

The engine parser is the only semantic oracle. The pinned engine is `adblock = "=0.13.7"`.
See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design: ABP / AdGuard / uBO input
handling, the fast-native/official/engine-trusted golden rule, rewrite-to-eligible-or-exclude
policy, compiler-friendly output ordering, verification gates, and performance benchmarks.

## Sources

`config/sources.toml` pins 26 upstream lists by SHA-256:

- AdGuard `extension/ublock` optimized filters: `2`, `3`, `4`, `11`, `14`, `17`, `118`, `122`, `208`,
  `241`, `255`, `256`, `257`
- uBO lists: `unbreak.txt`, `quick-fixes.txt`, `resource-abuse.txt`, `filters.min.txt`,
  `badware.min.txt`, `privacy.min.txt`, `annoyances.min.txt`, `annoyances-cookies.txt`,
  `privacy-removeparam.txt`
- OISD `big` domain blocklist (ABP syntax)
- Hosts lists: StevenBlack `alternates/fakenews-gambling/hosts`, Peter Lowe's ad server list,
  Dan Pollock's hosts file

Every HTTP(S) source must have a `sha256` pin. Raw bytes are cached in `cache/blobs/sha256/`;
`--offline` builds only from a warm cache. Upstream changes are explicit: run
`cargo run -- update-pins` to refresh pins, then rebuild and review the diff.

## Build output

A successful build publishes all artifacts under `dist/`:

- `dist/Rustward.txt`
- `dist/Rustward.txt.sha256`
- `dist/lists.lock`
- `dist/reports/manifest.json`
- `dist/reports/build.json`
- `dist/reports/build.md`
- `dist/reports/analysis.json`
- `dist/reports/rewrites.tsv`
- `dist/reports/dropped.tsv` (dedup losers) and `dist/reports/excluded.tsv` (policy failures)
- `dist/reports/dialect_gaps.tsv`
- `dist/reports/verify.json`
- `dist/reports/bench.json`

Verification is a hard publish gate: with `verify.required = true`, any mismatch beyond
`max_mismatches = 0` leaves artifacts in `out/.staging-<build-id>` and exits with status 2.
`verify.json` also records probe coverage (rules, rewrite receipts, and cosmetic hosts sampled vs.
total) so a zero-mismatch result is interpretable. A second gate mirrors the engine's token
selection over the emitted text: `index.fallback_violations` must be zero, so every network rule
either has a real token bucket, an optimizer group, or an explicitly allowlisted inherently
tokenless pattern. Network patterns using `^` as a separator are admitted as literal-boundary
matchers, with redundant punctuation escapes canonicalized away; full regexes, hostname wildcards,
and path wildcards remain excluded. Literal `:contains(...)` selectors are normalized to
`:has-text(...)` with receipts and an ABP-extended verification baseline. A cosmetic tier gate
re-parses the emitted list and requires every rule to be native CSS or one literal
`:has-text`/`:matches-attr`; scriptlet injection is excluded as `DETECTABLE_FORMAT` because in-page
JavaScript is fingerprintable. `cosmetic.violations` must be zero. Warden's Addons
(`config/addons/*.toml`) are normal filter lists with their own rules plus exact upstream
exclusions. Addon rules are parsed as synthetic source `addon:<id>` and pass the same gates; an
exclusion names the exact rule text (optionally scoped to sources) and records it as
`ADDON_EXCLUDED`, so a patch never widens to another host. Required exclusions fail the build when
upstream renames a rule, and every addon-provided rule must survive admission. `rustward addons`
lists the loaded patches and `dist/reports/addons.json` receipts record what matched.

## GitHub Actions

[`.github/workflows/build.yml`](.github/workflows/build.yml) is the source of truth for published
output. It runs:

- manually via **Actions → build → Run workflow**
- automatically every 2 days at 00:17 UTC

The workflow refreshes pins, rebuilds with the release profile, verifies, uploads `dist/` as an
artifact, and commits updated `config/sources.toml` plus `dist/` back to the default branch.

## Quick start

```sh
cargo test --workspace
cargo run -- build
cargo run -- build --offline   # requires a warm cache/
```

## CLI

```sh
cargo run -- update-pins
cargo run -- analyze
cargo run -- verify
cargo run -- verify --candidate path/to/list.txt
cargo run -- bench
cargo run -- bench --candidate path/to/list.txt
cargo run -- resources
```

Set `RUSTWARD_TIMING=1` to print per-stage timings to stderr. Set
`RUSTWARD_DEBUG_REWRITE=1` to print rewrite candidate diagnostics.

## Workspace

Stage crates are intentionally short:

- `crates/model` — config, canonical IR, resource snapshot catalog, shared hashing and report types
- `crates/fetch` — pinned HTTP/local loading, include expansion, cache blobs, `lists.lock`
- `crates/parse` — directive evaluation and engine-backed parsing
- `crates/analyze` — metrics and classification
- `crates/admit` — golden-rule admission and D11 resource trust checks
- `crates/dedup` — exact and semantic deduplication with source-priority retention
- `crates/rewrite` — conservative type/domain/cosmetic/exception union rewrites with reparse and
  engine checks
- `crates/emit` — deterministic `compiler-friendly-v1` output ordering
- `crates/verify` — differential verification and benchmarks
- `crates/cli` — the `rustward` binary and staged publishing
