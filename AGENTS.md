# AGENTS.md

Rustward is an offline filter-list compiler. It turns many SHA-256-pinned third-party lists into one
deterministic `dist/Rustward.txt` for the pinned `adblock-rust` engine (`adblock = "=0.13.7"`).

The north star is an **engine-native, index-friendly** list: every emitted rule is parsed, indexed,
and matched by the pinned engine, and the result loads as fast and as small as a hand-maintained
single-source list. uBO, ABP, AdGuard, and hosts syntaxes are inputs, not compatibility targets. The
engine source and the differential verification corpus are the only semantic oracle.

## Read first

| Need | Read |
| --- | --- |
| Agent constraints and workflow | this file |
| Engine-facing behavior and change recipes | `.opencode/skills/adblock-rust/SKILL.md` and its `references/` |
| Engine ground truth | `~/.cargo/registry/src/index.crates.io-*/adblock-0.13.7/` |
| Current config and pins | `config/sources.toml`, `config/profiles.toml`, `config/addons/` |
| Long-form design | `docs/ARCHITECTURE.md` |
| Open quality work | `docs/QUALITY_BACKLOG.md` |
| Published truth | `dist/` and `dist/reports/` |
| User-facing summary | `README.md` |

Precedence when sources disagree: pinned engine source > current code/config/reports > skill
references > `docs/ARCHITECTURE.md` > `README.md`. The architecture doc is design intent and is ahead
of the code in places (for example §8 describes controls the current harness does not implement).
Do not implement from it without checking the code and the skill.

## Non-negotiables

1. **The engine is the oracle.** Never infer semantics from a title, source list, dialect, or another
   blocker. Verify with `parse_filter` or a real `Engine`.
2. **Keep every publish gate at zero.**
   - `mismatches: 0`
   - `golden_rule_violations: 0`
   - `emit_order_violations: 0`
   - `index.fallback_violations: 0` — every emitted network rule has an engine token, an
     allowlisted inherently-tokenless rule, or an optimizer group.
   - `verify.max_mismatches = 0` — never raise it, delete a failing probe, or skip the assertion.
3. **Never loosen admission to make a rule fit.** Rewrite only to a provably engine-equivalent form;
   otherwise exclude it with a typed reason. Do not add intent bridges, dialect emulation, or
   off-engine behavior.
4. **Emit native, indexable rules only.** Prefer the engine's own token buckets, `$domain`/`$to`
   maps, and narrow optimizer fusion. Do not widen a bare hostname to `||host^`, expand entity
   domains, or emulate another blocker's broader behavior.
5. **Official, trusted executables only.** Scriptlets and redirects must come from the pinned,
   content-addressed uBO/Brave snapshots and pass the D11 permission, dependency, and
   engine-realization gates. Never add handwritten JS or an unverified resource name.
6. **Determinism is a feature.** Use ordered maps/sorted vectors for anything that reaches output.
   Same inputs, config, and lockfile must produce a byte-identical list and deterministic reports;
   only benchmark timings and QPS are allowed to vary.
7. **Pinned assets only.** Source URLs and SHA-256 pins live in `config/sources.toml`. Do not edit
   `dist/` by hand, bypass `update-pins`, or add an unpinned source.
8. **CI is the publish source of truth.** Push once, dispatch exactly one `build.yml` run, watch it,
   then rebase the bot commit. Duplicate dispatches race the commit-back job.

## Pipeline and repo map

```
fetch -> parse -> addons -> admit -> dedup -> rewrite -> emit -> verify + bench -> publish
                                \-> analyze (metrics/classification)
```

| Path | Responsibility |
| --- | --- |
| `crates/model` | Config, canonical IR, resource catalog, shared hashing/report types |
| `crates/fetch` | Pinned HTTP/local loading, includes, cache blobs, `lists.lock` |
| `crates/parse` | Directive evaluation and engine-backed parsing into the canonical IR |
| `crates/addons` | Warden's Addons: normal synthetic-source lists plus exact upstream exclusions |
| `crates/analyze` | Eligibility labels, rule families, metrics |
| `crates/admit` | Golden-rule D-gates, resource trust/realization, `$badfilter` resolution |
| `crates/dedup` | Exact/semantic dedup, source-priority retention, badfilter barriers |
| `crates/rewrite` | Conservative unions/canonicalization with reparse and differential checks |
| `crates/emit` | Deterministic `compiler-friendly-v1` ordering and atomic publish |
| `crates/verify` | Two-engine differential harness, corpus generation, benchmarks |
| `crates/cli` | `rustward` binary, staged publishing, exit codes |
| `config/sources.toml` | Engine pin/profile, 19 sources, verification and rewrite policy |
| `config/addons/*.toml` | SHA-hashed declarative patches applied between PARSE and ADMIT |
| `config/resources/*.json` | SHA-pinned official uBO/Brave executable resources |
| `.opencode/skills/adblock-rust/` | Expert engine/filter knowledge; read before engine-facing work |
| `crates/*/tests`, `tests/fixtures` | Unit, equivalence, resource-coverage, and end-to-end fixture tests |

## Commands

```sh
# Required local checks before commit
cargo fmt --all --check
cargo check --all
cargo test --all

# Full pipeline (online unless --offline with a warm cache/)
cargo run -- build
cargo run -- build --offline
cargo run -- build --no-verify   # diagnosis only; never publish this result

# Inspect one stage
cargo run -- verify
cargo run -- verify --candidate path/to/list.txt
cargo run -- bench
cargo run -- bench --candidate path/to/list.txt
cargo run -- resources
cargo run -- addons
cargo run -- addons --json
cargo run -- analyze

# Read-only admission/index dry-run of a candidate source (never touches dist/ or pins)
cargo run -- audit-source --url https://example.org/list.txt --dialect ubo
cargo run -- audit-source --file tests/fixtures/audit-candidate.txt --json

# Refresh source pins after reviewing upstream changes
cargo run -- update-pins

# Diagnostics
RUSTWARD_TIMING=1 cargo run -- build
RUSTWARD_DEBUG_REWRITE=1 cargo run -- build
```

Exit codes: `0` success, `1` pipeline error, `2` verification mismatch (publication blocked;
artifacts remain in `out/.staging-<build-id>`).

CI runs `update-pins` and `build` only. It does **not** run `cargo test`; local tests are your
responsibility.

## Change routing

All `references/...` paths below live under `.opencode/skills/adblock-rust/`.

| Change | Read | Touch | Must prove |
| --- | --- | --- | --- |
| Filter syntax, options, admission | `references/option-matrix.md`, `references/resources-and-trust.md` | `parse`, `admit`, `model` | Positive, negative, and lookalike probes; typed exclusion reason; no new family silently admitted |
| Rewrite / union / normalization | `references/verification-and-ci.md`, pinned engine parser | `rewrite`, `admit` baseline | Reparse field equality, engine differential equivalence, receipt, `$badfilter` barrier respected |
| Output ordering or performance | `references/performance-and-indexing.md` | `emit`, `verify` | Canonical order, zero emit-order violations, bench deltas, unchanged decisions |
| Scriptlet/redirect/resource support | `references/resources-and-trust.md` | `config/resources`, `admit`, resource tests | Snapshot digest, permission/dependency closure, engine realization, official name |
| Add/remove/update a source | `config/sources.toml`, README sources | `config/sources.toml`, `tests/fixtures/sources.toml` | SHA-256 pin, license, recalculated build ID, reviewed output delta |
| Addon list or exclusion | this file, `docs/ARCHITECTURE.md` §Warden's Addons | `config/addons/`, `addons`, `model` | Exact-text match or lookalike non-match, typed `ADDON_EXCLUDED`, required exclusion hit, addon rule admitted and verified, addon receipt |
| Engine version bump | `references/pin-upgrade.md` | `Cargo.toml`, lockfile, config, fixtures, docs | Full checklist, every output/verify/bench delta explained, DAT compatibility checked |

When an upstream rule has no native equivalent, **exclude it and record why**. Do not add a new
interpretation layer to recover it.

## Verification contract

- `verify::verify` builds exactly two optimized engines with the same profile and resources:
  the **admitted baseline** (golden-rule-clean rules before dedup/rewrite) and the **candidate**
  (emitted list).
- It compares `should_block`, `important`, exception presence, `redirect`, `rewritten_url`, and CSP
  policies as a sorted multiset (the engine joins them from a `HashSet`, so its order is arbitrary).
  Do not compare `filter`/`exception` debug text; rewrites intentionally change which rule matches.
- Cosmetics compare sorted hide selectors, procedural actions, `generichide`, and normalized
  injected script. Scriptlet blocks compare as a sorted multiset.
- Coverage (`network_rules_probed`, `rewrite_receipts_exercised`, `cosmetic_hosts_checked`) must stay
  representative. A green result with collapsed coverage is not acceptable.
- On a mismatch: capture a minimal request tuple and rule ids, bisect the rewrite family, fix the
  transform, and add a regression probe. Never “fix” it by raising `max_mismatches`.

**Index gate.** `verify` also mirrors the engine's `get_tokens` plus per-list `TokenSelector` over
the emitted text. `index.fallback_violations` counts network rules that would be scanned from the
token-0 fallback and are not listed in `verify.index_fallback_allowlist`; any value above zero adds a
mismatch and blocks publication. `index.fallback_allowlisted` is reserved for rules whose only
tokens are single characters or whose text cannot change without changing matching semantics
(currently three short/numeric patterns). Do not grow the allowlist to hide a rewrite bug.

**Cosmetic tier gate.** `verify` re-parses every emitted cosmetic line with the pinned engine and
re-checks the final resource catalog. Two tiers are emitted: native CSS and procedural shapes inside
the performance-confirmed allowlist (`has-text`/`matches-attr`, one operator, literal argument).
`cosmetic.violations` counts action operators, procedural shapes outside that allowlist, procedural
operators nested inside another functional pseudo-class (`:has`, `:not`, `:is`, `:where`), any
scriptlet, and unparsable cosmetic lines. Any value above zero adds a mismatch and blocks
publication. PARSE carries unsupported procedural shapes as `CosmeticPayload::SlowProcedural` so
they are rejected at ADMIT with `SLOW_COSMETIC_OPERATOR` rather than masquerading as native CSS.
Scriptlet injection is excluded at ADMIT as `DETECTABLE_FORMAT` because in-page JavaScript is easy
to fingerprint; `Config::load` refuses `allow_vetted_scriptlets = true`. **Warden's Addons** live in
`config/addons/*.toml` and apply between PARSE and ADMIT. An addon is a normal filter list under
synthetic source `addon:<id>` with an optional set of exact upstream/canonical exclusions (optionally
scoped by source). Addon rules must survive the normal admission gates. Exclusions are recorded as
`ADDON_EXCLUDED`, and required exclusions fail the build when they match nothing. This is the only
way to drop a selector that a page probes as an anti-adblock bait; there is no selector heuristic
and no host widening. `rustward addons` lists patches; `dist/reports/addons.json` carries the
per-patch receipt.

## Performance contract

`verify::bench` reports optimized/no-optimize flatbuffer bytes, engine build time, and match QPS on
the generated corpus. Targets from `docs/ARCHITECTURE.md`:

- no-optimize flatbuffer reduction **≥ 20%** versus the admitted baseline;
- engine build time no worse than baseline, target **≥ 10% faster**;
- candidate QPS not below baseline;
- zero decision mismatches and byte-identical output.

Current reality: the no-optimize reduction is about **-10%**, below the 20% target. Treat closing that
gap as the main index-efficiency work, but never trade verification or determinism for it. Bench
timings and QPS vary by runner and upstream pins; compare deltas, not absolute numbers.

Performance levers, in order of preference:

1. Remove semantically dead rules (`$to=` broad-only, inert negatives, redundant subsets).
2. Union rules that share a complete parsed shape, preserving `$badfilter` barriers.
3. Choose the most selective native index class (single `$domain`, hostname/pattern token, etc.).
4. Emit in `compiler-friendly-v1` bucket/index order, keeping identical shapes adjacent.
5. Only then consider a new rewrite family, with a differential proof and a receipt.

Do not add regex fusion, chained procedural operators, action operators, or engine-side emulation to
chase bytes.

## Publish runbook

```sh
git add <changed files>
git commit -m "<type>: <summary>"
git push origin main

# Exactly one dispatch for this batch.
gh workflow run build.yml --ref main
gh run list --workflow build.yml --limit 1 \
  --json databaseId,status,headSha,createdAt
gh run watch <run-id> --exit-status

# Bring the bot's refreshed pins and output into the local tree.
git pull --rebase origin main
```

Audit the published result instead of trusting the green check:

```sh
jq '{required, mismatch_count: (.mismatches | length), golden_rule_violations,
     emit_order_violations, cases_checked, index, coverage}' dist/reports/verify.json
jq '{adblock_version, sources: (.sources | length), addons}' dist/reports/manifest.json
jq '{loaded, enabled, exclusions_applied, rules, admitted_rules}' dist/reports/addons.json
cat dist/reports/health.md
cat dist/reports/bench.json
grep -m1 '^! Rustward: rules=' dist/Rustward.txt
```

Docs-only changes (including this file) do not need a CI dispatch; one is only needed when code,
config, source pins, or generated output changes.

Expected: `required: true`, zero mismatches and violations, `index.fallback_violations: 0`,
`adblock_version: "=0.13.7"`, currently 20 sources. If the scheduled run publishes while you work, rebase rather than force-pushing. For a
source-pin conflict, keep the newly intended source entry and `git rebase --continue`.

## Code and documentation conventions

- Rust 2024, workspace edition; keep stage crates small and single-purpose.
- Preserve determinism: no hash-map iteration in emitted order, report ordering, or dedup decisions.
- Comments explain engine semantics and why a gate exists; avoid restating the code.
- A behavior change needs a test at the narrowest useful level, plus an end-to-end fixture assertion
  when output changes.
- Update `config/sources.toml` comments, `README.md`, `docs/ARCHITECTURE.md`, and the relevant skill
  reference when behavior or policy changes.
- Delete dead scaffolding instead of leaving unused config fields or “intent” placeholders.
- Keep generated artifacts out of manual edits; only CI or a full local build writes `dist/`.

## Known traps

- A bare hostname is an engine **substring** pattern; `||host^` is a hostname anchor. They are not
  interchangeable.
- `$cname` is not engine-native; exclude it. `$denyallow` is unrecognized.
- `$to=~…` does not replace `$denyallow`; negative-only `$to=` is inert and broad positive-only
  `$to=` values may never enter a token map.
- `$match-case` without a full regex is a parse error.
- `$all` maps only to `FROM_ALL_TYPES`; do not emulate broader popup/document/inline behavior.
- `$badfilter` uses the engine's semantic id and is a hard barrier for dedup and every rewrite.
- `$removeparam` applies by default only to document/subdocument/xhr.
- DAT is format v7 and is **not** cross-version compatible; treat cached engines as version-keyed.
- Redirect priorities (`name:10`) are stripped before catalog lookup.
- A resource name existing in a snapshot is not enough; engine realization must be proven.

## Definition of done

- [ ] Behavior verified against the pinned `0.13.7` source, not inferred.
- [ ] Regression probes added for positive, negative, and lookalike cases.
- [ ] `cargo fmt --all --check`, `cargo check --all`, `cargo test --all` pass.
- [ ] Full build has zero mismatches, zero golden-rule violations, zero emit-order violations.
- [ ] `index.fallback_violations` is zero; any allowlisted fallback is inherently tokenless.
- [ ] `cosmetic.violations` is zero; emitted cosmetics stay native CSS or confirmed procedural
      (`has-text`/`matches-attr`, literal), and no scriptlets are emitted (`DETECTABLE_FORMAT`).
- [ ] Every enabled addon exclusion matched or is explicitly `require_match = false`, and every
      addon rule was admitted and appears in `reports/addons.json`.
- [ ] Coverage did not collapse; every exclusion has a typed reason.
- [ ] Bench explains its deltas; candidate bytes/build/QPS do not regress.
- [ ] Emitted rules remain native and indexable; no dialect widening or off-engine emulation.
- [ ] Docs and config comments match the code.
- [ ] Exactly one CI dispatch was watched to completion, the bot commit was rebased, and `dist/` was
      audited.
