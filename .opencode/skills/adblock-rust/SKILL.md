---
name: adblock-rust
description: Expert guidance for Rustward's pinned adblock-rust engine (0.13.7) — engine APIs and matching semantics, filter-option/dialect compatibility, resource/scriptlet/redirect trust, serialized DAT behavior, differential verification gates, the adblock pin upgrade procedure, and the single-dispatch GitHub Actions publish flow. Use when changing parse/admit/rewrite/verify behavior, adding or classifying filter syntax, touching resource catalogs, bumping the `adblock` pin, or auditing published verification output.
---

# adblock-rust (0.13.7) for Rustward

Rustward compiles many upstream filter lists into one verified list for the
[`adblock-rust`](https://github.com/brave/adblock-rust) engine. This skill is the working
knowledge needed to change engine-facing code without weakening the publish gates.

**Authoritative local source of truth for engine behavior:**

```
~/.cargo/registry/src/index.crates.io-*/adblock-0.13.7/
```

Read the engine source before trusting a comment, a wiki page, or an upstream list's intent. The
engine parser is the semantic oracle for everything Rustward emits.

## Reference files

- `references/engine-api.md` — full API signatures, request/decision semantics, DAT behavior.
- `references/option-matrix.md` — network/cosmetic option support, parse errors, dialect gaps.
- `references/resources-and-trust.md` — resource model, permissions, scriptlet/redirect gates.
- `references/verification-and-ci.md` — differential harness, report fields, publish runbook.
- `references/pin-upgrade.md` — full engine-bump checklist and rollback procedure.

Read the relevant reference before changing engine-facing behavior. The files are intentionally
specific to the pinned 0.13.7 source; re-verify against the crate source when the pin changes.

## Non-negotiables

1. **The engine is the oracle.** Never infer semantics from a filter's title, source, or dialect.
   Run `parse_filter` / build a real `Engine` and compare decisions.
2. **Keep the gates at zero.** Published output must retain:
   - `mismatches: 0`
   - `golden_rule_violations: 0`
   - `emit_order_violations: 0`
   - `verify.max_mismatches = 0` (never relax it)
3. **Never loosen admission to make a rule fit.** Rewrite only to a provably engine-equivalent
   form; otherwise exclude with a typed reason. `$cname`, `$denyallow`, regex domains, action
   operators, and unvetted resources stay excluded.
4. **Official + trusted resources only.** Executable content comes from the pinned uBO/Brave
   snapshots, passes the permission/dependency closure, and is proven to be realized by the
   engine. Trust is never inferred.
5. **One manual CI dispatch per batch.** Duplicate `gh workflow run` calls race the commit-back
   job. Push once, dispatch once, watch once.
6. **Pinned upstream assets only.** Source URLs and SHA-256 pins come from `config/sources.toml`.
   Do not edit `dist/` by hand or bypass `update-pins`.

## Repo map (engine-facing)

| Path | Responsibility |
| --- | --- |
| `Cargo.toml` | Workspace pin `adblock = "=0.13.7"`, features `css-validation`, `debug-info` |
| `config/sources.toml` | Engine pin/profile, 21 sources + SHA-256 pins, verification thresholds |
| `config/profiles.toml` | Feature profiles (`desktop`, `mobile`, `wasm`) |
| `config/resources/*.json` | Content-addressed uBO/Brave resource snapshots |
| `crates/parse` | Directive evaluation, `parse_filter`, gap/exclusion classification |
| `crates/analyze` | Eligibility labels, family classification, metrics |
| `crates/admit` | Golden-rule D-gates, resource qualification, trust/realization probes |
| `crates/dedup` | Exact/semantic dedup, source-priority retention, `$badfilter` barriers |
| `crates/rewrite` | Type/domain/cosmetic/exception unions and dialect bridges |
| `crates/emit` | Deterministic `compiler-friendly-v1` output ordering |
| `crates/verify` | Differential harness over the real engine + benchmarks |
| `crates/cli` | `rustward` binary, staged publish, exit codes |
| `docs/ARCHITECTURE.md` | Full design, compatibility matrix, probe appendices |
| `crates/model/tests/resource_shim_coverage.rs` | Locked resource names/aliases/type mappings |

## Commands

```sh
# fast local checks
cargo fmt --all --check
cargo check --all
cargo test --all

# full pipeline (fetch -> parse -> admit -> dedup -> rewrite -> emit -> verify)
cargo run -- build
cargo run -- build --offline     # warm cache only
cargo run -- build --no-verify   # local diagnosis only; never for publish
cargo run -- verify
cargo run -- verify --candidate path/to/list.txt
cargo run -- bench
cargo run -- resources
cargo run -- update-pins

# diagnostics
RUSTWARD_TIMING=1 cargo run -- build
RUSTWARD_DEBUG_REWRITE=1 cargo run -- build
```

Exit codes: `0` success, `1` pipeline error, `2` verification mismatch (publication blocked;
artifacts remain in `out/.staging-<build-id>`).

## Publish flow (GitHub Actions is the source of truth)

```sh
git add <changed files>
git commit -m "<type>: <summary>"
git push origin main

# exactly one dispatch for this batch
gh workflow run build.yml --ref main

# resolve the new run id, then block on it
gh run list --workflow build.yml --limit 1 \
  --json databaseId,status,headSha,createdAt
gh run watch <run-id> --exit-status

# bring the bot's commit-back into the local tree
git pull --rebase origin main
```

Then audit, not just trust the green check:

```sh
jq '{mismatches, golden_rule_violations, emit_order_violations,
     cases_checked, network_rules_total, network_rules_probed,
     rewrite_receipts_total, rewrite_receipts_exercised,
     cosmetic_hosts_total, cosmetic_hosts_checked}' dist/reports/verify.json
jq '.sources | length' dist/reports/manifest.json
wc -l dist/Rustward.txt
```

Scheduled runs land every 2 days at 00:17 UTC. If one publishes while you work, rebase; for a
source-pin conflict keep the newly intended source entry and `git rebase --continue`. Never
`--force` over a bot commit.

## Engine mental model

1. `FilterSet::new(debug)` collects list text + per-list `ParseOptions`.
2. `Engine::new_with_filter_set` parses every line, optimizes where allowed, and builds a
   flatbuffer. `Engine::new_with_filter_set_no_optimize` is the control that proves the *list*,
   not engine-side fusion, carries the optimization.
3. Matching is bucketed by tokens, `$domain=`/`$from=` source-host map, `$to=` destination-host
   map, then pattern/hostname/fallback buckets. Bucket order matters for which rule wins, not for
   whether a decision differs.
4. `BlockerResult` is more than a boolean: block vs exception, `important`, `redirect`,
   `rewritten_url`. Differential verification compares the whole decision tuple.
5. Cosmetics split into fast hostname CSS, generic class/id selectors, procedural-action JSON, and
   injected scriptlets. Only the first two (plus a tiny lightweight-procedural allowlist) are
   admitted; scriptlets require the D11 dual gate.

## Option support — short version

Supported and safe to admit when the payload is native: `$domain`/`$from`, `$to` (positives),
`$third-party`/`$3p`/`$first-party`/`$1p`, type options (`$script`, `$image`, `$stylesheet`/`$css`,
`$subdocument`/`$frame`, `$xmlhttprequest`/`$xhr`, `$font`, `$media`, `$object`/`$object-subrequest`,
`$ping`/`$beacon`, `$websocket`, `$other`, `$document`/`$doc`, `$all`), `$important`, `$badfilter`,
`$generichide`/`$ghide` (exception only), `$csp`, `$redirect`/`$rewrite`, `$redirect-rule`,
`$removeparam` (simple alphanumeric/dash/underscore), `$match-case` (full-regex only), `$method`
(GET/HEAD/POST only).

Engine-unsupported / dangerous: `$cname`, `$denyallow`, `$empty`, unknown methods, negated-only
`$to=`, regex-valued `$removeparam`, regex/entity `$domain` values, `$tag` (deprecated), generic
procedural/action cosmetics, HTML filtering, `#$#`/`#%#`, and location modifiers. See
`references/option-matrix.md` before touching any of these.

## Core API cheat sheet

```rust
use adblock::{Engine, FilterSet};
use adblock::lists::{parse_filter, ParseOptions, ParsedLine};
use adblock::request::Request;

let mut set = FilterSet::new(/* debug = */ true);
let record = set.add_filter_list(text, ParseOptions::default());
let engine = Engine::new_with_filter_set(set); // optimized
// Engine::new_with_filter_set_no_optimize(set) for structural control

let req = Request::new(url, source_url, "script", "GET")?;
let result = engine.check_network_request(&req);
result.should_block();          // important || (filter && !exception)
result.important;
result.redirect;                // body of redirect resource, if any
result.rewritten_url;           // $removeparam result

engine.get_csp_directives(&req);
engine.check_network_request_subset(&req, false, true); // force exception reporting

let cosmetic = engine.url_cosmetic_resources(page_url);
engine.hidden_class_id_selectors(classes, ids, &cosmetic.exceptions);

engine.use_resources(resources);
engine.serialize();             // DAT v7
engine.deserialize(&bytes)?;    // same-version cache only
```

Full signatures and semantics: `references/engine-api.md`.

## Verification contract

- Build **baseline**, **admitted baseline**, **intent baseline**, and **candidate** with the same
  feature profile.
- Compare `should_block`, `important`, exception (via `force_check_exceptions`), `redirect`,
  `rewritten_url`, and `get_csp_directives()`.
- **Do not compare** `filter`/`exception` debug text: rewrites intentionally change which rule
  matches.
- Also build all four with `new_with_filter_set_no_optimize` and a seeded-shuffle control; emit
  order must be behavior-neutral.
- Cosmetics: compare normalized `url_cosmetic_resources` (selectors, `generichide`,
  `injected_script`) and `hidden_class_id_selectors`; every injected invocation must map to an
  admitted official resource and actually appear in `injected_script`.
- A mismatch must produce a minimal reproducer and bisect the rewrite family. Never “fix” it by
  raising `max_mismatches` or deleting the failing probe.

Details and coverage interpretation: `references/verification-and-ci.md`.

## Resource / scriptlet / redirect rules

`Resource { name, aliases, kind, content(base64), dependencies, permission }`

- `ResourceType::Mime(MimeType)` supports redirects and (for `application/javascript`) scriptlets.
- `ResourceType::Template` and `fn/javascript` are scriptlet-only; they cannot redirect.
- `PermissionMask` is an 8-bit trust domain. A resource with any custom permission cannot be used
  for redirects. `resource.permission.is_injectable_by(source.permissions)` must hold for the
  resource **and every dependency**.
- A `$redirect` lookup strips a trailing `:N` priority suffix before catalog lookup.
- `ResourceStorage::get_scriptlet_resources` silently drops failures; admittance must be proven by
  engine realization (`url_cosmetic_resources(host).injected_script`), not by name lookup alone.
- Never add hand-written JS or a name that is absent from the pinned snapshots. `none` is not a
  resource, and shim-like names still follow the same gate.

Full catalog/trust details: `references/resources-and-trust.md`.

## Pin upgrade procedure (proven on 0.13.6 -> 0.13.7)

1. Check crates.io / GitHub for the newest release and read the **entire** changelog between the
   current and target versions.
2. Diff the crate source; list API, parser, optimizer, flatbuffer/DAT, and feature changes.
3. Update every pin/reference in one commit:
   ```sh
   rg '0\.13\.6'   # expect Cargo.toml, Cargo.lock, config/sources.toml,
                   # tests/fixtures/sources.toml, config/profiles.toml,
                   # README.md, docs/ARCHITECTURE.md
   cargo update -p adblock --precise 0.13.7
   ```
4. Run `cargo fmt --all --check`, `cargo check --all`, `cargo test --all`, then a full build and
   verification.
5. Audit the diff: emitted line count, parse errors, rewrites, `cases_checked`, and the full
   verify tuple. A patch release may legitimately change output (e.g. 0.13.7's cosmetic
   hash-index fix), so explain every delta.
6. Commit, push, dispatch exactly one CI run, watch it, rebase the commit-back, re-audit `dist/`.

Detailed checklist, including feature/DAT compatibility and rollback: `references/pin-upgrade.md`.

## Known pitfalls (all observed on this corpus)

- `$cname` is not engine-native. Classify as `UNSUPPORTED_SYNTAX` / kind `cname`; never rewrite or
  relax the gate. Current exclusions include `@@||crackle.com^$cname` and `@@||player.pl^$cname`.
- `$denyallow` is `UnrecognisedOption`; `$to=~...` is **not** equivalent and negative-only `$to=`
  is inert.
- `$to=` positives work since 0.13.6; broad single-label positives are dropped when a specific
  positive exists.
- `$match-case` without a full regex is a parse error. Do not try to “fix” it by lowercasing.
- A bare hostname is a substring pattern, not a hostname anchor. `example.com` matches
  `https://x.com/?q=example.com`; `||example.com^` does not.
- `$all` is accepted but the engine's type mask does not cover uBO's popup/document/inline bits.
- `$method` retains only GET/HEAD/POST; unknown methods are unrecognized.
- Entity domains (`example.*`) are hashed literally; regex domains are rejected/dropped. Report the
  gap, never expand it.
- `$badfilter` matching uses the engine's semantic id; it is a hard barrier for dedup and rewrite.
  Concatenating patterns (`a|b`) is not a union — the engine sees one literal.
- `$removeparam` applies by default only to document/subdocument/xhr.
- `$rewrite=abp-resource:...` is an alias of `$redirect`; same parsed structure.
- `EngineOptions` and `BlockerResult.matched` are gone. Use `should_block()`; optimize is always on.
- `Engine::add_resource` is gone. Replace the whole storage via `use_resources` /
  `use_resource_storage`.
- DAT is v7 and **not** cross-version compatible. Same-version loads skip flatbuffer verification;
  treat a serialized engine as a cache keyed by crate version.
- `set_regex_discard_policy` takes `&self`; `www.` is no longer stripped; trailing-dot hostnames
  are handled.

## Change checklist

- [ ] Engine behavior verified against 0.13.7 source, not assumed.
- [ ] Parser/admission change has a positive, a negative, and a lookalike probe.
- [ ] No new excluded family was silently admitted.
- [ ] Resources are from pinned snapshots; permission + dependency + realization proven.
- [ ] `cargo fmt --all --check`, `cargo check --all`, `cargo test --all` pass.
- [ ] Full build: `mismatches`, `golden_rule_violations`, `emit_order_violations` all `0`.
- [ ] `cases_checked` and probe coverage did not collapse.
- [ ] Docs (`docs/ARCHITECTURE.md`, `README.md`) updated for any engine-facing change.
- [ ] One CI dispatch; watched to completion; rebased the commit-back; re-audited `dist/`.
