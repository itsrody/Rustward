# Rustward Pipeline Redesign

## Overview

Redesign the pipeline from the current layered fetch→parse→addons→admit→dedup→rewrite→emit→verify model into a clean, engine-native compilation model:

```
fetch → sort/dedup/exclude → classify → rewrite → indexing → output
```

Each stage is a distinct, testable crate with clear inputs and outputs. The engine (`adblock-rust =0.13.7`) remains the oracle for all semantic decisions.

## Stage 1: FETCH (unchanged)

Pinned source loading with SHA-256 verification, cache blobs, lockfile generation.
- **Input:** `config/sources.toml`
- **Output:** `Vec<FetchedSource>` + `ListsLock`
- **Crates:** `fetch`

## Stage 2: SORT / DEDUP / EXCLUDE (NEW - replaces parts of parse+admit)

Sort all rules by source priority, then deduplicate exact and semantic duplicates, then exclude rules that are:
- Not engine-native (regex, $cname, $denyallow, $match-case, etc.)
- Detectable by anti-adblock scripts (bare selectors without guards, common bait class names)
- Slow/complex procedural operators

This stage runs **before** full engine parsing to avoid wasting work on rules that will be excluded anyway.

- **Input:** `Vec<FetchedSource>`
- **Output:** `Vec<ParsedRecord>` (only eligible rules) + exclusion reports
- **Crates:** `dedup` (extended), `admit` (exclusion logic), new `classify` crate

## Stage 3: CLASSIFY (NEW)

Classify each remaining rule by:
- **Rule family:** network vs cosmetic
- **Network type:** blocking, exception, redirect, removeparam, CSP, generic-hide, tagged
- **Index class:** single-domain, pattern-token, hostname, multi-domain, to-domain, remove-param, fallback
- **Cosmetic tier:** native-CSS, light-procedural (has-text/matches-attr), action-operator, scriptlet
- **Detectability:** bare-selector, no-host-restriction, bait-class-name, no-guard-operator

- **Input:** `Vec<ParsedRule>`
- **Output:** `Vec<ClassifiedRule>` with eligibility and index-class annotations
- **Crates:** new `classify` crate

## Stage 4: REWRITE (enhanced from current)

Conservative, engine-equivalence-checked rewrites:
- `network_canonicalization`: alias normalization ($all→from-all-types, 3p→third-party, etc.)
- `type_union`, `domain_union`, `exception_type_union`, `exception_domain_union`, `to_domain_union`
- `cosmetic_host_union`
- `mask_subsumption`, `domain_subsumption`, `hostname_subsumption`, `pattern_subsumption`
- `annoyance_normalize`: bare selector→host-specific, procedural→native-CSS where safe
- `queryprune_alias`: $queryprune→$removeparam
- `literal_contains_rewrite`: :contains→:has-text

Every rewrite verified by differential engine check before emission.

- **Input:** `Vec<ClassifiedRule>`
- **Output:** `Vec<RewrittenRule>` + rewrite receipts
- **Crates:** `rewrite` (extended)

## Stage 5: INDEXING (NEW)

Classify each emitted rule by engine index bucket for optimal load-time performance:
- Token bucket assignment (hostname, domain, pattern)
- Select most selective token for each rule
- Detect tokenless rules that would fall back to token-0 scan
- Generate index coverage report
- Detect and flag index inefficiencies

This mirrors `adblock-rust`'s `NetworkFilter::get_tokens` + `TokenSelector` logic.

- **Input:** `Vec<RewrittenRule>`
- **Output:** `IndexPlan` + classification report
- **Crates:** new `index` crate (extended from `verify::index`)

## Stage 6: OUTPUT (enhanced from emit)

Deterministic emission in compiler-friendly order:
- Sections ordered by engine list id (CSP, exceptions, importants, redirects, removeparam, filters, generic-hide, tagged)
- Within sections, ordered by index token for locality
- Optional DAT flatbuffer output (Engine::serialize()) for zero-parse loading
- Optional text output (Rustward.txt)

- **Input:** `Vec<RewrittenRule>` + `IndexPlan`
- **Output:** `dist/Rustward.txt` (+ optional `dist/Rustward.dat`)
- **Crates:** `emit` (extended)

## Stage 7: VERIFY (unchanged, gated)

Differential engine verification: admitted baseline vs emitted candidate.
- All gates at zero: mismatches, golden-rule-violations, emit-order-violations, index-fallback-violations, cosmetic-violations

- **Crates:** `verify` (unchanged)

## Crate Responsibilities

| Crate | Responsibility |
|-------|---------------|
| `fetch` | Pinned source loading, caching, lockfile |
| `dedup` | Exact/semantic deduplication, source-priority resolution |
| `classify` | Rule family/type/index-class/cosmetic-tier/detectability classification |
| `admit` | Golden-rule admission, resource trust, exclusion barriers |
| `rewrite` | Conservative unions/canonicalization with differential checks |
| `index` | Engine index bucket assignment, fallback detection |
| `emit` | Deterministic emission (text + optional DAT) |
| `verify` | Two-engine differential verification |
| `analyze` | Build metrics and classification |
| `cli` | `rustward` binary, staged publishing |

## Key Design Decisions

1. **Engine is the oracle:** Every semantic decision (parse, admit, rewrite equivalence, index classification) uses the real `adblock-rust` engine, never inference.

2. **Determinism:** All output is byte-identical for same inputs. No hash-map iteration in emitted order.

3. **Publish gates at zero:** `mismatches: 0`, `golden_rule_violations: 0`, `emit_order_violations: 0`, `index.fallback_violations: 0`, `cosmetic.violations: 0`.

4. **No dialect widening:** Bare hostnames stay as substring patterns (not widened to `||host^`). `$to=` broad-only values never enter token maps.

5. **Scriptlets excluded:** `##+js(...)` is excluded as `DETECTABLE_FORMAT` (fingerprintable in page context).

6. **Cosmetic tiers:** Only native CSS and `has-text`/`matches-attr` (literal args) are emitted.

## Implementation Order

1. Create `classify` crate
2. Extend `dedup` with exclude-before-parse
3. Extend `rewrite` with annoyance normalization
4. Create `index` crate
5. Extend `emit` with DAT output
6. Wire pipeline in `cli`
7. Full build + verify + CI dispatch
