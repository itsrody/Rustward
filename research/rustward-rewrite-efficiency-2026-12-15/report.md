# Efficient engine-native rewrite algorithms for Rustward

Date: 2026-12-15
Decision: **keep a narrow, proof-carrying rewrite catalog; restore a real pre-rewrite baseline; add an engine-index class gate; do not add regex fusion, telemetry-style removal, or dialect emulation.**

This report is a decision and validation artifact. The pinned `adblock-rust 0.13.7` source is the semantic oracle; uBO and AdGuard material is advisory only. Evidence files are in `sources/`, per-topic synthesis in `findings/`, and the source index in `sources.csv`.

## Executive decision

Rustward should optimize for the engine's indexed representation, not for the number of emitted lines. The engine's cost is governed by `NetworkFilter::get_tokens`, the `$domain`/`$to` maps, the `TokenSelector`, the token-0 fallback, and the narrow optimizer. A rewrite that removes lines but loses a selective token can be slower.

The safe algorithm set is:

1. lossless parser-canonical normalization with reparse equality;
2. exact semantic dedup, with `$badfilter` as a hard barrier;
3. exact-shape option unions that preserve all non-unioned parsed fields;
4. strictly redundant subsumption where the broader rule is retained;
5. dead-rule exclusion that mirrors engine builder drops, with a typed reason;
6. deterministic emission in compiler-friendly order.

Every accepted rewrite still needs structural preconditions, engine reparse checks, differential decision comparison, a receipt, and (now) an index-class check. No new rule family is admitted on text similarity alone.

## Hypothesis verdicts

| Hypothesis | Verdict | Evidence and consequence |
| --- | --- | --- |
| H1: exact-shape unions and strict subsumption are the safe high-value algorithms | **Partly supported** | Supported by engine parser/optimizer constraints (F1.2, F1.3, F1.6) and existing guards (F3). Not sufficient by themselves: reparse and local differential checks must be retained, and adversarial F4 shows text-only or broadened families are unsafe. Exact-shape unions and strict subsumption are kept; regex fusion and schema bridging are rejected. |
| H2: token selectivity matters more than line count | **Confirmed mechanistically; benchmark still required** | `get_tokens` prefers a single `$domain`, then pattern/hostname tokens, then `$domain`/`$to` buckets, then token 0 (F1.5, F2-A1). The current bench (+16 optimized bytes, +31 ms, -1.81% QPS) was self-comparison, not a real rewrite delta (F3). Full build after pin refresh must decide whether the new output is actually faster. |
| H3: `admission.baseline = rewrite.rules.clone()` invalidates the differential | **Confirmed and fixed in code** | The overwrite made VERIFY and BENCH compare post-rewrite state with emitted candidate state (F3 Q3, F4 objection 1). The CLI now keeps the pre-rewrite admitted baseline and removes only losing dedup origins `(source_id, line_no, text)`. |
| H4: emit order is for determinism/locality, not runtime semantics | **Mostly true** | Runtime lookup is category/token/domain-map based (F1.5), but deterministic output is still required for reproducibility and equal-priority redirect/scriptlet tie artifacts (F4 objection 6). No ordering semantics were changed. |

## Triangulation

- **Pinned engine source (primary):** token selection, domain/to asymmetry, optimizer eligibility, badfilter identity, decision tuple, and builder drops are directly implemented in `adblock-0.13.7`. This overrides all external advice. See `sources/01_adblock_rust_0_13_7_engine_source.md`.
- **Official upstream context:** Brave/adblock-rust docs and issues confirm that build/memory/index work matters but give no transferable rewrite recipe beyond the source. See `sources/02_*` and `sources/03_*`.
- **uBO guidance:** tokenizable, narrow filters and restrained regex use are transferable principles, but uBO internals are not adblock-rust semantics. See `sources/04_*` and `sources/05_*`.
- **AdGuard guidance:** stats-driven “optimization” removes rarely used rules and is lossy. It is explicitly rejected for Rustward. `$denyallow`, entity widening, and other dialect features are not admitted. See `sources/06_*` through `sources/08_*`.
- **Repository state:** the rewrite catalog is already substantial (`hostname_subsumption` 51,506 receipts, `network_canonicalization` 7,618, `mask_subsumption` 1,766, `pattern_subsumption` 1,565, plus unions), but the baseline overwrite hid its end-to-end effect. See `sources/09_rustward_current_state.md` and `findings/F3_baseline_and_rewrite_audit.md`.

## Recommended and rejected algorithms

### Keep / strengthen

- **Parser-canonical normalization.** Keep aliases and option order canonical only when reparse identity and engine equivalence pass.
- **Exact semantic dedup.** Preserve source priority, badfilter barriers, and losing-origin accounting.
- **Exact-shape union.** `type_union` now requires positive content types only and identical invariant options and parsed domain/to fields. `domain_union`, `exception_domain_union`, and related families remain structurally keyed.
- **Strict subsumption.** Keep the existing broad-rule-retained shape. The adversarial examples that compare narrow-only before with broad-only after do not match the code and are refuted by the executable probe in `sources/10_subsumption_counterexample_check.md`.
- **Engine-index class gate.** New: a union cannot move from a selective class into token-0, nor change class except the proven single-domain/multi-domain to pattern promotion.
- **Typed dead-rule exclusion.** Keep mirroring builder drops such as broad-only `$to`; never compensate with a wider rule.

### Reject / do not implement now

- regex fusion or generic wildcard normalization;
- chained procedural operators, action operators, scriptlet compression;
- AdGuard-style telemetry/rule removal;
- `$denyallow`, entity-domain expansion, TLD/wildcard normalization;
- unions across exception/important/redirect/removeparam/CSP/tag channels;
- any change that grows `index.fallback_violations` or the fallback allowlist.

## Adversarial review resolution

The adversarial pass (`findings/F4_counterexamples.md`) raised six objections.

1. **Baseline tautology (critical): accepted and fixed.** The code no longer overwrites the baseline after rewrite. Dedup pruning now removes only losing origins rather than every rule with the same text, preserving the retained winner in the differential.
2. **Hostname ancestor subsumption: refuted as stated.** The probe used actual Rustward before/after shapes (`[ancestor, descendant]` vs `[ancestor]`). The sibling URL was already blocked before removal and stayed blocked after; the decision tuple did not change. See Source 10.
3. **Pattern subsumption: refuted as stated.** The AU/UK example compared narrow-only with broad-only. With the broad rule retained, AU and UK decisions were identical before and after. See Source 10. The structural separator checks and `network_equivalence` gate remain.
4. **Local oracle interaction gaps: accepted as a limitation.** Local equivalence is a necessary gate, not a global proof. The restored full-list VERIFY is required before publication; resource-dependent or exception-heavy families must not be broadened without full-list evidence.
5. **Fewer rules can be slower: accepted.** This is why the index-class gate was added and why bench deltas, not line-count deltas, decide publication.
6. **Emit order: mostly accepted.** Deterministic emission remains mandatory; no runtime-semantic claim is made for order beyond tie artifacts.

The adversarial requirement that no correctness objection remain is satisfied for the specific examples raised. The remaining global limitation is handled by the restored two-engine differential and full-list publish gate, not by weakening local checks.

## Implementation in this worktree

Code changes are in `crates/cli/src/main.rs`, `crates/model/src/util.rs`, and `crates/rewrite/src/lib.rs`:

- removed the post-rewrite baseline overwrite;
- changed dedup baseline pruning to exact losing-origin tuples;
- added `EngineIndexClass` and `engine_index_class()` mirroring pinned `get_tokens`, including the 256-token bucket cap;
- added `preserves_engine_index_class()` to the union acceptance path and a receipt check `index-class-preserved`;
- generalized `type_union`/`exception_type_union` safely: positive type options only, exact invariant non-type option key, and preserved domain/not-domain/to/not-to hashes;
- added tests for index-class transitions, type-option rejection, and canonical index classification.

Local validation completed:

```text
cargo fmt --all --check
cargo check --all
cargo test --all
```

All tests pass, including `fixture_build_is_verified_deterministic_and_golden_rule_clean` with the restored baseline.

## Remaining validation before publication

A full build is blocked by stale upstream pins:

```text
https://filters.adtidy.org/extension/ublock/filters/2_optimized.txt
expected d85fa307d39575caec0ab5c395ed79b827f67161f89335fbb9886b20a136951b
got      85b2f32b9ae62175a8e8a37810a563291a9b0ae26b5985fd69e2c849bf0860d7
```

Required next checks are in `refresh_targets.md`. In particular, the full build must report `mismatches: 0`, `golden_rule_violations: 0`, `emit_order_violations: 0`, `index.fallback_violations: 0`, `cosmetic.violations: 0`, representative coverage, and bench deltas that do not regress build time or QPS. If a true-baseline mismatch appears, bisect the family, fix the transform, or exclude with a typed reason; never raise the gates.

## Source quality note

The pinned engine source and executable probes are high credibility/recency for 0.13.7 semantics. External docs are lower weight and engine-specific details are explicitly discounted. The repository reports are accurate descriptions of the *old* tautological benchmark, not evidence of rewrite efficiency.
