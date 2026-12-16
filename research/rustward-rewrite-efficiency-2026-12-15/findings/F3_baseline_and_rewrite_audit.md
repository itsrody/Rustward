# F3 — Baseline and Rewrite Audit

## Scope / evidence

- Source audit: `crates/rewrite/src/lib.rs`, `crates/rewrite/src/annoyances.rs`, `crates/verify/src/lib.rs`, `crates/verify/src/index.rs`, `crates/verify/src/cosmetic.rs`, `crates/cli/src/main.rs`, `crates/admit/src/lib.rs`, `crates/model/src/model.rs`, `config/sources.toml`, `crates/cli/tests/fixture_build.rs`.
- Reports: `dist/reports/build.json`, `dist/reports/bench.json`, `dist/reports/verify.json`, `dist/reports/manifest.json`.
- Detailed evidence/snippets: `research/rustward-rewrite-efficiency-2026-12-15/sources/03_repository_state.md`.

## Quantified current state (from `dist/reports/*`)

- Build/verify: `required=true`, `cases_checked=500000`, `golden_rule_violations=0`, `emit_order_violations=0`, `mismatches=[]` (`dist/reports/verify.json`, `dist/reports/build.json`).
- Coverage: `network_rules_total=833054`, `network_rules_probed=249945`, `rewrite_receipts_total=62970`, `rewrite_receipts_exercised=60859`, `cosmetic_hosts_total=43019`, `cosmetic_hosts_checked=2048` (`dist/reports/verify.json`).
- Index/cosmetic gates: `index.fallback_violations=0` (3 fallback, 3 allowlisted, 672941 distinct token buckets, 833054 rules), `cosmetic.violations=0` (48022 rules, 47744 native CSS, 278 trusted procedural `has-text`, 0 scriptlets/action/unparsed) (`dist/reports/verify.json`).
- Rewrite volume: `rewrites_applied=62970`, receipts capped in build payload (`receipts_count=1000`, `receipts_total=62970`) (`dist/reports/build.json`).
- Bench (admitted baseline vs candidate): opt bytes `47167597 -> 47167613` (+16), no-opt bytes `47167661 -> 47167685` (+24), build ms `642 -> 673` (+31ms), QPS `229440.04 -> 225294.39` (-1.81%) (`dist/reports/bench.json`).
- Manifest: `adblock_version="=0.13.7"`, 19 sources (`dist/reports/manifest.json`).

The near-identical bench is explained by baseline sync (see Q3).

## Q1) What algorithms already exist?

### Rewrite families (implemented)

`crates/rewrite/src/lib.rs` implements these enabled/known families:

| Family | Function | Kind | Guard/equivalence |
|---|---|---:|---|
| `type_union` | `rewrite_network` | network option union | group-key constraints + `structural_check_network` + `network_equivalence` |
| `domain_union` | `rewrite_network` | network domain union | same + domain-hash merge checks |
| `exception_type_union` | `rewrite_network` | exception type union | same, exception-only |
| `exception_domain_union` | `rewrite_network` | exception domain union | same, exception-only, rejects negated domains |
| `to_domain_union` | `rewrite_network` | `$to=` union | same, `$to=` only |
| `cosmetic_host_union` | `rewrite_cosmetic` | cosmetic host union | selector/payload/action/host constraints + `structural_check_cosmetic` + `cosmetic_equivalence` |
| `annoyance_normalize` | `rewrite_annoyances` (`annoyances.rs`) | annoyance cosmetic normalization/classification | delegated module; rewrites spliced into rule list; receipts extended (not enabled in config) |
| `mask_subsumption` | `rewrite_subsumption` | remove narrower mask rule | structural key + `mask_subsumes` + `network_equivalence` |
| `domain_subsumption` | `rewrite_subsumption` | remove domain-restricted when global exists | structural key + domain-empty check + `network_equivalence` |
| `hostname_subsumption` | `rewrite_subsumption` | remove subdomain rule when ancestor exists | structural key + ancestor relation + `network_equivalence` |
| `pattern_subsumption` | `rewrite_subsumption` | remove redundant plain substring rule | plain-substring shape guard + prefix/suffix separator boundary + `network_equivalence` |
| `network_canonicalization` | `canonicalize_network` | alias/option canonicalization | `canonical_network_text` + `reparse_matches` identity + `network_equivalence` |
| post-canonicalization dedup | `post_canonicalization_dedup` | exact text dedup after canonicalization | textual only, no receipt, no equivalence |

Entry/gating: `rewrite()` computes badfilter targets, runs enabled families in fixed order, then post-canonical dedup (`lib.rs:25-134`).

### Verify/bench algorithms

- Two-engine differential verify: build optimized baseline engine from `admitted_rules` and optimized candidate engine from candidate text (`verify/src/lib.rs:76-96`).
- Network corpus generation: unconditional negative probes + stride-sampled rule probes + special/matrix/general prioritized cases; max-case budget (`lib.rs:351-723`).
- Receipt corpus generation: parse receipt before/after network rules into targeted probes (`lib.rs:725-819`).
- Decision comparison: full `Decision` struct incl. redirect/rewritten_url/CSP; CSP compared as sorted multiset (`lib.rs:267-347`).
- Cosmetic comparison: sampled hosts (receipt hosts first), compare `url_cosmetic_resources` snapshots with normalized injected script/declarations (`lib.rs:121-152`, `858-955`).
- Gates: golden-rule pass recheck (`passes_golden_rule`), emit-order equality, index coverage (`verify/src/index.rs`), cosmetic tier coverage (`verify/src/cosmetic.rs`) (`lib.rs:162-214`).
- Bench: optimized/no-opt bytes + build ms + QPS over generated corpus (`lib.rs:238-266`).

## Q2) Which are structurally guarded and which only textually guessed?

### Structurally guarded (with semantic proof)

- **Network canonicalization**: skips badfilter/target/ineligible/non-active; requires textual change from `canonical_network_text()`; requires `reparse_matches()` (parsed identity equality: mask/features/hostname/body/domains/modifier etc.); then engine `network_equivalence()` before commit. Receipt checks: `reparse-equal, engine-differential, golden-rule-postcondition` (`lib.rs:150-214`).
- **Network unions**: grouped by explicit structural key (prefix + mask/features/domain hashes/modifier/tag/permissions; type unions ignore type-bit portion by key design) and option-shape acceptance by family. Candidate text is merged, but accepted only after `structural_check_network()` (reparse and field equality) and `network_equivalence()`. Receipt includes structural/reparse/differential/golden-rule checks (`lib.rs:303-489`, `955-1015`).
- **Subsumptions**: candidates grouped by broad structural keys (`subsumption_key` over many parsed fields). Family-specific structural predicates (`mask_subsumes` with `SUBSUMABLE_MASK`, domain-empty/global, hostname ancestor, plain-substring shape + separator-boundary prefix/suffix). Removal applied only after `network_equivalence()` passes; receipt records structural-subsumption/reparse-equal/engine-differential (`lib.rs:492-953`).
- **Cosmetic host union**: constrained to active/eligible hide, no script/action/entities/not_hosts, `##` only, same payload/selector_ops/permissions group. `structural_check_cosmetic()` reparses and checks hosts/selector/action mask. Then `cosmetic_equivalence()` (`lib.rs:1045-1182`).
- **Verify index/cosmetic gates**: structural/engine-model checks over emitted text (token selector mirror; cosmetic parser/resource trust classification), independent of rewrite receipts (`verify/src/index.rs`, `verify/src/cosmetic.rs`).

### Textually guessed / text-first (or weaker)

- **Candidate construction in unions/canonicalization** is text manipulation (`split_network_options`, string formatting/joins, `canonical_network_text`). This is safe only because of subsequent structural+equivalence gates, but the *proposal* mechanism is textual.
- **`post_canonicalization_dedup()` is textual-only**: removes exact `rule.text()` duplicates after canonicalization, keeps first occurrence, emits no receipt and no equivalence check (`lib.rs:136-148`). It relies on canonicalization having made strings identical; it is not itself semantically proven.
- **Rule-family detection in annoyance pass** is text/pattern based (`annoyances.rs`), and CLI integration splices by `network.text.contains("##")` (`lib.rs:90-113`) — a textual proxy for cosmetic rule shape.
- **Rewrite option splitting** rejects ambiguous forms (`prefix.contains('$')`, options containing `$`) and returns `None` (`lib.rs:283-301`), so some safe cases are missed rather than unsafely rewritten (conservative).

Net: no rewrite family is accepted on text alone except post-canonical exact-text dedup; that dedup is the only post-canonical mutation without a receipt/equivalence proof.

## Q3) What does the current baseline sync do to verify and bench?

### What admission baseline means initially

- `admit::admit()` builds `baseline` as admitted/visible pre-rewrite rules (includes badfilter-resolved/target records for baseline visibility as modeled) and preserves preparse original baseline rule when present (`crates/admit/src/lib.rs:90-176`).
- Model docs state baseline is pre-rewrite/visible-before-badfilter-resolution (`crates/model/src/model.rs:522-576`).

### What CLI does afterwards

- After dedup: removes dedup-dropped texts from `admission.baseline` (`crates/cli/src/main.rs:346-355`).
- During rewrite-stage plugin actions: removes policy-excluded texts from `admission.baseline` for index-efficiency/cosmetic-tier/badfilter-barrier plugin exclusions (`crates/cli/src/main.rs:430-520`, `575-660`).
- Then overwrites baseline with rewritten rules:

```rust
// Sync admission.baseline with rewrite.rules so VERIFY compares identical
// rule sets. Rewrite (e.g., type_union) may merge or remove rules, and
// baseline must match exactly what's emitted.
admission.baseline = rewrite.rules.clone();
```
(`crates/cli/src/main.rs:566-570`)

### Effect on VERIFY

- `Pipeline::verify()` passes `&self.admission.baseline` as admitted baseline and also passes candidate emitted rules/text/canonical text/receipts (`crates/cli/src/main.rs:706-716`).
- `verify::verify()` builds baseline engine from that baseline and candidate engine from candidate text (`crates/verify/src/lib.rs:81-96`). Because baseline was synced to rewritten rules, the differential compares **post-rewrite rules vs emitted candidate text**, not **pre-rewrite admitted rules vs post-rewrite emitted output**.
- Consequences:
  - Verify still catches emit/canonical-order/text-serialization drift, resource/index/cosmetic-tier issues, golden-rule/emit-order violations, and receipt-probe execution against the same post-rewrite baseline.
  - Verify no longer provides an independent end-to-end semantic proof that rewrites preserved pre-rewrite behavior; that proof depends on rewrite-time `network_equivalence`/`cosmetic_equivalence` checks and receipt generation.
  - Receipt corpus probes are less meaningful as "before vs after rewrite" because the "before" baseline engine is already rewritten.

### Effect on BENCH

- `Pipeline::bench()` passes `&self.admission.baseline` (post-rewrite) and candidate text (`crates/cli/src/main.rs:718-726`).
- `verify::bench()` compares admitted-baseline engine vs candidate-text engine; with synced baseline this measures almost identical rule sets. This matches report deltas (+16 opt bytes, +24 no-opt bytes, +31ms build, -1.81% QPS).

## Q4) What concrete code changes would restore a genuine baseline while keeping policy exclusions typed?

Goal: VERIFY/BENCH baseline = admitted, post-dedup, pre-rewrite semantics (including preparse-original cosmetic baseline), while still excluding only typed policy exclusions.

1. **Snapshot baseline before rewrite (minimal, local change in `crates/cli/src/main.rs`)**
   - After dedup and dedup-stage typed exclusions are applied to `admission.baseline` (current line ~346-355), clone a verify baseline:
     - `let mut verify_baseline = admission.baseline.clone();`
   - Do **not** execute `admission.baseline = rewrite.rules.clone();` at lines 566-570.
   - Pass `verify_baseline` to verify/bench (add field or pass through Pipeline). Keep `admission.accepted`/`rewrite.rules` for emit.

2. **Keep typed policy exclusions in sync on the baseline snapshot**
   - For every plugin branch that currently does "remove excluded rules from admission.baseline..." because it is a *typed policy exclusion* (index_efficiency, cosmetic_tier_guardian, badfilter-barrier at rewrite, etc.), also remove from `verify_baseline` using the same `excluded_texts` set and keep the existing `ExclusionRecord` (`PluginExcluded`/reasoned record) emission.
   - Do not remove baseline entries for rewrite transformations/merges/removals (union/subsumption/canonicalization/annoyance_normalize) except where a typed exclusion record is emitted.
   - Concrete sites: around `crates/cli/src/main.rs:479-487`, `566-570` (remove sync), `633-641`; also ensure badfilter barrier rewrite block (around 520-575) prunes baseline snapshot if it excludes.

3. **Handle post-canonicalization textual dedup explicitly**
   - `post_canonicalization_dedup()` removes exact-text duplicates with no receipt (`crates/rewrite/src/lib.rs:136-148`). If baseline keeps pre-canonical distinct texts but candidate keeps one canonical text, behavior should be equivalent but corpus/coverage shifts.
   - Options (safe):
     - Convert post-canonical dedup into a receipted rewrite/removal (preferred for auditability), or
     - When dedup removes a canonicalized duplicate whose surviving text is identical, also prune only exact duplicate texts from `verify_baseline` and record a typed/dedup receipt.

4. **Preserve admission baseline semantics through pipeline**
   - Keep `admit::admit()` as source of pre-rewrite baseline (already preserves `record.baseline_rule` for preparse rewrites; `crates/admit/src/lib.rs:165-173`).
   - Consider renaming fields for clarity: `admission.pre_rewrite_baseline` vs `admission.visible_baseline` to avoid future accidental overwrite.

5. **Adjust verify input contract (optional but clearer)**
   - `verify::verify()` currently takes `admitted_rules` (baseline) and `candidate_rules` (emitted) and uses `admitted_rules` for corpus generation (`crates/verify/src/lib.rs:81-100`). Keeping that is fine once baseline is genuine.
   - Optionally add a mode/field to report whether baseline is pre-rewrite or post-dedup pre-rewrite for audit transparency.

6. **Tests to add with the change**
   - Unit/integration test: a rule rewritten by union/subsumption produces different baseline and candidate rule sets/texts but verify passes; and verify fails if rewrite is intentionally broken.
   - Regression test ensuring plugin policy exclusions (typed `PluginExcluded`) are absent from both baseline and candidate.
   - Fixture/build assertion in `crates/cli/tests/fixture_build.rs` (or new test) that verify baseline source is pre-rewrite (e.g., expose count/hash in report) rather than cloned rewrite rules.

## Q5) Which rewrite families are best candidates for safe improvement?

Prioritized by safety (existing structural/equivalence pattern) and likely impact:

1. **`pattern_subsumption` (high confidence, bounded extension)**
   - Already conservative and well-guarded (`plain_substring_rule` + separator-boundary prefix/suffix + equivalence). 
   - Safe improvements: broaden evidence/receipts metrics, add more explicit tests for URL-boundary cases, and consider only narrowly proven additional separator classes if engine semantics confirm. Avoid wildcard/regex/general substring cases.

2. **`network_canonicalization` (safe, incremental)**
   - Strongest guard pattern (`canonical_network_text` + `reparse_matches` + engine differential). 
   - Good candidate for additional alias/option-order canonicalizations only when canonical form is parse-identical by existing identity comparator and equivalence passes. Keep receipts per rule.

3. **Exception/domain/type unions (`exception_*`, `domain_union`, `type_union`, `to_domain_union`) (medium, already structured)**
   - Existing grouping keys and structural checks are good. Improvements should focus on reducing missed merge opportunities caused by overly strict textual option splitting/keying, not loosening checks.
   - Safe direction: normalize equivalent option ordering/forms before grouping (or reuse canonicalization pre-pass) while retaining `structural_check_network` + equivalence.

4. **`hostname_subsumption` / `domain_subsumption` / `mask_subsumption` (medium)**
   - Sound but limited by strict key equality. Could add more cases where "same except host/domain/mask" is proven, but only by extending structural predicates with explicit proofs and equivalence.
   - Avoid broadening past currently provable host-ancestor / global-domain / mask-bit relations.

5. **`cosmetic_host_union` (lower yield, safe)**
   - Already strict and safe. Possible improvement: union additional cosmetic forms only when payload/action/selector semantics are proven identical; current constraints are appropriately narrow.

6. **`annoyance_normalize` (defer / separate track)**
   - Code exists but is not enabled in `config/sources.toml` and classification is text/pattern driven. Before performance/size work, it needs explicit enablement policy, fixture coverage, and confirmation it cannot create detectable/broader selectors; keep behind config.

7. **Not a safe candidate without new proof surface: regex/wildcard fusion**
   - `regex_fusion=false` in config and backlog notes it open. This would be high risk for overblocking/semantic drift; do not pursue before a narrow equivalence harness.

## Bottom line

- Rewrite engine has meaningful, mostly well-guarded families (unions, subsumptions, canonicalization, cosmetic union) plus a textual post-canonical dedup.
- Verification/bench infrastructure is strong (large corpus, receipts, index/cosmetic gates, golden-rule/emit-order checks).
- The main audit issue is **baseline integrity**: CLI rewrites `admission.baseline` to `rewrite.rules.clone()`, collapsing VERIFY/BENCH into post-rewrite-vs-candidate checks and making bench deltas uninformative for rewrite benefit. Restoring a pre-rewrite baseline snapshot (while still applying typed policy exclusions) is the highest-value correctness fix.
