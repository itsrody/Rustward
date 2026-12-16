# Repository State Audit (Phase 4)

Scope: current implementation state only (no code changes). Evidence gathered from local source, config, reports, tests, and docs on 2026-12-15.

## 1) Rewrite engine (`crates/rewrite/src/lib.rs`)

### Entry point and enabled-family gating

- `rewrite()` is the only public rewrite entry; it clones input rules, computes badfilter targets, applies enabled families, then returns `RewriteResult { rules, receipts }` (`crates/rewrite/src/lib.rs:16-35`, `25-36`, `122-132`).

```rust
#[derive(Debug, Clone)]
pub struct RewriteResult {
    pub rules: Vec<Rule>,
    pub receipts: Vec<RewriteReceipt>,
}

#[must_use = "ignoring rewrite result silently drops rewritten rules"]
pub fn rewrite(rules: Vec<Rule>, config: &Config) -> Result<RewriteResult> {
    let mut rules = rules;
    let mut receipts = Vec::new();
    let badfilter_targets: HashSet<EngineId> = rules
        .iter()
        .filter_map(|rule| match rule {
            Rule::Network(network) if network.is_badfilter => Some(network.engine_id),
            _ => None,
        })
        .collect();
```

```rust
    for family in [
        "mask_subsumption",
        "domain_subsumption",
        "hostname_subsumption",
        "pattern_subsumption",
    ] {
        if config.rewrite_enabled(family) {
            rewrite_subsumption(&mut rules, family, &badfilter_targets, &mut receipts)?;
        }
    }
    // Canonicalization runs last: its `Rewritten` state must not hide rules from the grouping and
    // subsumption passes above.
    if config.rewrite_enabled("network_canonicalization") {
        canonicalize_network(&mut rules, &badfilter_targets, &mut receipts)?;
    }
    // Canonicalization can make previously-distinct rules textually identical (e.g. alias
    // normalization). Drop exact duplicates that emerged, keeping the first occurrence.
    post_canonicalization_dedup(&mut rules);

    Ok(RewriteResult { rules, receipts })
}
```

### Algorithms/families present

- Network union families: `type_union`, `domain_union`, `exception_type_union`, `exception_domain_union`, `to_domain_union` via `rewrite_network()` (`lib.rs:37-85`, `303-489`).
- Cosmetic union: `cosmetic_host_union` via `rewrite_cosmetic()` (`lib.rs:82-85`, `1045-1139`).
- Annoyance normalization: `annoyance_normalize` delegates to `rewrite_annoyances()` (separate module) and splices cosmetic rules (`lib.rs:86-113`; module exists at `crates/rewrite/src/annoyances.rs:1-40`).
- Subsumption families: `mask_subsumption`, `domain_subsumption`, `hostname_subsumption`, `pattern_subsumption` via `rewrite_subsumption()` (`lib.rs:114-121`, `492-704`).
- Canonicalization: `network_canonicalization` via `canonicalize_network()` (`lib.rs:122-133`, `150-214`).
- Post-canonicalization exact dedup: `post_canonicalization_dedup()` (no receipt) (`lib.rs:136-148`).

### Structural/textual guards (what is actually checked)

- Canonicalization candidate selection is textual+reparse guarded: skips badfilter/target/inelegible/non-active, requires `canonical_network_text()` change, then `reparse_matches()`; only then applies and checks engine differential equivalence (`lib.rs:150-214`).

```rust
fn canonicalize_network(
    rules: &mut [Rule],
    badfilter_targets: &HashSet<EngineId>,
    receipts: &mut Vec<RewriteReceipt>,
) -> Result<()> {
    let mut planned: Vec<(usize, String, String)> = Vec::new();
    for (index, rule) in rules.iter().enumerate() {
        let Rule::Network(network) = rule else { continue; };
        if network.is_badfilter
            || badfilter_targets.contains(&network.engine_id)
            || network.eligibility != Eligibility::Eligible
            || network.state != RuleState::Active
        {
            continue;
        }
        let Some(candidate) = canonical_network_text(&network.text) else { continue; };
        if candidate == network.text || !reparse_matches(network, &candidate) {
            continue;
        }
        planned.push((index, network.text.clone(), candidate));
    }
    for (index, before, candidate) in planned {
        ...
        if !network_equivalence(std::slice::from_ref(&before), &candidate, permissions)? {
            continue;
        }
        ...
        receipts.push(RewriteReceipt { ... checks: vec![
            "reparse-equal".to_string(),
            "engine-differential".to_string(),
            "golden-rule-postcondition".to_string(),
        ]});
    }
    Ok(())
}
```

- `reparse_matches()` compares parsed filter identity (mask/features/hostname/body/anchors domains/modifier) against original rule identity; body comparison uses `unescape_literal_body()` (`lib.rs:216-281`).
- Network union grouping is partly structural/textual by key construction:
  - accepts only eligible active non-badfilter non-target rules.
  - requires option split (`split_network_options`) and family-specific option-shape constraints.
  - builds group key from prefix/mask/features/domain hashes/modifier/tag/permissions; type unions intentionally ignore network-type bits in key (`lib.rs:303-397`).
  - candidate is built by text option merge (`build_network_candidate`) then checked by `structural_check_network()` (reparse + mask/features/hostname/body/modifier/domain-hash equality) then `network_equivalence()` (`lib.rs:399-489`, `955-1015`).
- Subsumption is structurally keyed by many parsed fields (`subsumption_key` over debug-formatted fields) and has family-specific semantic guards:
  - mask subsumption only for `SUBSUMABLE_MASK` bits (`lib.rs:706-849`, `941-953`).
  - domain subsumption removes domain-restricted when global sibling exists (`lib.rs:548-568`).
  - hostname subsumption uses hostname ancestor relation (`lib.rs:569-597`, `955-967`).
  - pattern subsumption only for "plain substring" rules with strict shape constraints; prefix/suffix boundary checks use separator set (`lib.rs:598-704`, `851-939`).
  - every removal is verified with `network_equivalence()` before receipt/removal (`lib.rs:669-704`).
- Cosmetic union groups by payload JSON + selector + selector_ops + permissions, only active eligible hide rules, host-only `##`, no entities/not_hosts/script/action detail; structural check reparses and compares selector/hosts/mask; then `cosmetic_equivalence()` (`lib.rs:1045-1142`, `1144-1182`).
- Post-canonicalization dedup is purely textual (`rule.text()` set) and emits no receipt (`lib.rs:136-148`).

### Badfilter handling in rewrite

- Rewrite builds `badfilter_targets` from current rules and refuses to rewrite/canonicalize/subsume rules that are badfilters or targets (`lib.rs:29-35`, `164-173`, `324-333`, `508-517`). This is a local barrier, not a global admission policy.

## 2) Verification/bench (`crates/verify/src/lib.rs`, `crates/verify/src/index.rs`, `crates/verify/src/cosmetic.rs`)

### Public API and engine construction

- `verify()` builds two optimized engines with same resources: admitted baseline from `admitted_rules`, candidate from `candidate_text` (`crates/verify/src/lib.rs:76-96`).
- `candidate_lists()` uses config engine permissions for candidate text; `admitted_lists()` groups admitted rule texts by `rule.source_permissions()` (`lib.rs:65-79`).
- `build_engine()` parses into `FilterSet` per list with permissions, then builds optimized or no-opt engine and loads resources (`lib.rs:46-63`).

```rust
pub fn verify(
    config: &Config,
    admitted_rules: &[Rule],
    candidate_rules: &[Rule],
    candidate_text: &str,
    canonical_text: &str,
    resources: &[Resource],
    receipts: &[RewriteReceipt],
) -> Result<VerifyReport> {
    let admitted = build_engine(&admitted_lists(admitted_rules), resources, true);
    let candidate = build_engine(
        &candidate_lists(candidate_text, config.engine.permissions),
        resources,
        true,
    );
    let (mut corpus, network_rules_probed) =
        generate_corpus(admitted_rules, config.verify.max_cases);
    let (receipt_corpus, rewrite_receipts_exercised) =
        generate_receipt_corpus(receipts, config.verify.max_cases);
    corpus.extend(receipt_corpus);
```

### Differential checks/gates

- Network decisions compared by full observable `Decision` (`blocked/important/exception/redirect/rewritten_url/csp`) via `check_network_request_subset(..., false, true)`; CSP normalized by sorted multiset (`lib.rs:267-347`, `285-304`).
- Cosmetic differential compares `url_cosmetic_resources` snapshots (sorted selectors/actions/generichide + normalized injected script/declarations) on sampled hosts (`lib.rs:121-152`, `858-955`).
- Receipt-driven probing: `generate_receipt_corpus()` parses receipt before/after network rules and creates targeted URL/kind probes; also receipt cosmetic hosts are prioritized in host sample (`lib.rs:725-819`, `771-786`).
- Golden-rule gate re-checks emitted candidate rules (`passes_golden_rule`) and counts violations (`lib.rs:162-179`, `957-1005`).
- Emit-order gate compares candidate text to canonical emitted text (`lib.rs:168-186`).
- Index gate uses `index::coverage()` over emitted text + allowlist; any fallback violation pushes mismatch (`lib.rs:187-197`; `crates/verify/src/index.rs:1-120`, `67-120` shows mirrored token-selector model).
- Cosmetic tier gate uses `cosmetic::coverage()` over emitted text/resources/config; any violation pushes mismatch (`lib.rs:198-214`; `crates/verify/src/cosmetic.rs:1-120`).

### Corpus generation / coverage

- Corpus includes unconditional negative probes, then stride-sampled per-rule probes with per-rule prioritized sampling; special/matrix/general cases for important/exception/csp/redirect/removeparam/domain/to-domain (`lib.rs:351-543`, `546-723`).
- Coverage counters reported: network rules total/probed, receipt total/exercised (+ cosmetic receipt hosts exercised), cosmetic hosts total/checked (`lib.rs:153-176`, `216-231`).

### Bench

- Bench builds admitted/candidate optimized and no-opt engines, computes serialized bytes/build ms and request throughput QPS over generated corpus (`lib.rs:238-266`, `269-293`).
- It uses `admitted_rules` (baseline argument) vs `candidate_text` only; no receipts/cosmetic/index checks.

## 3) CLI baseline handling (`crates/cli/src/main.rs`)

### Baseline lifecycle (actual)

- Pipeline builds admission via `admit::admit()` after parse (`cli.rs:149-176` shows parse then admit; `admit` itself creates baseline).
- During dedup, CLI removes dedup-dropped texts from `admission.baseline` (`cli.rs:346-355`).
- During rewrite-stage plugin exclusions, CLI removes excluded texts from `admission.baseline` in multiple places (index_efficiency, cosmetic_tier_guardian, badfilter barrier at rewrite) (`cli.rs:479-487`, `633-641`, plus surrounding plugin blocks around 430-520 and 566-660).
- After rewrite, CLI explicitly synchronizes baseline to rewritten rules:

```rust
        // Sync admission.baseline with rewrite.rules so VERIFY compares identical
        // rule sets. Rewrite (e.g., type_union) may merge or remove rules, and
        // baseline must match exactly what's emitted.
        admission.baseline = rewrite.rules.clone();
```
(`crates/cli/src/main.rs:566-570`)

- Verify/bench use that baseline:
  - `verify()` passes `&self.admission.baseline`, `&self.emit.rules`, candidate/canonical text, resources, receipts (`cli.rs:706-716`).
  - `bench()` passes `&self.admission.baseline`, candidate text, resources, emit order (`cli.rs:718-726`).

### Consequence

- Baseline used by VERIFY/BENCH is post-rewrite (and post-rewrite plugin mutations), not pre-rewrite admitted state. This makes verify's engine differential mostly a post-rewrite-vs-emitted check; rewrite's own equivalence checks and receipt probes become primary protection for rewrite correctness.

## 4) Admission baseline semantics (`crates/admit/src/lib.rs`, `crates/model/src/model.rs`)

- Admission constructs both `accepted` and `baseline` and pushes into baseline when a rule is admitted (including badfilter-resolved/badfilter-target cases as excluded-from-accepted but represented in baseline) (`admit/src/lib.rs:90-170`).
- For cosmetic preparse rewrites, baseline preserves original `record.baseline_rule` when present (`admit/src/lib.rs:165-173`).
- Model documents baseline as "pre-rewrite rule shape used as VERIFY baseline when one exists" (`model/src/model.rs:522-525`) and `AdmissionResult.baseline` as "visible to engine before build-time $badfilter resolution" (`model/src/model.rs:568-576`). CLI later overwrites this meaning.

## 5) Config and enabled surface (`config/sources.toml`)

- Verify budget/corpus: `max_cases = 250000`, `max_cosmetic_hosts = 2048`, `max_mismatches = 0`, required true (`config/sources.toml:18-33`).
- Rewrite enabled list includes canonicalization, unions, 4 subsumptions; `regex_fusion = false` (`config/sources.toml:119-133`).
- Cosmetic policy allows native CSS + `has-text`/`matches-attr` only; scriptlets/action operators/regex/chained procedural disabled (`config/sources.toml:92-114`).
- Admitted semantic gaps are narrow (`all`, dropped method/scheme, `ubo_bare_hostname`) (`config/sources.toml:52-53`).
- Plugins dir enabled (`config/sources.toml:114-118`).

## 6) Published report evidence (`dist/reports/*`)

From local `dist/reports` (current workspace state):

- `build.json` metrics: `rewrites_applied=62970`, `receipts_total=62970`, `receipts_exercised=60859`, `network_rules_total=833054`, `network_rules_probed=249945`, `cosmetic_hosts_total=43019`, `cosmetic_hosts_checked=2048`, `verify_cases=500000`, `index_fallback_violations=0`, `cosmetic_tier_violations=0`, `decision_mismatches=0` (`dist/reports/build.json`).
- `build.json` verification object mirrors verify report: required true, 0 mismatches/golden/emit-order violations, 500000 cases (`dist/reports/build.json` verification block).
- `verify.json`: same zeros/coverage/index/cosmetic totals; index shows 833054 rules, 672941 distinct token buckets, 3 fallback all allowlisted, no fallback samples/violations (`dist/reports/verify.json`).
- `bench.json`: admitted vs candidate nearly identical (`admitted_opt_bytes=47167597`, `candidate_opt_bytes=47167613`, `admitted_noopt_bytes=47167661`, `candidate_noopt_bytes=47167685`), build ms `642` vs `673`, QPS `229440.04` vs `225294.39` (`dist/reports/bench.json`).
- `manifest.json`: `adblock_version="=0.13.7"`, 19 input sources, build id `fe362bdbd62f004a...` (`dist/reports/manifest.json`).

Quantitative note: bench delta is near-zero (candidate +16 optimized bytes, +24 no-opt bytes, +31ms build, -1.81% QPS) which is consistent with baseline being synced to post-rewrite rules.

## 7) Tests/fixtures observed

- `crates/cli/tests/fixture_build.rs` asserts end-to-end build output contains rewrite effects (unioned domains/types, cosmetic host union, contains/queryprune normalization outcomes, pattern subsumption removals) and checks reports (`verify.json` zeros/cosmetics/index, `build.json` rewrites_applied=9, rewrites.tsv contains expected families) (`crates/cli/tests/fixture_build.rs:59-176`, `200-305`).
- The fixture test validates emitted artifacts and report invariants, but does not assert a pre-rewrite baseline-vs-candidate differential (it cannot, given current CLI baseline sync).
- `crates/rewrite/src/lib.rs` has only local unit tests for boundary helpers (`plain_body_subsumes_prefix/suffix`) (`crates/rewrite/src/lib.rs:1236-1270`), not family-level integration tests.

## 8) Docs/status context

- `docs/PIPELINE_REDESIGN.md` describes intended stage separation (dedup/classify/rewrite/index/emit) but current codebase still runs parse->admit->classify->dedup->rewrite in CLI and keeps rewrite/index logic in existing crates (`docs/PIPELINE_REDESIGN.md:1-120`).
- `docs/QUALITY_BACKLOG.md` marks many items done (including R9 pattern subsumption #16, index coverage gate #19, cosmetic tier gate #20) and tracks open perf/compression targets (#9) (`docs/QUALITY_BACKLOG.md:1-140`).
