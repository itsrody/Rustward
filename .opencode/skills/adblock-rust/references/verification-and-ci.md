# Verification and CI runbook

Rustward's publish gate is a differential test against the real `adblock-rust` engine, not a lint
or a snapshot. A green build means the emitted list is behaviorally equivalent to the admitted
baseline for the sampled universe and stays inside the golden rule.

## Publish gate

`config/sources.toml`:

```toml
[verify]
required = true
corpus = ["generated", "fixtures"]
max_mismatches = 0
max_cases = 250000
max_cosmetic_hosts = 2048
bench_iterations = 3
```

Exit status `2` means publication is blocked. Never raise `max_mismatches`, delete a corpus case, or
skip the golden-rule assertion to get a green run.

## Engines and baselines (current implementation)

`verify::verify(config, admission.baseline, emit.rules, candidate_text, canonical_text,
resources, receipts)` builds exactly two engines with the same feature profile and resources:

1. **Admitted baseline** — rules that passed the golden rule, before dedup/rewrite. Policy
   exclusions live in `excluded.tsv` and are not mismatches. `$badfilter` lines and their targets
   stay in this baseline even though output omits both. Preparse rewrites (D6 extended CSS, D4
   alias, …) contribute their original `baseline_rule` so the comparison is before/after
   normalization, not rewritten-vs-rewritten.
2. **Candidate** — the final `emit.rules` / `Rustward.txt` text in `compiler-friendly-v1` order.

Both are built with `Engine::new_with_filter_set` (optimizer on) plus `use_resources`.
`verify::bench` additionally builds admitted/candidate engines with
`Engine::new_with_filter_set_no_optimize` and records build ms, serialized bytes, and QPS.

Not currently in `crates/verify`: a separate “engine baseline” of all parsed raw lines, no-optimize
differential verification, or a seeded-shuffle control.
`docs/ARCHITECTURE.md` §8 describes that richer target design; the code above is the actual gate.
If you add one of those controls, add it to both the implementation and this reference.

## Decision tuple (must match exactly)

```
should_block()
important
exception.is_some()     // via check_network_request_subset(..., force_check_exceptions = true)
redirect
rewritten_url
get_csp_directives()   // sorted comma-separated policies
```

Do **not** compare `filter` / `exception` raw debug text: rewrites intentionally change which rule
matches. Do compare the presence/absence of a block/exception, not the rule identity.

`get_csp_directives()` joins matching filters from a `HashSet`, so the engine returns the same
policy set in arbitrary order; compare the sorted comma-separated multiset, not the raw string.

A rule-only boolean check is insufficient. It misses regressions in `$important`, `$domain`/`$to`
targeting, `$removeparam`, `$csp`, request-type narrowing, and redirects.

## Corpus generation (current implementation)

`generate_corpus(admitted_rules, max_cases)`:

1. **Unconditional negative controls** — 5 fixed hosts × 10 request types, plus a query-string
   probe per host, against `https://example.org/`. These survive every budget cut.
2. **Per-rule positives** — admitted network rules are sampled by stride so every source is
   represented; each rule gets at most 24 cases (minimum 1).
   - special-action grid first: rules with `$important`, exception, `$csp`, `$redirect`, or
     `$removeparam` vary URL/source/type/method;
   - `$domain`/`$from`/`$to` matrix when any domain set is present;
   - general grid for every sampled rule.
   - URLs come from `hostname` (host, path, subdomain), `$to` domains, the trimmed literal body in
     path and query, and `$removeparam` parameter names. Sources are fixed
     `site-a.example`/`site-b.example`/`neutral.example` plus `$domain`/`$from` values. Types come
     from the parsed mask bits (fallback: script/image/document/subdocument/xhr); methods from the
     method bits (fallback: GET/HEAD/POST).
3. **Rewrite-receipt probes** — `generate_receipt_corpus` samples receipts and parses each
   `before` entry and the `after` text into targeted script/image requests. This is what catches a
   rewrite whose removed rule would otherwise never be sampled.

The two generators have separate budgets: `generate_corpus` truncates at `max_cases`, then the
receipt corpus may add up to `max_cases` more. That is why a 250,000-case budget can report
~488,000 `cases_checked`. `rewrite_receipts_exercised` also counts cosmetic receipts whose hosts
land in the selected cosmetic set.

The `[verify].corpus` config field exists but is not consumed by `crates/verify` today; the corpus
is rule-derived. Add fixture loading or deterministic mutation only with code, and document it here.

## Cosmetic verification

Host set = every `CosmeticRule.hosts` / `.entities` value in the admitted baseline plus hosts
derived from receipt `before`/`after` text (fallback `example.com` when empty). Receipt hosts are
selected first, then the remaining hosts are stride-sampled up to `max_cosmetic_hosts`.

For each selected host, compare `UrlSpecificResources` after normalization:

- sorted `hide_selectors`;
- sorted `procedural_actions`;
- `generichide`;
- normalized `injected_script`.

Scriptlet normalization sorts independent `try { ... } catch ( e ) { }` blocks and top-level
`function` / `async function` / `class` declarations, because re-emission changes concatenation
order. This is a multiset comparison, not an order comparison.

The harness does **not** call `hidden_class_id_selectors` or compare `resources.exceptions` today.
Generic class/id behavior is covered by the golden-rule re-check and the engine differential, not a
direct generic-selector query. Do not claim otherwise in review notes.

The golden-rule re-check (`passes_golden_rule`) verifies eligibility, excluded families, accepted
semantic gaps, network regex/match-case/gap constraints, and cosmetic payload/digest class.
`emit_order_violations` is `candidate_text != canonical_text` for the configured emit order.

## Report shape

`dist/reports/verify.json`:

```json
{
  "required": true,
  "mismatches": [],
  "golden_rule_violations": 0,
  "emit_order_violations": 0,
  "cases_checked": 488660,
  "coverage": {
    "network_rules_total": 781007,
    "network_rules_probed": 245922,
    "rewrite_receipts_total": 59068,
    "rewrite_receipts_exercised": 57424,
    "cosmetic_hosts_total": 78582,
    "cosmetic_hosts_checked": 63278
  },
  "index": {
    "rules": 680749,
    "single_domain": 3507,
    "pattern_token": 676779,
    "remove_param": 426,
    "multi_domain": 22,
    "to_domain": 1,
    "optimizer_fused": 11,
    "fallback": 3,
    "fallback_allowlisted": 3,
    "fallback_violations": 0,
    "builder_dropped": 0,
    "distinct_token_buckets": 541392,
    "max_token_bucket": 71
  }
}
```

Numbers drift with the corpus and upstream lists. The invariants are `required: true`,
`mismatches: []`, `golden_rule_violations: 0`, `emit_order_violations: 0`,
`index.fallback_violations: 0`, and stable-or-improving coverage.

The `index` object mirrors `NetworkFilter::get_tokens`, the per-list `TokenSelector`, the builder's
broad/negated `$to` drops, and list routing over the emitted text. A rule counted in
`fallback_violations` would be scanned from the token-0 fallback for every request and blocks
publication; `fallback_allowlisted` is limited to inherently tokenless short/numeric patterns listed
in `verify.index_fallback_allowlist`. Never extend that allowlist to mask a failed rewrite.

Audit with:

```sh
jq '{required, mismatches, golden_rule_violations, emit_order_violations,
     cases_checked, index, coverage}' dist/reports/verify.json
jq '.sources | length' dist/reports/manifest.json   # source count (currently 21)
jq '.adblock_version' dist/reports/manifest.json
wc -l dist/Rustward.txt
cat dist/reports/build.md
```

Interpretation:

- `mismatches` must be `[]`. A non-empty list is never “noise”.
- `golden_rule_violations` and `emit_order_violations` must be `0`.
- `index.fallback_violations` must be `0`; inspect `index.fallback_samples` if it is not.
- `cases_checked` dropping sharply means corpus generation or admission collapsed.
- `network_rules_probed` / `rewrite_receipts_exercised` / `cosmetic_hosts_checked` should stay a
  meaningful fraction of totals. A drop means stride/selection changed.
- Parse-error count (`dist/reports/analysis.json`) and rewrite count should be explainable by the
  source diff.

## Mismatch remediation

1. Read the `Mismatch { case, detail }` entry. `case` is a probe label (source id / line / type /
   method or `cosmetic:<host>`), `detail` carries the baseline-vs-candidate decision debug. Rebuild
   the request from that label.
2. Set `RUSTWARD_DEBUG_REWRITE=1` to log rewrite-family activity, then bisect by removing one family
   at a time from `[rewrite].enabled` in `config/sources.toml`.
3. Quarantine that family for the build, re-emit, and confirm the mismatch disappears.
4. If it persists with **all** rewrite families disabled, the bug is in directives, dedup, emit
   order, or classification — fix the stage, do not disable verification.
5. Add a regression probe (or extend the generator) before re-enabling the family.

Expected exclusions (golden-rule policy) are tracked in `excluded.tsv`; they are not mismatches.
The `dialect_gaps.tsv` records documented engine/dialect gaps.

## CI workflow (`.github/workflows/build.yml`)

Steps: checkout → install stable Rust → cargo cache → `cargo run --release --quiet -- update-pins`
→ `cargo run --release --quiet -- build` → upload `dist/` artifact → commit `config/sources.toml`
+ `dist` back to the branch with `chore: refresh upstream filters and dist [skip ci]`, rebasing
before push.

Triggers: manual `workflow_dispatch` and schedule every 2 days at 00:17 UTC. Concurrency group
`rustward-build`, `cancel-in-progress: false`; a manual run can queue behind or interleave with a
scheduled run.

## Single-dispatch runbook

```sh
# 1. local gate
cargo fmt --all --check
cargo check --all
cargo test --all
cargo run -- build
jq '.mismatches, .golden_rule_violations, .emit_order_violations, .index.fallback_violations' dist/reports/verify.json

# 2. commit + push
git add <files>
git commit -m "<type>: <summary>"
git push origin main

# 3. exactly one manual run
gh workflow run build.yml --ref main
gh run list --workflow build.yml --limit 3 \
  --json databaseId,status,event,headSha,createdAt
gh run watch <run-id> --exit-status

# 4. absorb the bot commit
git pull --rebase origin main
```

Rules:

- **Do not dispatch twice.** Two manual runs race the commit-back step and can produce conflicting
  bot commits.
- Prefer committing before dispatch; `workflow_dispatch` uses the branch head.
- Watch the exact run id you dispatched, not just “latest”.
- If a scheduled run published while you worked, rebase. For source-pin conflicts, keep the newly
  intended `[[source]]` block and `git rebase --continue`.
- Never force-push over a bot commit.
- After the rebase, re-audit `dist/reports/verify.json`; the commit-back may include refreshed pins.

## Post-publish audit

```sh
git log --oneline -5
jq '{mismatches, golden_rule_violations, emit_order_violations, cases_checked,
     index, coverage}' dist/reports/verify.json
jq '.sources | length' dist/reports/manifest.json
rg -n 'adblock_version' dist/reports/manifest.json dist/reports/build.md
git status --short
```

Expect a clean tree apart from ignored local artifacts (`reports/`, `out/`, `cache/`, `target/`,
root `Rustward.txt*`).

## Failure playbook

| Symptom | First checks |
| --- | --- |
| `mismatches` non-empty | Mismatch case label/detail, rewrite receipts, `RUSTWARD_DEBUG_REWRITE`, family bisect |
| `golden_rule_violations > 0` | A rule bypassed ADMIT or a rewrite produced ineligible text; reparse candidate |
| `emit_order_violations > 0` | Emit comparator or section ordering changed; do not regenerate expectations |
| `index.fallback_violations > 0` | A tokenless rule escaped the allowlist or a rewrite lost its token; inspect `index.fallback_samples`, fix the rule/rewrite, do not extend the allowlist |
| Cosmetic scriptlet missing | Permission bits, dependency closure, kind, `injected_script` realization |
| Redirect missing | Resource name/`:N` stripping, permission 0, MimeType redirect support, probe URL |
| `cases_checked` collapse | Corpus generation or `max_cases`, receipt budget, parse failures |
| CI commit-back conflict | Rebase, keep intended pins, rerun local build before another dispatch |
| DAT deserialize failure | Pin/version mismatch; reparse from list text, do not migrate the cache |
