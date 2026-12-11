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

## Four engines, same feature profile

1. **Engine baseline** — every successfully parsed effective raw line (after `!#include` / `!#if`
   expansion) in source order/priority. Semantic oracle for “what the engine would load today”.
2. **Admitted baseline** — only lines that pass the golden rule, before dedup/rewrite, with official
   resources loaded. This is the fair reference for dedup and R/D rewrites. Policy exclusions are
   reported in `excluded.tsv`, not counted as mismatches. `$badfilter` lines and their targets are
   retained here even though output omits both.
3. **Intent baseline** — admitted lines with only the opt-in D1 bridge applied, no R-family
   optimization. If D1 is off, it equals the admitted baseline.
4. **Candidate** — `Rustward.txt` re-emitted in `emit_order = "compiler-friendly-v1"`.

All four are also built with `Engine::new_with_filter_set_no_optimize` to prove the list itself is
optimized and not relying on engine fusion. A seeded-shuffle control proves emit order is
behavior-neutral.

## Decision tuple (must match exactly)

```
should_block()
important
exception.is_some()     // via check_network_request_subset(..., force_check_exceptions = true)
redirect
rewritten_url
get_csp_directives()
```

Do **not** compare `filter` / `exception` raw debug text: rewrites intentionally change which rule
matches. Do compare the presence/absence of a block/exception, not the rule identity.

A rule-only boolean check is insufficient. It misses regressions in `$important`, `$domain`/`$to`
targeting, `$removeparam`, `$csp`, request-type narrowing, and redirects.

## Corpus providers

1. **Rule-derived positives** — hostname rules at host/subdomain/path/port variants; plain patterns
   embedded in path/query with and without prefix/suffix; `$domain`/`$to` matrices over included,
   excluded, and neutral domains; type/method probes derived from parsed mask bits.
2. **Negative controls** — common first-party and benign URLs across all resource types; catches
   over-blocking from widening/subsumption.
3. **Fixture corpora** — `corpus/*.csv|jsonl` real tuples `(url, source_url, type, method)`.
4. **Deterministic mutation** — fixed-seed case/scheme/subdomain/trailing-dot/percent-encoding/
   query/path perturbations.
5. **Dialect-intent cases** — for every enabled D-family bridge:
   - uBO bare host: document request must match after D1; query containing the host must not;
   - `$rewrite=abp-resource:` vs `$redirect=` identical payloads;
   - `$to` positives, negated-only, unsupported `$denyallow`;
   - entity/regex domains and lookalikes;
   - `$method`/`$all` dropped or narrowed values;
   - cosmetic separators `#?#`, `#@?#`, `:has-text`, `##+js`;
   - directive include/if matrices.
6. **Special-action probes** — redirect, CSP, removeparam, `$important`, broad-type rules (including
   `subdocument`), and rewrite-receipt before/after text.
7. **Official-resource probes** — standard vs trusted scriptlets, aliases, missing dependencies,
   non-injectable kinds, untrusted-source injection attempts.
8. **Emit-order probes** — source order, canonical order, seeded shuffle.

`verify.max_cases` bounds the generated corpus; coverage fields tell you whether zero mismatches is
meaningful.

## Cosmetic verification

For every host in the union of cosmetic host sets:

- compare `url_cosmetic_resources(host)` after normalization: `hide_selectors`, `generichide`,
  `injected_script`;
- compare `hidden_class_id_selectors` over class/id sets from generic selectors;
- assert every candidate rule reparses as native CSS, one allowlisted lightweight procedural
  operator, or a D11-qualified scriptlet — zero blocked operators/trust failures;
- assert emitted sections are in canonical order and the shuffle control has identical decisions
  and no worse flatbuffer/QPS.

For scriptlets, compare the multiset of independent `try { ... } catch` blocks, not concatenation
order.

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
  }
}
```

Numbers drift with the corpus and upstream lists; the invariants are the three zero/false fields and
stable-or-improving coverage.

Audit with:

```sh
jq '{required, mismatches, golden_rule_violations, emit_order_violations,
     cases_checked, coverage}' dist/reports/verify.json
jq 'length' dist/reports/manifest.json        # source count (currently 21)
jq '.adblock_version' dist/reports/manifest.json
wc -l dist/Rustward.txt
cat dist/reports/build.md
```

Interpretation:

- `mismatches` must be `[]`. A non-empty list is never “noise”.
- `golden_rule_violations` and `emit_order_violations` must be `0`.
- `cases_checked` dropping sharply means corpus generation or admission collapsed.
- `network_rules_probed` / `rewrite_receipts_exercised` / `cosmetic_hosts_checked` should stay a
  meaningful fraction of totals. A drop means stride/selection changed.
- Parse-error count and rewrite count should be explainable by the source diff.

## Mismatch remediation

1. Reproduce with the emitted reproducer: request tuple, baseline/candidate rule ids, rewrite
   receipts.
2. Re-run with rewrite families disabled and bisect over receipts to find the offending family.
3. Quarantine that family for the build; re-emit.
4. If it persists with **all** R/D rewrites disabled, the bug is in directives, dedup, emit order, or
   classification — fix the stage, do not disable verification.
5. Add a regression probe before re-enabling the family.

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
jq '.mismatches, .golden_rule_violations, .emit_order_violations' dist/reports/verify.json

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
     coverage}' dist/reports/verify.json
jq 'length' dist/reports/manifest.json
rg -n 'adblock_version' dist/reports/manifest.json dist/reports/build.md
git status --short
```

Expect a clean tree apart from ignored local artifacts (`reports/`, `out/`, `cache/`, `target/`,
root `Rustward.txt*`).

## Failure playbook

| Symptom | First checks |
| --- | --- |
| `mismatches` non-empty | Reproducer, rewrite receipts, which baseline (intent vs admitted), family bisect |
| `golden_rule_violations > 0` | A rule bypassed ADMIT or a rewrite produced ineligible text; reparse candidate |
| `emit_order_violations > 0` | Emit comparator or section ordering changed; do not regenerate expectations |
| Cosmetic scriptlet missing | Permission bits, dependency closure, kind, `injected_script` realization |
| Redirect missing | Resource name/`:N` stripping, permission 0, MimeType redirect support, probe URL |
| `cases_checked` collapse | Corpus provider or `max_cases`, directive expansion, parse failures |
| CI commit-back conflict | Rebase, keep intended pins, rerun local build before another dispatch |
| DAT deserialize failure | Pin/version mismatch; reparse from list text, do not migrate the cache |
