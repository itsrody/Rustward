# Source 09: Rustward current implementation/reports (local primary context)

- URL: local repo /Users/itsrody/Documents/Projects/Rustward
- Publisher: this project
- Date: inspected 2026-12-15; dist report timestamps in files are 2026-12-15
- Type: primary implementation/context (not external guidance)
- Credibility: 1.0 for current project state
- Recency: 1.0
- Bias/risk: N/A

## Verbatim/local evidence excerpts

### `crates/rewrite/src/lib.rs`
- "Rewrites `NetworkRule`s into a conservative, engine-equivalent compiled form."
- "Only identical-action, exception-less, case-insensitive, no-`$important` plain pattern rules are unioned, and only when their complete parsed `NetworkRule` is otherwise identical after dropping the pattern."
- "Unioned patterns are stored as `pattern = None`, `patterns = Some(...)` and emitted as an ABP alternation `/(?:a|b|c)/`."
- "Every candidate union is reparsed and differentially verified before it is accepted, so a fused result that widens matching (for example, by changing tokenization) is rejected and the original family is kept."
- "Broad `$from=` scopes are pruned only when a more specific included `$from=` scope already exists in the same exact action bucket (semantic subsumption)."
- "A rule with `$to=` and no `$from=` / `$domain=` is narrowed to its intersection (`$to & ~$to`), which preserves the effective domain set but gives the engine real positive `$domain` buckets."

### `crates/emit/src/lib.rs`
- "Order is canonical by (kind, bucket, key, text) so identical shapes land adjacent, improving human scanability and helping the engine's locality."
- "`compiler-friendly-v1` (machine-friendly; not a stable semantic contract)."

### `crates/verify/src/lib.rs`
- Builds two optimized engines with same profile/resources: admitted baseline and candidate.
- Compares `should_block, important, redirect, rewritten_url, removed_params, exception, matched`, sorted multiset CSP.
- "Mismatches are recorded but never rewritten away automatically; the caller should treat any mismatch as a publication blocker."
- `build_index_report` mirrors engine tokenization; `fallback_violations` are mismatch/blocking when outside allowlist.

### `config/sources.toml` (pinned profile/verification)
- `adblock = "=0.13.7"`, `profile = "brave-default"`.
- `[rewrite] union_partitions = true`, `union_partition_min = 4`, `union_partition_max = 512`, `max_pattern_union = 1024`.
- `[verify] max_mismatches = 0`, `sample_per_rule = 1`, `engine_build_mode = "optimized"`.
- `index_fallback_allowlist = ["/ap-plugin-scripteo/frontend/img/", "_win_loss_defeat", ...]` (3 entries).

### `dist/reports/bench.json` (2026-12-15 local artifact)
- admitted: 124242 rules, 52333856 opt bytes, 17336400 no-opt bytes, 1876.35 ms build, 61670 no-opt QPS
- candidate: 124074 rules, 52330328 opt bytes, 15641312 no-opt bytes, 1710.55 ms build, 62015 no-opt QPS
- delta: -168 rules, -3528 opt bytes, -1695088 no-opt bytes (-9.778%), -165.8 ms build (-8.84%), +345 QPS (+0.56%)

### `dist/reports/verify.json` (2026-12-15 local artifact)
- `required=true`, `cases_checked=178874`, `mismatches=[]`, `golden_rule_violations=0`, `emit_order_violations=0`
- `index.fallback_violations=0`, `index.fallback_count=5`, `index.fallback_allowlisted=3`
- coverage: `rewrite_receipts_exercised=0` (no union receipts in current emitted build), representative probes present.

## Notes
- Current state already has: token-aware admission/index gate, conservative union rewrite with equivalence proof, to-only narrowing to domain buckets, emit canonical order. Main measured gap is no-opt flatbuffer reduction only ~9.8% vs >=20% target.
