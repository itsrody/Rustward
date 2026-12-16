# Refresh targets and trigger table

Research folder: `rustward-rewrite-efficiency-2026-12-15`
Owner: Rustward maintainers
Last reviewed: 2026-12-15

## Immediate refresh targets

| Target | Why it is stale / risky | Required action | Done when |
| --- | --- | --- | --- |
| `config/sources.toml` AdGuard filter 2 pin | Current full build fails with SHA-256 mismatch: expected `d85fa307d39575caec0ab5c395ed79b827f67161f89335fbb9886b20a136951b`, observed `85b2f32b9ae62175a8e8a37810a563291a9b0ae26b5985fd69e2c849bf0860d7`. | Run `cargo run -- update-pins`, review the upstream diff and all changed hashes, then run a full build. | Full build reaches VERIFY/BENCH with no pin error. |
| `dist/reports/verify.json` | Existing result used the old post-rewrite baseline sync; it does not prove the restored differential. | Audit `mismatches: []`, `required: true`, `golden_rule_violations: 0`, `emit_order_violations: 0`, `index.fallback_violations: 0`, `cosmetic.violations: 0`; check coverage did not collapse. | Every gate is zero and `network_rules_probed`, `rewrite_receipts_exercised`, and `cosmetic_hosts_checked` remain representative. |
| `dist/reports/bench.json` | Old deltas compared rewritten baseline with emitted candidate and are effectively noise (+16 opt bytes, +31 ms, -1.81% QPS). | Compare true pre-rewrite admitted baseline with candidate. Explain opt/no-opt bytes, build ms, and QPS deltas. | Candidate bytes/build/QPS do not regress without a documented exception; index report supports the result. |
| `dist/reports/build.json`, `dist/reports/rewrites.tsv`, `dropped.tsv`, `excluded.tsv` | Need receipts after the index-class gate and generalized type unions. | Verify typed exclusion reasons, family counts, and that every exclusion has a reason. | No unexplained family count change; no allowlist growth; no missing receipts for changed families. |
| `.opencode/skills/adblock-rust/SKILL.md` | Contains stale guidance describing baseline sync as the `type_union` fix and has a duplicate `## Change checklist`. | Correct the baseline guidance to preserve pre-rewrite rules and add the index-class gate to rewrite recipes. | Skill references agree with code and `docs/ARCHITECTURE.md`. |
| `docs/ARCHITECTURE.md` and `README.md` | Need to reflect restored baseline semantics and index-class gate if output/behavior changes. | Update only after full build confirms final behavior. | Docs describe the implemented pipeline, not the old workaround. |
| CI publish | No CI run has been dispatched for this work. | Commit, push, dispatch exactly one `build.yml`, watch it, then `git pull --rebase origin main`. | Bot commit rebased and `dist/` audited. |

## Recurring source-refresh cadence

| Source class | Trigger | Cadence | Action |
| --- | --- | --- | --- |
| Pinned engine source (`adblock = "=0.13.7"`) | Any engine version bump | Per bump only | Re-run F1 extraction: `get_tokens`, builder drops, optimizer eligibility, decision tuple, token selector. Update `Cargo.toml`, lockfile, config, fixtures, and docs together. Do not infer from a newer engine. |
| Official third-party filter lists | Any SHA-256 mismatch or `update-pins` run | As published / CI-driven | Review upstream diff, refresh pins, rebuild, audit output delta. Never hand-edit `dist/`. |
| uBO filter-performance and syntax docs | Major wiki changes or new engine behavior questions | Quarterly | Re-read only as advisory guidance; do not promote uBO syntax into Rustward without pinned-engine proof. |
| AdGuard syntax/tooling docs | New syntax proposed by a source | Quarterly | Treat as dialect input only. Reject telemetry optimization, `$denyallow`, entity widening, and stats-based removal unless the pinned engine proves equivalence. |
| Brave/adblock-rust issues and PRs | New release, performance claim, or index/builder change | Quarterly or per release | Treat as directional; verify claims against actual 0.13.7 source or a versioned bump. |
| Rustward rewrite/index reports | Every build | Per build | Compare family counts, fallback classes, bucket concentration, receipts, coverage, bytes, build ms, and QPS against the previous published report. |
| Research report (`report.md`) | Engine bump, new rewrite family, baseline wiring change, or failed full-list differential | Per triggering event | Revisit hypotheses and adversarial limits; add a new numbered source probe for any new counterexample. |

## Stop condition for this refresh

The work is complete only after a full local build and one watched CI build both publish zero-mismatch reports with the true admitted baseline, no index/cosmetic violations, representative coverage, deterministic output, and explained performance deltas.
