# adblock-rust pin upgrade runbook

The engine pin is an explicit, verified event. A bump can change parsing, matching, cosmetics,
resource handling, and the serialized DAT format; a green unit-test run alone is not enough.

## 1. Preflight — know what changed

```sh
cargo tree -p adblock | head -5
cargo search adblock --limit 5
curl -fsSL https://raw.githubusercontent.com/brave/adblock-rust/v<NEW>/CHANGELOG.md
gh release view v<NEW> --repo brave/adblock-rust
```

Read the **entire** changelog between the current and target versions, not just the latest entry.
Classify the upgrade:

| Class | Examples | Extra work |
| --- | --- | --- |
| Patch, no behavior change | dependency/CI bumps | standard verification |
| Patch, behavior fix | 0.13.7 dropped-cosmetic leak fix | explain any output delta |
| Feature / option addition | 0.13.6 `$to` matching, 0.13.0 `$method` | add positive/negative/lookalike probes; update matrix |
| Parser-semantics change | 0.12.2 `www.` stripping removed, 0.12.3 trailing dot | probe old-vs-new decisions explicitly |
| API break | `EngineOptions`/`BlockerResult.matched` removed, `Engine::add_resource` removed | update call sites in the same commit |
| DAT/format bump | 0.13.0 v4, 0.13.1 v5, 0.13.3 v6, 0.13.4 v7 | invalidate serialized caches; never migrate |
| Feature-default change | `single-thread` default, regex handling | update `config/profiles.toml` and verify both profiles |

Diff the crate source when the changelog is terse:

```sh
diff -ru ~/.cargo/registry/src/index.crates.io-*/adblock-<OLD>/src \
        ~/.cargo/registry/src/index.crates.io-*/adblock-<NEW>/src | less
diff -u  ~/.cargo/registry/src/index.crates.io-*/adblock-<OLD>/Cargo.toml \
         ~/.cargo/registry/src/index.crates.io-*/adblock-<NEW>/Cargo.toml
```

Record: new/changed options, error variants, mask bits, optimizer conditions, resource kinds or
permission semantics, DAT version, MSRV/toolchain, default features.

## 2. Update every pin and reference

Inventory (adjust the old version string):

```sh
rg -n '0\.13\.6' \
  Cargo.toml Cargo.lock config tests README.md docs
```

Expected files for a Rustward pin bump:

- `Cargo.toml` — `[workspace.dependencies] adblock = { version = "=<NEW>", features = [...] }`
- `Cargo.lock` — `cargo update -p adblock --precise <NEW>`
- `config/sources.toml` — `[engine] adblock_version = "=<NEW>"`
- `tests/fixtures/sources.toml` — `adblock_version`
- `config/profiles.toml` — profile descriptions if semantics/features changed
- `README.md` — prose pin
- `docs/ARCHITECTURE.md` — every “verified against” reference, tables, appendices

Do not forget the published manifest/build metadata: it should report `=NEW` after the build.

Feature check:

```toml
# workspace
adblock = { version = "=<NEW>", features = ["css-validation", "debug-info"] }
```

Profiles in `config/profiles.toml`:

- `desktop` / `mobile`: `embedded-domain-resolver`, `full-regex-handling`, `single-thread`
- `wasm`: `embedded-domain-resolver`, `full-regex-handling`

If the crate's defaults or feature names change, update profiles and verify the wasm profile too.
`single-thread` removes `Send + Sync` assertions; never “fix” a compile failure by silently adding
it to a profile that should be multi-threaded.

## 3. Local gate

```sh
cargo fmt --all --check
cargo check --all
cargo test --all
cargo run -- build
```

Then audit:

```sh
jq '{mismatches, golden_rule_violations, emit_order_violations, cases_checked,
     coverage}' dist/reports/verify.json
jq '.adblock_version' dist/reports/manifest.json
wc -l dist/Rustward.txt
git diff --stat
```

A pin bump is not automatically output-neutral. Explain every delta in:

- emitted line count,
- parse-error count,
- rewrite count (`rewrites.tsv`),
- admitted/excluded counts (`analysis.json`, `excluded.tsv`),
- `cases_checked` and coverage,
- flatbuffer/DAT size and bench numbers.

If the diff is large, bisect by running the old and new engine over the same admitted baseline and
diffing decisions with a small probe harness. Do not accept “verification passed” as an explanation
for a semantic change.

## 4. Documentation

Update `docs/ARCHITECTURE.md` wherever it claims “verified against 0.13.x”, including:

- §2.1 optimizer conditions,
- §2.2 equivalence table,
- §2.3 API list,
- §2.4 golden rule and cosmetic tiers,
- §7.6.2 option compatibility matrix and dialect gaps,
- Appendix A/B/C probe evidence.

If a probe result changed, re-run the probe and update the evidence. Do not edit the conclusion
without the evidence.

## 5. Commit and publish

```sh
git add Cargo.toml Cargo.lock config/sources.toml tests/fixtures/sources.toml \
        config/profiles.toml README.md docs/ARCHITECTURE.md
git commit -m "chore: bump adblock-rust to <NEW>"
git push origin main

gh workflow run build.yml --ref main       # exactly one dispatch
gh run list --workflow build.yml --limit 1 --json databaseId,status,headSha
gh run watch <run-id> --exit-status
git pull --rebase origin main
```

The CI runs `update-pins` first, so a scheduled refresh may change source SHAs in the same run.
Resolve rebase conflicts by keeping the intended source block and the new engine pin; rerun the
local build before dispatching again.

## 6. Post-publish audit

```sh
jq '{mismatches, golden_rule_violations, emit_order_violations, cases_checked,
     coverage}' dist/reports/verify.json
jq '.adblock_version, (.sources | length)' dist/reports/manifest.json
grep -n 'adblock' dist/reports/build.md
git status --short
```

All three violation fields must be zero; `adblock_version` must be the new pin; source count should
match the configured set (currently 21). Confirm the commit-back landed and the working tree has no
unexpected source changes.

## 7. Rollback

If a bump cannot be verified:

1. Revert the pin commit (`git revert <sha>`) rather than editing `dist/` or relaxing a gate.
2. Rebuild from the reverted lock; confirm the old metrics return.
3. File the failing reproducer (request tuple, baseline/candidate decisions, engine version) before
   retrying.
4. Never keep a partially bumped tree (Cargo on new, config/profiles/docs on old).

## 0.13.6 → 0.13.7 case study

- Changelog: one fix — generic cosmetic rules silently dropped during `Engine` creation due to a
  hash-index stale-slot remap. No API or parser change.
- Updated: `Cargo.toml`, `Cargo.lock`, `config/sources.toml`, `tests/fixtures/sources.toml`,
  `config/profiles.toml`, `README.md`, `docs/ARCHITECTURE.md`.
- Local: fmt/check/test passed.
- Build: output unchanged except the build-id header (761,780 lines); verify `mismatches: []`,
  `golden_rule_violations: 0`, `emit_order_violations: 0`, `cases_checked: 488660`; parse errors
  1,789; rewrites 59,068.
- CI: one dispatch, watched to success, commit-back rebased, `dist` re-audited.

Use this as the template for a low-risk patch bump; add probes and matrix rows for anything that
touches parsing or matching.

## Upgrade checklist

- [ ] Full changelog + release notes + source diff read.
- [ ] Upgrade class identified; DAT/API/feature impacts listed.
- [ ] All version references updated (Cargo, lock, config, fixtures, profiles, README, docs).
- [ ] Features/profiles checked for the new crate.
- [ ] fmt/check/test all pass.
- [ ] Full build passes with zero violations.
- [ ] Output deltas explained (lines, parse errors, rewrites, coverage, bench).
- [ ] Probes/matrix/architecture evidence updated for semantic changes.
- [ ] One CI dispatch, watched to completion.
- [ ] Commit-back rebased; `dist` re-audited; tree clean.
