# 04 Adversarial pass: counterexamples and hidden costs

Date: 2026-12-15 (local)
Scope: challenge H1/H2/H3/H4 for Rustward rewrite safety on pinned `adblock = "=0.13.7"`.
Method: read pinned engine source + current rewrite/verify/emit/CLI code; ran small scratch engine probes in `/tmp/rw_adv` (not in repo).

## Evidence (engine + code)

### Engine matching semantics
- Blocker decision is exception/important sensitive and inspects redirect/removeparam/CSP separately:
  - `crates/blocker.rs` (`~/.cargo/registry/.../adblock-0.13.7/src/blocker.rs`): "Decide if a network request... blocked, redirected or allowed." (line ~96)
  - `check_parameterised` order: "1. $important (not subject to exceptions) 2. redirection ($redirect=resource) 3. normal filters - if no match by then 4. exceptions - if any non-important match of forced" (lines ~189-193)
  - `BlockerResult::should_block()` returns `self.important || (self.filter.is_some() && self.exception.is_none())` (line ~65)
  - Important match suppresses exception check: "If matched an important filter, exceptions don't atter" (line ~218-220, typo in source)
  - Redirects are collected via `check_all` and highest-priority non-excepted redirect resource is selected (lines ~225-279). Removeparam applied only when not important (lines ~292-297). CSP is collected via `get_csp_directives()`/`check_all` (lines ~329+).

- Network matching/indexing is token/domain bucketed; no global "first rule wins" return for all categories:
  - `network_filter_list.rs`: `check()` scans opt_domains_map, opt_to_domains_map, then filter_map tokens and returns first found (lines ~105-170). `check_all()` accumulates all matches (lines ~176-236). Comment: "backing storage has a non-deterministic order..." (lines ~87-95).
  - `optimizer.rs`: `SimplePatternGroup` fuses optimizable filters by `(mask,is_complete_regex)` and combines patterns into `AnyOf`; only filters where `opt_domains/opt_not_domains/opt_to_domains/opt_not_to_domains` are None and not hostname_anchor/redirect/csp are selected (lines ~88-175). This means optimization eligibility depends on shape/options.

### Rustward rewrite gates
- Unions require structural identity + reparse + differential engine equivalence:
  - `crates/rewrite/src/lib.rs`: `rewrite_network()` groups candidates, builds candidate, runs `structural_check_network`, then `network_equivalence(&before, &candidate, group[0].source_permissions)?` before applying (lines ~331-430).
  - `type_union`/`exception_type_union` key includes mask minus network-type bits, features, hostname/body/domain hashes/to hashes/modifier/tag/permissions and only plain type options (lines ~241-329). Candidate ORs masks for type unions (lines ~1008-1035).
  - `domain_union`/`exception_domain_union` require only domain/from options (exceptions reject `~`), union domain values; structural check compares expected unioned domain hashes and requires other fields equal (lines ~300-329, ~1036-1075).
  - `to_domain_union` similar for `to=` (lines ~316-329, ~1057-1075).

- Subsumption removes a rule only when a broader sibling exists and differential equivalence passes:
  - `rewrite_subsumption()` computes removals per family, then verifies `network_equivalence(&before=[subsumer,removed], &after=subsumer, permissions)` before recording/removing (lines ~492-690).
  - `hostname_subsumption` keeps an ancestor hostname that is already present in the same group (`host_ancestors` walks label suffixes; removal only when ancestor index exists) (lines ~552-585, ~919-932).
  - `pattern_subsumption` only for plain substring rules (no anchors/regex/wildcards/special modifiers/badfilter/exception/important/etc.), requires separator boundary checks for prefix/suffix, keeps/removes by existing pair (lines ~586-690, ~846-917).
  - `mask_subsumption` allows only a narrow mask subset (`SUBSUMABLE_MASK`) and requires all other parsed fields equal (lines ~892-918).

- Badfilter barrier exists in rewrite: badfilter targets excluded from grouping/canonicalization/subsumption and post-canonicalization dedup only drops exact text duplicates (lines ~41-170, ~492-520).

### Rustward differential/bench baseline
- Verify compares **admitted baseline** engine to candidate emitted text engine:
  - `crates/verify/src/lib.rs`: `verify()` builds `admitted = build_engine(&admitted_lists(admitted_rules), ...)` and `candidate = build_engine(&candidate_lists(candidate_text, ...), ...)`; compares full decision (`blocked/important/exception/redirect/rewritten_url/csp` normalized) and cosmetics; also checks golden-rule, emit-order, index fallback, cosmetic tier (lines ~81-220).
  - Corpus is generated from admitted rules plus receipt corpus (lines ~96-170, ~351+). Coverage reported.
- CLI wires baseline as `admission.baseline`:
  - `crates/cli/src/main.rs` passes `&self.admission.baseline` to verify/bench (lines ~700-730).
  - But after rewrite it does: "Sync admission.baseline with rewrite.rules..." `admission.baseline = rewrite.rules.clone();` (lines ~566-570). It also prunes baseline during dedup/plugin exclusions (lines ~347-355, ~479-485, ~633-637).

### Emit/runtime order
- Emit sorts by deterministic `emit_key` and bucket, writes sections in ascending bucket order; comments say this mirrors engine list partitioning and is for locality/load order (crates/emit/src/lib.rs lines ~1-170).
- Engine check order is by filter-list category and token maps, not emitted text line order (`blocker.rs`/`network_filter_list.rs`). Token selection uses least-used token (`index.rs` mirrors TokenSelector; engine `get_tokens`/tokenizer in `filters/network.rs` + `utils.rs`).

## Scratch probes (/tmp/rw_adv)

Commands run:
- `cargo run -q --manifest-path /tmp/rw_adv/Cargo.toml`

Observed outputs (selected):
- Hostname ancestor broadening when ancestor replaces descendant-only rule:
  - before `||sub.example.com^ads.js` blocks sub only; after `||example.com^ads.js` blocks sub and also `other.example.com` (b sub/a sub/a other blocked=true). This demonstrates overbroadening if ancestor were introduced without the ancestor already existing.
- Pattern prefix/suffix subsumption broadening when broad replaces narrow-only rule:
  - before `/ads.example.au/` blocks only `.au`; after `/ads.example.` blocks `.au` and `.uk`. Same broadening risk if broad were introduced.
- Type union preserved decisions in simple case (`$image` + `$script` => `$image,script`) for tested types.
- Domain union with separate exception preserved sampled decisions (`@@...$domain=a.com,image` remained effective).
- Duplicate redirect rules: two different redirects produced `blocked=true redirect=None` in this probe (no resource loaded) — indicates redirect/resource behavior is sensitive and not fully observable without resources.

## Notes on equivalence oracle limits
- `model::equivalence::network_equivalence` builds optimized engines with empty resources (`build_engine(&before_lists, &[], true)`) and compares decision tuple over a synthetic corpus derived from rule texts/options (crates/model/src/equivalence.rs lines ~73-255). It does compare redirect/rewritten_url/csp/important/exception/blocked, but with no resources and limited/generated cases.
