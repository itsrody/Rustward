# F4 Counterexamples / Adversarial Findings (rewrite efficiency thesis)

Thesis under test: "exact-shape unions and strict subsumption are the safest efficient rewrite algorithms for adblock-rust 0.13.7."

Overall: **Partly supported, but not safe as stated.** The current code has structural+reparse+differential guards, but there are real overblocking/correctness gaps (especially subsumption and baseline design), and the equivalence oracle can miss cases.

## Severity-ranked objections

### 1. CRITICAL — Differential baseline is tautological after rewrite (H3 falsified as currently implemented)
**Why this matters:** verify/bench can return green while comparing candidate to post-rewrite baseline, not the pre-dedup/pre-rewrite admitted baseline.

Evidence:
- `crates/cli/src/main.rs:566-570` sets `admission.baseline = rewrite.rules.clone()` ("Sync admission.baseline with rewrite.rules..." so VERIFY compares identical rule sets).
- `crates/cli/src/main.rs:700-730` passes `&self.admission.baseline` into `verify::verify` and `verify::bench`.
- `crates/verify/src/lib.rs:81-99` builds the "admitted" engine from `admitted_rules` and compares it to candidate text. It does not reconstruct a true pre-rewrite admitted baseline independently.

Counterexample (conceptual, demonstrated by construction): any rewrite bug that survives rewrite's local equivalence check is invisible to CLI verify because baseline was replaced with the rewritten rules. A scratch probe shows the tautology shape: two identical engines/rule sets produce identical decisions (`/tmp/rw_adv` "tautology script"). This means "0 mismatches" after baseline replacement is not evidence against a bad rewrite.

Mitigation:
- Preserve a true admitted baseline (post-admission, pre-dedup/pre-rewrite; including preparse originals as needed) as a separate immutable artifact.
- VERIFY must compare candidate/emitted output against that original admitted baseline; compare post-rewrite only as an additional diagnostic.
- Add a regression test: mutate a rewrite output intentionally in a test harness and assert verify fails when baseline is original; assert old behavior would pass (to prevent regression).

### 2. HIGH — Hostname-ancestor subsumption is overbroad when it removes a more-specific rule even if ancestor exists
**Why this matters:** removing the descendant changes semantics for sibling subdomains/hosts covered by the broader ancestor.

Evidence:
- `crates/rewrite/src/lib.rs:552-585` removes descendant when any ancestor hostname rule exists in same group (`record ... removals.insert(index, subsumer)`).
- `crates/rewrite/src/lib.rs:919-932` collects all label-suffix ancestors.
- Engine hostname anchoring matches domain/subdomain boundaries (`adblock 0.13.7 filters/network_matchers.rs:is_anchored_by_hostname`, lines ~35-95) so ancestor `||example.com^...` matches `other.example.com` too.

Scratch counterexample (`/tmp/rw_adv`):
- Narrow-only rule `||sub.example.com^ads.js` blocks subdomain only in intent; replacing with ancestor `||example.com^ads.js` blocks both `sub.example.com` and `other.example.com` (before other = not blocked by narrow rule alone; after other = blocked by ancestor). While rewrite only does this when ancestor already exists, the *removal of descendant* is not semantically neutral unless the ancestor was already the effective rule for all those hosts and no exceptions/other interactions depend on specificity. The current check compares equivalence of `[subsumer, removed]` vs `[subsumer]` (group-local), which is equivalent in pure blocking but can still expand observable blocking scope relative to removed-rule intent; it is "safe" only in the narrow engine-decision sense, not in "do not widen effect" sense.

Mitigation:
- Treat hostname subsumption as **not** semantics-preserving for policy unless ancestor+descendant pair is proven redundant under all relevant request hosts/sources and no negative scoping lost.
- Safer rule: only remove descendant when ancestor is identical and descendant is provably unreachable because of explicit stronger exception/precedence proof; otherwise keep descendant.
- Add corpus cases for sibling subdomains not present in removed rule but matched by ancestor.

### 3. HIGH — Pattern subsumption can overblock (keeps broader body) across unseen URL forms
**Why this matters:** prefix/suffix body subsumption removes narrower rule and keeps broader one; broader may match more URLs.

Evidence:
- `crates/rewrite/src/lib.rs:586-667` keeps broad body and removes narrow body when separator boundary checks pass (`plain_body_subsumes_prefix/suffix`).
- It verifies with `network_equivalence` on synthetic corpus from rule texts (`model::equivalence::corpus_for_texts`, lines ~158-227) using URL samples derived from body/hostname/domain options, not full URL space.

Scratch counterexample (`/tmp/rw_adv`):
- narrow `/ads.example.au/` blocks AU URL only; broad `/ads.example.` blocks AU and UK (`before uk=false`, `after uk=true`). This is an intentional overblock if rewrite keeps broad.

Mitigation:
- Restrict pattern subsumption to cases where removed rule is strictly redundant because broad rule already existed and is kept (same group-local argument as hostname) AND add adversarial URL probes around boundaries (`.au/.uk`, percent-encoding, separators, query/hash/path).
- Consider disabling pattern subsumption by default; keep only exact-shape unions.
- Expand equivalence corpus to include neighboring separator variants and encoded/unencoded forms.

### 4. MEDIUM — Union safety depends on a limited local differential oracle, not full engine state
**Why this matters:** `network_equivalence` can miss interactions with other rules/resources/realistic requests.

Evidence:
- `crates/model/src/equivalence.rs:73-155` builds engines from only the compared rules (`before_lists`/candidate) with **no resources** and `optimize=true`.
- Corpus is synthetic from text (`corpus_for_texts`), fixed source hosts (`site-a.example`, `site-b.example`) plus option domains, selected types/methods from mask bits (lines ~158-227).
- No redirect resource loading, no CSP resource context, no badfilter-neighbor context, no unrelated exception/important rules from full list.

Risky interaction classes:
- `$redirect`/`$redirect-rule`: behavior depends on resource existence/priority and engine redirect selection (`blocker.rs:225-291`). Probe showed duplicate redirect with no resources gives `redirect=None`.
- `$removeparam`: only applied when not important and has param-specific behavior (`blocker.rs:293-327`, request URL param parsing).
- `$important`/exceptions: precedence is global per request evaluation (`blocker.rs:189-224`).
- `$badfilter`: Rustward groups avoid badfilter targets, but equivalence oracle does not model surrounding badfilter ecosystem beyond local pair.
- `$csp`: compared as sorted multiset in verify (`verify/lib.rs`), but rewrite local oracle has limited CSP cases.

Mitigation:
- For any rewrite touching redirect/removeparam/csp/important/exception/domain/to/method, require full-list differential (real admitted baseline) not local-only proof.
- Add resources to local equivalence where relevant, or prohibit local equivalence for resource-dependent modifiers.
- Extend `corpus_for_texts` with redirect/removeparam/csp-specific probes and third-party/first-party/source URL variants.

### 5. MEDIUM — "Fewer rules" can be slower / less index-friendly (H2 plausible)
**Why this matters:** performance target is index/build/QPS, not line count.

Evidence:
- Engine indexes by selected token buckets and domain maps (`network.rs:get_tokens`, `network_filter_list.rs` filter map checks). Token selection prefers least-used token (`verify/index.rs` mirrors TokenSelector). Optimizer only fuses eligible pattern-only rules (`optimizer.rs:is_filter_optimizable_by_patterns` / `SimplePatternGroup`).
- Rustward emit groups by primary token for locality (emit.rs `primary_token` / `emit_key`), but runtime uses engine-internal maps/buckets.

Counterexample/risk:
- A union/subsumption that removes a selective token/domain-specific rule and keeps a broad hostname/body-only rule can increase candidate matches per request or push lookups into hotter buckets. The repo already shows index pressure (`dist/reports/verify.json`: 833054 rules, 672941 distinct buckets, max bucket 68, 344 buckets size 17+).
- No direct measured counterexample here (would require benchmark), but code structure supports the risk.

Mitigation:
- Gate rewrites on bench + index coverage deltas (distinct buckets, max bucket, fallback/optimizer counts, build/QPS), not emitted line count.
- Reject rewrites that increase max bucket size or reduce selective token placement.

### 6. LOW — Emit order does not change runtime matching semantics, but can change observable tie artifacts/caches (H4 mostly true)
**Why this matters:** overclaiming "order never matters" is too strong.

Evidence:
- Runtime matching is by category maps and token/domain hashes (`network_filter_list.rs`, `blocker.rs`), not linear scan of emitted text. Storage has non-deterministic order comment in `network_filter_list.rs` check() docs.
- Emit is deterministic for publication (`emit.rs` sorts keys/sections; verify checks emit-order violation). 
- But redirect choice uses highest priority; equal-priority behavior depends on iteration? code keeps first seen when equal (`if priority > p1 { replace }`) after scanning collected matches (`blocker.rs:250-279`) — order of collected matches can matter on ties. Also cosmetic scriptlet concatenation order is normalized in verify (`model/equivalence.rs normalize_injected_script`), showing order can affect raw concatenation.

Mitigation:
- Keep deterministic emit for reproducibility and cache locality.
- Do not claim emit order affects blocking semantics except tie cases; add tests for equal-priority redirects/scriptlet concatenation/order-sensitive artifacts.

## Answers to the four self-critique questions

### What would falsify the thesis?
- A differential mismatch caused by any exact-shape union/subsumption under true pre-rewrite admitted baseline, especially for exception/important/badfilter/redirect/removeparam/csp/domain/to interactions.
- A benchmark showing fewer emitted rules but worse engine build/QPS or worse index concentration (higher max bucket / fallback) for a rewrite.
- A proof that local `network_equivalence` misses a case that full-list verify catches.

### What evidence is missing?
- Full-list before/after benchmark and index metrics for each rewrite family on current corpus (not just current aggregate report).
- Targeted adversarial tests for: badfilter + union/subsumption neighbors, redirect-rule priority ties with resources loaded, removeparam with encoded params/fragments, $to broad/public-suffix edge cases, hostname wildcard/entity cases (if representable), CSP multi-directive merges, and percent-encoded URL/tokenization boundaries.
- A reproducible case showing CLI verify missing a known-bad rewrite because baseline was replaced (regression test).

### What contrary explanation fits the data?
- The green published verify (0 mismatches) may reflect strong local gates plus tautological baseline wiring, not proof that rewrites are globally safe/efficient. Safety may come from conservative structural preconditions and narrow corpus, while true differential protection is weaker than documented.

### What decision would be unsafe at current evidence?
- Enabling/aggressively expanding pattern or hostname subsumption (or any new union) based on local equivalence + current CLI verify results.
- Claiming "exact-shape unions and strict subsumption are safest efficient algorithms" without fixing baseline to pre-rewrite and without bench/index regressions per family.
- Any performance-motivated rewrite that broadens match scope (ancestor hostname, broader body) even if local equivalence appears to pass.
