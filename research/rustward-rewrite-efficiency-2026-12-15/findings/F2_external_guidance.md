# F2 — External guidance on efficient rule rewriting / recommended formats (triangulated)

Date: 2026-12-15  
Scope: external/secondary guidance for "most efficient rule rewriting algorithms and recommended adblock-rust rule formats", triangulated against the pinned engine source (adblock-rust 0.13.7) and Rustward's current implementation.  
No repository code was modified; this is a research artifact only.

## Evidence base (independent source types used)

1. **Primary engine implementation (oracle):** adblock-rust 0.13.7 source (`token_selector.rs`, `network.rs`, `fb_network_builder.rs`, `network_filter_list.rs`, `optimizer.rs`, `request.rs`) — Source 01.
2. **Official upstream project docs:** Brave adblock-rust README — Source 02.
3. **Official upstream issue tracker / engineering blog (performance work):** Brave/adblock-rust + brave-browser issues, Brave privacy update blog — Source 03.
4. **Official uBlock Origin filter-author docs:** uBO Filter Performance + Static filter syntax wiki — Sources 04, 05.
5. **Official AdGuard docs/tooling:** AdGuard KB "create own filters", FiltersRegistry, FiltersCompiler READMEs — Sources 06, 07, 08.
6. **Local project state (context only):** Rustward rewrite/emit/verify code and dist reports — Source 09.

Confidence labels used below: **High** = supported by engine source + >=2 other independent source types or direct engine-source proof; **Medium** = supported by >=2 secondary sources but not fully provable from engine source alone / engine differs; **Low/Insufficient** = plausible but missing direct evidence for adblock-rust 0.13.7 or conflicting.

## A. What "efficient" means for adblock-rust (engine reality)

### A1. Token-bucket placement is the main lookup-shape lever (High)
- Engine source: `NetworkFilter::get_tokens()` selects buckets in this order: single positive `$domain=` with no negative domains => `OptDomains`; else pattern/hostname tokens (`FilterTokens::Other`) preferring pattern/hostname tokens over `$to=`; else `$removeparam` token if simple; else `$domain` buckets when no pattern tokens and count fits capacity; else `$to` buckets when count fits capacity; else `Empty` (token-0 fallback). (`Source 01`, `network.rs`)
- Builder puts `Other` into `filter_map` keyed by least-used token selected by `TokenSelector`; `OptDomains`/`OptToDomains` go to domain maps; `Empty` goes to `filter_map` token 0. (`Source 01`, `fb_network_builder.rs`)
- Lookup checks `opt_domains_map` by source hostname hashes, then `opt_to_domains_map` by target hostname hashes, then `filter_map` by request URL tokens (request always includes token `0`). (`Source 01`, `network_filter_list.rs`, `request.rs`)
- `TokenSelector` pre-penalizes common tokens (`https,http,www,com` as WORST; common TLDs/asset words like `js,css,img,cdn,static,ads,analytics,googleapis...` as BAD) and prefers never-seen tokens. (`Source 01`, `token_selector.rs`)
- uBO guidance independently stresses tokenizability and narrowing so filters are not visited unnecessarily (different engine, same general principle): "Pattern-based filters are visited only when a matching token is found..." and primary narrowing options include tokenizable/type/party. (`Source 04`)

**Implication for Rustward:** rewrites should preserve or improve selectivity of the chosen bucket/token. A rewrite that reduces line count but moves a rule into token-0 / broad domain buckets is suspect even if semantically equivalent.

### A2. Token-0 / fallback is expensive and sometimes dropped by construction (High)
- Engine builder records usage of token 0 for `Empty`; optimizer also defers only `Empty` token filters (pattern-map only) and records token 0. (`Source 01`)
- Engine drops some broad/no-token cases: `$to`-only broad (`to_only_broad`) when it would land in `OptToDomains` or `Empty`; and filters with only excluded `$to=~` domains and no tokens. (`Source 01`, `fb_network_builder.rs`)
- Rustward already mirrors this with an index/fallback gate (`index.fallback_violations == 0`, allowlist for inherently tokenless cases). (`Source 09`, verify/config)

**Implication:** avoid creating tokenless patterns (`*`, very short/generic tokens only, broad regex-like patterns with no extractable token). Do not "fix" by allowlisting fallback.

### A3. `$domain`/`$to` map semantics are specific and asymmetric (High)
- A **single** positive `$domain` and no negative domains is promoted to `OptDomains` even before pattern-token preference. (`Source 01`, `network.rs`)
- Multiple positive domains can be bucketed only if they fit buffer capacity; otherwise fallback to token-0. (`Source 01`)
- `$to` domains are only used when there are no filter/hostname tokens; broad `$to`-only rules may be dropped. (`Source 01`)
- `opt_domains_map` is keyed by **source hostname hashes**; `opt_to_domains_map` by **target hostname hashes**. (`Source 01`, `network_filter_list.rs`)
- AdGuard docs describe `$domain` as referrer/source-side scope and `$to` as target/destination scope (different ecosystem, but consistent with naming). (`Source 06`)

**Implication:** prefer a single positive `$domain` when semantics allow; be cautious with multi-domain unions that lose the single-domain fast path. `$to` is not a free substitute for `$domain`.

## B. Recommended rule-format / rewrite guidance (actionable)

### B1. Prefer narrow, token-rich, host-anchored/plain patterns (High)
- uBO: "Pure hostname-based filters (such as `||example.com^` ) are most optimized memory- and cpu-wise. For non-pure hostname, i.e. pattern-based filters ... ensure they are tokenizable..." (`Source 04`)
- uBO: avoid regex/multi-wildcard patterns where possible; "Two wildcards and above..." falls back to regex internally in uBO; pattern should be tokenizable. (`Source 04`, uBO-specific mechanism)
- adblock-rust engine: tokenization extracts from simple (non-complete-regex) patterns and hostnames; regex/AnyOf/complete-regex have limitations (`AnyOf` gives no single guaranteed token). (`Source 01`)
- AdGuard syntax also recommends specific patterns/modifiers; but this is generic. (`Source 06`)

**Rustward-safe format recommendations:**
- Prefer `||host^path` / `||host^` / anchored patterns that preserve distinctive tokens.
- Avoid `*`-only or broad patterns and avoid introducing regex unless already required and proven.
- Keep right-anchor/hostname-anchor semantics intact (tokenization skips tokens depending on anchors). (`Source 01`)

**Engine-conflict note:** uBO says "hostname-only most optimized memory- and cpu-wise" in uBO; adblock-rust has its own token/domain maps. Do not rewrite by dropping needed path/type/domain constraints.

### B2. Use narrowing modifiers (`$domain`, type, `$third-party`) to reduce candidate checks (Medium-High)
- uBO: primary narrowing options are tokenizable, `1p`, `3p`, `image`, `script`, `frame`; `domain=` is secondary narrowing (does not prevent visitation in uBO, but avoids costly pattern-match). (`Source 04`)
- adblock-rust: domain buckets are real lookup partitions (`opt_domains_map` / `opt_to_domains_map`), so domain can be stronger than "secondary" in this engine when it becomes the bucket key. (`Source 01`)
- uBO also warns `*` (all URLs) should be further narrowed. (`Source 05`)

**Rustward-safe recommendation:** preserve/add only already-proven narrowing (never widen). Especially keep `$script/$image/$xhr/$3p/$1p/$domain` when present. For tokenless `$removeparam`-style cases, engine can use param token; still prefer specific domains/types. (`Source 01`, `Source 04`)

### B3. Semantic union/fusion is valid only under strict shape equality (High)
- adblock-rust native optimizer: only optimizable when no opt domains/not-domains/to/not-to, not hostname-anchor, not redirect, not CSP; only fuses filters that end up in Empty-token pattern bucket (`multi_tokens != FilterTokens::Empty` => not deferred to optimizer). Fused group key is `mask + is_complete_regex`; fusion combines patterns into `AnyOf` or regex/empty as needed; result is re-sorted by id. (`Source 01`, `optimizer.rs` + builder)
- Rustward current rewrite is stricter/more explicit: union only identical-action, exception-less, case-insensitive, no-`$important`, plain pattern rules with otherwise identical parsed `NetworkRule`; reparse + differential verification before accept; reject if widened tokenization. (`Source 09`)
- Brave/adblock-rust issues/blog show optimizer/fusion work exists but give no safe public recipe for Rustward to copy beyond source. (`Source 03`)

**Recommendation:** keep Rustward's conservative union gate. Safe candidate algorithms are:
- exact-shape pattern union where parsed semantics and bucket/token class are preserved (already implemented),
- domain-scope subsumption/pruning only with proven equivalence (already implemented for `$from` broad-only cases),
- `$to`-only narrowing to positive domain buckets when equivalent (already implemented).

**Do not generalize** to unions across different modifiers/types/anchors/parties/redirect/csp/removeparam/header/important/exception behavior.

### B4. Avoid regex/wildcard-heavy rewrites; prefer literal/tokenizable forms (High)
- uBO: "Two wildcards and above..." => regex internally in uBO; "Regex-based filters (should be rare)"; trailing-wildcard trick only to disambiguate plain pattern. (`Source 04`)
- adblock-rust: complete-regex patterns skip simple token extraction path; regex filters have different matching costs/paths; builder/optimizer treat regex flags specially. (`Source 01`)
- Rustward AGENTS/skill constraints prohibit regex fusion as a perf lever. (`local instruction / AGENTS.md`)

**Recommendation:** never convert plain filters into regex for compactness. Regex only when upstream already requires it and engine parses it equivalently.

### B5. `$badfilter` / exceptions / ordering-sensitive interactions are rewrite barriers (High)
- uBO: badfilter disables an existing filter; sometimes better than exception. (`Source 05`)
- Rustward local contract: `$badfilter` is a hard barrier for dedup/every rewrite; exceptions/important/redirect/removeparam/csp decisions must be preserved and differentially verified. (`Source 09`, AGENTS)
- adblock-rust optimizer excludes redirect/csp and domain-constrained filters from pattern fusion. (`Source 01`)

**Recommendation:** never union across `$badfilter` boundaries or across exception/blocking/important partitions. Keep badfilter lines canonical and adjacent only by normal emit ordering rules.

### B6. AdGuard "optimization" is not the same as Rustward rewrite (Medium, important conflict)
- AdGuard FiltersRegistry/Compiler: optimization compiles full and optimized versions; removes rules not used at all or rarely based on collected statistics; `NOT_OPTIMIZED` hint prevents removal; config sets compression target percent. (`Source 06`, `Source 07`, `Source 08`)

**Conflict with Rustward goal:** this is telemetry-driven lossy removal for distribution, not a proof-carrying semantic equivalence rewrite. It can improve size/perf for AdGuard distribution but is **not acceptable** for Rustward's "never loosen admission / never delete failing rule / differential oracle" contract.

**Status:** insufficient evidence that any AdGuard stats-removal rule can be imported safely into Rustward without a separate semantic proof model. Treat as non-transferable.

## C. External claims with insufficient evidence for this repo

1. **"Hostname-only rules are most optimized CPU/memory-wise" in adblock-rust 0.13.7** — *Insufficient evidence / engine-specific.* True as stated for uBO (`Source 04`), but adblock-rust 0.13.7 has distinct domain/token/fallback structures; no direct benchmark in this corpus proves hostname-only is always best over an equally selective anchored pattern. (Medium confidence for "narrow/tokenized is good"; low for absolute ranking.)
2. **"Merging many domains into one `$domain=` rule is always faster/smaller"** — *Not supported; likely risky.* Engine promotes a **single** positive `$domain` to `OptDomains`; multi-domain may still be bucketed but loses single-domain special case and can hit capacity/fallback (`Source 01`). Needs differential + bench proof per case.
3. **"Convert wildcard patterns to regex (or vice versa) for performance"** — *Insufficient / contrary evidence.* uBO warns 2+ wildcards become regex internally (`Source 04`); adblock-rust treats regex/complete-regex differently (`Source 01`). No evidence supports regex conversion as a safe Rustward optimization.
4. **"Use `$denyallow` to compress exceptions"** — *Conflicting / unsupported by pinned engine assumptions.* AdGuard documents it (`Source 06`), but Rustward AGENTS says `$denyallow` is unrecognized and must be excluded; do not emit. (High confidence to reject.)
5. **"Entity/domain wildcard (`example.*`) rewrites are safe"** — *Insufficient for adblock-rust 0.13.7.* uBO/AdGuard docs mention entity/wildcard TLD behavior (`Source 05`, `Source 06`), but Rustward constraints warn not to expand entity domains and engine parity is not established here.
6. **"Rule-count reduction directly predicts runtime speed"** — *Insufficient / contradicted by mechanism.* Brave blog shows memory/build improvements from engine/data-structure changes (`Source 03`), but engine source shows lookup cost depends on bucket placement and token selectivity (`Source 01`); Rustward bench currently shows modest rule-count delta with larger no-opt byte reduction. No external source proves fewer rules => faster in adblock-rust regardless of token shape.

## D. Conflicts where external advice must yield to pinned engine / Rustward contract

| External advice/source | Conflict | Required decision |
|---|---|---|
| AdGuard stats-based "optimized version" removes rarely used rules (`Sources 06-08`) | Lossy; no semantic equivalence proof | **Reject for Rustward rewrites.** Only equivalence-proven transforms. |
| AdGuard `$denyallow` / some extended syntax (`Source 06`) | `$denyallow` unrecognized by pinned engine policy; other syntax may be unsupported | **Reject/keep excluded** unless 0.13.7 source+tests prove native support. |
| uBO entity/hostname-regex/domain conveniences (`Source 05`) | Rustward must not expand entity domains / emulate broader behavior | **Do not widen.** Only engine-equivalent native forms. |
| Generic "fewer rules is better" | Can harm token selectivity/fallback | **Require bench + index + differential proof.** |
| uBO-specific internals (trie/TypedArray/WASM visitation model) (`Source 04`) | Not adblock-rust implementation | **Use as analogy only;** engine source dictates actual behavior. |

## E. Recommended algorithm backlog (evidence-bounded)

High-confidence, Rustward-compatible:
1. **Preserve/strengthen token bucket selection**: prefer rewrites that keep/produce `OptDomains` (single positive domain) or selective `Other` tokens; reject unions that become `Empty`/token-0. (Sources 01, 09)
2. **Keep conservative exact-shape unions** with reparsed+differential proof and tokenization check (already present). (Sources 01, 09)
3. **Narrow `$to`-only to `$domain & ~$to` only when equivalent** (already present) to gain real domain buckets. (Sources 01, 09)
4. **Dead-rule removal only when semantically proven** (existing Rustward direction; external support only indirect). (Source 09/AGENTS; insufficient external quantitative proof)
5. **Canonical emit order for determinism/locality**, not semantic change. (Source 09)

Medium-confidence, needs measured prototype before adoption:
6. **Partition union candidates by token-bucket outcome** (simulate `get_tokens()` class) so unions never cross selective->fallback boundaries. (Derived from Source 01; no external study)
7. **Prefer path/pattern tokens over broad host-only when host token is BAD/WORST and path gives rare token** — but only with differential proof; may conflict with uBO's "hostname-only most optimized" heuristic. (Source 01+04 tension)

Low/insufficient evidence (do not implement now):
8. Regex fusion/generalized pattern coalescing.
9. Telemetry-based rule removal (AdGuard style).
10. Any `$denyallow` / entity-domain / wildcard-TLD normalization not proven in 0.13.7.

## F. Audit notes

- Raw wiki URL `https://raw.githubusercontent.com/gorhill/uBlock/wiki/Static-filter-syntax.md` returned 404 during fetch; equivalent wiki raw path under `raw.githubusercontent.com/wiki/...` succeeded. Recorded in Source 05.
- Some Brave performance numbers are from blog/issue summaries and linked PRs/commits were not fully diff-audited here; treat as directional unless mapped to source. (`Source 03`)
- No claim above treats AdGuard/uBO behavior as engine-semantic truth where it conflicts with adblock-rust 0.13.7.
