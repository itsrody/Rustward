# F1 — Engine-native rewrite algorithms for adblock-rust 0.13.7 (Rustward)

## Scope / oracle
- Oracle: pinned engine source `adblock = "=0.13.7"` at `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7` (local). Evidence quotes/line anchors: `sources/01_engine_primary.md`.
- Target: Rustward emitted list that is fast/small **when loaded by this engine** while preserving engine-native semantics.
- Not used as semantic oracle: docs/blogs. (No external docs cited here; this finding is engine-source primary.)

## Engine facts that constrain rewrites

### F1.1 Decision tuple and evaluation order (must remain identical)
- **Claim:** A network decision is not just block/allow. The observable tuple includes matched filter/exception, `important`, redirect payload, rewritten URL, and CSP directives; check order is important-first, then tagged/normal filters (if no prior important/match as coded), then exceptions (conditional), then redirects (all), then removeparam (only when not important). CSP is collected separately over CSP rules only.
- **Evidence:** `sources/01_engine_primary.md` §12-13 (`BlockerResult` fields 18-68; `check_parameterised` 176-310; `get_csp_directives` 402-450; engine `check_network_request`/`get_csp_directives` 250-289).
- **Rewrite implication:** Any rewrite is safe only if it preserves this tuple for all requests. Rewrites must not move a rule across exception/important/redirect/removeparam/csp/tagged semantics.

### F1.2 Identity is semantic-hash based; badfilter cancels by ID without BADFILTER bit
- **Claim:** `NetworkFilter::get_id()` hashes mask/features/modifier/domains/to-domains/filter/hostname and explicitly excludes `BAD_FILTER` from hashed feature bits; badfilters are detected by `is_badfilter()` and builder stores badfilter IDs (`filter.get_id()`), then prunes matching entries.
- **Evidence:** §1 (`compute_filter_id` excludes BAD_FILTER 1249-1252; badfilter option sets feature 657-660; builder badfilter path 282-286; prune/retain 355-381).
- **Rewrite implication:** Safe badfilter handling requires preserving the engine’s semantic identity of the *target* rule. Textual normalization is safe only when it compiles to identical ID-relevant fields. `$badfilter` is a hard barrier (do not union through/cross-cancel except by proven identical target ID).

### F1.3 Parse-time canonicalization already normalizes some forms (can be emitted, but only if byte-equivalent semantics proven)
- **Claim:** Engine parse canonicalizes: lowercases non-match-case pattern/hostname/domain handling via hashing of provided domains, strips trailing `*`, strips leading `*` when not hostname-anchored (and clears left-anchor), folds `|http://`, `|https://`, `|ws://`, `|http*://` into scheme masks and empties pattern in those cases, decodes punycode hostname, sets default type/scheme/party masks, infers document matching for hostname-right-anchor plain host rules, rejects `match-case` without full regex, rejects full regex when feature not enabled, rejects negated/invalid modifier combinations, enforces removeparam/csp/generichide constraints.
- **Evidence:** §2-3 (`hash_pipe_delimited_domains` sort+dedup 489-512/562-580; option application 642-736; mask defaults/normalization 738-777, 902-968; protocol folding 868-900; wildcard trimming 857-866; hostname-anchor decomposition 800-855; constraints 451-475, 918-967).
- **Rewrite implication:** **Safe (engine-equivalent) canonical emits**: forms that parse to the same `NetworkFilter` fields/mask/id as before (e.g. redundant leading `*` on non-hostname-anchor patterns, trailing `*`, explicit no-op forms normalized by parser, sorted/deduped domain/to lists where order is not semantic). **Unsafe**: any textual “simplification” that changes anchors, hostname split, wildcard placement, scheme folding eligibility, case sensitivity, or option validity.

### F1.4 `$domain`/`$from` and `$to` have distinct matching/indexing semantics
- **Claim:** `$domain=`/`$from=` are stored as `opt_domains/opt_not_domains` and matched against *source* hostname hashes; `$to=` stored separately as `opt_to_domains/opt_not_to_domains` and matched against *request* hostname hashes only when `HAS_TO_OPTION` is set. `$to` positives that are all broad single-label/public-suffix (e.g. `com`) are marked `to_only_broad`; specific positives drop broad positives.
- **Evidence:** §2 (`hash_pipe_delimited_to_domains` 514-560, sets only_broad; option parsing sets HAS_TO_OPTION 965-967), §10 (`check_included/excluded_domains_mapped` called for source hashes, then for to hashes only when HAS_TO_OPTION 275-305), §11 matcher domain helpers 418-464.
- **Rewrite implication:** Never merge/transpose `$domain` and `$to`. Do not “simplify” `$to=example.com|com` to keep broad positive; engine keeps specific only. Do not emit broad-only `$to` as an equivalent “generic” rule unless another selective index key exists (builder may drop it).

### F1.5 Token/index structure is the performance model
- **Claim:** Builder computes `get_tokens()` and routes filters into one of: `filter_map` token bucket (pattern/hostname/other token, or token 0 fallback), `opt_domains_map` (domain hashes), or `opt_to_domains_map` (to-domain hashes). It records token usage and picks least-used token among candidates; bad/common tokens pre-seeded as very used. Filters with no tokens go to fallback token 0. `$to`-only-broad with no better key is dropped; negative-only `$to` with no tokens is dropped. Domain/to map entries are inserted once per domain hash.
- **Evidence:** §4 (`get_tokens` 1060-1157: prefers single positive $domain; then pattern/hostname tokens; removeparam token fallback; then opt_domains multi-bucket; then opt_to_domains; else Empty), §6 (`add_filter` routing/drop rules 185-257), §7 (`TokenSelector` 1-133), §9 (lookup checks opt_domains map by source hostname hashes, then opt_to_domains by request hostname hashes, then filter_map by request tokens 90-136/154-192).
- **Rewrite implication:** Performance wins come from **better bucket selectivity**, not fewer lines. A union that removes a selective token or pushes a rule into token-0/fallback or broad domain/to bucket can be slower.

### F1.6 Optimizer is intentionally narrow
- **Claim:** Engine optimizer only fuses “simple pattern group” filters that are optimizable: no opt_domains/not_domains/to/not_to, not hostname-anchor, not redirect, not CSP. It groups by `mask` bits and `is_complete_regex`, unions pattern parts into `AnyOf` (or Empty if any empty), sets regex/complete-regex mask from members, concatenates raw_line debug text. It only optimizes filters selected into `filters_to_optimize` (tokenless cases in builder path) and skips removeparam list optimization.
- **Evidence:** §8 (`is_filter_optimizable_by_patterns` 14-22; `optimize`/group/fusion 24-146), §6 builder (`optimize` disabled for removeparam list 264-269; only defers when optimizable and multi_tokens == Empty 214-257; optimized after badfilter prune context 350-371).
- **Rewrite implication:** Engine-native fusion is safe only under these same constraints. Rustward can pre-apply equivalent unions, but must not exceed this shape.

### F1.7 Matching semantics are anchor/regex-sensitive
- **Claim:** Hostname-anchor (`||`) matches hostname by label-boundary-aware logic (prefix/suffix/infix with dot/wildcard constraints). Pattern matching varies by anchor/regex flags: plain substring, left/right/both anchors, hostname-anchored forms, regex/complete-regex dispatch via RegexManager. `*` and `^` trigger regex treatment (`check_is_regex`); `^` is compiled to separator/end class; `*` to `.*`; full regex uses `/.../` body with limited unescaping.
- **Evidence:** §11 (`is_anchored_by_hostname` 26-74; `check_pattern` dispatch 362-403), §3 (`check_is_regex`/regex flags/hostname split 780-860), §16 regex compilation 152-220.
- **Rewrite implication:** Any rewrite touching `*`, `^`, anchors, hostname boundary, or regex form is high risk. Do not “normalize” `||host^` to bare `host` (substring) or vice versa. Do not merge regex and non-regex unless resulting compiled/masked semantics are identical.

### F1.8 Redirect/removeparam/CSP have special semantics
- **Claim:** Redirects: rule can carry redirect option; `redirect-rule` style sets IS_REDIRECT without ALSO_BLOCK_REDIRECT, plain redirect sets both; builder adds redirect filters to Redirects list and may also add to normal blocking lists depending on ALSO_BLOCK_REDIRECT. Blocker collects all redirect matches, ignores exceptions by exact redirect string value, picks highest numeric priority suffix (`:N`, default 0), returns resource body. Removeparam: only applies when not important; checks filters from RemoveParam list; current implementation removes query params where key equals modifier option and value is non-empty (`key=value` only), rewrites URL. CSP: only for document/subdocument; collects all matching CSP filters; exception with empty CSP disables all injections (returns None); exception with value disables that directive; final directives are merged with comma from a HashSet difference (set iteration order is not deterministic in Rust).
- **Evidence:** §1/§2 feature/mask/option parsing (redirect/removeparam/csp flags 674-695, 1184-1192), §6 builder routing 289-319, §12 blocker redirect/removeparam/csp 226-449, §13 engine API 283-289.
- **Rewrite implication:** **Unsafe** to union/removeparam rules by key except maybe never (engine applies per matching rule; but semantics also depend on request match context). **Unsafe** to merge redirect rules across different redirect resource/priority/exception behavior. **Unsafe** to reorder or dedupe CSP directives semantically without proving identical final directive set; note engine final join order is HashSet-order nondeterministic, so Rustward should avoid relying on order but must preserve membership/effect. Redirect priority string (`name:10`) is meaningful at blocker time.

### F1.9 Cosmetic/scriptlet procedural handling is out of safe network-rewrite scope
- **Claim (limited):** Schema shows cosmetic structures include procedural/action JSON and script injection fields; this phase did not analyze cosmetic matching. Engine network path is separate.
- **Evidence:** §14 schema lines 67-128.
- **Rewrite implication:** Do not apply network union/token logic to cosmetic/procedural/scriptlet rules. Keep cosmetic handling under existing Rustward cosmetic gates.

## Safe rewrite families (engine-native, evidence-backed)

These are safe only when each output rule reparses under 0.13.7 to the same semantic behavior and (where applicable) same ID-relevant fields, and differential verification passes.

1. **Lossless parser-canonical text normalization (field-preserving).**
   - Examples justified by parser: remove redundant leading `*` for non-hostname-anchor patterns; remove trailing `*`; normalize domain/to domain token lists by sort+dedup; preserve punycode-decoded hostname canonical form as parser would accept; keep explicit scheme-folded forms equivalent.
   - Why safe: parser already normalizes these features (§2-3). Must be proven by parse+ID/field equality.

2. **Exact semantic dedup by engine ID / identical parsed fields.**
   - Use engine-equivalent identity (mask, features excluding badfilter, modifier option, sorted domain/to hashes, filter part, hostname) as dedup key; keep badfilter interaction separate.
   - Why safe: mirrors engine identity (§1).

3. **Badfilter-pair elimination only when IDs match exactly.**
   - Drop badfilter and its exact target only when computed target ID matches (same semantics as builder).
   - Why safe: builder prunes by `filter.get_id()` and excludes BADFILTER bit (§1, §6). Must respect scope: badfilter in builder applies within serialized set build.

4. **Simple-pattern unions matching engine optimizer constraints.**
   - Candidate only when all rules: same bucket/list kind, no $domain/$from/$to include/exclude, not hostname-anchor, not redirect, not CSP, not removeparam-specialized list conflict, identical effective mask/group key and complete-regex status compatible, no badfilter involved, and union does not create empty-match-all unless all were empty.
   - Why safe: directly mirrors `is_filter_optimizable_by_patterns` + `SimplePatternGroup` fusion (§8) and builder’s use (§6).
   - Performance note: only helps when builder would place them tokenless/fallback or to reduce serialized entries; can reduce size. Do not union rules that currently have selectable tokens.

5. **Drop provably unindexable broad-only $to rules that engine would drop.**
   - If positive $to destinations are all broad/public-suffix and there is no more selective key (pattern/hostname token or $domain/from), rule is not indexable by builder.
   - Why safe: builder explicitly returns/drops these (§6 lines 195-205). Prefer excluding with typed reason over emitting dead weight.

6. **Preserve/introduce selective index keys without changing match semantics.**
   - Prefer keeping a single positive $domain bucketable rule over widening to many domains; prefer keeping pattern/hostname tokens over forcing to-domain-only/fallback.
   - Why safe: follows `get_tokens` preference order and map lookup structure (§4, §6, §9). This is an emission-shape heuristic, not a semantic rewrite.

## Unsafe / out-of-scope rewrites (for Rustward under 0.13.7)

1. **Any $domain/$from <-> $to merge, swap, or widening.** Different hash fields and different request-side match input (§2, §10, §11).
2. **Merging across different masks/options/modifier values.** Changes block/allow/type/scheme/party/method/important/redirect/removeparam/csp behavior (§2, §11, §12).
3. **Hostname-anchor rewrites that alter anchoring.** `||host^` vs `host` vs `|host` are different (§3, §11).
4. **Regex fusion / wildcard rewriting not proven by parser+matcher.** `*`/`^`/regex compilation are semantic; optimizer does not do regex fusion (§3, §8, §16).
5. **Unioning redirect/removeparam/CSP/important/exception rules by text pattern.** Distinct runtime channels/order (§6 routing, §12).
6. **Unioning rules with domain/to constraints (engine optimizer rejects).** Would change bucketability/match scope (§8).
7. **Dropping broad positives in mixed $to unless matching engine rule exactly.** Engine drops broad positives when a specific exists; but emitting different set can over/under-match (§2).
8. **Any rewrite creating match-all/empty pattern unintentionally.** `Empty`/match-all behavior appears in optimizer and regex compile (§8, §16).
9. **Relying on CSP directive output order.** Engine uses HashSet difference then joins (§12 lines 420-449) — order not stable.
10. **Emitting negative-only $to tokenless rules expecting blocking.** Builder drops them (§6 205-210).
11. **Cosmetic/scriptlet procedural “optimization” in network pipeline.** Different system (§14).

## Recommended emitted rule shapes (for Rustward)

Ordered by confidence from engine evidence:

1. **Single-bucket, token-rich plain patterns** (no regex unless necessary): include distinctive literal token >=3 chars in pattern/hostname so `get_tokens` picks selective token (§4, §5). Avoid patterns whose only tokens are blocked/too-common.
2. **Single positive `$domain=` when applicable** (most selective): engine returns that domain hash directly as token class (§4 1066-1073).
3. **Hostname-anchored host-only rules** (`||host^`) where semantics intended: parser/engine have dedicated host handling and may avoid regex (§3 800-855, §11). Do not use when substring semantics intended.
4. **Specific `$to=` only with another selective key**; avoid broad-only `$to` positives. If only $to is available, prefer specific destinations that can map to to-domain buckets (§4, §6).
5. **No unnecessary options/modifiers**: keep masks minimal/default; extra options create different IDs/match behavior and can block optimizer grouping (§1, §8).
6. **Exception/important/redirect/removeparam/csp rules kept isolated and explicit** (never fused across categories). Keep redirect priority suffix intact.
7. **Badfilter pairs normalized to exact engine-ID target text**; emit both only as needed by source semantics or omit cancelled pair only when proven by ID.
8. **For optimizer-eligible families, emit already-fused plain-pattern `AnyOf`-equivalent source only when proven identical**; otherwise let engine optimizer/builder do it. Rustward pre-fusion is acceptable if it emits the same semantic rule and preserves determinism.
9. **Deterministic ordering in emitted artifact** (Rustward responsibility) even where engine internals use HashMaps/HashSets; do not depend on engine iteration order for CSP/optimizer map order.

## Validation checklist for any candidate rewrite (required before accepting)

- Parse both original and rewritten with pinned engine parser (`NetworkFilter::parse` / engine list parsing path) and compare semantic fields/ID-relevant components.
- Confirm bucket class (`get_tokens` outcome) is not worse (no new token-0 / no lost selective token / no dropped-by-builder).
- Differential engine check on generated corpus: `check_network_request` result fields, redirect, rewritten_url, important, exception, plus `get_csp_directives` membership.
- For badfilters: prove cancelled/uncancelled ID set equality.
- For unions: prove no member was redirect/CSP/removeparam/domain/to/hostname-anchored/regex-incompatible unless explicitly allowed.

## Source quality rating (used)
- `adblock-rust 0.13.7` source (local, pinned): Credibility High / Recency High (for pin) / Bias Low. Primary oracle; overrides any secondary docs.
