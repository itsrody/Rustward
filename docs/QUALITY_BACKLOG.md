# Output-quality backlog

Queued from the quality review. Items 1–2 are implemented; the rest are recorded here so they are
not lost.

1. **Literal-anchor regex recovery** — done. `^`-separator patterns (including literal query
   strings) are admitted as the `literal-boundary` class under `admit.literal_boundary_regex`.
   REGEX exclusions fell from 55,994 to 7,834 and the output grew by ~48k rules.
2. **Verification coverage + coverage reporting** — done. 420,588 cases (up from 5,000), per-receipt
   probes, strided cosmetic hosts, and coverage fields in `verify.json` / `build.md`.
3. **Byte-deterministic output metadata** — done. The `! Last modified` header is derived from the
   newest parseable pinned `last_modified` value in `lists.lock` (Unix epoch when absent), recorded
   in `manifest.json` / `build.json`, and covered by a two-build byte-determinism test.
4. **Audit artifacts** — done. `dropped.tsv` now reports the losing rule for every exact/semantic
   dedup with the kept origin in `detail`, while `excluded.tsv` remains policy failures only.
   `build.json` caps receipt count and payload size but records the full count, canonical digest, and
   per-field truncation metadata; complete receipts remain in `rewrites.tsv`.
5. **Scriptlet coverage** — done. The pinned official uBO snapshot already contains the legacy
   aliases used by current lists; the blocker was case-folding in `parse_scriptlet_invocation`,
   which turned case-sensitive names such as `no-setTimeout-if` into unresolvable lowercase forms.
   Names now preserve their official spelling, with parse, catalog, and fixture regression tests.
6. **Hosts parsing hygiene** — done. Every `#` line in a hosts-format source is now a comment, and
   reserved local/broadcast mappings are classified as `Skipped` with `hosts_skips` metrics instead of
   `PARSE_ERROR`. Inline comments on real host mappings still canonicalize to `||host^`.
7. **Config/docs ↔ code alignment** — partially done. D3/D4 network canonicalization is implemented
   as the `network_canonicalization` rewrite pass; D6 literal `contains` normalization and D8 literal
   `queryprune` normalization are preparse passes (`d6_literal_contains`, `d8_queryprune`).
   The dead `host_semantics`/`ubo_host_semantics` intent-bridge scaffolding was removed.
   `:-abp-has` normalization remains open; the dead `regex_fusion` config knob was removed (regex fusion is not engine-safe to implement).
8. **Semantic-gap acceptance policy** — done. `admit.accepted_semantic_gaps` accepts `$all` and
   partially dropped method/scheme values; entity-domain, bare-hostname, and match-case gaps are
   excluded as `SEMANTIC_GAP_POLICY`. Reports split accepted, unresolved, and excluded gaps.
9. **Compression targets** — open, with a measured ceiling under the current non-negotiables.
   Published reduction is about **-5.1%** in no-opt flatbuffer bytes versus the admitted baseline
   (engine optimizer fuses `0` rules because every emitted network rule has a native token bucket).
   The census explains why: `census_plain_image_hosts` counts ~404k plain blocking `$image` rules
   whose bodies are enumerated sibling hostnames (mostly from `ag-tracking`'s Salesforce Marketing
   Cloud QA domains), roughly 48% of all emitted network rules. Those bodies are neither
   separator-boundary prefixes/suffixes (item 16) nor `||host^` hostname anchors (R9), so no
   provably equivalent native subsumption or union can collapse them. Fusing them would require
   regex/wildcard widening, which item 7 and `AGENTS.md` forbid. Adding a failing CI gate for
   ≥20% would either block every publish or force dropping legitimate blocking; the gate stays
   deferred until a source-side or engine-native mechanism changes the shape of that corpus.
10. **Batch slow/complex exclusion** — done. ADMIT supports config-driven family batches, defaulting
    to `nested_procedural`, which removes slow operators adblock folds into native CSS. Literal-arg
    checking now also rejects regex literals with flags (`/ad/i`). Additional families are classified
    but not excluded by default; VERIFY mirrors the gate.
11. **Network hygiene batch** — done. D3/D4 canonicalization, explicit semantic-gap acceptance, and
    removal of ineffective entity-domain/bare-hostname/match-case rules. `$all` stays accepted.
12. **Safe coverage recovery batch** — done. D6 normalizes literal `:contains(...)` /
    `:-abp-contains(...)` to `:has-text(...)` under `admit.literal_contains_rewrite`, with receipts,
    an ABP-extended VERIFY baseline, and procedural-action snapshots in cosmetic equivalence.
    Literal-boundary classification now covers engine-escaped punctuation and path punctuation,
    with redundant escapes removed by `network_canonicalization`; real regex escapes stay excluded.
13. **Index-friendly exception union batch** — done. New `exception_type_union` and
    `exception_domain_union` passes merge per-site `@@` unbreak rules that were previously skipped
    by the union builder. Positive `$domain=`/`$from=` lists only; negated lists, badfilter targets,
    and any structurally or differentially unsafe group remain separate. This reduces exception
    filter objects and token-map entries without weakening any exception.
14. **Resource coverage closure** — done. Redirect priorities such as `noopjs:10` are stripped before
    catalog lookup, matching adblock-rust's own `:N` parsing. Host-only realization probes now strip
    trailing `^`, and `excluded.tsv` records a detail column that distinguishes scriptlets from
    redirect resources. Audited plain missing names against the pinned uBO commit: `gemius`,
    `metrika-yandex-tag`, `metrika-yandex-watch`, and `ati-smarttag` are not in the official assets,
    and `none` is uBO's special "no redirect" keyword; all remain intentional exclusions.
15. **Path-aware redirect realization** — done. Redirect probes now use the parsed literal body for
    exact-path, `^`-boundary, and `*` wildcard patterns instead of the fixed `/rs-probe.js` path.
    Complex regex bodies keep the generic fallback, and the engine still decides whether a probe
    produces a redirect, so no trust or verification gate is relaxed.
16. **Conservative R9 pattern subsumption** — done. `pattern_subsumption` removes a redundant plain
    substring rule only when it is hostname-free, unanchored, non-regex, at least four characters,
    and identical in every parsed field except the body. The shorter body may be either a prefix
    ending at a URL separator or a suffix beginning at one; suffix matches also accept a separator
    immediately before the match. The separator set is `.`, `-`, `_`, `/`, `?`, `&`, `=`, `#`, `:`,
    `;`, `+`, `%`, and `@`. Every removal still passes the engine differential gate.
 17. **Brave official scriptlet catalog** — done. A second SHA-pinned snapshot from Brave's
     `adblock-resources` bundle (25 custom scriptlets, all standard grade/permission 0) joins the
     uBO snapshot in one verified catalog, so `##+js(name, …)` rules referencing Brave scriptlets
     such as `brave-fix`, `de-amp`, or `sourcepoint-reject` resolve through D11 instead of failing
     as `UNKNOWN_RESOURCE`. Duplicate names/aliases across snapshots are rejected; grade,
     permission, dependency, and engine-realization gates are unchanged. No production rule
     currently invokes a Brave-only scriptlet, so output is unaffected.
18. **Engine shim/resource coverage verification** — done. adblock-rust has no separate shim class;
    its `Resource` type covers template, MIME-backed redirect, and `fn/javascript` dependency
    payloads. New tests prove every `ResourceType`/`MimeType` variant is representable and that the
    verified snapshots contain all 47 uBO assembler-supported redirect resources, all 40 pinned
    uBO redirect aliases, and all 25 Brave scriptlets. `click2load.html` is intentionally absent
    because the engine skips mapping entries with `params`. No trust, permission, dependency,
    realization, or admission gate changed; output is unaffected.
19. **Engine index-coverage gate** — done. `verify` now mirrors the pinned engine's
    `NetworkFilter::get_tokens`, per-list `TokenSelector`, builder drops, and list routing over the
    emitted text, and publishes the classification in `verify.json` (`index.*`). Any network rule
    that would land in the token-0 fallback and is not in `verify.index_fallback_allowlist` adds a
    mismatch and blocks publication. The allowlist currently holds three inherently tokenless
    short/numeric patterns; the remaining emitted rules all receive a native token bucket or an
    optimizer group.
20. **Cosmetic tier gate** — done. PARSE now carries every unsupported procedural shape as
    `CosmeticPayload::SlowProcedural(ops)` instead of labeling it `NativeCss`, so ADMIT rejects it
    with a typed `SLOW_COSMETIC_OPERATOR`. `Config::load` refuses an unknown
    `light_procedural_allowlist` entry, `allow_action_operators = true`, or
    `allow_vetted_scriptlets = true`. VERIFY re-parses every emitted cosmetic line with the pinned
    engine and re-checks the final resource catalog, publishing `cosmetic.*` in `verify.json`;
    action operators, unconfirmed/nested procedural shapes, scriptlets, and unparsable cosmetic
    lines all count as violations and block publication. The emitted tiers are native CSS and one
    literal `has-text`/`matches-attr`.
21. **Detectable scriptlet exclusion** — done. Scriptlet injection (`##+js(...)`) is now excluded at
    ADMIT as `DETECTABLE_FORMAT` with detail `scriptlet injection is fingerprintable in page
    context`. In-page JavaScript mutates globals, property descriptors, timers, and storage, so any
    page can observe it and treat the visitor as a blocker user. The D11 resource snapshot, grade,
    permission, dependency, and realization gates remain in place for redirects and for any future
    re-enable, but production config keeps `allow_vetted_scriptlets = false` and `Config::load`
    rejects `true`. Remaining detectability is inherent to CSS hiding and network blocking: a site
    can still test computed style on a bait element or observe a failed resource load.
22. **Deterministic CSP comparison** — done. The engine builds `get_csp_directives()` by joining a
    `HashSet` of matching directives, so policy order is arbitrary per call; VERIFY compared the
    raw string and could report an order-only mismatch. It now compares the sorted comma-separated
    policy multiset. The scriptlet removal shifted stride sampling onto a host with two matching
    `$csp` rules, which is how the flake surfaced; no rule semantics changed.
23. **Anti-bait bare-selector exclusions** — partially done for the CSS-bait half of item 21.
    `config/addons/anti-bait-bare-rules.toml` drops bare generic hides (`##.ad-link`, `##.ad-slot`,
    `##.ad-space`, `##.ad_slot`, `##.ad_unit`, `##.adslot_1`, `##.adunit`, `##.google-ad`) whose
    guarded variants (`:not(.adsbox)`, `:not(.text-ad)`, `:not(.textads)`, `:not(.testAd)`) are
    already admitted. The bare superset would otherwise hide a page's synthetic bait element and
    restore the detection signal. This adds no rules and no host widening. Remaining detectability
    is still inherent to CSS hiding and failed-resource observation; the deferred uBO unbreak
    `#@#` exceptions, detector-script network exceptions, and site-wide `$ghide` exceptions are not
    part of this change.
