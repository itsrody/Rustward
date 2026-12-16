# Research plan: efficient engine-native rewrite algorithms for Rustward

Date: 2026-12-15
Genre: decision + validation
Depth: medium/deep (engine source primary, external sources secondary, adversarial pass required)

## Decision to make

Which rewrite algorithms should Rustward implement or keep to make emitted rules fastest and smallest **without** weakening the pinned `adblock-rust =0.13.7` differential oracle, publish gates, determinism, or engine-native scope?

## Reframed question

Rustward's product is a generated filter list consumed by adblock-rust 0.13.7. The useful optimization target is not raw line count; it is the engine's indexed representation (token buckets, `$domain`/`$to` maps, optimizer groups, fallback bucket), construction time, and match QPS, while preserving the full decision tuple against a genuine admitted baseline.

## Falsifiable hypotheses

- **H1:** The safe high-value algorithms are exact-shape unions and strict subsumption on parsed fields; generic regex fusion, dialect bridging, and text-only cleverness cannot pass the engine oracle.
- **H2:** Engine-native token selectivity matters more than line count: fewer rules can be slower if a union loses selective tokens or falls into token-0.
- **H3:** The current `admission.baseline = rewrite.rules.clone()` in `crates/cli/src/main.rs` invalidates the two-engine differential and benchmark; a valid baseline must remain pre-dedup/pre-rewrite, with policy exclusions recorded rather than a post-hoc baseline replacement.
- **H4:** Emit ordering improves determinism/build locality only; it does not change engine runtime semantics or match order.

## Scope

In scope:
- pinned engine source under `~/.cargo/registry/src/index.crates.io-*/adblock-0.13.7/`
- Rustward rewrite/verify/emit/bench code and published reports
- official adblock-rust/uBO/AdGuard performance guidance and source discussions
- implementation of algorithms that pass all local checks and differential gates

Out of scope:
- DNS blocking, `onBeforeRequest`, extension APIs, header modification, DAT publication
- regex fusion, chained procedural operators, action operators, off-engine emulation
- relaxing `max_mismatches`, deleting probes, or growing the fallback allowlist

## Source strategy

Primary: pinned engine source (semantic oracle). Secondary: official docs/issue discussions from brave/adblock-rust, uBlock Origin, AdGuard. Tertiary: current repository code/reports. Each claim needs at least three independent source types when possible; engine source trumps all.

## Opposition queries

- Can fewer rules be slower in adblock-rust?
- Are union rewrites of hostname/domain/type rules actually engine-equivalent?
- Does token selection ever make a longer rewritten rule cheaper?
- Does replacing the admitted baseline with post-rewrite rules preserve any verification value?
- Does emit order affect matching at runtime?

## Risk register

- Implementing a rewrite that changes exception, `$important`, redirect, `$removeparam`, or CSP decisions.
- Losing selective tokens and increasing token-0 fallback.
- Accidentally reintroducing the golden-rule probe mistake: probing individual rules in a full engine with interacting exceptions.
- Treating a green CI run with a tautological baseline as a correctness proof.
- Upstream pin refresh racing local work.

## Stop criteria

Stop research when:
- each hypothesis is confirmed, refuted, or explicitly under-determined;
- every proposed algorithm has engine-source evidence and a differential test plan;
- the baseline issue has a concrete code-level recommendation;
- adversarial pass has no unresolved correctness objection.

## Changelog

- 2026-12-15: plan created after existing-work check; no prior research folder found.
