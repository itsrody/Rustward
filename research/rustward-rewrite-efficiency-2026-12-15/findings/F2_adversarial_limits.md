# F2 adversarial / limitations check

## Adversarial questions

1. **Could "fewer rules" be slower in adblock-rust?** Yes. Engine lookup is bucket/token driven (`opt_domains`/`opt_to_domains`/token map + token-0 fallback). A union that loses a selective token or single-domain promotion can increase candidate checks. Evidence: Source 01 (`get_tokens`, builder, token selector, request token 0). External principle echoed by uBO tokenization/narrowing (Source 04) but mechanism differs.

2. **Is AdGuard's optimization directly usable?** No as-is. AdGuard removes rarely used rules via stats (Sources 06-08) — lossy. Rustward requires engine-equivalent, differentially verified transforms and zero mismatches (Source 09/AGENTS). This is a direct contract conflict.

3. **Can we trust uBO "hostname-only is most optimized" for adblock-rust?** Not as an absolute rule. It is credible for uBO (Source 04). adblock-rust 0.13.7 has distinct bucket selection (single `$domain` promotion, to-domain map, token-0 fallback) (Source 01). Treat as heuristic only.

4. **Are there enough independent sources?** For core recommendations (token selectivity, avoid regex/wildcards, narrow with domain/type, conservative unions): yes (engine source + uBO docs + AdGuard docs/Rustward code) = 3+ source types. For absolute performance ranking of specific rewrites: insufficient; needs local differential+bench.

## What would change confidence
- A local microbench comparing equivalent forms (hostname-only vs anchored path vs domain-bucketed) on pinned 0.13.7.
- A token-bucket report per emitted rule (bucket class, selected token, fallback reason) before/after rewrite.
- PR/source audit of Brave #554/#573/#653 claims.
