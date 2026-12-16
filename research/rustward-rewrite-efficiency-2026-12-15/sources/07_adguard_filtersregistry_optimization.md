# Source 07: AdGuard FiltersRegistry README (official optimization/distribution workflow)

- URL: https://github.com/AdguardTeam/FiltersRegistry (raw: https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/README.md)
- Publisher: AdGuard Team (GitHub)
- Date: fetched 2026-12-15; README current on master at fetch time
- Type: official build/distribution documentation
- Credibility: 0.9 for AdGuard pipeline behavior
- Recency: 0.8
- Bias/risk: describes AdGuard's own optimization (stats-driven rule removal), not semantic equivalence-preserving rewrite for adblock-rust.

## Verbatim quotes

> ### Optimization
> 
> For each filter, AdGuard compiles two versions: full and optimized.
> 
> Optimized version is much more lightweight and does not contain rules which are not used at all or used rarely.
> 
> Rules usage frequency comes from the collected [filter rules statistics][kb-filter-statistics],
> thanks to the volunteers who enabled it in their AdGuard.
> 
> [`optimization_config.json`](optimization_config.json) — defines the target for the optimization process.
> AdGuard will attempt to compress the lists by removing the least frequently used rules
> until the compression goal (defined in percentages) is achieved.

> Note
> 
> A rule can be excluded from this removal by marking it with the [`NOT_OPTIMIZED` hint](https://adguard.com/kb/general/ad-filtering/create-own-filters/#hints) .

> Note
> 
> However, these changes will only take effect after being uploaded to the server,
> as a regular build of `filters-compiler` does not use this file locally but retrieves it from the server.
> Only `yarn download-stats` and a `yarn build:local` that reuses the local stats cache read
> this file, to pin the set of optimizable filters.

## Notes
- This is loss-tolerant distribution optimization (remove rarely-used rules by telemetry), explicitly different from Rustward's "provably engine-equivalent" rewrite contract.
