# Source 08: AdGuard FiltersCompiler README (official compiler/optimization interface)

- URL: https://github.com/AdguardTeam/FiltersCompiler (raw: https://raw.githubusercontent.com/AdguardTeam/FiltersCompiler/master/README.md)
- Publisher: AdGuard Team (GitHub)
- Date: fetched 2026-12-15; README current on master at fetch time
- Type: official tool documentation
- Credibility: 0.9 for AdGuard compiler behavior
- Recency: 0.8
- Bias/risk: AdGuard platform-conversion/validation focus; not an adblock-rust rule-format guide.

## Verbatim quotes

> **AdGuard Filters Compiler** is a library for developers who maintain
> ad-blocking filter lists and the build pipelines that ship them. It
> transforms source filter lists — written in the AdGuard filter rules
> syntax — into compiled output tailored to each target platform (browser
> extensions, desktop and mobile apps, and the AdGuard CLI).

> It resolves
> `@include` and `!#include` preprocessor directives, converts rules
> between AdGuard and uBlock Origin formats, validates each rule against
> the `@adguard/tsurlfilter` engine, optimizes blocking rules using
> hit-count statistics, and strips rules that a given platform cannot
> apply.

> ### `localOptimizationStatistics`
> 
> A namespace for caching optimization statistics locally so that
> `compile()` reads each filter's `stats.json` from disk instead of
> fetching it from the remote server. `percent.json` (which determines
> which filters are optimizable) is fetched remotely unless a local
> `percentPath` is passed to `download` or `use`.
> 
> It exposes `download`, `use`, and `reset` methods and throws
> `OptimizationStatsError` (an `Error` subclass carrying `filterId`,
> `sourcePath`, and `code` fields) when stats for a filter cannot be
> retrieved or fail structural validation. Stats whose `groups` array is
> empty — a filter whose hit data has not been collected yet — are not an
> error: they are logged as a warning and the filter is built without
> optimization.

> ## Local Optimization Statistics
> 
> `localOptimizationStatistics` provides a workflow for caching optimization statistics
> locally so that `compile()` reads each filter's `stats.json` from disk instead of fetching it
> from the remote server. `percent.json` (which determines which filters are optimizable) is
> fetched remotely unless a local `percentPath` is passed to `download` or `use`.

## Notes
- Confirms AdGuard "optimization" means stats-driven removal/selection during compilation, not proof-carrying semantic rewrite. This conflicts with Rustward's no-loss/engine-equivalence contract if imported as a technique.
