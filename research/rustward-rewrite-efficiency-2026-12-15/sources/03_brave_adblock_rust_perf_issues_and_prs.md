# Source 03: Brave/adblock-rust performance issues and Brave browser integration notes (official issue tracker)

- URLs:
  - https://github.com/brave/adblock-rust/issues/183 ("URLs with many distinct segments fail to match", opened 2021-08-11)
  - https://github.com/brave/adblock-rust/issues/541 ("FilterSet::add_filters uses a lot of resources", opened 2025-10-30)
  - https://github.com/brave/brave-browser/issues/50361 ("[Perf, adblock] Enabling multiple custom lists slows down browser startup", 2025-10-21)
  - https://github.com/brave/brave-browser/issues/50641 ("[Perf, adblock] Update adblock-rust to 0.11.1", 2025-11-03)
  - https://github.com/brave/brave-browser/issues/57042 ("Update adblock-rust to 0.13.0", 2026-07-09)
  - https://github.com/brave/brave-browser/issues/58340 ("Update adblock-rust to v0.13.3", 2026-08-21)
  - https://brave.com/privacy-updates/36-adblock-memory-reduction/ (Brave Privacy Team blog, 2026-01-05)
- Publisher: Brave engineers / Brave Privacy Team
- Date: 2021-08-11 through 2026-08-21 (see per-item)
- Type: official issue discussions + official engineering blog
- Credibility: 0.9 (primary maintainers; issue comments are anecdotal but authoritative on implementation intent)
- Recency: mixed (2021 to 2026)
- Bias/risk: performance claims are for Brave's integration/workloads; may not map 1:1 to Rustward's offline compiled list.

## Verbatim quotes

### Issue #183 (2021-08-11) tokenization limit
> `adblock-rust` performs a rough matching step against requests by splitting the URL into tokens, hashing them, and then comparing against hashes from tokens in parsed filters.
> 
> There is an [upper limit](https://github.com/brave/adblock-rust/blob/master/src/utils.rs#L25) to the number of tokens that can be generated from a URL, after which point any additional tokens are ignored. This was likely put in place to limit the performance impact from maliciously crafted URLs.
> 
> As it turns out, this limit is insufficient for a small number of real-world requests.

Comment by remusao (2021-08-11):
> "Just to add to this, I think there were very long URLs seen during automated crawls (i.e. many tokens) which would slow down matching and based on empirical data at the time, there were no matches after 100-200 tokens so it was useful to keep performance reasonable."

### Issue #541 (2025-10-30) / Brave #50361
> "According to the benchmark, for data/brave/brave-main-list.txt produces a significant part of CPU to parse the lists. Moreover, that makes a peak memory 67MB."

Anton Lazarev (2026-07-14/15 context in issue): asked if safe to close as of v0.13.0; atuchin-m: "Yep, it's safe to close now the work was done in multiple PRs, including #653"

Brave #50361 (atuchin-m, 2025-10-30):
> "After the recent changes in adblock-rust the engine itself takes a very reasonable amount of memory. You can check you numbers in the recent nightly build via brave://adblock-internals/"
> "Sadly, building the ruleset with a lot of rules is still a know issue. ... I've made brave/adblock-rust#541 to track it."

### Brave #50641 (2025-11-03) / adblock-rust 0.11.1
> "[brave/adblock-rust#549](https://github.com/brave/adblock-rust/pull/549) It contains the perf improvements to address the parent task."
> "For QA: we need a sanity check that adblock works the same way as before. I.e. but visiting <https://adblock.turtlecute.org/> and compare score before/after."

### Brave #57042 (2026-07-09) / adblock-rust 0.13.0
> "Release here: [brave/adblock-rust#694](https://github.com/brave/adblock-rust/pull/694)  It has updated API, `method` option support and memory/CPU perf improvements"
> "Ruleset building time (-25%): ... `time:   [−25.885% −24.968% −24.059%]` ... `Performance has improved.`"
> "memory usage: `11.355MB => 10.340 MB`  peak memory usage: `63.577 MB => 30.989 MB`  allocation count (-72%): `1014K => 280K`"

### Brave #58340 (2026-08-21) / adblock-rust 0.13.3
> "Comparing to 0.13.0 (currently used) it has a number perf improvement and features: [brave/adblock-rust@886d45d](https://github.com/brave/adblock-rust/commit/886d45dcf5283ce8eddc6d961e7dd27966ab23f2)"

### Brave blog (2026-01-05) "Brave overhauls adblock engine..."
> "Brave has overhauled its Rust-based [adblock engine](https://github.com/brave/adblock-rust/) to reduce memory consumption by 75%..."
> "We achieved this major memory milestone by iteratively refactoring the [adblock-rust](https://github.com/brave/adblock-rust/) engine to use [FlatBuffers](https://crates.io/crates/flatbuffers) , a compact and efficient storage format. This architectural transition allowed us to move the roughly 100,000 adblock filters shipped by default from standard, heap-allocated Rust data structures (such as Vecs, HashMaps, and structs) into a specialized, zero-copy binary format."
> "1. [Memory management](https://github.com/brave/adblock-rust/pull/573/) : Used stack-allocated vectors to reduce memory allocations by 19% and improved building time by ~15%."
> "2. [Matching speed](https://github.com/brave/adblock-rust/pull/554/) : Improved filter matching performance by 13% by tokenizing common regex patterns."
> "3. [Sharing resources](https://github.com/brave/adblock-rust/pull/526) : Resources are shared between instantiations of adblock engines, saving ~2 MB of memory on desktop."
> "4. [Storage efficiency](https://github.com/brave/adblock-rust/pull/517) : Optimized internal resource storage memory by 30%."

## Notes / evidence limits
- These are engine/runtime/build improvements, not filter-text rewrite recommendations.
- Numbers are from Brave's workloads and list sets; not directly transferable to Rustward output-size targets.
- The "tokenizing common regex patterns" and "stack-allocated vectors" claims are secondary unless mapped to source/PR diffs (not fetched here).
