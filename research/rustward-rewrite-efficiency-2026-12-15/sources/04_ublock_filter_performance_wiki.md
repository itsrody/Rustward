# Source 04: uBlock Origin "Filter Performance" (official uBO wiki)

- URL: https://github.com/uBlockOrigin/uBlock-issues/wiki/Filter-Performance (raw: https://raw.githubusercontent.com/wiki/uBlockOrigin/uBlock-issues/Filter-Performance.md)
- Publisher: uBlockOrigin / uBlock-issues wiki (gorhill project ecosystem)
- Date: fetched 2026-12-15; wiki page revision not captured by raw fetch (no date field in raw)
- Type: official filter-author guidance (uBO engine)
- Credibility: 0.9 for uBO; 0.6 as direct adblock-rust guidance (different engine internals)
- Recency: unknown exact revision date; content references modern uBO behavior (`:has()` native support) so relatively recent
- Bias/risk: tuned for uBO internals; some advice may not transfer to adblock-rust.

## Verbatim quotes

> See also: [Syntax quirks](./Syntax-quirks) and [uBlockOrigin/uBlock-issues#2855](https://github.com/uBlockOrigin/uBlock-issues/discussions/2855#discussioncomment-7231291)

> ## `:upward()` vs `:has()`
> ...
> Keep in mind that all major browsers now supports `:has()` natively, so native `:has()` should be more efficient than `:upward()` and procedural `:has()`, which need Javascript code to function. When using `:has()` uBlock will automatically switch to native `:has()` if it's available in browser, if it's unavailable uBlock will fallback to a procedural `:has()`. Using `#?#` (instead of `##` for a procedural cosmetic filter will prevent uBO from trying to convert the filter into a declarative one.
> 
> Sometimes using `:upward()` instead of `:has()` _might_ be more performant. `:upward()` is fast, it just lookup ancestors -- there is only one parent per element, `:has()` has to lookup descendants, there can be many children per elements.

> In the case above, it might be better to use `##.widget .h-text:has-text(Promoted Links):upward(.widget)` instead of `##.widget:has(.h-text:has-text(Promoted Links))`.

> ## Narrowing options for network filters
> 
> For all static network filters, ensure that they have as many primary narrowing options as possible, i.e. that they are well targeted. Pure hostname-based filters (such as `||example.com^` ) are most optimized memory- and cpu-wise. For non-pure hostname, i.e. pattern-based filters (such as `||example.com/path/to/file` ) , ensure they are tokenizable, narrow their target with filter options and/or `domain=` if they are meant to apply only on specific site(s).

> Pattern-based filters -- i.e. `||example.com/path/to/file^` -- may end up in a trie if uBO decides it's worth, but in any case they end up in a compact TypedArray and there again WebAssembly code is used to pattern-match (in Firefox).
> 
> A single wildcard (somewhere in the middle) will require two patterns to be stored in the TypedArray and a special matching algorithm to be used.
> 
> Two wildcards and above, uBO falls back to use a regular expression internally, so those are to be avoided if possible. Regex-based filters (should be rare) will also be regular expression internally.
> 
> Pattern-based filters are visited only when a matching token is found in the URL to pattern-match, so even if all of your list was made of filters with two or more wildcards, uBO would execute their associated internal regex if and only if a matching token is extracted from the URL, so for instance having a couple of multi-wildcard filters in a list is a complete non-issue so long as good tokens can be extracted from these filters.
> 
> So for non-pure hostname based filters, the top concern is whether the filter is tokenizable, and also whether the filter has all the necessary narrowing options so as to avoid having to visit that filter when there is no need to.
> 
> Primary narrowing options: tokenizable, `1p` , `3p` , `image` , `script` , `frame` , etc. These options can prevent a filter from being visited at all.
> 
> For example adding `3p` when using the `domain=` narrowing option will tell uBO to not even visit the filter when a network request is 1st-party. Without `3p` , uBO will visit the filter for all network requests of though it will bail out when it finds out that the `domain=` option is no match. With `3p` , the filter is never ever visited for 1st-party requests, as if the filter didn't exist. This is all conceptually, in practice there would no measurable difference between both filters all other things being equal, given we are talking about low two-digit microseconds per request.
> 
> Secondary narrowing option is `domain=` , but it's not as efficient as the previous ones. The `domain=` narrowing option does not prevent a filter from being visited, but it does prevent having to execute the more costly pattern-matching code of the filter when the domain= option is not a match.

> 3- To prevent a pattern-based filter to be treated as a regex-based filter, you need a trailing wildcard to remove the ambiguity.
> 
> ```
> /path/to/
> ```
> 
> Filter above will be treated as a regex-based filter since it starts and ends with `/` . To force it to be treated as a plain pattern, a trailing wildcard is used:
> 
> ```
> /path/to/*
> ```
> 
> The trailing wildcard will be dropped, but the filter is now the pattern `/path/to/` .

> ## `removeparam` modifier
> 
> Avoiding `removeparam` from being visited at all is best (by using [narrowing options and being tokenizable](#narrowing-options) ), I do hope filter authors will be as carefully as possible when crafting `removeparam` filters as I am careful at minimizing all overhead in the code -- otherwise all the coding efforts are going to waste.

## Notes
- uBO-specific implementation details (trie/TypedArray/WASM, tokenizable => visited) are not adblock-rust implementation details. The transferable idea is: avoid non-tokenizable patterns, avoid regex/multi-wildcard patterns, and add narrowing options so filters are skipped early.
