# Source 05: uBlock Origin "Static filter syntax" (official uBO wiki)

- URL: https://github.com/gorhill/uBlock/wiki/Static-filter-syntax (raw fetched: https://raw.githubusercontent.com/wiki/gorhill/uBlock/Static-filter-syntax.md)
- Publisher: gorhill / uBlock Origin wiki
- Date: fetched 2026-12-15; raw wiki page has no embedded revision date. Page content references uBO 1.46.1b15+ behavior.
- Type: official syntax documentation (uBO engine)
- Credibility: 0.9 for uBO syntax semantics; 0.6 for adblock-rust performance implications
- Recency: unknown exact revision date; appears maintained
- Bias/risk: documents uBO behavior; adblock-rust supports a subset/variant of uBO syntax. Engine-source wins on conflicts.

## Fetch note
- Initial raw URL attempt `https://raw.githubusercontent.com/gorhill/uBlock/wiki/Static-filter-syntax.md` returned 404; wiki raw path `https://raw.githubusercontent.com/wiki/gorhill/uBlock/Static-filter-syntax.md` succeeded.

## Verbatim quotes

> uBlock Origin (uBO) supports most of the EasyList filter syntax. You can refer to existing filter syntax documentation from [Adblock Plus](https://help.adblockplus.org/adblock-plus-help-center/how-to-write-filters) (ABP) and [AdGuard](https://kb.adguard.com/en/general/how-to-create-your-own-ad-filters) (AG).
> 
> While uBO does not support some specific cases, it further extends the EasyList filter syntax, which also may share with AG's extended syntax. [Here](./Syntax-quirks) are the most surprising cases documented.

> #### `*` aka "all URLs"
> 
> The wildcard character `*` gets used to apply a filter to **all** URLs. Not recommended unless you further narrow the filter using filter options. Examples:
> 
> * `*$third-party` : block all 3rd-party network requests.
> * `*$script,domain=example.com` : block all network requests to fetch script resources at `example.com` .
> 
> Usually, it is far more convenient to use [dynamic filtering rules](https://github.com/gorhill/uBlock/wiki/Dynamic-filtering) instead of generic static filters.

> #### `badfilter`
> 
> Used to disable an existing filter. Occasionally disabling a blocking filter is better than creating an exception filter.

> #### `domain`
> 
> Alias: [`from`](#from)
> 
> Restrict the filter to be applied only on the specified domain(s).
> 
> Use the `|` symbol to join multiple domains.
> 
> Preceding the domain name by `~` will prevent the filter from being applied on this domain.
> 
> Starting with [1.28.0](https://github.com/gorhill/uBlock/commit/3c67d2b89f8ac6d680e74af3e11b916889f7feed) support for [_"entity"_](#entity) matching has been added. You can now use `filter$domain=google.*` to apply a filter to pages on all top-level domains of the specified domain.

> #### Entity
> 
> All static extended filters can apply to a specific _entity_ . For example:
> 
> ```
> google.*###tads.c
> ```
> 
> An _entity_ is defined as follows: a formal domain name with the [Public Suffix](https://publicsuffix.org/) part replaced by a wildcard.
> 
> Examples: `google.*` will apply to all similar Google domain names: `google.com` , `google.com.br` , `google.ca` , `google.co.uk` , etc. Another example: `facebook.*` will apply to all similar Facebook domain names: `facebook.com` , `facebook.net` .
> 
> Since the base domain name gets used to derive the name of the "entity", `google.evil.biz` would **not** match `google.*` .

> #### Hostname regex
> 
> Starting with [1.46.1b15](https://github.com/gorhill/uBlock/commit/81498474d6d440b032681aa9952d593749b39efb) , you can use regex-based values as target domain (hostname) for static extended filters, works in base hostname, and also in filter options like: `domain=` , `to=` and `from=` .

## Notes
- The page contains many more options; quotes above are the ones relevant to rewrite/format/performance decisions (wildcard scope, domain narrowing, badfilter, entity/regex domains).
- uBO supports `denyallow`, entity domains, and regex-domain cosmetics/options in ways that may differ from adblock-rust 0.13.7; do not assume parity.
