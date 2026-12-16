# Source 06: AdGuard "How to create your own ad filters" (official KB)

- URL: https://adguard.com/kb/general/ad-filtering/create-own-filters/
- Publisher: AdGuard (AdGuard Knowledge Base)
- Date: fetched 2026-12-15; page is a living KB document (no single publication date shown in fetched content)
- Type: official filter-author documentation
- Credibility: 0.9 for AdGuard syntax/optimization workflow; 0.5 for adblock-rust behavior
- Recency: 0.8 (current KB page; contains current product compatibility notes)
- Bias/risk: AdGuard-specific syntax/extensions and optimizer workflow; some features are not supported by adblock-rust/uBO.

## Verbatim quotes

> A filter is a set of filtering rules applied to specific content, such as banners or popups. AdGuard has a list of standard filters created by our team. We constantly improve and update them, striving to meet the needs of most of our users.
> 
> At the same time, AdGuard allows you to create your own custom filters using the same types of rules that we have in our filters.

> ### Trusted filters
> 
> Some rules can be used only in trusted filters. This category includes:
> 
> - filter lists [created by the AdGuard team](https://adguard.com/kb/general/ad-filtering/adguard-filters/),
> - custom filter lists installed as `trusted`,
> - user rules,
> - pre-approved third-party filter lists available in the *Filters* tab.

> #### `NOT_OPTIMIZED` hint
> 
> For each filter, AdGuard compiles two versions: full and optimized. Optimized version is much more lightweight and does not contain rules which are not used at all or used rarely.
> 
> Rules usage frequency comes from the collected [filter rules statistics](https://adguard.com/kb/general/ad-filtering/tracking-filter-statistics/) . But filters optimization is based on more than that — some filters have specific configuration. This is how it looks like for Base filter:
> 
> ```
> "filter": AdGuard Base filter, "percent": 30, "minPercent": 20, "maxPercent": 40, "strict": true
> ```
> 
> where:
> 
> * **filter** — filter identifier
> * **percent** — expected optimization percent `~= (rules count in optimized filter) / (rules count in original filter) * 100`
> * **minPercent** — lower bound of `percent` value
> * **maxPercent** — upper bound of `percent` value
> * **strict** — if `percent < minPercent` OR `percent > maxPercent` and strict mode is on then filter compilation should fail, otherwise original rules must be used
> 
> In other words, `percent` is the "compression level". For instance, for the Base filter it is configured to 40%. It means that optimization algorithm should strip 60% of rules.

> **If you want to add a rule which should not be removed at optimization use the `NOT_OPTIMIZED` hint:**
> 
> ```
> !+ NOT_OPTIMIZED ||example.org^
> ```

> #### `$denyallow`
> 
> `$denyallow` modifier allows to avoid creating additional rules when it is needed to disable a certain rule for specific domains. `$denyallow` matches only target domains and not referrer domains.
> 
> Adding this modifier to a rule is equivalent to excluding the domains by the rule's matching pattern or to adding the corresponding exclusion rules. To add multiple domains to one rule, use the `|` character as a separator.
> ...
> - The rule's matching pattern cannot target any specific domains, e.g. it cannot start with `||`.
> - Domains in the modifier value cannot be negated, e.g. `$denyallow=~x.com`, or have a wildcard TLD, e.g. `$denyallow=x.*`, or be a regular expression, e.g. `$denyallow=/\.(com\|org)/`.
> - `$denyallow` cannot be used together with [`$to`](#to-modifier). It can be expressed with inverted `$to`: `$denyallow=a.com|b.com` is equivalent to `$to=~a.com|~b.com`.
> ...
> Rules with `$denyallow` modifier are not supported by AdGuard for iOS, Safari, and AdGuard Mini for Android.

> #### `$domain`
> 
> `$domain` limits the rule scope to requests made **from** the specified domains and their subdomains (as indicated by the [Referer](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referer) HTTP header).

> #### `$to`
> 
> `$to` limits the rule scope to requests made **to** the specified domains and their subdomains.

## Notes
- AdGuard's "optimization" here is primarily telemetry-driven rule removal/compression for distribution, not semantic rewrite into fewer equivalent rules. That is different from Rustward's rewrite goal.
- `$denyallow`/`$to` semantics are AdGuard-documented; adblock-rust 0.13.7 support differs (engine source shows `$to` parsing/storage; no `$denyallow` support in 0.13.7 code path inspected earlier).
