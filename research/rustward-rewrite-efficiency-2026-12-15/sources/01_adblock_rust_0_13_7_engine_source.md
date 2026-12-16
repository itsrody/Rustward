# Source 01: adblock-rust 0.13.7 engine source (pinned, primary oracle)

- URL: local registry `~/.cargo/registry/src/index.crates.io-*/adblock-0.13.7/` (crates.io package; code also at https://github.com/brave/adblock-rust)
- Publisher: Brave / adblock-rust authors (crates.io package)
- Date: crate version 0.13.7 (pinned by this repo); local source inspected 2026-12-15
- Type: primary implementation (semantic oracle)
- Credibility: 1.0 (this is the actual engine Rustward targets)
- Recency: 1.0 for this project (pinned)
- Bias/risk: none for semantics; performance behavior is implementation-specific to this version

## Verbatim excerpts

### `src/filters/token_selector.rs`
```rust
//! Token selector for optimizing filter storage by choosing least-used tokens

// Two groups of tokens that better be avoided during token selection.
// The list was built by logging each token that triggered .matches() call
// for some network filter in the benchmark.
const WORST_TOKENS: [&str; 4] = ["https", "http", "www", "com"];
const BAD_TOKENS: [&str; 36] = [
    "uk", "net", "org", "io", "de", "fr", "es", "it", "nl", "se", "ru", "pl", "co",
    "js", "css", "img", "jpg", "html", "png", "cdn", "static", "images", "api", "wp",
    "ad", "ads", "content", "doubleclick", "analytics", "assets", "id", "min",
    "amazon", "google", "googlesyndication", "googleapis",
];

const WORST_TOKEN_USAGE: usize = usize::MAX / 2;
const BAD_TOKEN_USAGE: usize = usize::MAX / 4;
...
/// Selects the least-used token from the provided list of tokens.
/// Returns the token with the lowest current usage count.
pub fn select_least_used_token(&self, tokens: &[Hash]) -> Hash {
    ...
    for &token in tokens {
        if token == 0 {
            // 0 is already used as a fallback token.
            continue;
        }
        match self.usage.get(&to_short_hash(token)) {
            Some(&count) => { if count < best_token_used { best_token_used = count; best_token = token; } }
            None => {
                // Token never seen before - this is optimal
                return token;
            }
        }
    }
    best_token
}
```

### `src/filters/network.rs` (`NetworkFilter::get_tokens`)
```rust
/// Returns the tokens that the filter matches to.
///
/// For `!FilterTokens::Empty`, the result is stored in the given `tokens_buffer`.
pub(crate) fn get_tokens(&self, tokens_buffer: &mut TokensBuffer) -> FilterTokens {
    tokens_buffer.clear();

    // A single positive `$domain=` is the most selective key available.
    if self.opt_not_domains.is_none()
        && let Some(domains) = self.opt_domains.as_ref()
        && let [domain] = domains.as_slice()
    {
        tokens_buffer.push(*domain);
        return FilterTokens::OptDomains;
    }

    // Pattern/hostname tokens are preferred over `$to=` buckets (`$to=` is only used below
    // when there are no such tokens): they are more selective, and it keeps broad
    // destinations like `to=com` as match-time checks.

    // Get tokens from filter
    match &self.filter {
        FilterPart::Simple(f) if !self.is_complete_regex() => {
            let skip_last_token =
                (self.is_plain() || self.is_regex()) && !self.is_right_anchor();
            let skip_first_token = self.is_right_anchor();

            utils::tokenize_filter_to(
                f.as_ref(),
                skip_first_token,
                skip_last_token,
                tokens_buffer,
            );
        }
        FilterPart::AnyOf(_) => (), // across AnyOf set of filters no single token is guaranteed to match to a request
        _ => (),
    }

    // Append tokens from hostname, if any
    if !self.mask.contains(NetworkFilterMask::IS_HOSTNAME_REGEX) {
        if let Some(hostname) = self.hostname.as_ref() {
            utils::tokenize_to(hostname.as_ref(), tokens_buffer);
        }
    } else if let Some(hostname) = self.hostname.as_ref() {
        // Find last dot to tokenize the prefix
        let last_dot_pos = hostname.rfind('.');
        if let Some(last_dot_pos) = last_dot_pos {
            utils::tokenize_to(&hostname.as_ref()[..last_dot_pos], tokens_buffer);
        }
    }

    if tokens_buffer.is_empty()
        && self
            .features_mask
            .contains(NetworkFilterFeaturesMask::IS_REMOVEPARAM)
        && let Some(removeparam) = &self.modifier_option
        && VALID_PARAM.is_match(removeparam.as_ref())
    {
        utils::tokenize_to(&removeparam.to_ascii_lowercase(), tokens_buffer);
    }

    // If we got no tokens for the filter/hostname part, then we will dispatch
    // this filter in multiple buckets based on the domains option.
    if tokens_buffer.is_empty() {
        if let Some(opt_domains) = self.opt_domains.as_ref()
            && !opt_domains.is_empty()
        {
            let cap = tokens_buffer.remaining_capacity();
            if opt_domains.len() <= cap {
                tokens_buffer.extend(opt_domains.iter().copied());
                return FilterTokens::OptDomains;
            }
            // Too many domains to bucket individually; fall back to the catch-all
            // bucket (token 0).
        } else if let Some(opt_to_domains) = self.opt_to_domains.as_ref()
            && !opt_to_domains.is_empty()
        {
            let cap = tokens_buffer.remaining_capacity();
            if opt_to_domains.len() <= cap {
                tokens_buffer.extend(opt_to_domains.iter().copied());
                return FilterTokens::OptToDomains;
            }
        }
        FilterTokens::Empty
    } else {
        // Add optional token for protocol
        if self.for_http() && !self.for_https() {
            tokens_buffer.push(utils::fast_hash("http"));
        } else if self.for_https() && !self.for_http() {
            tokens_buffer.push(utils::fast_hash("https"));
        }

        if tokens_buffer.is_empty() {
            FilterTokens::Empty
        } else {
            FilterTokens::Other
        }
    }
}
```

### `src/filters/fb_network_builder.rs` (bucketing and safety gates)
```rust
let multi_tokens = network_filter.get_tokens(&mut self.tokens_buffer);

// `$to=` must not end up in a near-universal bucket. Skip the filter if:
//  1) All its positive `$to=` destinations are too common (e.g. `$to=com`) and there is no
//     more selective key (pattern/hostname tokens or `$domain=`/`$from=`);
//  2) it has only excluded `$to=~` destinations and would land in the catch-all bucket.
if network_filter.to_only_broad
    && matches!(multi_tokens, FilterTokens::OptToDomains | FilterTokens::Empty)
{
    return;
}
if network_filter.opt_to_domains.is_none()
    && network_filter.opt_not_to_domains.is_some()
    && multi_tokens == FilterTokens::Empty
{
    return;
}
...
match multi_tokens {
    FilterTokens::Empty => {
        self.token_frequencies.record_usage(0);
        self.filter_map_builder.insert(0, NetworkFilterFlatEntry { filter, id });
    }
    FilterTokens::Other => {
        let token = self.token_frequencies.select_least_used_token(self.tokens_buffer.as_slice());
        self.token_frequencies.record_usage(token);
        self.filter_map_builder.insert(to_short_hash(token), NetworkFilterFlatEntry { filter, id });
    }
    FilterTokens::OptDomains => {
        for token in &self.tokens_buffer { self.opt_domains_map_builder.insert(to_short_hash(*token), NetworkFilterFlatEntry { filter, id }); }
    }
    FilterTokens::OptToDomains => {
        for token in &self.tokens_buffer { self.opt_to_domains_map_builder.insert(to_short_hash(*token), NetworkFilterFlatEntry { filter, id }); }
    }
}
...
// Defer serialization to the optimizer (pattern map only).
assert_eq!(multi_tokens, FilterTokens::Empty);
self.token_frequencies.record_usage(0);
self.filters_to_optimize.entry(0).or_default().push(network_filter.clone());
```

### `src/network_filter_list.rs` (lookup order)
```rust
/// ... a match from each would be functionally equivalent. For example, if two different exception
/// filters match a certain request, it doesn't matter _which_ one is matched - the request
/// will be excepted either way.
pub fn check(&self, request: &Request, active_tags: &HashSet<String>, regex_manager: &mut RegexManager) -> Option<CheckResult> {
    ...
    self.match_filters(&self.get_opt_domains_map(), request.source_hostname_hashes.as_deref().unwrap_or(&[]), ...);
    if found.is_some() { return found; }
    self.match_filters(&self.get_opt_to_domains_map(), request.hostname_hashes.as_deref().unwrap_or(&[]), ...);
    if found.is_some() { return found; }
    // Pattern / hostname / catch-all / fallback buckets. Check only for URL tokens.
    self.match_filters(&self.get_filter_map(), &request.request_tokens, ...);
    found
}
```

### `src/optimizer.rs` (native optimizer)
```rust
pub fn is_filter_optimizable_by_patterns(filter: &NetworkFilter<'_>) -> bool {
    filter.opt_domains.is_none()
        && filter.opt_not_domains.is_none()
        && filter.opt_to_domains.is_none()
        && filter.opt_not_to_domains.is_none()
        && !filter.is_hostname_anchor()
        && !filter.is_redirect()
        && !filter.is_csp()
}

/// Fuse `NetworkFilter`s together by applying optimizations sequentially.
...
let simple_pattern_group = SimplePatternGroup {};
...
// Re-sort the list, now that the order has been perturbed
optimized.sort_by_key(|f| f.id);
...
fn fusion(...) {
    let base_filter = &filters[0]; // FIXME: can technically panic, if filters list is empty
    ...
    let is_regex = filters.iter().any(NetworkFilter::is_regex);
    let is_complete_regex = filters.iter().any(|f| f.is_complete_regex());
    ...
    // if any filter is empty (meaning matches anything), the entire combiation matches anything
    if filters.iter().any(|f| matches!(f.filter, FilterPart::Empty)) {
        filter.filter = FilterPart::Empty;
    } else {
        // ... collects into AnyOf
    }
}
fn group_by_criteria(&self, filter: &NetworkFilter<'_>) -> String {
    format!("{:b}:{:?}", filter.mask, filter.is_complete_regex())
}
```

### `src/request.rs` (request tokenization)
```rust
fn calculate_tokens(url_lower_cased: &str) -> Vec<utils::Hash> {
    let mut tokens = utils::TokensBuffer::default();
    utils::tokenize_pooled(url_lower_cased, &mut tokens);
    // Add zero token as a fallback to wildcard rule bucket
    tokens.push(0);
    tokens.into_iter().collect()
}
```

## Notes
- Engine has three lookup maps: `opt_domains` (source hostname hashes), `opt_to_domains` (target hostname hashes), and `filter_map` (URL tokens + token-0 fallback).
- A single positive `$domain=` is promoted to `OptDomains` even if pattern tokens exist.
- Pattern/hostname tokens are preferred over `$to=` buckets.
- Filters with only negative `$to` and no tokens are dropped at builder time (`Empty` + no positive to-domains).
- Broad positive `$to` only filters are dropped when they would land in opt-to/empty buckets.
- Optimizer only fuses pattern-map-eligible, no-domain/to/hostname-anchor/redirect/csp, Empty-token filters; fused filters are re-sorted by id.
- Request always includes token `0` as wildcard fallback.
