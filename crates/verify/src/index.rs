//! Engine index-coverage classification for the emitted list.
//!
//! adblock 0.13.7 builds its network index at engine-construction time: each filter is routed to
//! one or more internal lists, `NetworkFilter::get_tokens` chooses a token source, and the list's
//! `TokenSelector` files the filter under the least-used token. A filter with no token is either
//! fused by the optimizer or scanned from the token-0 fallback for every request.
//!
//! Those APIs are crate-private, so this module mirrors the pinned implementation. It is a
//! diagnostic gate: the emitted text is never rewritten here. Any drift from the engine shows up
//! as an unexpected fallback or bucket count in `reports/verify.json`.

use adblock::{
    filters::network::{
        FilterPart, NetworkFilter, NetworkFilterMask as Mask, NetworkFilterMaskHelper,
    },
    lists::{ParseOptions, ParsedLine, parse_filter},
    utils::{fast_hash, to_short_hash},
};
use model::{IndexCoverage, TokenBucket};
use std::collections::{BTreeSet, HashMap};

const CSP: usize = 0;
const EXCEPTIONS: usize = 1;
const IMPORTANTS: usize = 2;
const REDIRECTS: usize = 3;
const REMOVEPARAM: usize = 4;
const FILTERS: usize = 5;
const GENERIC_HIDE: usize = 6;
const TAGGED: usize = 7;
const LISTS: usize = 8;

/// Mirrors `TokenSelector`'s discouraged tokens. They are seeded with high usage so a rarer
/// token wins when a filter offers both.
const WORST_TOKENS: [&str; 4] = ["https", "http", "www", "com"];
const BAD_TOKENS: [&str; 36] = [
    "uk",
    "net",
    "org",
    "io",
    "de",
    "fr",
    "es",
    "it",
    "nl",
    "se",
    "ru",
    "pl",
    "co",
    "js",
    "css",
    "img",
    "jpg",
    "html",
    "png",
    "cdn",
    "static",
    "images",
    "api",
    "wp",
    "ad",
    "ads",
    "content",
    "doubleclick",
    "analytics",
    "assets",
    "id",
    "min",
    "amazon",
    "google",
    "googlesyndication",
    "googleapis",
];
const WORST_TOKEN_USAGE: usize = usize::MAX / 2;
const BAD_TOKEN_USAGE: usize = usize::MAX / 4;
const MAX_TOKENS: usize = 256;
const FALLBACK_SAMPLES: usize = 8;
const TOP_TOKEN_BUCKETS: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tokens {
    Empty,
    Other,
    /// `FilterTokens::Other` whose only token source is the `$removeparam=` name.
    RemoveParam,
    OptDomains,
    OptToDomains,
}

/// Mirrors `TokenSelector` with the same seeded usage and least-used selection.
struct Selector {
    usage: HashMap<u32, usize>,
}

impl Selector {
    fn new() -> Self {
        let mut usage = HashMap::with_capacity(WORST_TOKENS.len() + BAD_TOKENS.len());
        for token in WORST_TOKENS {
            usage.insert(to_short_hash(fast_hash(token)), WORST_TOKEN_USAGE);
        }
        for token in BAD_TOKENS {
            usage.insert(to_short_hash(fast_hash(token)), BAD_TOKEN_USAGE);
        }
        Self { usage }
    }

    fn select(&self, tokens: &[u64]) -> u64 {
        let mut best = 0u64;
        let mut best_used = usize::MAX;
        for &token in tokens {
            if token == 0 {
                continue;
            }
            match self.usage.get(&to_short_hash(token)) {
                Some(&count) => {
                    if count < best_used {
                        best_used = count;
                        best = token;
                    }
                }
                None => return token,
            }
        }
        best
    }

    fn record(&mut self, token: u64) {
        *self.usage.entry(to_short_hash(token)).or_insert(0) += 1;
    }
}

/// Mirrors `utils::fast_tokenizer_no_regex` from the pinned engine.
fn tokenize(pattern: &str, skip_first: bool, skip_last: bool, out: &mut Vec<u64>) {
    let mut inside = false;
    let mut start = 0;
    let mut preceding = None;
    for (index, ch) in pattern.char_indices() {
        if out.len() + 1 >= MAX_TOKENS {
            return;
        }
        if ch.is_alphanumeric() {
            if !inside {
                inside = true;
                start = index;
            }
        } else if inside {
            inside = false;
            if (start != 0 || !skip_first)
                && index - start > 1
                && ch != '*'
                && preceding != Some('*')
            {
                out.push(fast_hash(&pattern[start..index]));
            }
            preceding = Some(ch);
        } else {
            preceding = Some(ch);
        }
    }
    if !skip_last && inside && pattern.len() - start > 1 && preceding != Some('*') {
        out.push(fast_hash(&pattern[start..]));
    }
}

/// Mirrors `NetworkFilter::get_tokens`.
fn tokens_for(filter: &NetworkFilter<'_>) -> (Tokens, Vec<u64>) {
    let mut tokens = Vec::new();
    let mut from_removeparam = false;

    // A single positive `$domain=` is the most selective key available.
    if filter.opt_not_domains.is_none()
        && let Some(domains) = filter.opt_domains.as_ref()
        && let [domain] = domains.as_slice()
    {
        return (Tokens::OptDomains, vec![*domain]);
    }

    if let FilterPart::Simple(part) = &filter.filter
        && !filter.is_complete_regex()
    {
        let skip_last = (filter.is_plain() || filter.is_regex()) && !filter.is_right_anchor();
        let skip_first = filter.is_right_anchor();
        tokenize(part.as_ref(), skip_first, skip_last, &mut tokens);
    }

    if !filter.mask.contains(Mask::IS_HOSTNAME_REGEX)
        && let Some(hostname) = filter.hostname.as_ref()
    {
        tokenize(hostname, false, false, &mut tokens);
    } else if filter.mask.contains(Mask::IS_HOSTNAME_REGEX)
        && let Some(hostname) = filter.hostname.as_ref()
        && let Some(last_dot) = hostname.rfind('.')
    {
        tokenize(&hostname[..last_dot], false, false, &mut tokens);
    }

    if tokens.is_empty()
        && filter.is_removeparam()
        && let Some(option) = filter.modifier_option
        && option
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        tokenize(&option.to_ascii_lowercase(), false, false, &mut tokens);
        from_removeparam = !tokens.is_empty();
    }

    if tokens.is_empty() {
        if let Some(domains) = filter.opt_domains.as_ref()
            && !domains.is_empty()
        {
            if domains.len() <= MAX_TOKENS {
                tokens.extend(domains.iter().copied());
                return (Tokens::OptDomains, tokens);
            }
        } else if let Some(domains) = filter.opt_to_domains.as_ref()
            && !domains.is_empty()
            && domains.len() <= MAX_TOKENS
        {
            tokens.extend(domains.iter().copied());
            return (Tokens::OptToDomains, tokens);
        }
        (Tokens::Empty, tokens)
    } else {
        if filter.for_http() && !filter.for_https() {
            tokens.push(fast_hash("http"));
        } else if filter.for_https() && !filter.for_http() {
            tokens.push(fast_hash("https"));
        }
        if tokens.is_empty() {
            (Tokens::Empty, tokens)
        } else if from_removeparam {
            (Tokens::RemoveParam, tokens)
        } else {
            (Tokens::Other, tokens)
        }
    }
}

/// Mirrors `optimizer::is_filter_optimizable_by_patterns`.
fn optimizer_eligible(filter: &NetworkFilter<'_>) -> bool {
    filter.opt_domains.is_none()
        && filter.opt_not_domains.is_none()
        && filter.opt_to_domains.is_none()
        && filter.opt_not_to_domains.is_none()
        && !filter.is_hostname_anchor()
        && !filter.is_redirect()
        && !filter.is_csp()
}

/// Mirrors `NetworkFilterListId` routing in `NetworkRulesBuilder::add_filter`.
fn placements(filter: &NetworkFilter<'_>, text: &str) -> Vec<usize> {
    let mut ids = Vec::with_capacity(2);
    if filter.is_redirect() {
        ids.push(REDIRECTS);
    }
    let primary = if filter.is_csp() {
        CSP
    } else if filter.is_removeparam() {
        REMOVEPARAM
    } else if filter.is_generic_hide() {
        GENERIC_HIDE
    } else if filter.is_exception() {
        EXCEPTIONS
    } else if filter.is_important() {
        IMPORTANTS
    } else if has_tag(text) && !filter.is_redirect() {
        TAGGED
    } else if (filter.is_redirect() && filter.also_block_redirect()) || !filter.is_redirect() {
        FILTERS
    } else {
        return ids;
    };
    ids.push(primary);
    ids
}

fn has_tag(text: &str) -> bool {
    text.rsplit_once('$').is_some_and(|(_, options)| {
        options
            .split(',')
            .any(|option| option.split('=').next() == Some("tag"))
    })
}

/// `to_only_broad` is private in the pinned engine. A positive `$to=` value with no dot is always
/// a public suffix (`is_public_suffix` falls back to `!domain.contains('.')`), so this detects a
/// broad-only list without false positives. Dotted public suffixes are treated as specific; that
/// only under-counts `builder_dropped`, never a fallback.
fn to_only_broad(text: &str) -> bool {
    let Some((_, options)) = text.rsplit_once('$') else {
        return false;
    };
    let mut positive = false;
    for option in options.split(',') {
        let Some((key, value)) = option.split_once('=') else {
            continue;
        };
        if !key.eq_ignore_ascii_case("to") {
            continue;
        }
        for domain in value.split('|') {
            if domain.starts_with('~') {
                continue;
            }
            positive = true;
            if domain.contains('.') {
                return false;
            }
        }
    }
    positive
}

/// Mirrors the two builder drops in `NetworkFilterListBuilder::add_filter`.
fn builder_drops(filter: &NetworkFilter<'_>, text: &str, tokens: Tokens) -> bool {
    if to_only_broad(text) && matches!(tokens, Tokens::OptToDomains | Tokens::Empty) {
        return true;
    }
    filter.opt_to_domains.is_none()
        && filter.opt_not_to_domains.is_some()
        && tokens == Tokens::Empty
}

fn optimize_enabled(list: usize) -> bool {
    list != REMOVEPARAM
}

/// Classifies the emitted list against the pinned engine's indexing rules.
pub fn coverage(candidate_text: &str, fallback_allowlist: &[String]) -> IndexCoverage {
    let allowlist: BTreeSet<&str> = fallback_allowlist.iter().map(String::as_str).collect();
    let mut report = IndexCoverage::default();
    let mut selectors: Vec<Selector> = (0..LISTS).map(|_| Selector::new()).collect();
    let mut buckets: HashMap<u64, usize> = HashMap::new();

    for line in candidate_text.lines() {
        let text = line.trim();
        if text.is_empty() || text.starts_with('!') || text.starts_with('#') {
            continue;
        }
        let Ok(ParsedLine::Network(filter)) = parse_filter(text, false, ParseOptions::default())
        else {
            continue;
        };
        if filter.is_badfilter() {
            continue;
        }

        report.rules += 1;
        let (tokens, token_values) = tokens_for(&filter);
        let placements = placements(&filter, text);
        if placements.is_empty() {
            // A filter routed nowhere (redirect without `also-block-redirect`) is not indexed.
            report.builder_dropped += 1;
            continue;
        }
        if builder_drops(&filter, text, tokens) {
            report.builder_dropped += 1;
            continue;
        }

        let mut fallback = false;
        let mut fused = false;
        for &list in &placements {
            if tokens == Tokens::Empty {
                if optimize_enabled(list) && optimizer_eligible(&filter) {
                    fused = true;
                } else {
                    fallback = true;
                }
                continue;
            }
            if matches!(tokens, Tokens::Other | Tokens::RemoveParam) {
                let token = selectors[list].select(&token_values);
                selectors[list].record(token);
                if token != 0 {
                    *buckets.entry(token).or_insert(0) += 1;
                }
            }
        }

        if tokens == Tokens::Empty {
            if fallback {
                report.fallback += 1;
                if allowlist.contains(text) {
                    report.fallback_allowlisted += 1;
                } else {
                    report.fallback_violations += 1;
                    if report.fallback_samples.len() < FALLBACK_SAMPLES {
                        report.fallback_samples.push(text.to_string());
                    }
                }
            } else if fused {
                report.optimizer_fused += 1;
            }
            continue;
        }

        match tokens {
            Tokens::OptDomains if is_single_domain(&filter) => report.single_domain += 1,
            Tokens::OptDomains => report.multi_domain += 1,
            Tokens::OptToDomains => report.to_domain += 1,
            Tokens::RemoveParam => report.remove_param += 1,
            Tokens::Other => report.pattern_token += 1,
            Tokens::Empty => {
                debug_assert!(false, "empty tokens handled above");
                report.fallback += 1;
            }
        }
    }

    report.distinct_token_buckets = buckets.len();
    for count in buckets.values() {
        report.max_token_bucket = report.max_token_bucket.max(*count);
        match count {
            1 => report.buckets_size_1 += 1,
            2..=4 => report.buckets_size_2_4 += 1,
            5..=16 => report.buckets_size_5_16 += 1,
            _ => report.buckets_size_17_plus += 1,
        }
    }
    let mut ranked: Vec<TokenBucket> = buckets
        .into_iter()
        .map(|(token_hash, filters)| TokenBucket {
            token_hash,
            filters,
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.filters
            .cmp(&a.filters)
            .then(a.token_hash.cmp(&b.token_hash))
    });
    ranked.truncate(TOP_TOKEN_BUCKETS);
    report.top_token_buckets = ranked;
    report
}

fn is_single_domain(filter: &NetworkFilter<'_>) -> bool {
    filter.opt_not_domains.is_none()
        && filter
            .opt_domains
            .as_ref()
            .is_some_and(|domains| domains.len() == 1)
}

#[cfg(test)]
mod tests {
    use super::{
        CSP, EXCEPTIONS, GENERIC_HIDE, IMPORTANTS, REDIRECTS, REMOVEPARAM, Tokens, builder_drops,
        optimizer_eligible, placements, tokens_for,
    };
    use adblock::lists::{ParseOptions, ParsedLine, parse_filter};

    fn parse_network(text: &str) -> adblock::filters::network::NetworkFilter<'_> {
        match parse_filter(text, false, ParseOptions::default()) {
            Ok(ParsedLine::Network(filter)) => filter,
            Ok(ParsedLine::Cosmetic(_)) => panic!("expected network filter, got cosmetic"),
            Err(e) => panic!("expected network filter, got parse error: {e}"),
        }
    }

    use super::coverage;

    #[test]
    fn tokenized_rules_are_pattern_indexed() {
        let report = coverage(
            "||ads.example^\n||tracker.example^$script\n@@||allowed.example^\n",
            &[],
        );
        assert_eq!(report.rules, 3);
        assert_eq!(report.pattern_token, 3);
        assert_eq!(report.fallback_violations, 0);
        assert_eq!(report.distinct_token_buckets, 3);
        assert_eq!(report.max_token_bucket, 1);
    }

    #[test]
    fn domain_options_are_classified_by_selectivity() {
        let report = coverage(
            concat!(
                "*$domain=site-a.example\n",
                "*$domain=site-a.example|site-b.example\n",
                "*$to=site-a.example\n",
                "*$removeparam=utm_source\n",
            ),
            &[],
        );
        assert_eq!(report.single_domain, 1);
        assert_eq!(report.multi_domain, 1);
        assert_eq!(report.to_domain, 1);
        assert_eq!(report.remove_param, 1);
        assert_eq!(report.fallback_violations, 0);
    }

    #[test]
    fn tokenless_rules_fall_back_and_can_be_allowlisted() {
        let text = "||0.0.0.0^\n/plain$domain=~site-a.example\n";
        let report = coverage(text, &[]);
        assert_eq!(report.fallback_violations, 2);
        assert_eq!(report.fallback_samples.len(), 2);

        let report = coverage(text, &["||0.0.0.0^".to_string()]);
        assert_eq!(report.fallback_allowlisted, 1);
        assert_eq!(report.fallback_violations, 1);
    }

    #[test]
    fn tokenless_optimizer_eligible_rules_are_fused() {
        let report = coverage("/plain$script\n", &[]);
        assert_eq!(report.optimizer_fused, 1);
        assert_eq!(report.fallback_violations, 0);
    }

    #[test]
    fn class_counts_cover_every_classified_rule() {
        let report = coverage(
            concat!(
                "||ads.example^\n",
                "*$domain=site-a.example\n",
                "*$domain=site-a.example|site-b.example\n",
                "*$to=site-a.example\n",
                "*$removeparam=utm_source\n",
                "/plain$script\n",
                "||0.0.0.0^\n",
                "*$to=com\n",
            ),
            &[],
        );
        let classified = report.single_domain
            + report.pattern_token
            + report.remove_param
            + report.multi_domain
            + report.to_domain
            + report.optimizer_fused
            + report.fallback
            + report.builder_dropped;
        assert_eq!(classified, report.rules);
        assert_eq!(report.fallback_violations, 1);
    }

    #[test]
    fn broad_and_negated_destination_only_rules_are_builder_dropped() {
        let report = coverage("*$to=com\n*$to=~site-a.example\n", &[]);
        assert_eq!(report.builder_dropped, 2);
        assert_eq!(report.fallback_violations, 0);
    }

    // --- Mirror function unit tests ---

    #[test]
    fn tokens_for_single_domain_returns_opt_domains() {
        let filter = parse_network("*$domain=site-a.example");
        let (kind, tokens) = tokens_for(&filter);
        assert_eq!(kind, Tokens::OptDomains);
        assert_eq!(tokens.len(), 1);
    }

    #[test]
    fn tokens_for_hostname_returns_other() {
        let filter = parse_network("||ads.example^");
        let (kind, tokens) = tokens_for(&filter);
        assert_eq!(kind, Tokens::Other);
        assert!(!tokens.is_empty());
    }

    #[test]
    fn tokens_for_removeparam_returns_remove_param() {
        let filter = parse_network("*$removeparam=utm_source");
        let (kind, tokens) = tokens_for(&filter);
        assert_eq!(kind, Tokens::RemoveParam);
        assert!(!tokens.is_empty());
    }

    #[test]
    fn tokens_for_no_tokens_returns_empty() {
        let filter = parse_network("||0.0.0.0^");
        let (kind, _tokens) = tokens_for(&filter);
        assert_eq!(kind, Tokens::Empty);
    }

    #[test]
    fn placements_redirect_routes_to_redirects() {
        let text = "||ads.example^$script,redirect=noopjs";
        let filter = parse_network(text);
        let placements = placements(&filter, text);
        assert!(placements.contains(&REDIRECTS));
    }

    #[test]
    fn placements_csp_routes_to_csp() {
        let text = "*$csp";
        let filter = parse_network(text);
        let placements = placements(&filter, text);
        assert!(placements.contains(&CSP));
    }

    #[test]
    fn placements_removeparam_routes_to_removeparam() {
        let text = "*$removeparam=utm_source";
        let filter = parse_network(text);
        let placements = placements(&filter, text);
        assert!(placements.contains(&REMOVEPARAM));
    }

    #[test]
    fn placements_exception_routes_to_exceptions() {
        let text = "@@||ads.example^$script";
        let filter = parse_network(text);
        let placements = placements(&filter, text);
        assert!(placements.contains(&EXCEPTIONS));
    }

    #[test]
    fn placements_important_routes_to_importants() {
        let text = "||ads.example^$important,script";
        let filter = parse_network(text);
        let placements = placements(&filter, text);
        assert!(placements.contains(&IMPORTANTS));
    }

    #[test]
    fn placements_generic_hide_routes_to_generic_hide() {
        let text = "@@||ads.example^$generichide,script";
        let filter = parse_network(text);
        let placements = placements(&filter, text);
        assert!(placements.contains(&GENERIC_HIDE));
    }

    #[test]
    fn builder_drops_broad_to_only_domain() {
        let text = "*$to=com";
        let filter = parse_network(text);
        assert!(builder_drops(&filter, text, Tokens::OptToDomains));
    }

    #[test]
    fn builder_drops_negated_to_only_domain() {
        let text = "*$to=~site-a.example";
        let filter = parse_network(text);
        assert!(builder_drops(&filter, text, Tokens::Empty));
    }

    #[test]
    fn builder_drops_keeps_specific_to_domain() {
        let text = "*$to=site-a.example";
        let filter = parse_network(text);
        assert!(!builder_drops(&filter, text, Tokens::OptToDomains));
    }

    #[test]
    fn optimizer_eligible_plain_rule_is_eligible() {
        let filter = parse_network("/plain$script");
        assert!(optimizer_eligible(&filter));
    }

    #[test]
    fn optimizer_eligible_rule_with_domains_is_not() {
        let filter = parse_network("*$domain=site-a.example");
        assert!(!optimizer_eligible(&filter));
    }

    #[test]
    fn optimizer_eligible_redirect_is_not() {
        let filter = parse_network("||ads.example^$script,redirect=noopjs");
        assert!(!optimizer_eligible(&filter));
    }

    #[test]
    fn optimizer_eligible_csp_is_not() {
        let filter = parse_network("*$csp");
        assert!(!optimizer_eligible(&filter));
    }
}
