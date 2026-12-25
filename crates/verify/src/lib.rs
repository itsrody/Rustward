//! Differential verification and benchmarks using the real `adblock-rust` engine.

use adblock::{
    Engine,
    lists::{FilterSet, ParseOptions, ParsedLine, parse_filter},
    request::Request,
    resources::{PermissionMask, Resource},
};
use anyhow::Result;
pub use model::equivalence::{
    cosmetic_equivalence, literal_contains_equivalence, network_equivalence,
};
use model::{
    BenchReport, Config, CosmeticPayload, Eligibility, EngineId, ExclusionReason, Mismatch,
    PerFamilyBench, RewriteReceipt, Rule, VerifyCoverage, VerifyReport,
};
use serde::Serialize;
use std::{borrow::Cow, collections::BTreeSet, time::Instant};

pub mod cosmetic;
pub mod index;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub blocked: bool,
    pub important: bool,
    pub exception: bool,
    pub redirect: Option<String>,
    pub rewritten_url: Option<String>,
    pub csp: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CorpusCase {
    pub url: Cow<'static, str>,
    pub source_url: Cow<'static, str>,
    pub request_type: &'static str,
    pub method: &'static str,
    pub label: Cow<'static, str>,
}

pub fn build_engine(lists: &[(String, u8)], resources: &[Resource], optimize: bool) -> Engine {
    let mut set = FilterSet::new(false);
    for (text, permissions) in lists {
        set.add_filter_list(
            text.clone(),
            ParseOptions {
                permissions: PermissionMask::from_bits(*permissions),
                ..Default::default()
            },
        );
    }
    let mut engine = if optimize {
        Engine::new_with_filter_set(set)
    } else {
        Engine::new_with_filter_set_no_optimize(set)
    };
    engine.use_resources(resources.iter().cloned());
    engine
}

pub fn admitted_lists(rules: &[Rule]) -> Vec<(String, u8)> {
    let mut groups: std::collections::BTreeMap<u8, Vec<&str>> = std::collections::BTreeMap::new();
    for rule in rules {
        groups
            .entry(rule.source_permissions())
            .or_default()
            .push(rule.text());
    }
    groups
        .into_iter()
        .map(|(permissions, lines)| (lines.join("\n"), permissions))
        .collect()
}

pub fn candidate_lists(text: &str, permissions: u8) -> Vec<(String, u8)> {
    vec![(text.to_string(), permissions)]
}

#[must_use = "ignoring verify result silently skips differential verification"]
pub fn verify(
    config: &Config,
    admitted_rules: &[Rule],
    candidate_rules: &[Rule],
    candidate_text: &str,
    canonical_text: &str,
    resources: &[Resource],
    receipts: &[RewriteReceipt],
) -> Result<VerifyReport> {
    let admitted = build_engine(&admitted_lists(admitted_rules), resources, true);
    let candidate = build_engine(
        &candidate_lists(candidate_text, config.engine.permissions),
        resources,
        true,
    );
    let (mut corpus, network_rules_probed) =
        generate_corpus(admitted_rules, config.verify.max_cases);
    let (receipt_corpus, rewrite_receipts_exercised) =
        generate_receipt_corpus(receipts, config.verify.max_cases);
    corpus.extend(receipt_corpus);
    let mut mismatches = Vec::new();

    for case in &corpus {
        let request =
            match Request::new(&case.url, &case.source_url, case.request_type, case.method) {
                Ok(request) => request,
                Err(_) => continue,
            };
        let before = decision(&admitted, &request);
        let after = decision(&candidate, &request);
        if before != after {
            mismatches.push(Mismatch {
                case: case.label.clone(),
                detail: format!("network decision {before:?} != {after:?}"),
            });
            if mismatches.len() > config.verify.max_mismatches {
                break;
            }
        }
    }

    let cosmetic_hosts = cosmetic_hosts(admitted_rules, receipts);
    let cosmetic_hosts_total = cosmetic_hosts.len();
    let budget = config.verify.max_cosmetic_hosts.max(1);
    // Receipt hosts are checked first so a small budget still exercises every preparse rewrite.
    let receipt_hosts = receipt_cosmetic_hosts(receipts);
    let mut selected_hosts: Vec<String> = receipt_hosts.iter().take(budget).cloned().collect();
    let remaining: Vec<String> = cosmetic_hosts.difference(&receipt_hosts).cloned().collect();
    selected_hosts.extend(stride_sample(
        remaining,
        budget.saturating_sub(selected_hosts.len()),
    ));
    let cosmetic_hosts_checked = selected_hosts.len();
    for host in &selected_hosts {
        let url = format!("https://{host}/");
        let before = cosmetic_snapshot(&admitted.url_cosmetic_resources(&url));
        let after = cosmetic_snapshot(&candidate.url_cosmetic_resources(&url));
        if before != after {
            mismatches.push(Mismatch {
                case: format!("cosmetic:{host}").into(),
                detail: format!("cosmetic resources {before:?} != {after:?}"),
            });
            if mismatches.len() > config.verify.max_mismatches {
                break;
            }
        }
    }

    let network_rules_total = admitted_rules
        .iter()
        .filter(|rule| matches!(rule, Rule::Network(_)))
        .count();
    let cosmetic_receipts_exercised = receipts
        .iter()
        .filter(|receipt| {
            receipt_cosmetic_hosts(std::slice::from_ref(receipt))
                .iter()
                .any(|host| selected_hosts.contains(host))
        })
        .count();
    let rewrite_receipts_exercised =
        (rewrite_receipts_exercised + cosmetic_receipts_exercised).min(receipts.len());
    let golden_rule_violations = candidate_rules
        .iter()
        .filter(|rule| !passes_golden_rule(rule, config))
        .count();
    let emit_order_violations = usize::from(candidate_text != canonical_text);
    if golden_rule_violations > 0 {
        mismatches.push(Mismatch {
            case: Cow::Borrowed("golden-rule"),
            detail: format!("{golden_rule_violations} emitted rules fail the golden rule"),
        });
    }
    if emit_order_violations > 0 {
        mismatches.push(Mismatch {
            case: Cow::Borrowed("emit-order"),
            detail: "candidate text is not in canonical compiler-friendly-v1 order".to_string(),
        });
    }
    let index = index::coverage(candidate_text, &config.verify.index_fallback_allowlist);
    if index.fallback_violations > 0 {
        mismatches.push(Mismatch {
            case: Cow::Borrowed("index-fallback"),
            detail: format!(
                "{} emitted network rule(s) have no engine token and are not allowlisted: {}",
                index.fallback_violations,
                index.fallback_samples.join(" | ")
            ),
        });
    }
    let cosmetic = cosmetic::coverage(candidate_text, resources, config);
    if cosmetic.violations > 0 {
        mismatches.push(Mismatch {
            case: Cow::Borrowed("cosmetic-tier"),
            detail: format!(
                "{} emitted cosmetic rule(s) are outside the native-CSS/confirmed-procedural tiers ({} action, {} procedural, {} scriptlet, {} folded, {} unparsed): {}",
                cosmetic.violations,
                cosmetic.action_operators,
                cosmetic.untrusted_procedural,
                cosmetic.untrusted_scriptlet,
                cosmetic.folded_procedural,
                cosmetic.unparsed,
                cosmetic.samples.join(" | ")
            ),
        });
    }

    Ok(VerifyReport {
        required: config.verify.required,
        mismatches,
        cases_checked: corpus.len(),
        golden_rule_violations,
        emit_order_violations,
        coverage: VerifyCoverage {
            network_rules_total,
            network_rules_probed,
            rewrite_receipts_total: receipts.len(),
            rewrite_receipts_exercised,
            cosmetic_hosts_total,
            cosmetic_hosts_checked,
        },
        index,
        cosmetic,
    })
}

pub fn bench(
    config: &Config,
    admitted_rules: &[Rule],
    candidate_text: &str,
    resources: &[Resource],
    emit_order: &str,
    receipts: &[RewriteReceipt],
) -> BenchReport {
    let admitted_lists = admitted_lists(admitted_rules);
    let candidate_lists = candidate_lists(candidate_text, config.engine.permissions);

    let started = Instant::now();
    let admitted_opt = build_engine(&admitted_lists, resources, true);
    let admitted_build_ms = started.elapsed().as_millis();
    let started = Instant::now();
    let candidate_opt = build_engine(&candidate_lists, resources, true);
    let candidate_build_ms = started.elapsed().as_millis();
    let admitted_noopt = build_engine(&admitted_lists, resources, false);
    let candidate_noopt = build_engine(&candidate_lists, resources, false);

    let (corpus, _) = generate_corpus(admitted_rules, config.verify.max_cases);
    let iterations = config.verify.bench_iterations.max(1);
    let admitted_qps = throughput(&admitted_opt, &corpus, iterations);
    let candidate_qps = throughput(&candidate_opt, &corpus, iterations);

    let per_family = per_family_bench(receipts, &config.rewrite.enabled);

    let admitted_opt_bytes = admitted_opt.serialize().len();
    let candidate_opt_bytes = candidate_opt.serialize().len();
    let admitted_noopt_bytes = admitted_noopt.serialize().len();
    let candidate_noopt_bytes = candidate_noopt.serialize().len();

    BenchReport {
        admitted_opt_bytes,
        candidate_opt_bytes,
        admitted_noopt_bytes,
        candidate_noopt_bytes,
        admitted_build_ms,
        candidate_build_ms,
        admitted_qps,
        candidate_qps,
        emit_order: emit_order.to_string(),
        opt_bytes_delta_pct: pct_delta(admitted_opt_bytes as f64, candidate_opt_bytes as f64),
        noopt_bytes_delta_pct: pct_delta(admitted_noopt_bytes as f64, candidate_noopt_bytes as f64),
        build_ms_delta_pct: pct_delta(admitted_build_ms as f64, candidate_build_ms as f64),
        qps_delta_pct: pct_delta(admitted_qps, candidate_qps),
        per_family,
    }
}

/// Computes per-rewrite-family attribution from rewrite receipts. Each receipt records
/// `before` (rule text(s) consumed) and `after` (replacement text), so we can count
/// rules removed and bytes saved per family. Rules are grouped deterministically by
/// family name. Enabled families with no receipts are reported explicitly so "no-op"
/// families remain auditable in bench output.
fn per_family_bench(
    receipts: &[RewriteReceipt],
    enabled_families: &[String],
) -> Vec<PerFamilyBench> {
    let mut families: std::collections::BTreeMap<String, PerFamilyBench> =
        std::collections::BTreeMap::new();
    for family in enabled_families {
        families.insert(
            family.clone(),
            PerFamilyBench {
                family: family.clone(),
                ..Default::default()
            },
        );
    }
    for receipt in receipts {
        let entry = families
            .entry(receipt.family.clone())
            .or_insert_with(|| PerFamilyBench {
                family: receipt.family.clone(),
                ..Default::default()
            });
        entry.receipts += 1;
        let before_bytes: usize = receipt.before.iter().map(|t| t.len()).sum();
        entry.bytes_saved = entry.bytes_saved.saturating_add(before_bytes);
        entry.bytes_saved = entry.bytes_saved.saturating_sub(receipt.after.len());
        // Each receipt consumes `before.len()` rules and produces 1 replacement rule.
        // For exclusion receipts (after is empty), all before rules are removed.
        let produced = if receipt.after.is_empty() { 0 } else { 1 };
        entry.rules_removed = entry
            .rules_removed
            .saturating_add(receipt.before.len().saturating_sub(produced));
    }
    families.into_values().collect()
}

fn pct_delta(before: f64, after: f64) -> f64 {
    if before == 0.0 {
        0.0
    } else {
        ((after - before) / before) * 100.0
    }
}

fn throughput(engine: &Engine, corpus: &[CorpusCase], iterations: usize) -> f64 {
    let requests: Vec<Request> = corpus
        .iter()
        .filter_map(|case| {
            Request::new(
                case.url.as_ref(),
                case.source_url.as_ref(),
                case.request_type,
                case.method,
            )
            .ok()
        })
        .collect();
    if requests.is_empty() {
        return 0.0;
    }
    let started = Instant::now();
    for _ in 0..iterations {
        for request in &requests {
            std::hint::black_box(engine.check_network_request(request));
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    if elapsed == 0.0 {
        return 0.0;
    }
    (requests.len() * iterations) as f64 / elapsed
}

/// Full observable engine decision for one request. Exceptions are forced so that an
/// explicit `@@` rule is visible even when no blocking rule matched; CSP directives are
/// read separately because the engine exposes them through a dedicated API.
fn decision(engine: &Engine, request: &Request) -> Decision {
    let result = engine.check_network_request_subset(request, false, true);
    Decision {
        blocked: result.should_block(),
        important: result.important,
        exception: result.exception.is_some(),
        redirect: result.redirect.clone(),
        rewritten_url: result.rewritten_url.clone(),
        csp: normalize_csp(engine.get_csp_directives(request)),
    }
}

/// The engine collects matching CSP filters in a `HashSet` and joins its iteration order with
/// commas, so the same engine can return the same policy set in a different order on every call.
/// CSP policies are comma-separated and all enforced, so compare the sorted multiset instead of
/// the engine's arbitrary concatenation order.
fn normalize_csp(csp: Option<String>) -> Option<String> {
    csp.map(|value| {
        let mut policies: Vec<&str> = value.split(',').collect();
        policies.sort_unstable();
        policies.join(",")
    })
}

const NEGATIVE_TYPES: [&str; 10] = [
    "script",
    "image",
    "document",
    "subdocument",
    "stylesheet",
    "font",
    "media",
    "xmlhttprequest",
    "fetch",
    "ping",
];

const REQUEST_TYPE_BITS: [(&str, u32); 13] = [
    ("image", 1 << 0),
    ("media", 1 << 1),
    ("object", 1 << 2),
    ("other", 1 << 3),
    ("ping", 1 << 4),
    ("script", 1 << 5),
    ("stylesheet", 1 << 6),
    ("subdocument", 1 << 7),
    ("websocket", 1 << 8),
    ("xmlhttprequest", 1 << 9),
    ("font", 1 << 10),
    ("document", 1 << 29),
    ("fetch", 0),
];

const METHOD_BITS: [(&str, u32); 3] = [("GET", 1 << 26), ("HEAD", 1 << 27), ("POST", 1 << 30)];

// Engine `NetworkFilterMask` bits that control party, document, and method semantics.
const THIRD_PARTY_BIT: u32 = 1 << 16;
const FIRST_PARTY_BIT: u32 = 1 << 17;
const FROM_ANY_METHODS_BITS: u32 = (1 << 26) | (1 << 27) | (1 << 30);

fn generate_corpus(rules: &[Rule], max_cases: usize) -> (Vec<CorpusCase>, usize) {
    let max_cases = max_cases.max(1);
    let mut cases = Vec::new();
    let mut seen = BTreeSet::new();
    let mut probed_rules: BTreeSet<EngineId> = BTreeSet::new();

    fn push(
        cases: &mut Vec<CorpusCase>,
        seen: &mut BTreeSet<Cow<'static, str>>,
        label: impl Into<Cow<'static, str>>,
        url: impl Into<Cow<'static, str>>,
        source: impl Into<Cow<'static, str>>,
        kind: &'static str,
        method: &'static str,
    ) {
        let label = label.into();
        if seen.insert(label.clone()) {
            cases.push(CorpusCase {
                url: url.into(),
                source_url: source.into(),
                request_type: kind,
                method,
                label,
            });
        }
    }

    // Unconditional negative probes stay even when the corpus budget is small.
    for host in [
        "example.org",
        "news.example.net",
        "site-a.example",
        "site-b.example",
        "neutral.example",
    ] {
        for kind in NEGATIVE_TYPES {
            push(
                &mut cases,
                &mut seen,
                format!("negative:{host}:{kind}"),
                format!("https://{host}/benign.js"),
                Cow::Borrowed("https://example.org/"),
                kind,
                "GET",
            );
        }
        push(
            &mut cases,
            &mut seen,
            format!("negative:{host}:query"),
            format!("https://{host}/benign.js?utm_source=rs&keep=1"),
            Cow::Borrowed("https://example.org/"),
            "document",
            "GET",
        );
    }

    let network_rules: Vec<&model::NetworkRule> = rules
        .iter()
        .filter_map(|rule| match rule {
            Rule::Network(network) if !network.is_badfilter => Some(network),
            _ => None,
        })
        .collect();
    let budget = max_cases.saturating_sub(cases.len());
    let stride = (network_rules.len() / budget.max(1)).max(1);
    let per_rule_limit = (budget / network_rules.len().max(1)).clamp(1, 24);

    // Sampling by stride covers every source instead of only the first lists.
    for (index, network) in network_rules.iter().enumerate() {
        if cases.len() >= max_cases {
            break;
        }
        if index % stride != 0 {
            continue;
        }

        let urls = rule_urls(network);
        let sources = rule_sources(network);
        let kinds = if network.is_csp {
            vec!["document", "subdocument"]
        } else {
            mask_types(network.mask)
        };
        let methods = mask_methods(network.mask);
        let mut rule_cases = Vec::new();

        {
            let mut push_rule = |label: Cow<'static, str>,
                                 url: Cow<'static, str>,
                                 source: Cow<'static, str>,
                                 kind: &'static str,
                                 method: &'static str| {
                if seen.insert(label.clone()) {
                    rule_cases.push(CorpusCase {
                        url,
                        source_url: source,
                        request_type: kind,
                        method,
                        label,
                    });
                }
            };

            // Special-action probes come first: they exercise important, explicit
            // exceptions, CSP, redirect, and removeparam paths even at a one-case budget.
            if network.important
                || network.is_exception
                || network.is_csp
                || network.is_redirect
                || network.is_removeparam
            {
                for (url_index, url) in urls.iter().take(2).enumerate() {
                    for source in sources.iter().take(3) {
                        for kind in kinds.iter().take(2) {
                            for method in methods.iter().take(2) {
                                push_rule(
                                    format!(
                                        "special:{}:{}:{url_index}:{source}:{kind}:{method}",
                                        network.source_id, network.line_no
                                    )
                                    .into(),
                                    url.clone().into(),
                                    source.clone().into(),
                                    kind,
                                    method,
                                );
                            }
                        }
                    }
                }
            }

            // Party, method, and document probes: `$third-party` and `$first-party` clear
            // opposite engine bits, and method/document restrictions change which requests
            // match. Generic sampling can miss all of these on a broad baseline, so emit
            // explicit same-host/cross-host and method/document cases when a rule uses them.
            if option_semantics_relevant(network.mask, &network.text) {
                for (source_index, source) in sources.iter().take(2).enumerate() {
                    for kind in ["document", "script"] {
                        for method in ["GET", "HEAD", "POST"] {
                            push_rule(
                                format!(
                                    "option:{}:{}:{source_index}:{source}:{kind}:{method}",
                                    network.source_id, network.line_no
                                )
                                .into(),
                                urls.first().cloned().unwrap_or_default().into(),
                                source.clone().into(),
                                kind,
                                method,
                            );
                        }
                    }
                }
            }

            // $domain/$from and $to matrices: target host and initiator are varied
            // independently so partially rewrites cannot hide a domain regression.
            let has_domain_matrix = !network.domains.is_empty()
                || !network.not_domains.is_empty()
                || !network.to_domains.is_empty()
                || !network.not_to_domains.is_empty();
            if has_domain_matrix {
                for (url_index, url) in urls.iter().take(3).enumerate() {
                    for source in sources.iter().take(6) {
                        for kind in kinds.iter().take(2) {
                            for method in methods.iter().take(2) {
                                push_rule(
                                    format!(
                                        "matrix:{}:{}:{url_index}:{source}:{kind}:{method}",
                                        network.source_id, network.line_no
                                    )
                                    .into(),
                                    url.clone().into(),
                                    source.clone().into(),
                                    kind,
                                    method,
                                );
                            }
                        }
                    }
                }
            }

            for (url_index, url) in urls.iter().take(2).enumerate() {
                for source in sources.iter().take(3) {
                    for kind in kinds.iter().take(3) {
                        for method in methods.iter().take(2) {
                            push_rule(
                                format!(
                                    "general:{}:{}:{url_index}:{source}:{kind}:{method}",
                                    network.source_id, network.line_no
                                )
                                .into(),
                                url.clone().into(),
                                source.clone().into(),
                                kind,
                                method,
                            );
                        }
                    }
                }
            }
        }
        let sampled = prioritized_sample(rule_cases, per_rule_limit);
        if !sampled.is_empty() {
            probed_rules.insert(network.engine_id);
        }
        cases.extend(sampled);
    }

    cases.truncate(max_cases);
    (cases, probed_rules.len())
}

fn mask_types(mask: u32) -> Vec<&'static str> {
    let mut types: Vec<&'static str> = REQUEST_TYPE_BITS
        .iter()
        .filter(|(_, bit)| *bit != 0 && mask & bit != 0)
        .map(|(kind, _)| *kind)
        .collect();
    if types.is_empty() {
        types.extend([
            "script",
            "image",
            "document",
            "subdocument",
            "xmlhttprequest",
        ]);
    }
    types
}

fn mask_methods(mask: u32) -> Vec<&'static str> {
    let mut methods: Vec<&'static str> = METHOD_BITS
        .iter()
        .filter(|(_, bit)| mask & bit != 0)
        .map(|(method, _)| *method)
        .collect();
    if methods.is_empty() {
        methods.extend(["GET", "HEAD", "POST"]);
    }
    methods
}

fn rule_urls(rule: &model::NetworkRule) -> Vec<String> {
    let mut urls = Vec::new();
    let scheme = if rule.mask & (1 << 12) != 0 {
        "https"
    } else if rule.mask & (1 << 11) != 0 {
        "http"
    } else {
        "https"
    };

    if let Some(host) = &rule.hostname {
        push_unique(&mut urls, format!("{scheme}://{host}/rs-probe.js"));
        push_unique(&mut urls, format!("{scheme}://{host}/path?q=1"));
        push_unique(&mut urls, format!("{scheme}://sub.{host}/"));
    }
    for host in rule
        .to_domains
        .iter()
        .chain(rule.not_to_domains.iter())
        .take(4)
    {
        let host = host.trim_start_matches('~');
        push_unique(&mut urls, format!("{scheme}://{host}/rs-probe.js"));
    }
    if !rule.body.is_empty() && !rule.is_regex {
        let body = rule.body.trim_matches(|c: char| c == '|' || c == '^');
        if !body.is_empty() {
            push_unique(&mut urls, format!("{scheme}://neutral.example/path/{body}"));
            push_unique(&mut urls, format!("{scheme}://neutral.example/?q={body}"));
        }
    }
    if rule.is_removeparam {
        for param in removeparam_params(rule) {
            push_unique(
                &mut urls,
                format!("{scheme}://neutral.example/path?{param}=rs1&keep=1"),
            );
            push_unique(
                &mut urls,
                format!("{scheme}://neutral.example/path?keep=1&{param}=rs2"),
            );
            push_unique(
                &mut urls,
                format!("{scheme}://neutral.example/path?{param}="),
            );
        }
    }
    if urls.is_empty() {
        push_unique(&mut urls, format!("{scheme}://neutral.example/rs-probe.js"));
    }
    urls
}

fn removeparam_params(rule: &model::NetworkRule) -> Vec<String> {
    let mut params = Vec::new();
    if let Some(modifier) = &rule.modifier_option {
        let raw = modifier
            .strip_prefix("removeparam=")
            .unwrap_or(modifier.as_str());
        for part in raw.split('|') {
            let name = part.trim();
            if !name.is_empty()
                && !name.starts_with('/')
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                push_unique(&mut params, name.to_string());
            }
        }
    }
    if params.is_empty() {
        params.extend(["utm_source".to_string(), "fbclid".to_string()]);
    }
    params
}

/// True when a rule's options depend on party, explicit document, or method semantics.
/// Such rules need explicit same-host and method/document probes; otherwise a broad
/// sampling corpus can accept an option-stripping rewrite as equivalent. Note that
/// `FROM_DOCUMENT` alone is not sufficient: the engine sets it implicitly on every
/// `||host^` hostname-anchored rule.
fn option_semantics_relevant(mask: u32, text: &str) -> bool {
    let party_both = THIRD_PARTY_BIT | FIRST_PARTY_BIT;
    mask & party_both != party_both
        || mask & FROM_ANY_METHODS_BITS != 0
        || text.rsplit_once('$').is_some_and(|(_, options)| {
            options
                .split(',')
                .any(|option| matches!(option.trim(), "document" | "~document"))
        })
}

fn rule_sources(rule: &model::NetworkRule) -> Vec<String> {
    let mut sources = Vec::new();
    if let Some(host) = &rule.hostname {
        let scheme = if rule.mask & (1 << 12) != 0 {
            "https"
        } else if rule.mask & (1 << 11) != 0 {
            "http"
        } else {
            "https"
        };
        // Same-host provenance probes first-party matching. Without one,
        // `$third-party`/`$first-party` rewrites look equivalent to no option at all.
        push_unique(&mut sources, format!("{scheme}://{host}/"));
    }
    sources.extend([
        "https://site-a.example/".to_string(),
        "https://site-b.example/".to_string(),
        "https://neutral.example/".to_string(),
    ]);
    for domain in rule.domains.iter().chain(rule.not_domains.iter()).take(6) {
        let domain = domain.trim_start_matches('~');
        push_unique(&mut sources, format!("https://{domain}/"));
    }
    sources
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

fn prioritized_sample(cases: Vec<CorpusCase>, limit: usize) -> Vec<CorpusCase> {
    if cases.len() <= limit || limit == 0 {
        return cases;
    }
    let mut result = Vec::with_capacity(limit);
    let special_count = (limit / 2).max(1).min(cases.len());
    for case in cases.iter().take(special_count) {
        result.push(case.clone());
    }
    for case in evenly_sample(cases, limit) {
        if result.len() >= limit {
            break;
        }
        if !result.iter().any(|selected| selected.label == case.label) {
            result.push(case);
        }
    }
    result
}

fn evenly_sample(cases: Vec<CorpusCase>, limit: usize) -> Vec<CorpusCase> {
    if cases.len() <= limit || limit == 0 {
        return cases;
    }
    let step = cases.len() / limit;
    (0..limit)
        .map(|index| cases[index * step].clone())
        .collect()
}

/// Select at most `limit` values evenly across the whole input, so a capped probe set still
/// covers every source instead of only the lexicographically first ones.
fn stride_sample<T: Clone>(values: Vec<T>, limit: usize) -> Vec<T> {
    if values.len() <= limit || limit == 0 {
        return values;
    }
    let step = values.len() / limit;
    (0..limit)
        .filter_map(|index| values.get(index * step).cloned())
        .collect()
}

/// Build one or two targeted differential probes from every rewrite receipt. Global rule
/// sampling alone can miss a rewrite entirely when its removed rule is not selected.
fn generate_receipt_corpus(receipts: &[RewriteReceipt], budget: usize) -> (Vec<CorpusCase>, usize) {
    if budget == 0 || receipts.is_empty() {
        return (Vec::new(), 0);
    }
    let mut cases = Vec::new();
    let mut seen = BTreeSet::new();
    let mut exercised = 0;
    let stride = (receipts.len() / budget).max(1);
    for (index, receipt) in receipts.iter().enumerate() {
        if cases.len() >= budget {
            break;
        }
        if index % stride != 0 {
            continue;
        }
        let mut added = false;
        for (side, text) in receipt
            .before
            .iter()
            .map(|text| ("before", text))
            .chain(std::iter::once(("after", &receipt.after)))
        {
            let Ok(parsed) = parse_filter(text, false, ParseOptions::default()) else {
                continue;
            };
            let ParsedLine::Network(filter) = parsed else {
                continue;
            };
            let mut urls = Vec::new();
            if let Some(host) = filter.hostname.as_deref() {
                urls.push(format!("https://{host}/rs-probe.js"));
            }
            if let Some(body) = filter.filter.string_view() {
                let body = body.trim_matches(|c: char| c == '|' || c == '^');
                if !body.is_empty() {
                    urls.push(format!("https://neutral.example/path/{body}"));
                }
            }
            for (url_index, url) in urls.into_iter().take(2).enumerate() {
                for kind in ["script", "image"] {
                    let label = format!(
                        "receipt:{}:{}:{side}:{url_index}:{kind}",
                        receipt.id, receipt.family
                    );
                    let label: Cow<'static, str> = label.into();
                    if seen.insert(label.clone()) {
                        cases.push(CorpusCase {
                            url: url.clone().into(),
                            source_url: format!("https://{}.example/", receipt.source_id).into(),
                            request_type: kind,
                            method: "GET",
                            label,
                        });
                        added = true;
                    }
                }
            }
            if cases.len() >= budget {
                break;
            }
        }
        if added {
            exercised += 1;
        }
    }
    (cases, exercised)
}

fn cosmetic_hosts(rules: &[Rule], receipts: &[RewriteReceipt]) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    for rule in rules {
        if let Rule::Cosmetic(cosmetic) = rule {
            for host in cosmetic.hosts.iter().chain(cosmetic.entities.iter()) {
                hosts.insert(host.clone());
            }
        }
    }
    hosts.extend(receipt_cosmetic_hosts(receipts));
    if hosts.is_empty() {
        hosts.insert("example.com".to_string());
    }
    hosts
}

fn receipt_cosmetic_hosts(receipts: &[RewriteReceipt]) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    for receipt in receipts {
        for text in receipt.before.iter().chain(std::iter::once(&receipt.after)) {
            let text = extended_cosmetic_probe(text).unwrap_or_else(|| text.clone());
            let Some((host_part, _, _)) = split_cosmetic(&text) else {
                continue;
            };
            for host in host_part.split(',') {
                let host = host.trim().trim_start_matches('~').trim_end_matches(".*");
                if !host.is_empty() {
                    hosts.insert(host.to_ascii_lowercase());
                }
            }
        }
    }
    hosts
}

fn cosmetic_snapshot(
    resources: &adblock::cosmetic_filter_cache::UrlSpecificResources,
) -> (Vec<String>, Vec<String>, bool, String) {
    let mut selectors: Vec<String> = resources.hide_selectors.iter().cloned().collect();
    selectors.sort();
    let mut actions: Vec<String> = resources.procedural_actions.iter().cloned().collect();
    actions.sort();
    (
        selectors,
        actions,
        resources.generichide,
        normalize_injected_script(&resources.injected_script),
    )
}

/// The engine concatenates scriptlets in list order. Re-emission intentionally changes rule order for
/// engine locality, so compare the multiset of independent `try { ... } catch` blocks instead.
fn normalize_injected_script(script: &str) -> String {
    let mut preamble = String::new();
    let mut blocks = Vec::new();
    let mut current: Option<Vec<&str>> = None;
    for line in script.lines() {
        match &mut current {
            None => {
                if line == "try {" {
                    current = Some(vec![line]);
                } else {
                    preamble.push_str(line);
                    preamble.push('\n');
                }
            }
            Some(block) => {
                block.push(line);
                if line == "} catch ( e ) { }" {
                    let mut text = block.join("\n");
                    text.push('\n');
                    blocks.push(text);
                    current = None;
                }
            }
        }
    }
    if current.is_some() || blocks.is_empty() {
        return script.to_string();
    }
    blocks.sort();
    let mut result = normalize_declarations(&preamble);
    result.push_str(&blocks.concat());
    result
}

/// Dependency declarations are concatenated in engine list order. Sort the independent
/// top-level function/class declarations so re-emitted rule order does not change the
/// scriptlet payload.
fn normalize_declarations(preamble: &str) -> String {
    let mut leading = String::new();
    let mut declarations = Vec::new();
    let mut current: Option<Vec<&str>> = None;
    for line in preamble.lines() {
        if is_top_level_declaration(line) {
            if let Some(previous) = current.take() {
                declarations.push(join_lines(&previous));
            }
            current = Some(vec![line]);
        } else if let Some(block) = &mut current {
            block.push(line);
        } else {
            leading.push_str(line);
            leading.push('\n');
        }
    }
    if let Some(last) = current {
        declarations.push(join_lines(&last));
    }
    if declarations.is_empty() {
        return preamble.to_string();
    }
    declarations.sort();
    leading.push_str(&declarations.concat());
    leading
}

fn is_top_level_declaration(line: &str) -> bool {
    line.starts_with("function ")
        || line.starts_with("async function ")
        || line.starts_with("class ")
}

fn join_lines(lines: &[&str]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

fn passes_golden_rule(rule: &Rule, config: &Config) -> bool {
    if rule.eligibility() != &Eligibility::Eligible {
        return false;
    }
    if rule
        .family()
        .is_some_and(|family| config.admit.exclude_families.contains(&family))
    {
        return false;
    }
    if rule
        .unaccepted_semantic_gap(&config.admit.accepted_semantic_gaps)
        .is_some()
    {
        return false;
    }
    match rule {
        Rule::Network(network) => {
            let regex_ok = !network.is_complete_regex
                && !network.is_hostname_regex
                && (!network.is_regex
                    || (config.admit.literal_boundary_regex && network.is_literal_boundary_regex));
            regex_ok
                && !network.match_case
                && !network
                    .dialect_gaps
                    .iter()
                    .any(|gap| gap.class == model::GapClass::Unsupported)
        }
        Rule::Cosmetic(cosmetic) => match &cosmetic.payload {
            CosmeticPayload::NativeCss(_) => {
                cosmetic.selector_ops == ["css-selector"] && cosmetic.action_detail.is_none()
            }
            CosmeticPayload::LightProcedural { .. } => cosmetic.action_detail.is_none(),
            CosmeticPayload::SlowProcedural(_) => false,
            CosmeticPayload::VettedScriptlet {
                resource_digest, ..
            } => *resource_digest != [0; 32],
        },
    }
}

fn split_cosmetic(text: &str) -> Option<(&str, &str, &str)> {
    for separator in ["##", "#@#", "#@?#", "#?#"] {
        if let Some(index) = text.find(separator) {
            return Some((&text[..index], separator, &text[index + separator.len()..]));
        }
    }
    None
}

/// adblock accepts `:contains(...)` only in ABP extended form. Re-express the original `##` rule
/// as `#?#` so the differential check compares against the engine's canonical result.
fn extended_cosmetic_probe(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let (host, separator, selector) = split_cosmetic(trimmed)?;
    if separator != "##" {
        return None;
    }
    Some(format!("{host}#?#{selector}"))
}

#[allow(dead_code)]
fn unused_reason(_: ExclusionReason) {}

#[cfg(test)]
mod tests {
    use super::{
        generate_corpus, mask_types, normalize_csp, option_semantics_relevant, rule_sources,
    };
    use adblock::{
        filters::network::NetworkFilterMaskHelper,
        lists::{ParseOptions, parse_filter},
    };
    use model::{Dialect, Eligibility, EngineId, NetworkRule, Origin, Rule, RuleState};

    fn network_rule(text: &str) -> Rule {
        let adblock::lists::ParsedLine::Network(filter) =
            parse_filter(text, false, ParseOptions::default()).expect("parse filter")
        else {
            panic!("expected a network filter");
        };
        Rule::Network(NetworkRule {
            engine_id: EngineId(1),
            mask: filter.mask.bits(),
            features: 0,
            hostname: filter.hostname.as_deref().map(str::to_string),
            body: filter.filter.string_view().unwrap_or_default().to_string(),
            left_anchor: false,
            right_anchor: false,
            hostname_anchor: false,
            is_regex: false,
            is_literal_boundary_regex: false,
            is_complete_regex: false,
            is_hostname_regex: false,
            is_exception: filter.is_exception(),
            important: false,
            match_case: false,
            is_badfilter: false,
            is_redirect: false,
            is_csp: filter.is_csp(),
            is_removeparam: false,
            is_generic_hide: false,
            domains: Vec::new(),
            not_domains: Vec::new(),
            to_domains: Vec::new(),
            not_to_domains: Vec::new(),
            domain_hashes: Vec::new(),
            not_domain_hashes: Vec::new(),
            to_domain_hashes: Vec::new(),
            not_to_domain_hashes: Vec::new(),
            modifier_option: None,
            tag: None,
            text: text.to_string(),
            source_id: "test".to_string(),
            line_no: 1,
            dialect: Dialect::Ubo,
            source_trusted: false,
            source_permissions: 0,
            source_priority: 0,
            eligibility: Eligibility::Eligible,
            state: RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: vec![Origin {
                source_id: "test".to_string(),
                line_no: 1,
                text: text.to_string(),
            }],
        })
    }

    #[test]
    fn broad_rules_probe_subdocument() {
        let types = mask_types(0);
        assert!(types.contains(&"subdocument"));
    }

    #[test]
    fn option_semantics_relevant_covers_party_method_and_document() {
        let mask = |text: &str| {
            let adblock::lists::ParsedLine::Network(filter) =
                parse_filter(text, false, ParseOptions::default()).expect("parse filter")
            else {
                panic!("expected a network filter");
            };
            filter.mask.bits()
        };
        let relevant = |text: &str| option_semantics_relevant(mask(text), text);
        assert!(!relevant("||ads.example^"));
        assert!(relevant("||ads.example^$third-party"));
        assert!(relevant("||ads.example^$first-party"));
        assert!(relevant("||ads.example^$method=POST"));
        assert!(relevant("||ads.example^$document"));
    }

    #[test]
    fn corpus_probes_same_host_and_option_semantics() {
        let rule = network_rule("||ads.example^$third-party");
        let Rule::Network(network) = &rule else {
            unreachable!()
        };
        assert_eq!(
            rule_sources(network).first().map(String::as_str),
            Some("https://ads.example/"),
            "same-host source must be first so first/third-party probes fit the corpus budget"
        );
        let (cases, _) = generate_corpus(&[rule], 500);
        assert!(
            cases.iter().any(|case| {
                case.label.starts_with("option:")
                    && case.source_url == "https://ads.example/"
                    && case.request_type == "script"
                    && case.method == "GET"
            }),
            "party-specific probes must exercise the same-host negative case"
        );
        assert!(
            cases.iter().any(|case| {
                case.label.starts_with("option:")
                    && case.source_url == "https://site-a.example/"
                    && case.request_type == "document"
                    && case.method == "POST"
            }),
            "option probes must also cover cross-host document and method combinations"
        );
    }

    #[test]
    fn csp_directive_order_is_not_significant() {
        let first = normalize_csp(Some(
            "sandbox allow-forms,script-src * 'unsafe-inline'".to_string(),
        ));
        let second = normalize_csp(Some(
            "script-src * 'unsafe-inline',sandbox allow-forms".to_string(),
        ));
        assert_eq!(first, second);
        assert_eq!(
            first.as_deref(),
            Some("sandbox allow-forms,script-src * 'unsafe-inline'")
        );
        assert_eq!(normalize_csp(None), None);
    }
}
