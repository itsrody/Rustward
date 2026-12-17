//! Differential equivalence checks used by preparse normalizers and rewrite passes.
//!
//! These functions live in `model` (rather than `verify`) so that `parse` and `rewrite` can
//! verify engine equivalence without depending on the `verify` crate. `verify` re-exports them
//! for backward compatibility.

use adblock::{
    Engine,
    lists::{FilterSet, ParseOptions, ParsedLine, parse_filter},
    request::Request,
    resources::PermissionMask,
};
use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeSet;

/// Full observable engine decision for one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub blocked: bool,
    pub important: bool,
    pub exception: bool,
    pub redirect: Option<String>,
    pub rewritten_url: Option<String>,
    pub csp: Option<String>,
}

/// One differential-probe case: a request plus the label used to identify it in reports.
#[derive(Debug, Clone)]
pub struct CorpusCase {
    pub url: String,
    pub source_url: String,
    pub request_type: &'static str,
    pub method: &'static str,
    pub label: String,
}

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

/// Builds an engine from a list of filter texts and permissions.
pub fn build_engine(
    lists: &[(String, u8)],
    resources: &[adblock::resources::Resource],
    optimize: bool,
) -> Engine {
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

/// Wraps a single filter text as a single-permission list.
pub fn candidate_lists(text: &str, permissions: u8) -> Vec<(String, u8)> {
    vec![(text.to_string(), permissions)]
}

/// Extracts literal domain values from named `$` options in raw rule text.
fn option_domain_values(text: &str, keys: &[&str]) -> Vec<String> {
    let Some((_, options)) = text.rsplit_once('$') else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for option in options.split(',') {
        let option = option.trim().trim_start_matches('~');
        for key in keys {
            let Some(value) = option
                .strip_prefix(*key)
                .and_then(|rest| rest.strip_prefix('='))
            else {
                continue;
            };
            for domain in value.split('|') {
                let domain = domain.trim().trim_start_matches('~').trim_end_matches(".*");
                if domain.contains('.') && !domain.contains('*') {
                    out.push(domain.to_string());
                }
            }
        }
    }
    out
}

/// Builds differential-probe cases from one or more filter texts.
fn corpus_for_texts<'a>(texts: impl Iterator<Item = &'a str>) -> Vec<CorpusCase> {
    let mut cases = Vec::new();
    for text in texts {
        let Ok(parsed) = parse_filter(text, false, ParseOptions::default()) else {
            continue;
        };
        let ParsedLine::Network(filter) = parsed else {
            continue;
        };
        let mut urls = Vec::new();
        if let Some(host) = filter.hostname.as_deref() {
            urls.push(format!("https://{host}/rs-probe.js"));
            urls.push(format!("http://{host}/path"));
        }
        if let Some(body) = filter.filter.string_view() {
            let body = body.trim_matches(|c: char| c == '|' || c == '^');
            if !body.is_empty() {
                urls.push(format!("https://neutral.example/path/{body}"));
                urls.push(format!("https://neutral.example/path?{body}=1&keep=1"));
            }
        }
        for domain in option_domain_values(text, &["to"]) {
            urls.push(format!("https://{domain}/rs-probe.js"));
        }
        let mut sources: Vec<String> = vec![
            "https://site-a.example/".to_string(),
            "https://site-b.example/".to_string(),
        ];
        if let Some(host) = filter.hostname.as_deref() {
            // Same-host provenance probes first-party matching. Without it, positive
            // `$third-party`/`$first-party` options look equivalent to no option at all.
            sources.push(format!("https://{host}/"));
        }
        for domain in option_domain_values(text, &["domain", "from"]) {
            sources.push(format!("https://{domain}/"));
        }
        for (index, url) in urls.into_iter().enumerate() {
            for source in &sources {
                for kind in mask_types(filter.mask.bits()) {
                    for method in mask_methods(filter.mask.bits()) {
                        cases.push(CorpusCase {
                            url: url.clone(),
                            source_url: source.clone(),
                            request_type: kind,
                            method,
                            label: format!("rewrite:{index}:{source}:{kind}:{method}:{text}"),
                        });
                    }
                }
            }
        }
    }
    if cases.is_empty() {
        for url in ["https://ads.example/x.js", "https://neutral.example/x.js"] {
            cases.push(CorpusCase {
                url: url.to_string(),
                source_url: "https://site-a.example/".to_string(),
                request_type: "script",
                method: "GET",
                label: format!("rewrite-default:{url}"),
            });
        }
    }
    cases
}

/// Full observable engine decision for one request.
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

/// CSP policies are comma-separated and all enforced, so compare the sorted multiset instead of
/// the engine's arbitrary concatenation order.
fn normalize_csp(csp: Option<String>) -> Option<String> {
    csp.map(|value| {
        let mut policies: Vec<&str> = value.split(',').collect();
        policies.sort_unstable();
        policies.join(",")
    })
}

/// Verifies a local rewrite group against the real engine before it is applied.
pub fn network_equivalence(before: &[String], after: &str, permissions: u8) -> Result<bool> {
    let before_lists: Vec<(String, u8)> = before
        .iter()
        .map(|text| (text.clone(), permissions))
        .collect();
    let before_engine = build_engine(&before_lists, &[], true);
    let after_engine = build_engine(&candidate_lists(after, permissions), &[], true);
    let corpus = corpus_for_texts(std::iter::once(after).chain(before.iter().map(String::as_str)));
    for case in &corpus {
        let Ok(request) = Request::new(&case.url, &case.source_url, case.request_type, case.method)
        else {
            continue;
        };
        if decision(&before_engine, &request) != decision(&after_engine, &request) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn split_cosmetic(text: &str) -> Option<(&str, &str, &str)> {
    for separator in ["##", "#@#", "#@?#", "#?#"] {
        if let Some(index) = text.find(separator) {
            return Some((&text[..index], separator, &text[index + separator.len()..]));
        }
    }
    None
}

/// Re-expresses a `##` cosmetic rule as `#?#` so the differential check compares against the
/// engine's canonical result.
fn extended_cosmetic_probe(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let (host, separator, selector) = split_cosmetic(trimmed)?;
    if separator != "##" {
        return None;
    }
    Some(format!("{host}#?#{selector}"))
}

/// D6 gate: original `:contains(...)` (ABP extended form) versus normalized `:has-text(...)`.
pub fn literal_contains_equivalence(before: &str, after: &str, permissions: u8) -> Result<bool> {
    let Some(probe) = extended_cosmetic_probe(before) else {
        return Ok(false);
    };
    cosmetic_equivalence(&[probe], after, permissions)
}

/// Compares cosmetic resources between before/after engines across the affected hosts.
pub fn cosmetic_equivalence(before: &[String], after: &str, permissions: u8) -> Result<bool> {
    let before_lists: Vec<(String, u8)> = before
        .iter()
        .map(|text| (text.clone(), permissions))
        .collect();
    let before_engine = build_engine(&before_lists, &[], true);
    let after_engine = build_engine(&candidate_lists(after, permissions), &[], true);
    let hosts = {
        let mut hosts = BTreeSet::new();
        for text in std::iter::once(after).chain(before.iter().map(String::as_str)) {
            if let Some((left, _, _)) = split_cosmetic(text) {
                for host in left.split(',') {
                    if !host.is_empty() && !host.starts_with('~') {
                        hosts.insert(host.trim().to_string());
                    }
                }
            }
        }
        hosts
    };
    for host in hosts {
        let url = format!("https://{host}/");
        if cosmetic_snapshot(&before_engine.url_cosmetic_resources(&url))
            != cosmetic_snapshot(&after_engine.url_cosmetic_resources(&url))
        {
            return Ok(false);
        }
    }
    Ok(true)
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
