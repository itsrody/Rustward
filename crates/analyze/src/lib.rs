//! Classification and build metrics.

use anyhow::Result;
use model::{
    AdmissionResult, AnalysisReport, Config, CosmeticPayload, Dialect, Eligibility,
    ExclusionReason, GapClass, ParsedOutcome, Rule,
    model::ParsedRecord,
    util::{EngineIndexClass, engine_index_class},
};
use serde_json::json;
use std::collections::BTreeMap;

fn bump(map: &mut BTreeMap<String, usize>, key: impl Into<String>) {
    *map.entry(key.into()).or_default() += 1;
}

pub fn analyze(
    records: &[ParsedRecord],
    admission: &AdmissionResult,
    output_rules: &[Rule],
    config: &Config,
) -> Result<AnalysisReport> {
    let mut report = AnalysisReport::default();
    let mut metrics: BTreeMap<String, usize> = BTreeMap::new();
    let mut dialects: BTreeMap<String, usize> = BTreeMap::new();
    let mut gaps: BTreeMap<String, usize> = BTreeMap::new();

    fn set(map: &mut BTreeMap<String, usize>, key: impl Into<String>, value: usize) {
        map.insert(key.into(), value);
    }

    set(&mut metrics, "raw_lines", records.len());
    set(
        &mut metrics,
        "network_rules",
        output_rules
            .iter()
            .filter(|rule| matches!(rule, Rule::Network(_)))
            .count(),
    );
    set(
        &mut metrics,
        "cosmetic_rules",
        output_rules
            .iter()
            .filter(|rule| matches!(rule, Rule::Cosmetic(_)))
            .count(),
    );
    set(
        &mut metrics,
        "badfilter_resolved",
        admission
            .excluded
            .iter()
            .filter(|row| row.reason.code() == "BADFILTER_RESOLVED")
            .count(),
    );
    set(
        &mut metrics,
        "badfilter_targets_pruned",
        admission
            .excluded
            .iter()
            .filter(|row| row.reason.code() == "BADFILTER_TARGET")
            .count(),
    );

    set(
        &mut metrics,
        "plugin_excluded",
        admission
            .excluded
            .iter()
            .filter(|row| row.reason.code() == "PLUGIN_EXCLUDED")
            .count(),
    );

    for record in records {
        bump(&mut dialects, record.dialect.as_str());
        let gap_sources: &[model::DialectGap] = match &record.outcome {
            ParsedOutcome::Network(rule) => &rule.dialect_gaps,
            ParsedOutcome::Cosmetic(rule) => &rule.dialect_gaps,
            ParsedOutcome::Unsupported { gap: Some(gap), .. } => std::slice::from_ref(gap),
            ParsedOutcome::Unsupported { gap: None, .. } => &[],
            _ => &[],
        };
        for gap in gap_sources {
            bump(&mut gaps, format!("{}:{}", gap.kind, gap.class.as_str()));
            if gap.class == GapClass::SemanticGap {
                let key = if config
                    .admit
                    .accepted_semantic_gaps
                    .iter()
                    .any(|accepted| accepted == &gap.kind)
                {
                    "semantic_gaps_accepted"
                } else {
                    "semantic_gaps_unresolved"
                };
                bump(&mut metrics, key);
                bump(&mut metrics, format!("{key}_{}", gap.kind));
            }
        }
        match &record.outcome {
            ParsedOutcome::Network(_) => bump(&mut metrics, "effective_network_rules"),
            ParsedOutcome::Cosmetic(_) => bump(&mut metrics, "effective_cosmetic_rules"),
            ParsedOutcome::Comment => bump(&mut metrics, "comments"),
            ParsedOutcome::Metadata => bump(&mut metrics, "metadata"),
            ParsedOutcome::Directive => bump(&mut metrics, "directives"),
            ParsedOutcome::Empty => bump(&mut metrics, "empty_lines"),
            ParsedOutcome::Skipped { reason } => {
                bump(&mut metrics, "hosts_skips");
                bump(&mut metrics, format!("hosts_skips_{reason}"));
            }
            // An addon exclusion removes an otherwise valid rule during ADMIT (via plugin);
            // it is counted from admission.excluded above, not here.
            ParsedOutcome::Unsupported { .. } => bump(&mut metrics, "parse_errors"),
        }
    }

    for rule in &admission.accepted {
        match rule.eligibility() {
            Eligibility::Eligible => bump(&mut metrics, "eligible"),
            Eligibility::RewritableToEligible => bump(&mut metrics, "rewritable_to_eligible"),
            Eligibility::Ineligible(_) => bump(&mut metrics, "ineligible"),
        }
        if let Rule::Cosmetic(cosmetic) = rule {
            match &cosmetic.payload {
                CosmeticPayload::NativeCss(_) => bump(&mut metrics, "cosmetic_fast_native"),
                CosmeticPayload::LightProcedural { .. } => {
                    bump(&mut metrics, "cosmetic_light_procedural")
                }
                CosmeticPayload::SlowProcedural(_) => {
                    bump(&mut metrics, "cosmetic_slow_procedural")
                }
                CosmeticPayload::VettedScriptlet { .. } => {
                    bump(&mut metrics, "cosmetic_vetted_scriptlet")
                }
            }
        }
    }
    set(&mut metrics, "excluded_by_gate", admission.excluded.len());
    for exclusion in &admission.excluded {
        match &exclusion.reason {
            ExclusionReason::BatchExcluded(family) => {
                bump(&mut metrics, format!("batch_excluded_{family}"));
            }
            ExclusionReason::SemanticGap(kind) => {
                bump(&mut metrics, "semantic_gaps_excluded");
                bump(&mut metrics, format!("semantic_gaps_excluded_{kind}"));
            }
            _ => {}
        }
    }

    let allowlisted_fallback: std::collections::BTreeSet<&str> = config
        .verify
        .index_fallback_allowlist
        .iter()
        .map(String::as_str)
        .collect();
    let mut bare_guarded: std::collections::BTreeMap<(String, &'static str, String), (bool, bool)> =
        std::collections::BTreeMap::new();
    for rule in output_rules {
        *report
            .source_counts
            .entry(rule.source_id().to_string())
            .or_default() += 1;
        if let Rule::Cosmetic(cosmetic) = rule {
            match &cosmetic.payload {
                CosmeticPayload::NativeCss(_) => bump(&mut metrics, "output_fast_native_css"),
                CosmeticPayload::LightProcedural { .. } => {
                    bump(&mut metrics, "output_light_procedural")
                }
                CosmeticPayload::SlowProcedural(_) => bump(&mut metrics, "output_slow_procedural"),
                CosmeticPayload::VettedScriptlet { .. } => {
                    bump(&mut metrics, "output_vetted_scriptlet")
                }
            }
            census_detectability(cosmetic, &mut metrics, &mut bare_guarded);
        } else if let Rule::Network(network) = rule {
            if let Some(index_class) = engine_index_class(&network.text) {
                if index_class == EngineIndexClass::Fallback {
                    bump(&mut metrics, "census_fallback_risk");
                    if allowlisted_fallback.contains(network.text.as_str()) {
                        bump(&mut metrics, "census_fallback_allowlisted");
                    }
                }
                bump(
                    &mut metrics,
                    format!("census_index_{}", index_class_key(index_class)),
                );
                census_to_options(&network.text, index_class, &mut metrics);
                census_option_semantics(&network.text, &mut metrics);
                census_plain_image_hosts(&network.text, &mut metrics);
            }
        }
    }
    for (has_bare, has_guarded) in bare_guarded.values() {
        if *has_bare && *has_guarded {
            bump(&mut metrics, "detectability_bare_guarded_collisions");
        }
    }
    set(
        &mut metrics,
        "census_network_rules",
        output_rules
            .iter()
            .filter(|rule| matches!(rule, Rule::Network(_)))
            .count(),
    );

    report.metrics = metrics
        .into_iter()
        .map(|(key, value)| (key, json!(value)))
        .collect();
    report.dialects = dialects;
    report.gaps = gaps;

    let mut eligibility = BTreeMap::new();
    for rule in &admission.accepted {
        let key = match rule.eligibility() {
            Eligibility::Eligible => "ELIGIBLE",
            Eligibility::RewritableToEligible => "REWRITABLE_TO_ELIGIBLE",
            Eligibility::Ineligible(reason) => reason.code(),
        };
        *eligibility.entry(key.to_string()).or_insert(0usize) += 1;
    }
    report.eligibility = eligibility;
    Ok(report)
}

pub fn addressable_dialects() -> Vec<Dialect> {
    vec![Dialect::Abp, Dialect::Adguard, Dialect::Ubo, Dialect::Hosts]
}

fn index_class_key(class: EngineIndexClass) -> &'static str {
    match class {
        EngineIndexClass::Fallback => "fallback",
        EngineIndexClass::RemoveParam => "remove_param",
        EngineIndexClass::ToDomains => "to_domains",
        EngineIndexClass::Domains => "domains",
        EngineIndexClass::Pattern => "pattern",
    }
}

/// Counts `$to=` shapes that carry no selective index key in the pinned engine.
/// Broad-only positive `$to=` lists and negative-only `$to=` lists are dead weight in the
/// index; this census reports their prevalence without changing admission or rewriting.
fn census_to_options(
    text: &str,
    index_class: EngineIndexClass,
    metrics: &mut BTreeMap<String, usize>,
) {
    let Some((_, options)) = text.rsplit_once('$') else {
        return;
    };
    let mut positive = 0usize;
    let mut negative = 0usize;
    let mut broad_only = true;
    for option in options.split(',') {
        let Some((key, value)) = option.split_once('=') else {
            continue;
        };
        if !key.eq_ignore_ascii_case("to") {
            continue;
        }
        for value in value.split('|') {
            if value.starts_with('~') {
                negative += 1;
            } else {
                positive += 1;
                if value.contains('.') {
                    broad_only = false;
                }
            }
        }
    }
    if positive + negative == 0 {
        return;
    }
    bump(metrics, "census_to_rules");
    if positive == 0 {
        bump(metrics, "census_to_negative_only");
    }
    if positive > 0 && broad_only {
        bump(metrics, "census_to_broad_only");
    }
    if index_class == EngineIndexClass::ToDomains {
        bump(metrics, "census_to_indexed");
    }
}

/// Counts options that affect party, document, method, or index behavior. These are the
/// shapes that a dead-rule cleanup must handle explicitly rather than strip as inert.
fn census_option_semantics(text: &str, metrics: &mut BTreeMap<String, usize>) {
    let Some((_, options)) = text.rsplit_once('$') else {
        return;
    };
    for option in options.split(',') {
        let option = option.trim();
        let name = option.split_once('=').map_or(option, |(key, _)| key);
        let key = match name.to_ascii_lowercase().as_str() {
            "third-party" => "census_opt_third_party",
            "first-party" => "census_opt_first_party",
            "method" => "census_opt_method",
            "document" => "census_opt_document",
            "~document" => "census_opt_not_document",
            "csp" => "census_opt_csp",
            "removeparam" => "census_opt_removeparam",
            "important" => "census_opt_important",
            "badfilter" => "census_opt_badfilter",
            "domain" | "from" => "census_opt_domain",
            "tag" => "census_opt_tag",
            _ => continue,
        };
        bump(metrics, key);
    }
}

/// Counts the dominant incompressible rule shape: unanchored, non-regex blocking rules whose only
/// option is `$image` and whose body is a dotted hostname-like substring. Upstream tracking lists
/// enumerate hundreds of thousands of sibling hostnames of this form. Fusing them would require
/// regex/wildcard widening, which is prohibited by the native/indexable rule contract, so this
/// census makes the flatbuffer compression ceiling visible instead of hiding it.
fn census_plain_image_hosts(text: &str, metrics: &mut BTreeMap<String, usize>) {
    let Some(body) = text.strip_suffix("$image") else {
        return;
    };
    if body.is_empty()
        || body.starts_with('@')
        || body.starts_with('|')
        || body.starts_with('/')
        || body.contains('*')
        || body.contains('^')
        || !body.contains('.')
    {
        return;
    }
    bump(metrics, "census_plain_image_hosts");
}

/// Read-only detectability census over emitted cosmetics.
///
/// Counts rules that are exposed to DOM-probe anti-adblock detection: generic bare
/// selectors (matchable on any page), host-scoped bare selectors, and common bait-name
/// shapes. It also counts bare-vs-guarded collisions so explicit Warden exclusions can
/// target the bare rule without selector heuristics.
fn census_detectability(
    cosmetic: &model::CosmeticRule,
    metrics: &mut BTreeMap<String, usize>,
    bare_guarded: &mut BTreeMap<(String, &'static str, String), (bool, bool)>,
) {
    let Some((_hosts, selector)) = cosmetic.text.split_once("##") else {
        return;
    };
    let selector = selector.trim();
    let has_host = !cosmetic.hosts.is_empty() || !cosmetic.entities.is_empty();
    let (kind, name, bare) = if is_bare_selector(selector, '.') {
        ("class", selector[1..].to_string(), true)
    } else if is_bare_selector(selector, '#') {
        ("id", selector[1..].to_string(), true)
    } else {
        ("", String::new(), false)
    };
    if bare {
        bump(metrics, "detectability_bare_selectors");
        if has_host {
            bump(metrics, "detectability_bare_host_scoped");
        } else {
            bump(metrics, "detectability_bare_generic");
        }
        if is_bait_name(&name) {
            bump(metrics, "detectability_bare_bait_name");
            if has_host {
                bump(metrics, "detectability_bare_bait_name_host_scoped");
            } else {
                bump(metrics, "detectability_bare_bait_name_generic");
            }
        }
    }

    // Track bare-vs-guarded collisions per host scope (or generic scope).
    let scope = if has_host {
        cosmetic.hosts.first().cloned().unwrap_or_default()
    } else {
        String::new()
    };
    if bare {
        let entry = bare_guarded
            .entry((scope, kind, name.clone()))
            .or_insert((false, false));
        entry.0 = true;
        return;
    }
    let Some((guard_kind, base)) = guarded_base(selector) else {
        return;
    };
    let entry = bare_guarded
        .entry((scope, guard_kind, base))
        .or_insert((false, false));
    entry.1 = true;
}

fn is_bare_selector(selector: &str, prefix: char) -> bool {
    let mut chars = selector.chars();
    chars.next() == Some(prefix)
        && selector.len() > 1
        && !selector.contains(':')
        && !selector.contains('[')
        && !selector.contains(' ')
        && !selector.contains(',')
        && (prefix != '.' || !selector.contains('#'))
        && (prefix != '#' || !selector.contains('.'))
}

fn guarded_base(selector: &str) -> Option<(&'static str, String)> {
    if !selector.contains(":not(") {
        return None;
    }
    let (kind, rest) = if let Some(rest) = selector.strip_prefix('.') {
        ("class", rest)
    } else if let Some(rest) = selector.strip_prefix('#') {
        ("id", rest)
    } else {
        return None;
    };
    let end = rest.find([':', '[', ' ', ',']).unwrap_or(rest.len());
    let base = &rest[..end];
    if base.is_empty() {
        None
    } else {
        Some((kind, base.to_string()))
    }
}

fn is_bait_name(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "ad",
        "ads",
        "advert",
        "advertisement",
        "banner",
        "adbox",
        "adwrap",
        "adunit",
        "ad-slot",
        "ad_slot",
        "adslot",
        "ad_space",
        "adspace",
        "google-ad",
        "adsbygoogle",
        "textad",
        "textads",
    ];
    let lower = name.to_ascii_lowercase();
    PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::{
        census_detectability, census_option_semantics, census_plain_image_hosts, census_to_options,
    };
    use model::util::EngineIndexClass;
    use model::{CosmeticPayload, CosmeticRule};
    use std::collections::BTreeMap;

    #[test]
    fn census_detects_broad_only_and_negative_only_to_options() {
        let mut metrics = BTreeMap::new();
        census_to_options(
            "||ads.example^$to=com|org",
            EngineIndexClass::Pattern,
            &mut metrics,
        );
        census_to_options(
            "||ads.example^$to=~tracker.example",
            EngineIndexClass::Fallback,
            &mut metrics,
        );
        census_to_options(
            "||ads.example^$to=site.example|~other.example",
            EngineIndexClass::ToDomains,
            &mut metrics,
        );
        assert_eq!(metrics.get("census_to_rules"), Some(&3));
        assert_eq!(metrics.get("census_to_broad_only"), Some(&1));
        assert_eq!(metrics.get("census_to_negative_only"), Some(&1));
        assert_eq!(metrics.get("census_to_indexed"), Some(&1));
    }

    #[test]
    fn census_counts_option_semantics() {
        let mut metrics = BTreeMap::new();
        census_option_semantics(
            "||ads.example^$third-party,method=POST,domain=site.example",
            &mut metrics,
        );
        assert_eq!(metrics.get("census_opt_third_party"), Some(&1));
        assert_eq!(metrics.get("census_opt_method"), Some(&1));
        assert_eq!(metrics.get("census_opt_domain"), Some(&1));
        assert!(!metrics.contains_key("census_opt_first_party"));
    }

    #[test]
    fn census_counts_plain_image_hosts_and_rejects_lookalikes() {
        let mut metrics = BTreeMap::new();
        census_plain_image_hosts(
            "10002.connector-qa1.marketingcloudqaapis.com$image",
            &mut metrics,
        );
        census_plain_image_hosts("@@||ads.example^$image", &mut metrics);
        census_plain_image_hosts("||ads.example^$image", &mut metrics);
        census_plain_image_hosts("/ads-.*\\.example/$image", &mut metrics);
        census_plain_image_hosts("ads.example$image,third-party", &mut metrics);
        assert_eq!(metrics.get("census_plain_image_hosts"), Some(&1));
    }

    fn cosmetic(text: &str, host: Option<&str>) -> CosmeticRule {
        CosmeticRule {
            hosts: host.into_iter().map(str::to_string).collect(),
            not_hosts: Vec::new(),
            entities: Vec::new(),
            not_entities: Vec::new(),
            payload: CosmeticPayload::NativeCss(text.to_string()),
            selector_ops: Vec::new(),
            action: model::HideOrUnhide::Hide,
            action_detail: None,
            generic: host.is_none(),
            script_inject: false,
            permission: 0,
            text: text.to_string(),
            source_id: "s".to_string(),
            line_no: 1,
            dialect: model::Dialect::Ubo,
            source_trusted: false,
            source_permissions: 0,
            source_priority: 0,
            eligibility: model::Eligibility::Eligible,
            state: model::RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: Vec::new(),
        }
    }

    #[test]
    fn detectability_census_counts_bare_bait_and_collisions() {
        let mut metrics = BTreeMap::new();
        let mut collisions = std::collections::BTreeMap::new();
        census_detectability(&cosmetic("##.ad-slot", None), &mut metrics, &mut collisions);
        census_detectability(
            &cosmetic("##.ad-slot:not(.adsbox)", None),
            &mut metrics,
            &mut collisions,
        );
        census_detectability(
            &cosmetic("example.com##.banner", Some("example.com")),
            &mut metrics,
            &mut collisions,
        );
        census_detectability(&cosmetic("##.content", None), &mut metrics, &mut collisions);
        for (has_bare, has_guarded) in collisions.values() {
            if *has_bare && *has_guarded {
                super::bump(&mut metrics, "detectability_bare_guarded_collisions");
            }
        }
        assert_eq!(metrics.get("detectability_bare_selectors"), Some(&3));
        assert_eq!(metrics.get("detectability_bare_generic"), Some(&2));
        assert_eq!(metrics.get("detectability_bare_host_scoped"), Some(&1));
        assert_eq!(metrics.get("detectability_bare_bait_name"), Some(&2));
        assert_eq!(
            metrics.get("detectability_bare_bait_name_generic"),
            Some(&1)
        );
        assert_eq!(
            metrics.get("detectability_bare_bait_name_host_scoped"),
            Some(&1)
        );
        assert_eq!(
            metrics.get("detectability_bare_guarded_collisions"),
            Some(&1)
        );
    }
}
