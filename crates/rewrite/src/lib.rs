//! Conservative rewrite catalog with structural, reparse, and differential checks.
mod annoyances;

use crate::annoyances::rewrite_annoyances;
use adblock::{
    filters::network::NetworkFilterMask as Mask,
    lists::{FilterFormat, ParseOptions, parse_filter},
    resources::PermissionMask,
};
use anyhow::Result;
use model::equivalence::{cosmetic_equivalence, network_equivalence};
use model::{
    Config, CosmeticPayload, Eligibility, EngineId, NetworkRule, Origin, RewriteId, RewriteReceipt,
    Rule, RuleState,
    util::{
        EngineIndexClass, canonical_network_text, engine_index_class, sha256_hex,
        unescape_literal_body,
    },
};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone)]
pub struct RewriteResult {
    pub rules: Vec<Rule>,
    pub receipts: Vec<RewriteReceipt>,
}

#[must_use = "ignoring rewrite result silently drops rewritten rules"]
pub fn rewrite(rules: Vec<Rule>, config: &Config) -> Result<RewriteResult> {
    let mut rules = rules;
    let mut receipts = Vec::new();
    let badfilter_targets: HashSet<EngineId> = rules
        .iter()
        .filter_map(|rule| match rule {
            Rule::Network(network) if network.is_badfilter => Some(network.engine_id),
            _ => None,
        })
        .collect();

    if config.rewrite_enabled("type_union") {
        rewrite_network(
            &mut rules,
            config,
            "type_union",
            &badfilter_targets,
            &mut receipts,
        )?;
    }
    if config.rewrite_enabled("domain_union") {
        rewrite_network(
            &mut rules,
            config,
            "domain_union",
            &badfilter_targets,
            &mut receipts,
        )?;
    }
    if config.rewrite_enabled("exception_type_union") {
        rewrite_network(
            &mut rules,
            config,
            "exception_type_union",
            &badfilter_targets,
            &mut receipts,
        )?;
    }
    if config.rewrite_enabled("exception_domain_union") {
        rewrite_network(
            &mut rules,
            config,
            "exception_domain_union",
            &badfilter_targets,
            &mut receipts,
        )?;
    }
    if config.rewrite_enabled("to_domain_union") {
        rewrite_network(
            &mut rules,
            config,
            "to_domain_union",
            &badfilter_targets,
            &mut receipts,
        )?;
    }
    if config.rewrite_enabled("cosmetic_host_union") {
        rewrite_cosmetic(&mut rules, config, &mut receipts)?;
    }
    // Annoyance rewriting: classify, normalize, and union cosmetic rules that target
    // UI elements users find intrusive (cookie banners, overlays, sticky headers, etc.).
    // Every rewrite is held to the engine differential equivalence gate.
    if config.rewrite_enabled("annoyance_normalize") {
        let cosmetic_rules: Vec<NetworkRule> = rules
            .iter()
            .filter_map(|rule| match rule {
                Rule::Network(network) if network.text.contains("##") => Some(network.clone()),
                _ => None,
            })
            .collect();
        if !cosmetic_rules.is_empty() {
            let result = rewrite_annoyances(&cosmetic_rules, config)?;
            // Rebuild rules: non-cosmetic rules + rewritten + passthrough (excluded are dropped)
            let mut new_rules: Vec<Rule> = rules
                .iter()
                .filter(|rule| !matches!(rule, Rule::Network(n) if n.text.contains("##")))
                .cloned()
                .collect();
            new_rules.extend(result.rewritten_rules);
            new_rules.extend(result.passthrough_rules);
            rules = new_rules;
            receipts.extend(result.receipts);
        }
    }
    // Exception mask subsumption: a broader exception (no type options, applies to all
    // request types) subsumes a narrower same-pattern exception with a type option
    // ($script, $image, etc.). Removes redundant exception rules while preserving
    // exception coverage. Verified engine-equivalent via reparse + differential check.
    if config.rewrite_enabled("exception_mask_subsumption") {
        rewrite_exception_mask_subsumption(&mut rules, &badfilter_targets, &mut receipts)?;
    }
    for family in [
        "mask_subsumption",
        "domain_subsumption",
        "hostname_subsumption",
        "pattern_subsumption",
    ] {
        if config.rewrite_enabled(family) {
            rewrite_subsumption(&mut rules, family, &badfilter_targets, &mut receipts)?;
        }
    }
    // Canonicalization runs last: its `Rewritten` state must not hide rules from the grouping and
    // subsumption passes above.
    if config.rewrite_enabled("network_canonicalization") {
        canonicalize_network(&mut rules, &badfilter_targets, &mut receipts)?;
    }
    // Canonicalization can make previously-distinct rules textually identical (e.g. alias
    // normalization). Drop exact duplicates that emerged, keeping the first occurrence.
    post_canonicalization_dedup(&mut rules);

    Ok(RewriteResult { rules, receipts })
}

/// Remove exact text duplicates that emerged after canonicalization made previously-distinct
/// rules textually identical. Keeps the first occurrence in deterministic order; no receipt is
/// emitted because this is deduplication, not a rewrite.
fn post_canonicalization_dedup(rules: &mut Vec<Rule>) {
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut origins: std::collections::BTreeMap<String, Vec<Origin>> =
        std::collections::BTreeMap::new();
    for rule in rules.iter() {
        origins
            .entry(rule.text().to_string())
            .or_default()
            .extend(rule.provenance().iter().cloned());
    }
    rules.retain(|rule| seen.insert(rule.text().to_string()));
    for rule in rules.iter_mut() {
        if let Some(origins) = origins.get(rule.text()) {
            merge_provenance_into(rule, origins);
        }
    }
}

/// D3/D4: normalize option aliases and ordering before the union passes. Every change is held to
/// reparse equality and engine differential equivalence, and badfilter rules remain barriers.
fn canonicalize_network(
    rules: &mut [Rule],
    badfilter_targets: &HashSet<EngineId>,
    receipts: &mut Vec<RewriteReceipt>,
) -> Result<()> {
    let mut planned: Vec<(usize, String, String)> = Vec::new();
    for (index, rule) in rules.iter().enumerate() {
        let Rule::Network(network) = rule else {
            continue;
        };
        if network.is_badfilter
            || badfilter_targets.contains(&network.engine_id)
            || network.eligibility != Eligibility::Eligible
            || network.state != RuleState::Active
        {
            continue;
        }
        let Some(candidate) = canonical_network_text(&network.text) else {
            continue;
        };
        if candidate == network.text || !reparse_matches(network, &candidate) {
            continue;
        }
        planned.push((index, network.text.clone(), candidate));
    }

    for (index, before, candidate) in planned {
        let permissions = match &rules[index] {
            Rule::Network(network) => network.source_permissions,
            Rule::Cosmetic(_) => unreachable!(),
        };
        if !network_equivalence(std::slice::from_ref(&before), &candidate, permissions)? {
            continue;
        }
        let id = format!(
            "network_canonicalization-{}",
            &sha256_hex(before.as_bytes())[..12]
        );
        let source_id = match &mut rules[index] {
            Rule::Network(network) => {
                network.text = candidate.clone();
                network.state = RuleState::Rewritten(RewriteId(id.clone()));
                network.source_id.clone()
            }
            Rule::Cosmetic(_) => unreachable!(),
        };
        receipts.push(RewriteReceipt {
            id,
            family: "network_canonicalization".to_string(),
            before: vec![before],
            after: candidate,
            source_id,
            checks: vec![
                "reparse-equal".to_string(),
                "engine-differential".to_string(),
                "golden-rule-postcondition".to_string(),
            ],
        });
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct NetworkIdentity {
    mask: u32,
    features: u32,
    hostname: Option<String>,
    body: String,
    domains: Vec<u64>,
    not_domains: Vec<u64>,
    to_domains: Vec<u64>,
    not_to_domains: Vec<u64>,
    modifier: Option<String>,
}

fn rule_identity(rule: &NetworkRule) -> Option<NetworkIdentity> {
    Some(NetworkIdentity {
        mask: rule.mask,
        features: rule.features,
        hostname: rule.hostname.clone(),
        body: unescape_literal_body(&rule.body)?,
        domains: rule.domain_hashes.clone(),
        not_domains: rule.not_domain_hashes.clone(),
        to_domains: rule.to_domain_hashes.clone(),
        not_to_domains: rule.not_to_domain_hashes.clone(),
        modifier: rule.modifier_option.clone(),
    })
}

fn filter_identity(filter: &adblock::filters::network::NetworkFilter) -> Option<NetworkIdentity> {
    Some(NetworkIdentity {
        mask: filter.mask.bits(),
        features: filter.features_mask.bits(),
        hostname: filter.hostname.as_deref().map(str::to_string),
        body: unescape_literal_body(&filter.filter.string_view().unwrap_or_default())?,
        domains: sorted(filter.opt_domains.as_deref()),
        not_domains: sorted(filter.opt_not_domains.as_deref()),
        to_domains: sorted(filter.opt_to_domains.as_deref()),
        not_to_domains: sorted(filter.opt_not_to_domains.as_deref()),
        modifier: filter.modifier_option.map(str::to_string),
    })
}

fn reparse_matches(original: &NetworkRule, candidate: &str) -> bool {
    let Ok(adblock::lists::ParsedLine::Network(filter)) = parse_filter(
        candidate,
        true,
        ParseOptions {
            format: FilterFormat::Standard,
            rule_types: Default::default(),
            permissions: PermissionMask::from_bits(original.source_permissions),
        },
    ) else {
        return false;
    };
    filter_identity(&filter) == rule_identity(original)
}

#[derive(Debug, Clone)]
struct OptionSplit {
    prefix: String,
    options: Vec<String>,
    is_exception: bool,
}

fn split_network_options(text: &str) -> Option<OptionSplit> {
    let is_exception = text.starts_with("@@");
    let body = if is_exception { &text[2..] } else { text };
    let (prefix, options) = body.rsplit_once('$')?;
    if prefix.contains('$') || options.is_empty() || options.contains('$') {
        return None;
    }
    Some(OptionSplit {
        prefix: prefix.to_string(),
        options: options.split(',').map(str::to_string).collect(),
        is_exception,
    })
}

const TYPE_OPTIONS: &[&str] = &[
    "script",
    "image",
    "stylesheet",
    "subdocument",
    "xmlhttprequest",
    "font",
    "media",
    "object",
    "ping",
    "websocket",
    "other",
];

/// Counts positive content-type options. Negated or valued type options are rejected because the
/// engine's mask union would not preserve their meaning.
fn type_option_count(options: &[String]) -> Option<usize> {
    let mut count = 0;
    for option in options {
        let key = option.split('=').next().unwrap_or("").to_ascii_lowercase();
        if TYPE_OPTIONS.contains(&key.as_str()) {
            if option.starts_with('~') || option.contains('=') {
                return None;
            }
            count += 1;
        } else if key.starts_with('~')
            && TYPE_OPTIONS.contains(&key[1..].to_ascii_lowercase().as_str())
        {
            return None;
        }
    }
    (count > 0).then_some(count)
}

/// Stable key for every option that a type union must keep byte-identical.
fn invariant_options_key(options: &[String]) -> String {
    let mut invariant: Vec<&str> = options
        .iter()
        .map(String::as_str)
        .filter(|option| {
            let key = option.split('=').next().unwrap_or("").to_ascii_lowercase();
            !TYPE_OPTIONS.contains(&key.as_str())
        })
        .collect();
    invariant.sort_unstable();
    invariant.join(",")
}

fn rewrite_network(
    rules: &mut Vec<Rule>,
    config: &Config,
    family: &str,
    badfilter_targets: &HashSet<EngineId>,
    receipts: &mut Vec<RewriteReceipt>,
) -> Result<()> {
    let mut groups: BTreeMap<(String, String), Vec<NetworkRule>> = BTreeMap::new();

    for rule in rules.iter() {
        let Rule::Network(network) = rule else {
            continue;
        };
        if network.is_badfilter
            || badfilter_targets.contains(&network.engine_id)
            || network.eligibility != Eligibility::Eligible
            || network.state != RuleState::Active
        {
            continue;
        }
        let Some(split) = split_network_options(&network.text) else {
            continue;
        };
        let accepted = match family {
            "type_union" | "exception_type_union" => {
                let is_exception = matches!(family, "exception_type_union");
                split.is_exception == is_exception && type_option_count(&split.options).is_some()
            }
            "domain_union" | "exception_domain_union" => {
                let is_exception = matches!(family, "exception_domain_union");
                split.is_exception == is_exception
                    && split.options.iter().all(|option| {
                        matches!(
                            option
                                .split('=')
                                .next()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .as_str(),
                            "domain" | "from"
                        ) && option.contains('=')
                            && (!is_exception || !option.contains('~'))
                    })
            }
            "to_domain_union" => {
                !split.is_exception
                    && split.options.iter().all(|option| {
                        option
                            .split('=')
                            .next()
                            .unwrap_or("")
                            .eq_ignore_ascii_case("to")
                            && option.contains('=')
                    })
            }
            _ => false,
        };
        if !accepted || split.options.is_empty() {
            continue;
        }

        let prefix_key = if split.is_exception {
            format!("@@{}", split.prefix)
        } else {
            split.prefix.clone()
        };
        let key = match family {
            "type_union" | "exception_type_union" => format!(
                "{}|{}|{}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{}|{}",
                prefix_key,
                network.mask
                    & !adblock::filters::network::NetworkFilterMask::FROM_NETWORK_TYPES.bits(),
                network.features,
                network.domain_hashes,
                network.not_domain_hashes,
                network.to_domain_hashes,
                network.not_to_domain_hashes,
                network.modifier_option,
                network.tag,
                network.source_permissions,
                invariant_options_key(&split.options),
            ),
            "domain_union" | "exception_domain_union" => format!(
                "{}|{}|{}|{:?}|{:?}|{:?}|{:?}|{}",
                prefix_key,
                network.mask,
                network.features,
                network.not_domain_hashes,
                network.to_domain_hashes,
                network.modifier_option,
                network.tag,
                network.source_permissions,
            ),
            "to_domain_union" => format!(
                "{}|{}|{}|{:?}|{:?}|{:?}|{:?}|{}",
                prefix_key,
                network.mask,
                network.features,
                network.domain_hashes,
                network.not_domain_hashes,
                network.modifier_option,
                network.tag,
                network.source_permissions,
            ),
            _ => unreachable!(),
        };
        groups
            .entry((key, family.to_string()))
            .or_default()
            .push(network.clone());
    }

    for ((_, family_name), group) in groups {
        if group.len() < 2 {
            continue;
        }
        let candidate = match build_network_candidate(&group, &family_name) {
            Some(candidate) => candidate,
            None => continue,
        };
        let debug = std::env::var_os("RUSTWARD_DEBUG_REWRITE").is_some();
        if debug {
            eprintln!(
                "[{family_name}] candidate={candidate} masks={:?}",
                group.iter().map(|rule| rule.mask).collect::<Vec<_>>()
            );
        }
        if !structural_check_network(&group, &family_name, &candidate) {
            if debug {
                eprintln!("[{family_name}] structural check failed");
            }
            continue;
        }
        let before: Vec<String> = group.iter().map(|rule| rule.text.clone()).collect();
        if !preserves_engine_index_class(&before, &candidate) {
            if debug {
                eprintln!("[{family_name}] index-class check failed");
            }
            continue;
        }
        if !network_equivalence(&before, &candidate, group[0].source_permissions)? {
            if debug {
                eprintln!("[{family_name}] engine equivalence failed");
            }
            continue;
        }
        let id = format!(
            "{family_name}-{}",
            &sha256_hex(before.join("||").as_bytes())[..12]
        );
        let representative = group
            .iter()
            .max_by_key(|rule| (rule.source_priority, std::cmp::Reverse(rule.text.len())))
            .cloned()
            .unwrap();
        let mut merged = representative;
        merged.text = candidate.clone();
        merged.provenance = group
            .iter()
            .flat_map(|rule| rule.provenance.iter().cloned())
            .collect();
        merged.provenance.sort_by(|a, b| {
            a.source_id
                .cmp(&b.source_id)
                .then(a.line_no.cmp(&b.line_no))
        });
        merged.state = RuleState::Rewritten(RewriteId(id.clone()));

        let before_texts: HashSet<&str> = group.iter().map(|rule| rule.text.as_str()).collect();
        rules.retain(|rule| match rule {
            Rule::Network(network) => !before_texts.contains(network.text.as_str()),
            _ => true,
        });
        rules.push(Rule::Network(merged));
        receipts.push(RewriteReceipt {
            id: id.clone(),
            family: family_name,
            before,
            after: candidate,
            source_id: group[0].source_id.clone(),
            checks: vec![
                "structural-equality".to_string(),
                "reparse-equal".to_string(),
                "index-class-preserved".to_string(),
                "engine-differential".to_string(),
                "golden-rule-postcondition".to_string(),
            ],
        });
    }
    let _ = config;
    Ok(())
}

/// R8/R10/R7: remove a strictly redundant rule when a broader sibling remains.
/// Every removal is still gated by the engine differential check.
fn rewrite_subsumption(
    rules: &mut Vec<Rule>,
    family: &str,
    badfilter_targets: &HashSet<EngineId>,
    receipts: &mut Vec<RewriteReceipt>,
) -> Result<()> {
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, rule) in rules.iter().enumerate() {
        let Rule::Network(network) = rule else {
            continue;
        };
        if network.is_badfilter
            || badfilter_targets.contains(&network.engine_id)
            || network.eligibility != Eligibility::Eligible
            || network.state != RuleState::Active
        {
            continue;
        }
        let key = match family {
            "mask_subsumption" => mask_subsumption_key(network),
            "domain_subsumption" => domain_subsumption_key(network),
            "hostname_subsumption" => hostname_subsumption_key(network),
            "pattern_subsumption" => pattern_subsumption_key(network),
            _ => continue,
        };
        groups.entry(key).or_default().push(index);
    }

    // removed index -> surviving subsuming index
    let mut removals: BTreeMap<usize, usize> = BTreeMap::new();
    for indices in groups.into_values() {
        match family {
            "mask_subsumption" => {
                let Some(broadest) = indices.iter().copied().max_by_key(|&index| {
                    (
                        network_at(rules, index).mask.count_ones(),
                        std::cmp::Reverse(index),
                    )
                }) else {
                    continue;
                };
                let broad = network_at(rules, broadest);
                for &index in &indices {
                    if index != broadest && mask_subsumes(broad, network_at(rules, index)) {
                        removals.insert(index, broadest);
                    }
                }
            }
            "domain_subsumption" => {
                let Some(global) = indices.iter().copied().find(|&index| {
                    let rule = network_at(rules, index);
                    rule.domains.is_empty() && rule.not_domains.is_empty()
                }) else {
                    continue;
                };
                for &index in &indices {
                    if index == global {
                        continue;
                    }
                    let rule = network_at(rules, index);
                    if !rule.domains.is_empty() || !rule.not_domains.is_empty() {
                        removals.insert(index, global);
                    }
                }
            }
            "hostname_subsumption" => {
                let by_host: BTreeMap<&str, usize> = indices
                    .iter()
                    .copied()
                    .filter_map(|index| {
                        network_at(rules, index)
                            .hostname
                            .as_deref()
                            .map(|host| (host, index))
                    })
                    .collect();
                for &index in &indices {
                    let rule = network_at(rules, index);
                    let Some(host) = rule.hostname.as_deref() else {
                        continue;
                    };
                    if host.is_empty() || host.contains('*') {
                        continue;
                    }
                    if let Some(subsumer) = host_ancestors(host)
                        .iter()
                        .filter_map(|ancestor| by_host.get(ancestor.as_str()).copied())
                        .find(|&subsumer| subsumer != index)
                    {
                        removals.insert(index, subsumer);
                    }
                }
            }
            "pattern_subsumption" => {
                let mut candidates: Vec<(String, usize)> = indices
                    .iter()
                    .copied()
                    .filter(|&index| is_plain_substring_rule(network_at(rules, index)))
                    .map(|index| (network_at(rules, index).body.clone(), index))
                    .collect();
                candidates.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));

                // Prefix direction: a shorter body ending at a separator matches every rule that
                // starts with it.
                for position in 0..candidates.len() {
                    let (broad_body, broad_index) = &candidates[position];
                    let mut descendant = position + 1;
                    while descendant < candidates.len()
                        && candidates[descendant].0.starts_with(broad_body)
                    {
                        let (narrow_body, narrow_index) = &candidates[descendant];
                        if plain_body_subsumes_prefix(broad_body, narrow_body) {
                            record_pattern_removal(
                                &mut removals,
                                rules,
                                *narrow_index,
                                *broad_index,
                            );
                        }
                        descendant += 1;
                    }
                }

                // Suffix direction: sort reversed bodies so descendants are contiguous, then apply
                // the mirrored separator check. This catches cases such as `example.com` making
                // `email.example.com` redundant without admitting label-prefix overblocking.
                let mut reversed: Vec<(String, usize)> = candidates
                    .iter()
                    .enumerate()
                    .map(|(candidate_index, (body, _))| {
                        (body.chars().rev().collect::<String>(), candidate_index)
                    })
                    .collect();
                reversed.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
                for position in 0..reversed.len() {
                    let (broad_reversed, broad_candidate_index) = &reversed[position];
                    let (broad_body, broad_index) = &candidates[*broad_candidate_index];
                    let mut descendant = position + 1;
                    while descendant < reversed.len()
                        && reversed[descendant].0.starts_with(broad_reversed)
                    {
                        let (_, narrow_candidate_index) = &reversed[descendant];
                        let (narrow_body, narrow_index) = &candidates[*narrow_candidate_index];
                        if plain_body_subsumes_suffix(broad_body, narrow_body) {
                            record_pattern_removal(
                                &mut removals,
                                rules,
                                *narrow_index,
                                *broad_index,
                            );
                        }
                        descendant += 1;
                    }
                }
            }
            _ => {}
        }
    }

    let mut verified: Vec<usize> = Vec::new();
    for (&removed, &subsumer) in &removals {
        let before = vec![
            network_at(rules, subsumer).text.clone(),
            network_at(rules, removed).text.clone(),
        ];
        let after = network_at(rules, subsumer).text.clone();
        let permissions = network_at(rules, subsumer).source_permissions;
        if !network_equivalence(&before, &after, permissions)? {
            continue;
        }
        let id = format!(
            "{family}-{}",
            &sha256_hex(before.join("||").as_bytes())[..12]
        );
        receipts.push(RewriteReceipt {
            id,
            family: family.to_string(),
            before,
            after,
            source_id: network_at(rules, subsumer).source_id.clone(),
            checks: vec![
                "structural-subsumption".to_string(),
                "reparse-equal".to_string(),
                "engine-differential".to_string(),
            ],
        });
        verified.push(removed);
    }

    let remove_set: HashSet<usize> = verified.into_iter().collect();
    if remove_set.is_empty() {
        return Ok(());
    }

    // A survivor may itself be removed by a broader rule. Resolve the final root first so every
    // removed origin reaches the rule that actually remains in the candidate.
    let mut subsumer_of: BTreeMap<usize, usize> = BTreeMap::new();
    for (removed, subsumer) in removals {
        subsumer_of.insert(removed, subsumer);
    }
    for removed in remove_set.iter().copied() {
        let mut root = removed;
        while let Some(&next) = subsumer_of.get(&root) {
            root = next;
        }
        let origins = rules[removed].provenance().to_vec();
        merge_provenance_into(&mut rules[root], &origins);
    }

    let mut remaining = Vec::with_capacity(rules.len() - remove_set.len());
    for (index, rule) in rules.drain(..).enumerate() {
        if !remove_set.contains(&index) {
            remaining.push(rule);
        }
    }
    *rules = remaining;
    Ok(())
}

/// R12: exception mask subsumption. A broader exception (no content-type options,
/// applies to all request types) subsumes a narrower same-pattern exception that carries
/// a positive type option ($script, $image, $stylesheet, ...). Both rules exempt matching
/// requests from blocking, so the broader exception makes the narrower one redundant.
///
/// Only applies to `@@` (exception) rules. Negated type options (`~script`) are kept
/// because they clear the default bit and change semantics. Every removal is verified
/// engine-equivalent via reparse + differential check and respects the $badfilter barrier.
fn rewrite_exception_mask_subsumption(
    rules: &mut Vec<Rule>,
    badfilter_targets: &HashSet<EngineId>,
    receipts: &mut Vec<RewriteReceipt>,
) -> Result<()> {
    // Group exception rules by all identity fields except mask, so rules that differ only
    // in their type options land in the same group.
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, rule) in rules.iter().enumerate() {
        let Rule::Network(network) = rule else {
            continue;
        };
        if !network.is_exception
            || network.is_badfilter
            || badfilter_targets.contains(&network.engine_id)
            || network.eligibility != Eligibility::Eligible
            || network.state != RuleState::Active
        {
            continue;
        }
        let key = exception_mask_subsumption_key(network);
        groups.entry(key).or_default().push(index);
    }

    // removed index -> surviving subsumer index
    let mut removals: BTreeMap<usize, usize> = BTreeMap::new();
    for indices in groups.into_values() {
        if indices.len() < 2 {
            continue;
        }
        // The engine's `check_cpt_allowed` requires the request's type bit to be present in
        // the filter's mask for both exceptions and blocking rules. More type/document bits
        // therefore means a broader exception, so try the most bits first.
        let mut sorted: Vec<usize> = indices;
        sorted.sort_by_key(|&index| {
            std::cmp::Reverse(
                (network_at(rules, index).mask & exception_subsumable_mask()).count_ones(),
            )
        });
        let broad_index = sorted[0];
        let broad = network_at(rules, broad_index);
        for &narrow_index in &sorted[1..] {
            let narrow = network_at(rules, narrow_index);
            if exception_mask_subsumes(broad, narrow) {
                removals.insert(narrow_index, broad_index);
            }
        }
    }

    let mut verified: Vec<usize> = Vec::new();
    for (&removed, &subsumer) in &removals {
        let before = vec![
            network_at(rules, subsumer).text.clone(),
            network_at(rules, removed).text.clone(),
        ];
        let after = network_at(rules, subsumer).text.clone();
        let permissions = network_at(rules, subsumer).source_permissions;
        if !network_equivalence(&before, &after, permissions)? {
            continue;
        }
        let id = format!(
            "exception_mask_subsumption-{}",
            &sha256_hex(before.join("||").as_bytes())[..12]
        );
        receipts.push(RewriteReceipt {
            id,
            family: "exception_mask_subsumption".to_string(),
            before,
            after,
            source_id: network_at(rules, subsumer).source_id.clone(),
            checks: vec![
                "structural-subsumption".to_string(),
                "reparse-equal".to_string(),
                "engine-differential".to_string(),
            ],
        });
        verified.push(removed);
    }

    let remove_set: HashSet<usize> = verified.iter().copied().collect();
    if remove_set.is_empty() {
        return Ok(());
    }

    // Transfer origins of removed rules to their verified survivors.
    let mut subsumer_of: BTreeMap<usize, usize> = BTreeMap::new();
    for &removed in &verified {
        if let Some(&subsumer) = removals.get(&removed) {
            subsumer_of.insert(removed, subsumer);
        }
    }
    for removed in remove_set.iter().copied() {
        let mut root = removed;
        while let Some(&next) = subsumer_of.get(&root) {
            root = next;
        }
        let origins = rules[removed].provenance().to_vec();
        merge_provenance_into(&mut rules[root], &origins);
    }

    let mut remaining = Vec::with_capacity(rules.len() - remove_set.len());
    for (index, rule) in rules.drain(..).enumerate() {
        if !remove_set.contains(&index) {
            remaining.push(rule);
        }
    }
    *rules = remaining;
    Ok(())
}

/// Grouping key for exception mask subsumption: all fields that must match except the
/// content-type mask. Rules with the same key differ only in type options.
fn exception_mask_subsumption_key(rule: &NetworkRule) -> String {
    subsumption_key(&[
        &rule.features,
        &rule.hostname,
        &rule.body,
        &rule.left_anchor,
        &rule.right_anchor,
        &rule.hostname_anchor,
        &rule.is_regex,
        &rule.is_complete_regex,
        &rule.is_hostname_regex,
        &rule.important,
        &rule.match_case,
        &rule.is_redirect,
        &rule.is_csp,
        &rule.is_removeparam,
        &rule.domains,
        &rule.not_domains,
        &rule.to_domains,
        &rule.not_to_domains,
        &rule.domain_hashes,
        &rule.not_domain_hashes,
        &rule.to_domain_hashes,
        &rule.not_to_domain_hashes,
        &rule.modifier_option,
        &rule.tag,
        &rule.source_permissions,
    ])
}

/// Type and document bits that control which requests an exception applies to. In the pinned
/// engine `check_cpt_allowed` always allows document requests for exceptions, so
/// `FROM_DOCUMENT` is inert on exception rules (and is set implicitly on `||host^` rules).
fn exception_subsumable_mask() -> u32 {
    Mask::FROM_NETWORK_TYPES.bits() | Mask::FROM_DOCUMENT.bits()
}

/// Returns true if `broad`'s mask subsumes `narrow`'s mask: `broad` has all of `narrow`'s
/// type/document bits plus possibly more, meaning `broad` exempts at least as many request
/// types as `narrow`. Negated type options clear bits from this set and are therefore handled by
/// the same check. All other mask bits (important, anchors, etc.) must match exactly.
fn exception_mask_subsumes(broad: &NetworkRule, narrow: &NetworkRule) -> bool {
    if broad.mask == narrow.mask {
        return false;
    }
    let subsumable = exception_subsumable_mask();
    let broad_type_bits = broad.mask & subsumable;
    let narrow_type_bits = narrow.mask & subsumable;
    if broad_type_bits & narrow_type_bits != narrow_type_bits {
        return false;
    }
    broad.mask & !subsumable == narrow.mask & !subsumable
}

fn network_at(rules: &[Rule], index: usize) -> &NetworkRule {
    match &rules[index] {
        Rule::Network(network) => network,
        Rule::Cosmetic(_) => unreachable!("subsumption groups contain network rules only"),
    }
}

/// Builds a deterministic grouping key from the fields that must be identical for two
/// rules to be subsumption candidates. Debug formatting is stable for these scalar and
/// vector fields, and avoids serde's 16-element tuple limit.
fn subsumption_key(fields: &[&dyn std::fmt::Debug]) -> String {
    fields
        .iter()
        .map(|field| format!("{field:?}"))
        .collect::<Vec<_>>()
        .join("\u{1f}")
}

fn mask_subsumption_key(rule: &NetworkRule) -> String {
    subsumption_key(&[
        &rule.features,
        &rule.hostname,
        &rule.body,
        &rule.left_anchor,
        &rule.right_anchor,
        &rule.hostname_anchor,
        &rule.is_regex,
        &rule.is_complete_regex,
        &rule.is_hostname_regex,
        &rule.is_exception,
        &rule.important,
        &rule.match_case,
        &rule.is_badfilter,
        &rule.is_redirect,
        &rule.is_csp,
        &rule.is_removeparam,
        &rule.is_generic_hide,
        &rule.domains,
        &rule.not_domains,
        &rule.to_domains,
        &rule.not_to_domains,
        &rule.domain_hashes,
        &rule.not_domain_hashes,
        &rule.to_domain_hashes,
        &rule.not_to_domain_hashes,
        &rule.modifier_option,
        &rule.tag,
        &rule.source_permissions,
    ])
}

fn domain_subsumption_key(rule: &NetworkRule) -> String {
    subsumption_key(&[
        &rule.mask,
        &rule.features,
        &rule.hostname,
        &rule.body,
        &rule.left_anchor,
        &rule.right_anchor,
        &rule.hostname_anchor,
        &rule.is_regex,
        &rule.is_complete_regex,
        &rule.is_hostname_regex,
        &rule.is_exception,
        &rule.important,
        &rule.match_case,
        &rule.is_badfilter,
        &rule.is_redirect,
        &rule.is_csp,
        &rule.is_removeparam,
        &rule.is_generic_hide,
        &rule.to_domains,
        &rule.not_to_domains,
        &rule.to_domain_hashes,
        &rule.not_to_domain_hashes,
        &rule.modifier_option,
        &rule.tag,
        &rule.source_permissions,
    ])
}

fn hostname_subsumption_key(rule: &NetworkRule) -> String {
    subsumption_key(&[
        &rule.mask,
        &rule.features,
        &rule.body,
        &rule.left_anchor,
        &rule.right_anchor,
        &rule.hostname_anchor,
        &rule.is_regex,
        &rule.is_complete_regex,
        &rule.is_hostname_regex,
        &rule.is_exception,
        &rule.important,
        &rule.match_case,
        &rule.is_badfilter,
        &rule.is_redirect,
        &rule.is_csp,
        &rule.is_removeparam,
        &rule.is_generic_hide,
        &rule.domains,
        &rule.not_domains,
        &rule.to_domains,
        &rule.not_to_domains,
        &rule.domain_hashes,
        &rule.not_domain_hashes,
        &rule.to_domain_hashes,
        &rule.not_to_domain_hashes,
        &rule.modifier_option,
        &rule.tag,
        &rule.source_permissions,
    ])
}

/// R9: group plain substring rules by every field except the body. Hostname, anchors, regex
/// flags, special modifiers, and badfilter/exception state must all match exactly.
fn pattern_subsumption_key(rule: &NetworkRule) -> String {
    subsumption_key(&[
        &rule.mask,
        &rule.features,
        &rule.hostname,
        &rule.left_anchor,
        &rule.right_anchor,
        &rule.hostname_anchor,
        &rule.is_regex,
        &rule.is_literal_boundary_regex,
        &rule.is_complete_regex,
        &rule.is_hostname_regex,
        &rule.is_exception,
        &rule.important,
        &rule.match_case,
        &rule.is_badfilter,
        &rule.is_redirect,
        &rule.is_csp,
        &rule.is_removeparam,
        &rule.is_generic_hide,
        &rule.domains,
        &rule.not_domains,
        &rule.to_domains,
        &rule.not_to_domains,
        &rule.domain_hashes,
        &rule.not_domain_hashes,
        &rule.to_domain_hashes,
        &rule.not_to_domain_hashes,
        &rule.modifier_option,
        &rule.tag,
        &rule.source_permissions,
    ])
}

fn is_plain_substring_rule(rule: &NetworkRule) -> bool {
    rule.body.len() >= 4
        && (rule.hostname.is_none()
            || (rule.hostname_anchor && rule.hostname.as_deref().is_some_and(|h| !h.contains('*'))))
        && !rule.left_anchor
        && !rule.right_anchor
        && !rule.is_regex
        && !rule.is_literal_boundary_regex
        && !rule.is_complete_regex
        && !rule.is_hostname_regex
        && !rule.is_exception
        && !rule.important
        && !rule.match_case
        && !rule.is_badfilter
        && !rule.is_redirect
        && !rule.is_csp
        && !rule.is_removeparam
        && !rule.is_generic_hide
        && !rule.body.chars().any(|c| matches!(c, '*' | '^' | '|'))
}

const SUBSUMPTION_SEPARATORS: &str = ".-_/?&=#:;+%@";

fn record_pattern_removal(
    removals: &mut BTreeMap<usize, usize>,
    rules: &[Rule],
    narrow_index: usize,
    broad_index: usize,
) {
    let chosen = removals.entry(narrow_index).or_insert(broad_index);
    if network_at(rules, *chosen).body.len() > network_at(rules, broad_index).body.len() {
        *chosen = broad_index;
    }
}

/// Prefix direction: `broad` must be a token-safe leading substring of `narrow`.
fn plain_body_subsumes_prefix(broad: &str, narrow: &str) -> bool {
    if broad == narrow
        || broad.len() < 4
        || !narrow.starts_with(broad)
        || narrow.len() == broad.len()
    {
        return false;
    }
    if broad.ends_with(|c: char| SUBSUMPTION_SEPARATORS.contains(c)) {
        return true;
    }
    narrow[broad.len()..]
        .chars()
        .next()
        .is_some_and(|c| SUBSUMPTION_SEPARATORS.contains(c))
}

/// Suffix direction: `broad` must be a token-safe trailing substring of `narrow`. A leading
/// separator in `broad` is itself a token boundary, so `".example.com"` safely subsumes
/// `"://www.example.com"` even though the character before the match is not a separator.
fn plain_body_subsumes_suffix(broad: &str, narrow: &str) -> bool {
    if broad == narrow || broad.len() < 4 || !narrow.ends_with(broad) || narrow.len() == broad.len()
    {
        return false;
    }
    if broad.starts_with(|c: char| SUBSUMPTION_SEPARATORS.contains(c)) {
        return true;
    }
    narrow[..narrow.len() - broad.len()]
        .chars()
        .next_back()
        .is_some_and(|c| SUBSUMPTION_SEPARATORS.contains(c))
}

const SUBSUMABLE_MASK: u32 = Mask::FROM_NETWORK_TYPES.bits()
    | Mask::FROM_DOCUMENT.bits()
    | Mask::FROM_HTTP.bits()
    | Mask::FROM_HTTPS.bits()
    | Mask::FROM_ANY_METHODS.bits()
    | Mask::THIRD_PARTY.bits()
    | Mask::FIRST_PARTY.bits();

fn mask_subsumes(broad: &NetworkRule, narrow: &NetworkRule) -> bool {
    if broad.mask == narrow.mask {
        return false;
    }
    let broad_bits = broad.mask & SUBSUMABLE_MASK;
    let narrow_bits = narrow.mask & SUBSUMABLE_MASK;
    broad_bits & narrow_bits == narrow_bits
        && broad.mask & !SUBSUMABLE_MASK == narrow.mask & !SUBSUMABLE_MASK
}

fn host_ancestors(host: &str) -> Vec<String> {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Vec::new();
    }
    let mut ancestors: Vec<String> = (1..labels.len())
        .filter(|&start| labels.len() - start >= 2)
        .map(|start| labels[start..].join("."))
        .collect();
    ancestors.sort_by_key(|ancestor| std::cmp::Reverse(ancestor.len()));
    ancestors
}

fn build_network_candidate(group: &[NetworkRule], family: &str) -> Option<String> {
    let first = split_network_options(&group[0].text)?;
    let mut before = Vec::new();
    for rule in group {
        let split = split_network_options(&rule.text)?;
        before.push(split);
    }
    let options = match family {
        "type_union" | "exception_type_union" => {
            let mut options: Vec<String> = before
                .iter()
                .flat_map(|split| split.options.iter().cloned())
                .collect();
            options.sort();
            options.dedup();
            options
        }
        "domain_union" | "exception_domain_union" | "to_domain_union" => {
            let key = if matches!(family, "domain_union" | "exception_domain_union") {
                "domain"
            } else {
                "to"
            };
            let mut values = Vec::new();
            for split in &before {
                for option in &split.options {
                    let value = option.split_once('=')?.1;
                    values.extend(value.split('|').map(str::to_string));
                }
            }
            values.sort();
            values.dedup();
            vec![format!("{}={}", key, values.join("|"))]
        }
        _ => return None,
    };
    let marker = if first.is_exception { "@@" } else { "" };
    Some(format!("{marker}{}${}", first.prefix, options.join(",")))
}

fn structural_check_network(group: &[NetworkRule], family: &str, candidate: &str) -> bool {
    let Ok(parsed) = adblock::lists::parse_filter(candidate, false, ParseOptions::default()) else {
        return false;
    };
    let adblock::lists::ParsedLine::Network(after) = parsed else {
        return false;
    };
    let first = &group[0];
    let expected_mask = if matches!(family, "type_union" | "exception_type_union") {
        group.iter().fold(0u32, |acc, rule| acc | rule.mask)
    } else {
        first.mask
    };
    if after.mask.bits() != expected_mask || after.features_mask.bits() != first.features {
        return false;
    }
    if after.hostname.as_deref() != first.hostname.as_deref()
        || after.filter.string_view().unwrap_or_default() != first.body
    {
        return false;
    }
    if after.modifier_option.map(str::to_string) != first.modifier_option {
        return false;
    }
    if matches!(family, "type_union" | "exception_type_union") {
        return sorted(after.opt_domains.as_deref()) == first.domain_hashes
            && sorted(after.opt_not_domains.as_deref()) == first.not_domain_hashes
            && sorted(after.opt_to_domains.as_deref()) == first.to_domain_hashes
            && sorted(after.opt_not_to_domains.as_deref()) == first.not_to_domain_hashes;
    }
    if matches!(family, "domain_union" | "exception_domain_union") {
        let mut expected: Vec<u64> = group
            .iter()
            .flat_map(|rule| rule.domain_hashes.iter().copied())
            .collect();
        expected.sort_unstable();
        expected.dedup();
        return sorted(after.opt_domains.as_deref()) == expected
            && sorted(after.opt_not_domains.as_deref()) == first.not_domain_hashes;
    }
    if family == "to_domain_union" {
        let mut expected: Vec<u64> = group
            .iter()
            .flat_map(|rule| rule.to_domain_hashes.iter().copied())
            .collect();
        expected.sort_unstable();
        expected.dedup();
        return sorted(after.opt_to_domains.as_deref()) == expected
            && sorted(after.opt_not_to_domains.as_deref()) == first.not_to_domain_hashes;
    }
    false
}

fn sorted(values: Option<&[u64]>) -> Vec<u64> {
    let mut values = values.unwrap_or_default().to_vec();
    values.sort_unstable();
    values
}

/// Rejects a union that would lose a selective engine token or fall into token-0.
///
/// The full token census lives in `verify::index`; this narrow gate compares the engine's bucket
/// *class* for the exact before/after texts. A single `$domain=` or `$to=` is a domain-map fast
/// path; a multi-value domain list can be promoted to a hostname/pattern token. Both are
/// selective, so `Domains`/`ToDomains` -> `Pattern` is allowed. Any other class change, any move
/// into `Fallback`, and any unparsable rule are rejected.
fn preserves_engine_index_class(before: &[String], candidate: &str) -> bool {
    let Some(after) = engine_index_class(candidate) else {
        return false;
    };
    let classes: Vec<EngineIndexClass> = before
        .iter()
        .filter_map(|text| engine_index_class(text))
        .collect();
    if classes.len() != before.len() || classes.is_empty() {
        return false;
    }
    if classes.contains(&EngineIndexClass::Fallback) {
        return classes
            .iter()
            .all(|class| *class == EngineIndexClass::Fallback)
            && after == EngineIndexClass::Fallback;
    }
    if after == EngineIndexClass::Fallback {
        return false;
    }
    classes.iter().all(|class| {
        matches!(
            (class, after),
            (EngineIndexClass::Pattern, EngineIndexClass::Pattern)
                | (EngineIndexClass::RemoveParam, EngineIndexClass::RemoveParam)
                | (EngineIndexClass::Domains, EngineIndexClass::Domains)
                | (EngineIndexClass::ToDomains, EngineIndexClass::ToDomains)
                | (EngineIndexClass::Domains, EngineIndexClass::Pattern)
                | (EngineIndexClass::ToDomains, EngineIndexClass::Pattern)
        )
    })
}

fn rewrite_cosmetic(
    rules: &mut Vec<Rule>,
    config: &Config,
    receipts: &mut Vec<RewriteReceipt>,
) -> Result<()> {
    let mut groups: BTreeMap<(String, u8), Vec<model::CosmeticRule>> = BTreeMap::new();
    for rule in rules.iter() {
        let Rule::Cosmetic(cosmetic) = rule else {
            continue;
        };
        if cosmetic.eligibility != Eligibility::Eligible
            || cosmetic.state != RuleState::Active
            || cosmetic.script_inject
            || cosmetic.action_detail.is_some()
            || cosmetic.action != model::HideOrUnhide::Hide
            || cosmetic.hosts.is_empty()
            || !cosmetic.not_hosts.is_empty()
            || !cosmetic.entities.is_empty()
            || !cosmetic.not_entities.is_empty()
        {
            continue;
        }
        let Some((_, separator, selector)) = split_cosmetic(&cosmetic.text) else {
            continue;
        };
        if separator != "##" {
            continue;
        }
        let payload_key = serde_json::to_string(&cosmetic.payload)?;
        groups
            .entry((
                format!("{payload_key}|{selector}|{:?}", cosmetic.selector_ops),
                cosmetic.source_permissions,
            ))
            .or_default()
            .push(cosmetic.clone());
    }

    for ((_, _), group) in groups {
        if group.len() < 2 {
            continue;
        }
        let selector = split_cosmetic(&group[0].text)
            .map(|(_, _, selector)| selector.to_string())
            .unwrap_or_default();
        let mut hosts: Vec<String> = group
            .iter()
            .flat_map(|rule| rule.hosts.iter().cloned())
            .collect();
        hosts.sort();
        hosts.dedup();
        let candidate = format!("{}##{}", hosts.join(","), selector);
        if !structural_check_cosmetic(&group, &candidate) {
            continue;
        }
        let before: Vec<String> = group.iter().map(|rule| rule.text.clone()).collect();
        if !cosmetic_equivalence(&before, &candidate, group[0].source_permissions)? {
            continue;
        }
        let id = format!(
            "cosmetic_host_union-{}",
            &sha256_hex(before.join("||").as_bytes())[..12]
        );
        let representative = group
            .iter()
            .max_by_key(|rule| (rule.source_priority, std::cmp::Reverse(rule.text.len())))
            .cloned()
            .unwrap();
        let mut merged = representative;
        merged.text = candidate.clone();
        merged.hosts = hosts;
        merged.provenance = group
            .iter()
            .flat_map(|rule| rule.provenance.iter().cloned())
            .collect();
        merged.state = RuleState::Rewritten(RewriteId(id.clone()));

        let before_texts: HashSet<&str> = group.iter().map(|rule| rule.text.as_str()).collect();
        rules.retain(|rule| match rule {
            Rule::Cosmetic(cosmetic) => !before_texts.contains(cosmetic.text.as_str()),
            _ => true,
        });
        rules.push(Rule::Cosmetic(merged));
        receipts.push(RewriteReceipt {
            id,
            family: "cosmetic_host_union".to_string(),
            before,
            after: candidate,
            source_id: group[0].source_id.clone(),
            checks: vec![
                "selector-equality".to_string(),
                "reparse-equal".to_string(),
                "engine-differential".to_string(),
            ],
        });
    }
    let _ = config;
    Ok(())
}

fn structural_check_cosmetic(group: &[model::CosmeticRule], candidate: &str) -> bool {
    let Ok(parsed) = adblock::lists::parse_filter(candidate, false, ParseOptions::default()) else {
        return false;
    };
    let adblock::lists::ParsedLine::Cosmetic(after) = parsed else {
        return false;
    };
    let first = &group[0];
    let mut expected_ops: Vec<u64> = group
        .iter()
        .flat_map(|rule| {
            rule.hosts
                .iter()
                .map(|host| adblock::utils::fast_hash(host))
        })
        .collect();
    expected_ops.sort_unstable();
    expected_ops.dedup();
    let mut actual_hosts: Vec<u64> = after.hostnames.clone().unwrap_or_default();
    actual_hosts.sort_unstable();
    if actual_hosts != expected_ops {
        return false;
    }
    if after.selector != group[0].selector_from_payload() {
        return false;
    }
    if after.mask.bits() != first.action_mask() {
        return false;
    }
    true
}

trait CosmeticCheckExt {
    fn selector_from_payload(&self) -> Vec<adblock::filters::cosmetic::CosmeticFilterOperator>;
    fn action_mask(&self) -> u8;
}

impl CosmeticCheckExt for model::CosmeticRule {
    fn selector_from_payload(&self) -> Vec<adblock::filters::cosmetic::CosmeticFilterOperator> {
        use adblock::filters::cosmetic::CosmeticFilterOperator;
        match &self.payload {
            CosmeticPayload::NativeCss(css) => {
                vec![CosmeticFilterOperator::CssSelector(css.clone())]
            }
            CosmeticPayload::LightProcedural { css, op } => match op {
                model::FastOperator::HasText(value) => vec![
                    CosmeticFilterOperator::CssSelector(css.clone()),
                    CosmeticFilterOperator::HasText(value.clone()),
                ],
                model::FastOperator::MatchesAttr(value) => vec![
                    CosmeticFilterOperator::CssSelector(css.clone()),
                    CosmeticFilterOperator::MatchesAttr(value.clone()),
                ],
            },
            CosmeticPayload::VettedScriptlet { .. } => Vec::new(),
            CosmeticPayload::SlowProcedural(_) => Vec::new(),
        }
    }

    fn action_mask(&self) -> u8 {
        match self.action {
            model::HideOrUnhide::Hide => 0,
            model::HideOrUnhide::Unhide => 1,
        }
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

fn merge_origins(existing: &[Origin], additional: &[Origin]) -> Vec<Origin> {
    let mut origins = existing.to_vec();
    for origin in additional {
        if !origins.contains(origin) {
            origins.push(origin.clone());
        }
    }
    origins.sort_by(|a, b| {
        a.source_id
            .cmp(&b.source_id)
            .then(a.line_no.cmp(&b.line_no))
            .then(a.text.cmp(&b.text))
    });
    origins
}

/// Transfer the upstream identities of removed rules onto their survivor.
///
/// Subsumption and duplicate elimination do not create a new rule text, so without this the
/// survivor carries only its own origin. A later typed exclusion (for example, index efficiency)
/// would prune that one baseline origin and leave the removed rules in the admitted baseline,
/// turning a safe rewrite into a false differential mismatch.
fn merge_provenance_into(rule: &mut Rule, additional: &[Origin]) {
    let merged = match rule {
        Rule::Network(network) => merge_origins(&network.provenance, additional),
        Rule::Cosmetic(cosmetic) => merge_origins(&cosmetic.provenance, additional),
    };
    match rule {
        Rule::Network(network) => network.provenance = merged,
        Rule::Cosmetic(cosmetic) => cosmetic.provenance = merged,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        exception_mask_subsumes, invariant_options_key, plain_body_subsumes_prefix,
        plain_body_subsumes_suffix, post_canonicalization_dedup, preserves_engine_index_class,
        rewrite_exception_mask_subsumption, rewrite_network, rewrite_subsumption,
        type_option_count,
    };
    use adblock::{
        filters::network::NetworkFilterMaskHelper,
        lists::{ParseOptions, parse_filter},
    };
    use model::{Dialect, Eligibility, EngineId, NetworkRule, Origin, Rule, RuleState};
    use std::collections::HashSet;

    fn plain_rule(text: &str, body: &str, id: u64, source_id: &str) -> Rule {
        Rule::Network(NetworkRule {
            engine_id: EngineId(id),
            mask: 0,
            features: 0,
            hostname: None,
            body: body.to_string(),
            left_anchor: false,
            right_anchor: false,
            hostname_anchor: false,
            is_regex: false,
            is_literal_boundary_regex: false,
            is_complete_regex: false,
            is_hostname_regex: false,
            is_exception: false,
            important: false,
            match_case: false,
            is_badfilter: false,
            is_redirect: false,
            is_csp: false,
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
            source_id: source_id.to_string(),
            line_no: 1,
            dialect: Dialect::Ubo,
            source_trusted: false,
            source_permissions: 0,
            source_priority: 0,
            eligibility: Eligibility::Eligible,
            state: RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: vec![Origin {
                source_id: source_id.to_string(),
                line_no: 1,
                text: text.to_string(),
            }],
        })
    }

    /// Builds an IR rule from the pinned engine parse so option hashes and mask bits match
    /// production inputs exactly. Used to probe zero-receipt rewrite families.
    fn parsed_rule(text: &str, id: u64) -> Rule {
        let adblock::lists::ParsedLine::Network(filter) =
            parse_filter(text, false, ParseOptions::default()).expect("parse network filter")
        else {
            panic!("expected a network filter: {text}");
        };
        let hash_all = |values: Option<Vec<u64>>| values.unwrap_or_default();
        Rule::Network(NetworkRule {
            engine_id: EngineId(id),
            mask: filter.mask.bits(),
            features: filter.features_mask.bits(),
            hostname: filter.hostname.as_deref().map(str::to_string),
            body: filter.filter.string_view().unwrap_or_default().to_string(),
            left_anchor: filter.is_left_anchor(),
            right_anchor: filter.is_right_anchor(),
            hostname_anchor: filter.is_hostname_anchor(),
            is_regex: filter.is_regex(),
            is_literal_boundary_regex: false,
            is_complete_regex: filter.is_complete_regex(),
            is_hostname_regex: filter
                .mask
                .contains(adblock::filters::network::NetworkFilterMask::IS_HOSTNAME_REGEX),
            is_exception: filter.is_exception(),
            important: filter.is_important(),
            match_case: filter.match_case(),
            is_badfilter: filter.is_badfilter(),
            is_redirect: filter.is_redirect(),
            is_csp: filter.is_csp(),
            is_removeparam: filter.is_removeparam(),
            is_generic_hide: filter.is_generic_hide(),
            domains: Vec::new(),
            not_domains: Vec::new(),
            to_domains: Vec::new(),
            not_to_domains: Vec::new(),
            domain_hashes: hash_all(filter.opt_domains),
            not_domain_hashes: hash_all(filter.opt_not_domains),
            to_domain_hashes: hash_all(filter.opt_to_domains),
            not_to_domain_hashes: hash_all(filter.opt_not_to_domains),
            modifier_option: filter.modifier_option.map(str::to_string),
            tag: None,
            text: text.to_string(),
            source_id: "fixture".to_string(),
            line_no: id as usize,
            dialect: Dialect::Ubo,
            source_trusted: false,
            source_permissions: 0,
            source_priority: 0,
            eligibility: Eligibility::Eligible,
            state: RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: vec![Origin {
                source_id: "fixture".to_string(),
                line_no: id as usize,
                text: text.to_string(),
            }],
        })
    }

    #[test]
    fn subsumption_transfers_removed_origin_to_survivor() {
        let mut rules = vec![
            plain_rule("/r?e=$image", "/r?e=", 1, "broad"),
            plain_rule(
                "/wizrocketmail.net/r?e=$image",
                "/wizrocketmail.net/r?e=",
                2,
                "narrow",
            ),
        ];
        let mut receipts = Vec::new();

        rewrite_subsumption(
            &mut rules,
            "pattern_subsumption",
            &HashSet::new(),
            &mut receipts,
        )
        .unwrap();

        assert_eq!(rules.len(), 1);
        assert!(
            rules[0]
                .provenance()
                .iter()
                .any(|origin| origin.source_id == "narrow"),
            "survivor must carry the subsumed rule's origin"
        );
    }

    #[test]
    fn post_canonical_dedup_keeps_all_origins() {
        let text = "||ads.example^$script,third-party";
        let mut rules = vec![
            plain_rule(text, "ads.example", 1, "source-a"),
            plain_rule(text, "ads.example", 2, "source-b"),
        ];

        post_canonicalization_dedup(&mut rules);

        assert_eq!(rules.len(), 1);
        let origins = rules[0].provenance();
        assert!(origins.iter().any(|origin| origin.source_id == "source-a"));
        assert!(origins.iter().any(|origin| origin.source_id == "source-b"));
    }

    #[test]
    fn type_union_keeps_invariant_options_and_rejects_negated_types() {
        assert_eq!(
            type_option_count(&["script".into(), "image".into()]),
            Some(2)
        );
        assert_eq!(
            invariant_options_key(&["script".into(), "third-party".into(), "image".into()]),
            "third-party"
        );
        assert_eq!(type_option_count(&["~script".into()]), None);
        assert_eq!(type_option_count(&["domain=a.example".into()]), None);
    }

    #[test]
    fn index_class_gate_rejects_fallback_downgrades() {
        let type_before = vec![
            "||ads.example^$script".to_string(),
            "||ads.example^$image".to_string(),
        ];
        assert!(preserves_engine_index_class(
            &type_before,
            "||ads.example^$image,script"
        ));
        assert!(!preserves_engine_index_class(
            &type_before,
            "*$image,script"
        ));

        let domain_before = vec![
            "*$domain=a.example".to_string(),
            "*$domain=b.example".to_string(),
        ];
        assert!(preserves_engine_index_class(
            &domain_before,
            "*$domain=a.example|b.example"
        ));
        assert!(!preserves_engine_index_class(
            &domain_before,
            "*$to=a.example|b.example"
        ));
        assert!(preserves_engine_index_class(
            &[
                "||tracker.example^$domain=a.example".to_string(),
                "||tracker.example^$domain=b.example".to_string(),
            ],
            "||tracker.example^$domain=a.example|b.example"
        ));

        let param_before = vec!["*$removeparam=utm_source".to_string()];
        assert!(preserves_engine_index_class(
            &param_before,
            "*$removeparam=utm_source"
        ));
        assert!(!preserves_engine_index_class(
            &param_before,
            "||ads.example^$removeparam=utm_source"
        ));
    }

    #[test]
    fn plain_body_prefix_subsumption_requires_a_separator_boundary() {
        assert!(plain_body_subsumes_prefix("ads.example", "ads.example.au"));
        assert!(plain_body_subsumes_prefix("ads.", "ads.example"));
        assert!(plain_body_subsumes_prefix(
            "ads-banner",
            "ads-banner/script"
        ));

        assert!(!plain_body_subsumes_prefix("ads", "adsense"));
        assert!(!plain_body_subsumes_prefix("ad", "ads.example"));
        assert!(!plain_body_subsumes_prefix("ads.example", "ads.example"));
        assert!(!plain_body_subsumes_prefix("ads.example", "other.example"));
    }

    #[test]
    fn plain_body_suffix_subsumption_requires_a_separator_boundary() {
        assert!(plain_body_subsumes_suffix(
            "ads.example",
            "email.ads.example"
        ));
        assert!(plain_body_subsumes_suffix(
            ".wattpad.com/et?",
            "://www.wattpad.com/et?"
        ));
        assert!(plain_body_subsumes_suffix("ads-", "banner-tracker-ads-"));

        assert!(!plain_body_subsumes_suffix("ads", "adsense"));
        assert!(!plain_body_subsumes_suffix(
            "ads.example",
            "otherads.example"
        ));
        assert!(!plain_body_subsumes_suffix("ads.example", "ads.example"));
        assert!(!plain_body_subsumes_suffix("ads.example", "ads.example.au"));
    }

    #[test]
    fn positive_party_options_are_not_inert() {
        // The engine starts with both THIRD_PARTY and FIRST_PARTY set, then a positive
        // `$third-party` clears FIRST_PARTY and `$first-party` clears THIRD_PARTY. Stripping
        // either option widens matching, so the differential gate must reject it.
        for original in [
            "||example.com^$third-party".to_string(),
            "||example.com^$first-party".to_string(),
        ] {
            assert!(
                !model::equivalence::network_equivalence(&[original], "||example.com^", 0).unwrap()
            );
        }
    }

    #[test]
    fn exception_mask_subsumes_broader_type_mask() {
        use adblock::filters::network::NetworkFilterMask as Mask;
        // Broad: @@||host^ (no type options = all types)
        let broad_mask = Mask::FROM_NETWORK_TYPES.bits()
            | Mask::FROM_HTTP.bits()
            | Mask::FROM_HTTPS.bits()
            | Mask::THIRD_PARTY.bits()
            | Mask::FIRST_PARTY.bits();
        // Narrow: @@||host^$script (only script type)
        let narrow_mask = Mask::FROM_SCRIPT.bits()
            | Mask::FROM_HTTP.bits()
            | Mask::FROM_HTTPS.bits()
            | Mask::THIRD_PARTY.bits()
            | Mask::FIRST_PARTY.bits();

        let broad = exception_rule("@@||host^", broad_mask, false, false, 1, "broad");
        let narrow = exception_rule("@@||host^$script", narrow_mask, false, false, 2, "narrow");
        assert!(exception_mask_subsumes(&broad, &narrow));
        assert!(!exception_mask_subsumes(&narrow, &broad));
        assert!(!exception_mask_subsumes(&broad, &broad));
    }

    #[test]
    fn exception_mask_subsumes_rejects_mismatched_non_type_bits() {
        use adblock::filters::network::NetworkFilterMask as Mask;
        let base_mask = Mask::FROM_NETWORK_TYPES.bits()
            | Mask::FROM_HTTP.bits()
            | Mask::FROM_HTTPS.bits()
            | Mask::THIRD_PARTY.bits()
            | Mask::FIRST_PARTY.bits();
        let broad = exception_rule(
            "@@||host^$important",
            base_mask | Mask::IS_IMPORTANT.bits(),
            true,
            false,
            1,
            "broad",
        );
        let narrow = exception_rule("@@||host^", base_mask, false, false, 2, "narrow");
        // Important bit differs in non-type bits → not subsumable.
        assert!(!exception_mask_subsumes(&broad, &narrow));
    }

    #[test]
    fn exception_mask_subsumes_keeps_negated_types() {
        use adblock::filters::network::NetworkFilterMask as Mask;
        // @@||host^$~script: clears the FROM_SCRIPT default bit
        let negated_mask = (Mask::FROM_NETWORK_TYPES.bits() & !Mask::FROM_SCRIPT.bits())
            | Mask::FROM_HTTP.bits()
            | Mask::FROM_HTTPS.bits()
            | Mask::THIRD_PARTY.bits()
            | Mask::FIRST_PARTY.bits();
        let base_mask = Mask::FROM_NETWORK_TYPES.bits()
            | Mask::FROM_HTTP.bits()
            | Mask::FROM_HTTPS.bits()
            | Mask::THIRD_PARTY.bits()
            | Mask::FIRST_PARTY.bits();

        let broad = exception_rule("@@||host^", base_mask, false, false, 1, "broad");
        let narrow = exception_rule("@@||host^$~script", negated_mask, false, false, 2, "narrow");
        // @@||host^ exempts all types including scripts; @@||host^$~script exempts all
        // types except scripts. The broader rule subsumes the narrower one for exceptions.
        assert!(exception_mask_subsumes(&broad, &narrow));
    }

    #[test]
    fn exception_mask_subsumes_rejects_narrow_has_type_broad_lacks() {
        use adblock::filters::network::NetworkFilterMask as Mask;
        // Broad: @@||host^$image (only image type)
        let broad_mask = Mask::FROM_IMAGE.bits()
            | Mask::FROM_HTTP.bits()
            | Mask::FROM_HTTPS.bits()
            | Mask::THIRD_PARTY.bits()
            | Mask::FIRST_PARTY.bits();
        // Narrow: @@||host^$script (only script type) - script is not in broad's types
        let narrow_mask = Mask::FROM_SCRIPT.bits()
            | Mask::FROM_HTTP.bits()
            | Mask::FROM_HTTPS.bits()
            | Mask::THIRD_PARTY.bits()
            | Mask::FIRST_PARTY.bits();

        let broad = exception_rule("@@||host^$image", broad_mask, false, false, 1, "broad");
        let narrow = exception_rule("@@||host^$script", narrow_mask, false, false, 2, "narrow");
        // Broad doesn't cover scripts, so it doesn't subsume a script-only exception.
        assert!(!exception_mask_subsumes(&broad, &narrow));
    }

    /// Builds a test NetworkRule for an exception (@@) rule with the given mask and important flag.
    fn exception_rule(
        text: &str,
        mask: u32,
        important: bool,
        is_removeparam: bool,
        id: u64,
        source_id: &str,
    ) -> NetworkRule {
        NetworkRule {
            engine_id: EngineId(id),
            mask,
            features: 0,
            hostname: Some("host".to_string()),
            body: "host".to_string(),
            left_anchor: false,
            right_anchor: true,
            hostname_anchor: true,
            is_regex: false,
            is_literal_boundary_regex: false,
            is_complete_regex: false,
            is_hostname_regex: false,
            is_exception: true,
            important,
            match_case: false,
            is_badfilter: false,
            is_redirect: false,
            is_csp: false,
            is_removeparam,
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
            source_id: source_id.to_string(),
            line_no: 1,
            dialect: Dialect::Ubo,
            source_trusted: false,
            source_permissions: 0,
            source_priority: 0,
            eligibility: Eligibility::Eligible,
            state: RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: vec![Origin {
                source_id: source_id.to_string(),
                line_no: 1,
                text: text.to_string(),
            }],
        }
    }

    #[test]
    fn exception_type_union_merges_compatible_exceptions_and_rejects_negated_lookalike() {
        let mut rules = vec![
            parsed_rule("@@||ads.example^$script,domain=site.example", 1),
            parsed_rule("@@||ads.example^$image,domain=site.example", 2),
            parsed_rule("@@||tracker.example^$~script", 3),
            parsed_rule("@@||tracker.example^$~image", 4),
        ];
        let config: model::Config = serde_json::from_str(
            r#"{"engine":{"profile":"desktop","adblock_version":"=0.13.7"},"output":{"path":"Rustward.txt"}}"#,
        )
        .expect("minimal test config");
        let mut receipts = Vec::new();
        rewrite_network(
            &mut rules,
            &config,
            "exception_type_union",
            &HashSet::new(),
            &mut receipts,
        )
        .unwrap();

        assert_eq!(receipts.len(), 1, "only the positive-type pair may union");
        assert_eq!(
            receipts[0].after,
            "@@||ads.example^$domain=site.example,image,script"
        );
        assert_eq!(rules.len(), 3);
    }

    #[test]
    fn to_domain_union_merges_pure_to_rules_and_rejects_mixed_options() {
        let mut rules = vec![
            parsed_rule("/api/widget/*$to=a.example", 1),
            parsed_rule("/api/widget/*$to=b.example", 2),
            parsed_rule("/api/mixed/*$to=a.example,script", 3),
            parsed_rule("/api/mixed/*$to=b.example,script", 4),
        ];
        let config: model::Config = serde_json::from_str(
            r#"{"engine":{"profile":"desktop","adblock_version":"=0.13.7"},"output":{"path":"Rustward.txt"}}"#,
        )
        .expect("minimal test config");
        let mut receipts = Vec::new();
        rewrite_network(
            &mut rules,
            &config,
            "to_domain_union",
            &HashSet::new(),
            &mut receipts,
        )
        .unwrap();

        assert_eq!(receipts.len(), 1, "mixed-option rules must not union");
        assert_eq!(receipts[0].after, "/api/widget/*$to=a.example|b.example");
        assert_eq!(rules.len(), 3);
    }

    #[test]
    fn exception_mask_subsumption_removes_narrow_type_exception() {
        let mut rules = vec![
            parsed_rule("@@||ads.example^", 1),
            parsed_rule("@@||ads.example^$script", 2),
        ];
        let mut receipts = Vec::new();
        rewrite_exception_mask_subsumption(&mut rules, &HashSet::new(), &mut receipts).unwrap();

        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].after, "@@||ads.example^");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].text(), "@@||ads.example^");
    }

    #[test]
    fn exception_mask_subsumption_rejects_disjoint_types_and_mismatched_non_type_bits() {
        let mut disjoint = vec![
            parsed_rule("@@||ads.example^$script", 1),
            parsed_rule("@@||ads.example^$image", 2),
        ];
        let mut receipts = Vec::new();
        rewrite_exception_mask_subsumption(&mut disjoint, &HashSet::new(), &mut receipts).unwrap();
        assert!(
            receipts.is_empty(),
            "neither narrow exception subsumes the other"
        );
        assert_eq!(disjoint.len(), 2);

        let mut mismatched = vec![
            parsed_rule("@@||ads.example^$important", 1),
            parsed_rule("@@||ads.example^$important,script", 2),
            parsed_rule("@@||ads.example^", 3),
        ];
        let mut receipts = Vec::new();
        rewrite_exception_mask_subsumption(&mut mismatched, &HashSet::new(), &mut receipts)
            .unwrap();
        assert_eq!(
            receipts.len(),
            1,
            "only the important exception with all type bits may subsume its narrow sibling"
        );
        assert_eq!(receipts[0].after, "@@||ads.example^$important");
    }
}
