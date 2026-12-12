//! Rule classification for the Rustward pipeline.
//!
//! Classifies parsed rules into engine-native categories:
//!   - Rule family: network vs cosmetic
//!   - Network type: blocking, exception, redirect, removeparam, CSP, generic-hide, tagged
//!   - Index class: single-domain, pattern-token, hostname, multi-domain, to-domain,
//!     remove-param, fallback
//!   - Cosmetic tier: native-CSS, light-procedural (has-text/matches-attr), action-operator,
//!     scriptlet
//!   - Detectability: bare-selector, no-host-restriction, bait-class-name,
//!     no-guard-operator
//!
//! All classifications are engine-native: they mirror how adblock-rust 0.13.7 internally
//! routes and indexes filters. No dialect emulation or intent bridges.

use anyhow::Result;
use model::{NetworkRule, Rule, detectability::DetectabilityFinding};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Classification of a rule's engine family.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleFamily {
    /// Network filtering rule (blocking, exception, redirect, etc.)
    Network,
    /// Cosmetic filtering rule (hide, unhide, procedural, scriptlet)
    Cosmetic,
}

/// Classification of a network rule's engine type.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum NetworkType {
    /// Blocking rule (default)
    Block,
    /// Exception rule (@@)
    Exception,
    /// Redirect rule ($redirect)
    Redirect,
    /// RemoveParam rule ($removeparam)
    RemoveParam,
    /// CSP rule ($csp)
    Csp,
    /// Generic hide rule ($generichide)
    GenericHide,
    /// Tagged rule ($tag)
    Tagged,
}

/// Classification of a network rule's engine index bucket.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum IndexClass {
    /// Single positive $domain= — most selective key
    SingleDomain,
    /// Pattern or hostname token
    PatternToken,
    /// Hostname token
    Hostname,
    /// Multi-domain $domain=
    MultiDomain,
    /// $to= destination
    ToDomain,
    /// $removeparam= name
    RemoveParam,
    /// No token — scanned from token-0 fallback
    Fallback,
}

/// Classification of a cosmetic rule's engine tier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum CosmeticTier {
    /// Native CSS hide/unhide selector
    NativeCss,
    /// Performance-confirmed procedural operator (has-text/matches-attr, literal arg)
    LightProcedural,
    /// Action operator (:style, :remove, etc.) — never admissible
    ActionOperator,
    /// Scriptlet injection (##+js) — fingerprintable, excluded as DETECTABLE_FORMAT
    ScriptletInjection,
}

/// Classification of a rule's detectability risk.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DetectabilityRisk {
    /// Bare cosmetic class selector (.class) with no :not() guard
    BareClassSelector,
    /// Bare cosmetic ID selector (#id) with no :not() guard
    BareIdSelector,
    /// Generic cosmetic rule with no hostname restriction
    GenericNoHostRestriction,
    /// Selector without :not() guard conditions
    NoGuardOperator,
    /// Selector uses a known bait class name (.ad, .ads, .advert, etc.)
    CommonBaitClassName,
    /// Scriptlet injection — directly fingerprintable
    ScriptletInjection,
    /// Action operator — mutates DOM in detectable ways
    ActionOperator,
    /// Other detectable pattern
    Other(String),
}

/// A fully classified rule, ready for rewrite and emit.
#[derive(Debug, Clone)]
pub struct ClassifiedRule {
    /// Original rule
    pub rule: Rule,
    /// Rule family
    pub family: RuleFamily,
    /// Network type (network rules only)
    pub network_type: Option<NetworkType>,
    /// Index class (network rules only)
    pub index_class: Option<IndexClass>,
    /// Cosmetic tier (cosmetic rules only)
    pub cosmetic_tier: Option<CosmeticTier>,
    /// Detectability findings
    pub detectability: Vec<DetectabilityFinding>,
    /// Whether the rule is detectable
    pub is_detectable: bool,
    /// Highest detectability severity
    pub max_severity: u8,
}

/// Result of classifying a batch of rules.
#[derive(Debug, Clone, Default)]
pub struct ClassificationReport {
    /// Total rules classified
    pub total_classified: usize,
    /// Network rules
    pub network_rules: usize,
    /// Cosmetic rules
    pub cosmetic_rules: usize,
    /// Rules by index class
    pub index_class_counts: BTreeMap<IndexClass, usize>,
    /// Rules by cosmetic tier
    pub cosmetic_tier_counts: BTreeMap<CosmeticTier, usize>,
    /// Detectable rules count
    pub detectable_count: usize,
    /// All detectability findings
    pub findings: Vec<DetectabilityFinding>,
    /// Whether the classification is clean (no detectable rules)
    pub is_clean: bool,
    /// Classified rules
    pub classified: Vec<ClassifiedRule>,
}

impl ClassificationReport {
    pub fn is_clean(&self) -> bool {
        self.detectable_count == 0
    }
}

/// Classify a single parsed rule.
pub fn classify_rule(rule: &Rule, source_id: &str) -> Result<ClassifiedRule> {
    match rule {
        Rule::Network(network) => classify_network_rule(network, source_id),
        Rule::Cosmetic(cosmetic) => classify_cosmetic_rule(cosmetic, source_id),
    }
}

/// Classify a network rule.
fn classify_network_rule(rule: &NetworkRule, _source_id: &str) -> Result<ClassifiedRule> {
    let family = RuleFamily::Network;

    let network_type = if rule.is_exception {
        NetworkType::Exception
    } else if rule.is_redirect {
        NetworkType::Redirect
    } else if rule.is_removeparam {
        NetworkType::RemoveParam
    } else if rule.is_csp {
        NetworkType::Csp
    } else if rule.is_generic_hide {
        NetworkType::GenericHide
    } else if rule.tag.is_some() {
        NetworkType::Tagged
    } else {
        NetworkType::Block
    };

    let index_class = classify_network_index(rule);

    let detectability = Vec::new(); // Network rules generally not detectable cosmetically

    let is_detectable = false;
    let max_severity = 0;

    Ok(ClassifiedRule {
        rule: Rule::Network(rule.clone()),
        family,
        network_type: Some(network_type),
        index_class: Some(index_class),
        cosmetic_tier: None,
        detectability,
        is_detectable,
        max_severity,
    })
}

/// Classify a network rule's engine index bucket.
fn classify_network_index(rule: &NetworkRule) -> IndexClass {
    // Single positive $domain= is most selective
    if rule.domains.len() == 1 && rule.not_domains.is_empty() {
        return IndexClass::SingleDomain;
    }

    // $removeparam= name
    if rule.is_removeparam {
        return IndexClass::RemoveParam;
    }

    // $to= destination
    if !rule.to_domains.is_empty() {
        return IndexClass::ToDomain;
    }

    // Multi-domain $domain=
    if rule.domains.len() > 1 {
        return IndexClass::MultiDomain;
    }

    // Hostname or pattern token
    if rule.hostname.as_deref().is_some_and(|h| !h.is_empty()) || !rule.body.is_empty() {
        return IndexClass::PatternToken;
    }

    // Fallback
    IndexClass::Fallback
}

/// Classify a cosmetic rule.
fn classify_cosmetic_rule(rule: &model::CosmeticRule, source_id: &str) -> Result<ClassifiedRule> {
    let family = RuleFamily::Cosmetic;

    let (cosmetic_tier, is_detectable, max_severity, detectability) =
        classify_cosmetic_tier(rule, source_id);

    Ok(ClassifiedRule {
        rule: Rule::Cosmetic(rule.clone()),
        family,
        network_type: None,
        index_class: None,
        cosmetic_tier: Some(cosmetic_tier),
        detectability,
        is_detectable,
        max_severity,
    })
}

/// Classify a cosmetic rule's engine tier and detectability.
fn classify_cosmetic_tier(
    rule: &model::CosmeticRule,
    source_id: &str,
) -> (
    CosmeticTier,
    bool,
    u8,
    Vec<model::detectability::DetectabilityFinding>,
) {
    let text = &rule.text;
    let has_host = !rule.hosts.is_empty() || !rule.entities.is_empty();

    // Classify by cosmetic tier
    let tier = if rule.script_inject {
        CosmeticTier::ScriptletInjection
    } else if rule.action_detail.is_some() {
        CosmeticTier::ActionOperator
    } else if matches!(
        rule.payload,
        model::CosmeticPayload::NativeCss(_)
            if rule.selector_ops == ["css-selector"]
    ) {
        CosmeticTier::NativeCss
    } else if matches!(rule.payload, model::CosmeticPayload::LightProcedural { .. }) {
        CosmeticTier::LightProcedural
    } else {
        CosmeticTier::ActionOperator
    };

    // Classify detectability using the detectability module
    let report = model::detectability::classify_cosmetic_detectability(
        text,
        source_id,
        rule.line_no,
        has_host,
    );

    (
        tier,
        report.is_detectable,
        report.max_severity,
        report.findings,
    )
}

/// Classify a batch of rules.
pub fn classify_rules(rules: &[Rule], source_id: &str) -> Result<ClassificationReport> {
    let mut classified: Vec<ClassifiedRule> = Vec::new();
    let mut network_rules = 0usize;
    let mut cosmetic_rules = 0usize;
    let mut index_class_counts: BTreeMap<IndexClass, usize> = BTreeMap::new();
    let mut cosmetic_tier_counts: BTreeMap<CosmeticTier, usize> = BTreeMap::new();
    let mut detectable_count = 0usize;
    let mut findings: Vec<DetectabilityFinding> = Vec::new();

    for rule in rules {
        let classified_rule = classify_rule(rule, source_id)?;
        classified.push(classified_rule.clone());

        match classified_rule.family {
            RuleFamily::Network => network_rules += 1,
            RuleFamily::Cosmetic => cosmetic_rules += 1,
        }

        if let Some(index_class) = &classified_rule.index_class {
            *index_class_counts.entry(index_class.clone()).or_insert(0) += 1;
        }

        if let Some(cosmetic_tier) = &classified_rule.cosmetic_tier {
            *cosmetic_tier_counts
                .entry(cosmetic_tier.clone())
                .or_insert(0) += 1;
        }

        if classified_rule.is_detectable {
            detectable_count += 1;
            findings.extend(classified_rule.detectability.clone());
        }
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity));

    Ok(ClassificationReport {
        total_classified: classified.len(),
        network_rules,
        cosmetic_rules,
        index_class_counts,
        cosmetic_tier_counts,
        detectable_count,
        findings,
        is_clean: detectable_count == 0,
        classified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::detectability::{DetectabilityClass, SEVERITY_MEDIUM};
    use model::{Dialect, EngineId};

    fn make_network_rule(text: &str, hostname: Option<&str>, domains: Vec<String>) -> Rule {
        Rule::Network(model::NetworkRule {
            engine_id: EngineId(1),
            mask: 0,
            features: 0,
            hostname: hostname.map(|s| s.to_string()),
            body: "ads.example".to_string(),
            left_anchor: true,
            right_anchor: true,
            hostname_anchor: true,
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
            domains,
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
            source_priority: 100,
            eligibility: model::Eligibility::Eligible,
            state: model::RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: Vec::new(),
        })
    }

    #[test]
    fn classify_single_domain_rule() {
        let rule = make_network_rule(
            "||ads.example^$domain=site.example",
            None,
            vec!["site.example".to_string()],
        );
        let classified = classify_rule(&rule, "test").unwrap();
        assert_eq!(classified.family, RuleFamily::Network);
        assert_eq!(classified.network_type, Some(NetworkType::Block));
        assert_eq!(classified.index_class, Some(IndexClass::SingleDomain));
        assert!(!classified.is_detectable);
    }

    #[test]
    fn classify_exception_rule() {
        let mut rule = make_network_rule("@@||ads.example^", None, vec![]);
        if let Rule::Network(n) = &mut rule {
            n.is_exception = true;
        }
        let classified = classify_rule(&rule, "test").unwrap();
        assert_eq!(classified.network_type, Some(NetworkType::Exception));
    }

    #[test]
    fn classify_redirect_rule() {
        let mut rule = make_network_rule("||ads.example^$redirect=noopjs", None, vec![]);
        if let Rule::Network(n) = &mut rule {
            n.is_redirect = true;
        }
        let classified = classify_rule(&rule, "test").unwrap();
        assert_eq!(classified.network_type, Some(NetworkType::Redirect));
    }

    #[test]
    fn classify_cosmetic_native_css() {
        let rule = Rule::Cosmetic(model::CosmeticRule {
            hosts: vec!["example.com".to_string()],
            not_hosts: Vec::new(),
            entities: Vec::new(),
            not_entities: Vec::new(),
            payload: model::CosmeticPayload::NativeCss(".content-main".to_string()),
            selector_ops: vec!["css-selector".to_string()],
            action: model::HideOrUnhide::Hide,
            action_detail: None,
            generic: false,
            script_inject: false,
            permission: 0,
            text: "example.com##.content-main".to_string(),
            source_id: "test".to_string(),
            line_no: 1,
            dialect: Dialect::Ubo,
            source_trusted: false,
            source_permissions: 0,
            source_priority: 100,
            eligibility: model::Eligibility::Eligible,
            state: model::RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: Vec::new(),
        });
        let classified = classify_rule(&rule, "test").unwrap();
        assert_eq!(classified.family, RuleFamily::Cosmetic);
        assert_eq!(classified.cosmetic_tier, Some(CosmeticTier::NativeCss));
        // Bare class selector is detectable even with host restriction
        assert!(classified.is_detectable);
        assert!(
            classified
                .detectability
                .iter()
                .any(|f| matches!(f.class, DetectabilityClass::BareClassSelector))
        );
    }

    #[test]
    fn classify_detectable_bare_selector() {
        let rule = Rule::Cosmetic(model::CosmeticRule {
            hosts: Vec::new(),
            not_hosts: Vec::new(),
            entities: Vec::new(),
            not_entities: Vec::new(),
            payload: model::CosmeticPayload::NativeCss(".ad-slot".to_string()),
            selector_ops: vec!["css-selector".to_string()],
            action: model::HideOrUnhide::Hide,
            action_detail: None,
            generic: true,
            script_inject: false,
            permission: 0,
            text: "##.ad-slot".to_string(),
            source_id: "test".to_string(),
            line_no: 1,
            dialect: Dialect::Ubo,
            source_trusted: false,
            source_permissions: 0,
            source_priority: 100,
            eligibility: model::Eligibility::Eligible,
            state: model::RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: Vec::new(),
        });
        let classified = classify_rule(&rule, "test").unwrap();
        assert!(classified.is_detectable);
        assert!(classified.max_severity >= SEVERITY_MEDIUM);
        assert!(
            classified
                .detectability
                .iter()
                .any(|f| matches!(f.class, DetectabilityClass::BareClassSelector))
        );
    }
}
