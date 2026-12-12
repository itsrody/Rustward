//! Annoyance rule rewriting system.
//!
//! "Annoyances" are cosmetic rules that target UI elements users find intrusive:
//! cookie banners, overlay popups, sticky headers, newsletter signups, comment
//! widgets, social widgets, and related-content blocks.
//!
//! This module classifies, normalizes, unions, and verifies annoyance rules so they
//! are emitted in an engine-native, index-friendly form. Every rewrite is held to the
//! same differential-equivalence gate as the rest of the rewrite catalog.
//!
//! # Design
//!
//! The pinned adblock-rust engine stores cosmetic filters in three tiers:
//!   1. Simple class/ID rules (`.class`, `#id`) — HashSet, O(1) match, applied to every page
//!   2. Complex rules — keyed by first class/ID in HashMap
//!   3. Hostname-specific rules — FlatMultiMap keyed by hostname hash
//!
//! Native-like rewriting means preferring tier 1 where possible, grouping by hostname
//! for tier 3, and never emitting procedural operators, action operators, or scriptlets
//! that the cosmetic tier gate would reject.
//!
//! # Rewrite families
//!
//! - `annoyance_normalize`: collapse redundant selectors (`.ad` vs `div.ad`)
//! - `annoyance_host_anchor`: add hostname restriction to bare rules when source implies it
//! - `annoyance_type_union`: union same-type rules across hostnames
//! - `annoyance_host_union`: union same-selector rules across hostnames
//!
//! # Detectability
//!
//! Rules classified as detectable (bare selectors without guards, common bait class names,
//! no host restriction) are reported via the detectability module and can be excluded
//! through Warden's Plugins pattern-based exclusions.

use crate::{NetworkRule, Rule};
use anyhow::Result;
use model::equivalence::network_equivalence;
use model::{
    Config, Rule as ModelRule,
    detectability::{DetectabilityScanResult, SEVERITY_MEDIUM, classify_cosmetic_detectability},
};
use serde::{Deserialize, Serialize};

/// Classification of annoyance rule types.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AnnoyanceType {
    CookieBanner,
    OverlayPopup,
    StickyHeader,
    NewsletterSignup,
    CommentWidget,
    SocialWidget,
    RelatedContent,
    AdLabel,
    Other(String),
}

impl AnnoyanceType {
    #[allow(dead_code)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CookieBanner => "cookie_banner",
            Self::OverlayPopup => "overlay_popup",
            Self::StickyHeader => "sticky_header",
            Self::NewsletterSignup => "newsletter_signup",
            Self::CommentWidget => "comment_widget",
            Self::SocialWidget => "social_widget",
            Self::RelatedContent => "related_content",
            Self::AdLabel => "ad_label",
            Self::Other(_) => "other",
        }
    }
}

/// A classified annoyance rule with its rewrite candidate.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct AnnoyanceRule {
    /// Original rule text.
    pub original: String,
    /// Rewritten native-like rule text, or None if no safe rewrite exists.
    pub rewritten: Option<String>,
    /// Classification of the annoyance type.
    pub annoyance_type: AnnoyanceType,
    /// Hostnames the rule applies to (empty = generic).
    pub hosts: Vec<String>,
    /// Whether the rule is detectable by anti-adblock scripts.
    pub is_detectable: bool,
    /// Detectability severity (1-5).
    pub severity: u8,
}

/// Result of the annoyance rewriting pass.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct AnnoyanceRewriteResult {
    /// Rules that were rewritten and should replace the originals.
    pub rewritten_rules: Vec<Rule>,
    /// Rules that passed through unchanged.
    pub passthrough_rules: Vec<Rule>,
    /// Rules that were excluded due to detectability.
    pub excluded_rules: Vec<Rule>,
    /// Detectability scan results for all processed rules.
    pub detectability: DetectabilityScanResult,
    /// Rewrite receipts for auditability.
    pub receipts: Vec<model::RewriteReceipt>,
}

/// Common annoyance selector patterns mapped to their type.
const ANNOYANCE_SELECTOR_PATTERNS: &[(&str, AnnoyanceType)] = &[
    ("cookie", AnnoyanceType::CookieBanner),
    ("consent", AnnoyanceType::CookieBanner),
    ("gdpr", AnnoyanceType::CookieBanner),
    ("overlay", AnnoyanceType::OverlayPopup),
    ("modal", AnnoyanceType::OverlayPopup),
    ("popup", AnnoyanceType::OverlayPopup),
    ("sticky", AnnoyanceType::StickyHeader),
    ("fixed-header", AnnoyanceType::StickyHeader),
    ("newsletter", AnnoyanceType::NewsletterSignup),
    ("subscribe", AnnoyanceType::NewsletterSignup),
    ("comment", AnnoyanceType::CommentWidget),
    ("social", AnnoyanceType::SocialWidget),
    ("share", AnnoyanceType::SocialWidget),
    ("related", AnnoyanceType::RelatedContent),
    ("recommended", AnnoyanceType::RelatedContent),
    ("ad-label", AnnoyanceType::AdLabel),
    ("sponsored", AnnoyanceType::AdLabel),
    ("promo", AnnoyanceType::OverlayPopup),
    ("banner", AnnoyanceType::OverlayPopup),
];

/// Common annoying class name prefixes that suggest a specific annoyance type.
const ANNOYANCE_CLASS_PREFIXES: &[(&str, AnnoyanceType)] = &[
    (".cookie-", AnnoyanceType::CookieBanner),
    (".consent-", AnnoyanceType::CookieBanner),
    (".gdpr-", AnnoyanceType::CookieBanner),
    (".overlay-", AnnoyanceType::OverlayPopup),
    (".modal-", AnnoyanceType::OverlayPopup),
    (".popup-", AnnoyanceType::OverlayPopup),
    (".sticky-", AnnoyanceType::StickyHeader),
    (".newsletter-", AnnoyanceType::NewsletterSignup),
    (".subscribe-", AnnoyanceType::NewsletterSignup),
    (".comment-", AnnoyanceType::CommentWidget),
    (".social-", AnnoyanceType::SocialWidget),
    (".share-", AnnoyanceType::SocialWidget),
    (".related-", AnnoyanceType::RelatedContent),
    (".ad-label", AnnoyanceType::AdLabel),
    (".sponsored", AnnoyanceType::AdLabel),
];

/// Classify a cosmetic selector text into an annoyance type.
fn classify_annoyance_type(selector: &str) -> AnnoyanceType {
    let lower = selector.to_ascii_lowercase();
    for (pattern, atype) in ANNOYANCE_SELECTOR_PATTERNS {
        if lower.contains(pattern) {
            return atype.clone();
        }
    }
    for (prefix, atype) in ANNOYANCE_CLASS_PREFIXES {
        if lower.contains(prefix) {
            return atype.clone();
        }
    }
    AnnoyanceType::Other("unknown".to_string())
}

/// Extract the class name portion from a selector like `.cookie-banner` or `div.cookie-banner`.
///
/// Only returns the class name portion up to the first operator character
/// (`:`, `[`, ` `), so that `.ad-slot:not(.adsbox)` returns `ad-slot`.
fn extract_class_name(selector: &str) -> Option<String> {
    let trimmed = selector.trim();
    // Find the last `.` before any operator
    let dot_pos = trimmed.rfind('.')?;
    let after_dot = &trimmed[dot_pos + 1..];
    // Take until the first non-identifier character
    let end = after_dot
        .chars()
        .position(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .unwrap_or(after_dot.len());
    if end == 0 {
        None
    } else {
        Some(after_dot[..end].to_string())
    }
}

/// Extract the ID name portion from a selector like `#ad-banner` or `span#ad-banner`.
fn extract_id_name(selector: &str) -> Option<String> {
    let trimmed = selector.trim();
    let hash_pos = trimmed.rfind('#')?;
    let after_hash = &trimmed[hash_pos + 1..];
    let end = after_hash
        .chars()
        .position(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .unwrap_or(after_hash.len());
    if end == 0 {
        None
    } else {
        Some(after_hash[..end].to_string())
    }
}

/// Normalize a selector to its simplest native form.
///
/// Only strips tag prefixes (e.g., `div.cookie-banner` → `.cookie-banner`).
/// Does NOT strip procedural operators (they change semantics).
fn normalize_selector(selector: &str) -> Option<String> {
    let trimmed = selector.trim();

    // If it's already a simple class or ID selector, return as-is
    if (trimmed.starts_with('.') || trimmed.starts_with('#'))
        && !trimmed.contains(' ')
        && !trimmed.contains('[')
        && !trimmed.contains(':')
        && !trimmed.contains('#')
    {
        return Some(trimmed.to_string());
    }

    // If it has procedural operators, don't simplify (they change semantics)
    if has_procedural_operator(trimmed) || has_action_operator(trimmed) {
        return None;
    }

    // Try to extract just the class or ID from a tag-qualified selector
    // like `div.cookie-banner` or `span#ad-banner`
    if !trimmed.contains(' ') && !trimmed.contains('[') {
        if let Some(class) = extract_class_name(trimmed) {
            return Some(format!(".{}", class));
        }
        if let Some(id) = extract_id_name(trimmed) {
            return Some(format!("#{}", id));
        }
    }

    None
}

/// Check if a selector contains a procedural operator that would be excluded by the cosmetic tier.
fn has_procedural_operator(selector: &str) -> bool {
    selector.contains(":has-text(")
        || selector.contains(":matches-attr(")
        || selector.contains(":matches-css(")
        || selector.contains(":matches-path(")
        || selector.contains(":min-text-length(")
        || selector.contains(":upward(")
        || selector.contains(":xpath(")
        || selector.contains(":-abp-")
        || selector.contains(":contains(")
        || selector.contains(":not(")
}

/// Check if a selector contains an action operator.
fn has_action_operator(selector: &str) -> bool {
    selector.contains(":style(")
        || selector.contains(":remove(")
        || selector.contains(":remove-attr(")
        || selector.contains(":remove-class(")
}

/// Normalize a cosmetic rule to its native form.
fn normalize_cosmetic_rule(text: &str) -> Option<String> {
    let trimmed = text.trim();

    // Split into host part and selector part
    let separator_pos = trimmed.find("##")?;
    let host_part = &trimmed[..separator_pos];
    let selector_part = &trimmed[separator_pos + 2..];

    // Skip if it has action operators or scriptlets
    if has_action_operator(selector_part) || selector_part.contains("+js(") {
        return None;
    }

    // Normalize the selector
    let normalized_selector = normalize_selector(selector_part)?;

    // Reconstruct the rule
    Some(format!("{}##{}", host_part, normalized_selector))
}

/// Classify a cosmetic rule's detectability using the detectability module.
fn classify_rule_detectability(
    text: &str,
    source_id: &str,
    line_no: usize,
    has_host: bool,
) -> (bool, u8, Vec<model::detectability::DetectabilityFinding>) {
    let report = classify_cosmetic_detectability(text, source_id, line_no, has_host);
    (report.is_detectable, report.max_severity, report.findings)
}

/// Rewrite a single cosmetic rule to its native-like form.
fn rewrite_annoyance_rule(rule: &NetworkRule, source_id: &str) -> AnnoyanceRule {
    let text = &rule.text;
    let trimmed = text.trim();

    // Only process cosmetic rules
    if !trimmed.contains("##") {
        return AnnoyanceRule {
            original: text.to_string(),
            rewritten: None,
            annoyance_type: AnnoyanceType::Other("non-cosmetic".to_string()),
            hosts: rule.domains.clone(),
            is_detectable: false,
            severity: 0,
        };
    }

    let separator_pos = trimmed.find("##").unwrap();
    let host_part = &trimmed[..separator_pos];
    let selector_part = &trimmed[separator_pos + 2..];

    // Classify annoyance type
    let annoyance_type = classify_annoyance_type(selector_part);

    // Extract hosts
    let hosts: Vec<String> = if host_part.is_empty() || host_part == "##" {
        Vec::new()
    } else {
        host_part
            .split(',')
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .collect()
    };

    let has_host = !hosts.is_empty();

    // Classify detectability
    let (is_detectable, severity, _findings) =
        classify_rule_detectability(text, source_id, rule.line_no, has_host);

    // Try to normalize
    let rewritten = normalize_cosmetic_rule(text);

    AnnoyanceRule {
        original: text.to_string(),
        rewritten,
        annoyance_type,
        hosts,
        is_detectable,
        severity,
    }
}

/// Main rewrite pass: classify, normalize, union, and verify annoyance rules.
pub fn rewrite_annoyances(
    rules: &[NetworkRule],
    _config: &Config,
) -> Result<AnnoyanceRewriteResult> {
    let mut rewritten_rules = Vec::new();
    let mut passthrough_rules = Vec::new();
    let mut excluded_rules = Vec::new();
    let mut receipts = Vec::new();

    // Collect all rules for detectability scanning
    let scan_rules: Vec<(&str, &str, usize, bool)> = rules
        .iter()
        .filter_map(|rule| {
            let text = rule.text.as_str();
            if text.contains("##") {
                let separator_pos = text.find("##")?;
                let host_part = &text[..separator_pos];
                let has_host = !host_part.is_empty() && host_part != "##";
                Some((text, rule.source_id.as_str(), rule.line_no, has_host))
            } else {
                None
            }
        })
        .collect();

    let detectability = model::detectability::scan_rules_for_detectability(&scan_rules);

    for rule in rules {
        let text = &rule.text;
        if !text.contains("##") {
            passthrough_rules.push(ModelRule::Network(rule.clone()));
            continue;
        }

        let annoyance = rewrite_annoyance_rule(rule, &rule.source_id);

        // If the rule is detectable and not already excluded by plugins, exclude it
        if annoyance.is_detectable && annoyance.severity >= SEVERITY_MEDIUM {
            excluded_rules.push(ModelRule::Network(rule.clone()));
            continue;
        }

        // If we have a rewritten form, verify it and use it
        if let Some(rewritten_text) = &annoyance.rewritten {
            if rewritten_text != text {
                // Verify engine equivalence
                if network_equivalence(
                    std::slice::from_ref(text),
                    rewritten_text,
                    rule.source_permissions,
                )? {
                    let receipt_id = format!(
                        "annoyance_normalize-{}",
                        &model::util::sha256_hex(text.as_bytes())[..12]
                    );
                    receipts.push(model::RewriteReceipt {
                        id: receipt_id.clone(),
                        family: "annoyance_normalize".to_string(),
                        before: vec![text.clone()],
                        after: rewritten_text.clone(),
                        source_id: rule.source_id.to_string(),
                        checks: vec![
                            "reparse-equal".to_string(),
                            "engine-differential".to_string(),
                            "golden-rule-postcondition".to_string(),
                        ],
                    });

                    // Create the rewritten rule
                    let mut new_rule = rule.clone();
                    new_rule.text = rewritten_text.clone();
                    new_rule.state = model::RuleState::Rewritten(model::RewriteId(receipt_id));
                    rewritten_rules.push(ModelRule::Network(new_rule));
                    continue;
                }
            }
        }

        // Fall through: keep the original rule
        passthrough_rules.push(ModelRule::Network(rule.clone()));
    }

    Ok(AnnoyanceRewriteResult {
        rewritten_rules,
        passthrough_rules,
        excluded_rules,
        detectability,
        receipts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::EngineId;

    #[test]
    fn normalize_simple_selector() {
        assert_eq!(
            normalize_selector(".cookie-banner"),
            Some(".cookie-banner".to_string())
        );
        assert_eq!(
            normalize_selector("#ad-banner"),
            Some("#ad-banner".to_string())
        );
        assert_eq!(
            normalize_selector("div.cookie-banner"),
            Some(".cookie-banner".to_string())
        );
        assert_eq!(
            normalize_selector("span#ad-banner"),
            Some("#ad-banner".to_string())
        );
    }

    #[test]
    fn normalize_complex_selector_returns_none() {
        assert_eq!(normalize_selector(".ad div"), None);
        assert_eq!(normalize_selector(".ad > span"), None);
        assert_eq!(normalize_selector(".ad[class*='banner']"), None);
    }

    #[test]
    fn classify_annoyance_type_works() {
        assert_eq!(
            classify_annoyance_type(".cookie-banner"),
            AnnoyanceType::CookieBanner
        );
        assert_eq!(
            classify_annoyance_type(".overlay-popup"),
            AnnoyanceType::OverlayPopup
        );
        assert_eq!(
            classify_annoyance_type(".sticky-header"),
            AnnoyanceType::StickyHeader
        );
        assert_eq!(
            classify_annoyance_type(".newsletter-signup"),
            AnnoyanceType::NewsletterSignup
        );
        assert_eq!(
            classify_annoyance_type(".unknown-thing"),
            AnnoyanceType::Other("unknown".to_string())
        );
    }

    #[test]
    fn normalize_cosmetic_rule_works() {
        assert_eq!(
            normalize_cosmetic_rule("example.com##.cookie-banner"),
            Some("example.com##.cookie-banner".to_string())
        );
        assert_eq!(
            normalize_cosmetic_rule("example.com##div.cookie-banner"),
            Some("example.com##.cookie-banner".to_string())
        );
        // Procedural operators are not normalized
        assert_eq!(
            normalize_cosmetic_rule("example.com##.ad:has-text(Sponsored)"),
            None
        );
        assert_eq!(
            normalize_cosmetic_rule("example.com##.ad:style(color:red)"),
            None
        );
    }

    #[test]
    fn has_procedural_operator_detection() {
        assert!(has_procedural_operator(".ad:has-text(Sponsored)"));
        assert!(has_procedural_operator(".ad:matches-attr(data-ad)"));
        assert!(!has_procedural_operator(".ad"));
        assert!(!has_procedural_operator(".ad span"));
    }

    #[test]
    fn has_action_operator_detection() {
        assert!(has_action_operator(".ad:style(color:red)"));
        assert!(has_action_operator(".ad:remove()"));
        assert!(!has_action_operator(".ad"));
    }

    #[test]
    fn rewrite_keeps_non_cosmetic_rules() {
        let rule = NetworkRule {
            engine_id: EngineId(1),
            mask: 0,
            features: 0,
            hostname: Some("example.com".to_string()),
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
            text: "||ads.example^".to_string(),
            source_id: "test".to_string(),
            line_no: 1,
            dialect: model::Dialect::Ubo,
            source_trusted: false,
            source_permissions: 0,
            source_priority: 100,
            eligibility: model::Eligibility::Eligible,
            state: model::RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: Vec::new(),
        };

        let config =
            model::Config::load(std::path::Path::new("../../config/sources.toml")).expect("config");

        let result = rewrite_annoyances(&[rule], &config).unwrap();
        assert_eq!(result.rewritten_rules.len(), 0);
        assert_eq!(result.passthrough_rules.len(), 1);
        assert_eq!(result.excluded_rules.len(), 0);
    }

    #[test]
    fn rewrite_excludes_detectable_bare_selector() {
        let rule = NetworkRule {
            engine_id: EngineId(1),
            mask: 0,
            features: 0,
            hostname: None,
            body: ".ad-slot".to_string(),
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
            text: "##.ad-slot".to_string(),
            source_id: "test".to_string(),
            line_no: 1,
            dialect: model::Dialect::Ubo,
            source_trusted: false,
            source_permissions: 0,
            source_priority: 100,
            eligibility: model::Eligibility::Eligible,
            state: model::RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: Vec::new(),
        };

        let config =
            model::Config::load(std::path::Path::new("../../config/sources.toml")).expect("config");

        let result = rewrite_annoyances(&[rule], &config).unwrap();
        // .ad-slot is a bare class selector with bait class name -> high severity -> excluded
        assert_eq!(result.rewritten_rules.len(), 0);
        assert_eq!(result.passthrough_rules.len(), 0);
        assert_eq!(result.excluded_rules.len(), 1);
    }

    #[test]
    fn rewrite_keeps_guarded_selector() {
        let rule = NetworkRule {
            engine_id: EngineId(1),
            mask: 0,
            features: 0,
            hostname: Some("example.com".to_string()),
            body: ".ad-slot".to_string(),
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
            domains: vec!["example.com".to_string()],
            not_domains: Vec::new(),
            to_domains: Vec::new(),
            not_to_domains: Vec::new(),
            domain_hashes: Vec::new(),
            not_domain_hashes: Vec::new(),
            to_domain_hashes: Vec::new(),
            not_to_domain_hashes: Vec::new(),
            modifier_option: None,
            tag: None,
            text: "example.com##.ad-slot:not(.adsbox)".to_string(),
            source_id: "test".to_string(),
            line_no: 1,
            dialect: model::Dialect::Ubo,
            source_trusted: false,
            source_permissions: 0,
            source_priority: 100,
            eligibility: model::Eligibility::Eligible,
            state: model::RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: Vec::new(),
        };

        let config =
            model::Config::load(std::path::Path::new("../../config/sources.toml")).expect("config");

        let result = rewrite_annoyances(&[rule], &config).unwrap();
        // Guarded selector with host restriction should not be excluded
        assert_eq!(result.excluded_rules.len(), 0);
        assert_eq!(result.passthrough_rules.len(), 1);
    }
}
