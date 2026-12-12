//! Detectability classification for Warden's Addons.
//!
//! A rule is "detectable" when a web page can probe for it to detect adblocker presence.
//! The primary detection vector is synthetic bait elements: a page creates a DOM element
//! with a bait class (e.g. `<div class="ad-slot adsbox">`) and checks whether computed
//! style `display:none` is applied. If a bare selector like `##.ad-slot` hides the bait,
//! the adblocker is detected.
//!
//! Guarded selectors (e.g. `##.ad-slot:not(.adsbox):not(.adsbygoogle)`) are not detectable
//! because the bait element carries guard classes that the `:not()` conditions exclude,
//! while real ad slots (without guard classes) are still hidden.
//!
//! This module classifies rules by detectability risk and provides pattern-based exclusion
//! matching that is more robust than exact-text comparison.

use serde::{Deserialize, Serialize};

/// Classification of why a rule is detectable by anti-adblock scripts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectabilityClass {
    /// Bare cosmetic class selector (`.classname`) with no `:not()` guard.
    /// Matches any element with that class on any page.
    BareClassSelector,
    /// Bare cosmetic ID selector (`#idname`) with no `:not()` guard.
    BareIdSelector,
    /// Generic cosmetic rule with no hostname restriction — applies to all pages.
    GenericNoHostRestriction,
    /// Selector without `:not()` guard conditions — vulnerable to bait elements.
    NoGuardOperator,
    /// Selector uses a known bait class name (`.ad`, `.ads`, `.advert`, `.banner`, etc.).
    CommonBaitClassName,
    /// Scriptlet injection — runs in page context and is directly fingerprintable.
    ScriptletInjection,
    /// Action operator (`:style`, `:remove`, etc.) — mutates DOM in detectable ways.
    ActionOperator,
    /// Procedural operator outside the performance-confirmed allowlist.
    UnconfirmedProceduralOperator,
    /// Other detectable pattern described in `detail`.
    Other(String),
}

impl DetectabilityClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BareClassSelector => "bare_class_selector",
            Self::BareIdSelector => "bare_id_selector",
            Self::GenericNoHostRestriction => "generic_no_host_restriction",
            Self::NoGuardOperator => "no_guard_operator",
            Self::CommonBaitClassName => "common_bait_class_name",
            Self::ScriptletInjection => "scriptlet_injection",
            Self::ActionOperator => "action_operator",
            Self::UnconfirmedProceduralOperator => "unconfirmed_procedural_operator",
            Self::Other(_) => "other",
        }
    }
}

/// A classified detectability finding for a specific rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectabilityFinding {
    /// The rule text that was classified.
    pub rule_text: String,
    /// The source where the rule originated.
    pub source_id: String,
    /// The line number in the source.
    pub line_no: usize,
    /// The detectability class.
    pub class: DetectabilityClass,
    /// Human-readable explanation.
    pub reason: String,
    /// Severity: 1 (low) to 5 (critical).
    pub severity: u8,
}

/// Result of classifying a rule's detectability.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DetectabilityReport {
    /// All findings, sorted by severity descending.
    pub findings: Vec<DetectabilityFinding>,
    /// Whether any finding was classified as detectable.
    pub is_detectable: bool,
    /// Highest severity across all findings (0 if none).
    pub max_severity: u8,
}

/// Known bait class name prefixes commonly used in anti-adblock detection scripts.
const BAIT_CLASS_PREFIXES: &[&str] = &[
    "ad",
    "ads",
    "advert",
    "advertisement",
    "banner",
    "adbox",
    "adwrap",
    "adwrap-",
    "adwrap_",
    "adunit",
    "adunit_",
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

/// Known bait ID name prefixes commonly used in anti-adblock detection scripts.
const BAIT_ID_PREFIXES: &[&str] = &[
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
    "google-ad",
    "adsbygoogle",
];

/// Known bait class names used as guard classes in detection bait elements.
/// These classes appear on synthetic bait elements to distinguish them from real ads.
#[allow(dead_code)]
const GUARD_CLASS_NAMES: &[&str] = &["adsbox", "adsbygoogle", "text-ad", "textads", "testAd"];

/// Severity levels for detectability findings.
pub const SEVERITY_INFO: u8 = 1;
pub const SEVERITY_LOW: u8 = 2;
pub const SEVERITY_MEDIUM: u8 = 3;
pub const SEVERITY_HIGH: u8 = 4;
pub const SEVERITY_CRITICAL: u8 = 5;

/// Classifies a cosmetic rule's detectability risk.
///
/// Examines the selector text, host restrictions, and operator types to determine
/// whether a page could probe this rule to detect adblocker presence.
pub fn classify_cosmetic_detectability(
    selector_text: &str,
    source_id: &str,
    line_no: usize,
    has_host_restriction: bool,
) -> DetectabilityReport {
    let mut findings = Vec::new();

    // Strip the host separator (`host##` or `##`) to isolate the selector for analysis.
    // Cosmetic rules come in the form `host##selector` or just `##selector`.
    let selector = strip_host_separator(selector_text);

    let trimmed = selector.trim();

    // Determine if this is a bare selector (no operators like :not(), :has(), etc.)
    let is_bare_class = is_bare_class_selector(trimmed);
    let is_bare_id = is_bare_id_selector(trimmed);
    let has_guard = has_guard_operator(trimmed);

    // Check for bare class selector (`.classname` with no operators).
    if is_bare_class {
        let class_name = extract_class_name(trimmed).unwrap_or_default();
        let is_bait = BAIT_CLASS_PREFIXES
            .iter()
            .any(|prefix| class_name.starts_with(prefix));

        findings.push(DetectabilityFinding {
            rule_text: selector_text.to_string(),
            source_id: source_id.to_string(),
            line_no,
            class: DetectabilityClass::BareClassSelector,
            reason: format!(
                "Bare class selector `.{}` matches any element with that class on any page; a page can create a synthetic bait element with this class and detect it being hidden.",
                class_name
            ),
            severity: if is_bait {
                SEVERITY_HIGH
            } else {
                SEVERITY_MEDIUM
            },
        });

        // Common bait class name check only applies to bare selectors.
        if is_bait {
            findings.push(DetectabilityFinding {
                rule_text: selector_text.to_string(),
                source_id: source_id.to_string(),
                line_no,
                class: DetectabilityClass::CommonBaitClassName,
                reason: format!(
                    "Class name `{}` matches known anti-adblock bait class prefixes; detection scripts commonly probe for elements with these classes.",
                    class_name
                ),
                severity: SEVERITY_HIGH,
            });
        }

        // No guard operator check only applies to bare selectors.
        if !has_guard {
            findings.push(DetectabilityFinding {
                rule_text: selector_text.to_string(),
                source_id: source_id.to_string(),
                line_no,
                class: DetectabilityClass::NoGuardOperator,
                reason: "Selector lacks `:not()` guard conditions; a bait element with guard classes can distinguish this rule from guarded variants."
                    .to_string(),
                severity: SEVERITY_MEDIUM,
            });
        }
    }

    // Check for bare ID selector (`#idname` with no operators).
    if is_bare_id {
        let id_name = extract_id_name(trimmed).unwrap_or_default();
        let is_bait = BAIT_ID_PREFIXES
            .iter()
            .any(|prefix| id_name.starts_with(prefix));

        findings.push(DetectabilityFinding {
            rule_text: selector_text.to_string(),
            source_id: source_id.to_string(),
            line_no,
            class: DetectabilityClass::BareIdSelector,
            reason: format!(
                "Bare ID selector `#{}` matches any element with that ID on any page; a page can create a synthetic bait element with this ID and detect it being hidden.",
                id_name
            ),
            severity: if is_bait {
                SEVERITY_HIGH
            } else {
                SEVERITY_MEDIUM
            },
        });
    }

    // Check for no host restriction (generic rule applies everywhere)
    if !has_host_restriction {
        findings.push(DetectabilityFinding {
            rule_text: selector_text.to_string(),
            source_id: source_id.to_string(),
            line_no,
            class: DetectabilityClass::GenericNoHostRestriction,
            reason: "Generic rule with no hostname restriction applies to all pages, making it detectable on any site that probes for it."
                .to_string(),
            severity: SEVERITY_MEDIUM,
        });
    }

    let is_detectable = !findings.is_empty();
    let max_severity = findings.iter().map(|f| f.severity).max().unwrap_or(0);

    // Sort findings by severity descending
    findings.sort_by(|a, b| b.severity.cmp(&a.severity));

    DetectabilityReport {
        findings,
        is_detectable,
        max_severity,
    }
}

/// Checks if a selector is a bare class selector (`.classname` with no operators).
fn is_bare_class_selector(selector: &str) -> bool {
    let trimmed = selector.trim();
    // Must start with `.` and not contain `:`, `[`, `#`, or space (which would make it complex)
    trimmed.starts_with('.')
        && !trimmed.contains(':')
        && !trimmed.contains('[')
        && !trimmed.contains('#')
        && !trimmed.contains(' ')
        && trimmed.len() > 1
}

/// Checks if a selector is a bare ID selector (`#idname` with no operators).
fn is_bare_id_selector(selector: &str) -> bool {
    let trimmed = selector.trim();
    trimmed.starts_with('#')
        && !trimmed.contains(':')
        && !trimmed.contains('.')
        && !trimmed.contains('[')
        && !trimmed.contains(' ')
        && trimmed.len() > 1
}

/// Checks if a selector has `:not()` guard conditions.
fn has_guard_operator(selector: &str) -> bool {
    selector.contains(":not(")
}

/// Extracts the class name from `.classname`.
///
/// Only returns the class name portion up to the first operator character
/// (`:`, `[`, ` `), so that `.ad-slot:not(.adsbox)` returns `ad-slot`.
fn extract_class_name(selector: &str) -> Option<String> {
    let rest = selector.trim().strip_prefix('.')?;
    // Find the first operator character that ends the class name
    let end = rest
        .chars()
        .position(|c| c == ':' || c == '[' || c == ' ' || c == ',')
        .unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

/// Extracts the ID name from `#idname`.
fn extract_id_name(selector: &str) -> Option<String> {
    selector.trim().strip_prefix('#').map(|s| s.to_string())
}

/// Strips the host separator from cosmetic rule text.
///
/// Cosmetic rules come in the form `host##selector` or just `##selector`.
/// This returns just the `selector` portion for detectability analysis.
fn strip_host_separator(text: &str) -> &str {
    text.find("##").map(|idx| &text[idx + 2..]).unwrap_or(text)
}

/// Pattern-based exclusion matching, more robust than exact-text comparison.
///
/// Supports five match modes:
/// - `Exact` — exact text match (case-sensitive, whitespace-trimmed)
/// - `Prefix` — rule text starts with the pattern
/// - `Suffix` — rule text ends with the pattern
/// - `Contains` — rule text contains the pattern anywhere
/// - `Regex` — pattern is a regular expression (must be valid)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionMatchMode {
    #[default]
    Exact,
    Prefix,
    Suffix,
    Contains,
    Regex,
}

impl ExclusionMatchMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Prefix => "prefix",
            Self::Suffix => "suffix",
            Self::Contains => "contains",
            Self::Regex => "regex",
        }
    }

    /// Checks whether this match mode matches the given text against the stored pattern.
    pub fn matches_pattern(&self, pattern: &str, text: &str) -> bool {
        let trimmed = text.trim();
        match self {
            Self::Exact => trimmed == pattern,
            Self::Prefix => trimmed.starts_with(pattern),
            Self::Suffix => trimmed.ends_with(pattern),
            Self::Contains => trimmed.contains(pattern),
            Self::Regex => regex::Regex::new(pattern)
                .map(|re| re.is_match(trimmed))
                .unwrap_or(false),
        }
    }
}

/// A structured exclusion rule that can match by pattern rather than exact text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExclusionPattern {
    /// The pattern to match against rule text.
    pub pattern: String,
    /// How to match the pattern against rule text.
    #[serde(default)]
    pub mode: ExclusionMatchMode,
    /// Optional source IDs to restrict the match to.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Optional reason for the exclusion.
    #[serde(default)]
    pub reason: Option<String>,
    /// Fail the build when no upstream rule matches (default: true).
    #[serde(default = "default_true")]
    pub require_match: bool,
    /// Detectability class to record when this exclusion is applied.
    #[serde(default)]
    pub detectability_class: Option<DetectabilityClass>,
    /// Severity of the detectability finding (1-5).
    #[serde(default = "default_medium_severity")]
    pub severity: u8,
}

fn default_true() -> bool {
    true
}

fn default_medium_severity() -> u8 {
    SEVERITY_MEDIUM
}

impl ExclusionPattern {
    /// Checks whether this pattern matches a given rule text.
    pub fn matches(&self, text: &str) -> bool {
        self.mode.matches_pattern(&self.pattern, text)
    }

    /// Checks whether this pattern applies to a given source ID.
    pub fn applies_to_source(&self, source_id: &str) -> bool {
        self.sources.is_empty() || self.sources.iter().any(|s| s == source_id)
    }
}

/// Result of scanning rules for detectability.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DetectabilityScanResult {
    /// Total rules scanned.
    pub total_scanned: usize,
    /// Rules classified as detectable.
    pub detectable_count: usize,
    /// All findings across all rules (not serialized to keep report size manageable).
    #[serde(skip)]
    pub findings: Vec<DetectabilityFinding>,
    /// Rules that were excluded due to detectability.
    pub excluded_count: usize,
}

impl DetectabilityScanResult {
    pub fn is_clean(&self) -> bool {
        self.detectable_count == 0
    }
}

/// Classifies all rules in a batch for detectability.
pub fn scan_rules_for_detectability(
    rules: &[(&str, &str, usize, bool)], // (rule_text, source_id, line_no, has_host_restriction)
) -> DetectabilityScanResult {
    let mut findings = Vec::new();
    let mut detectable_count = 0;

    for (rule_text, source_id, line_no, has_host_restriction) in rules {
        let report =
            classify_cosmetic_detectability(rule_text, source_id, *line_no, *has_host_restriction);
        if report.is_detectable {
            detectable_count += 1;
            findings.extend(report.findings);
        }
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity));

    DetectabilityScanResult {
        total_scanned: rules.len(),
        detectable_count,
        findings,
        excluded_count: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_class_selector_is_detectable() {
        let report = classify_cosmetic_detectability("##.ad-slot", "test-source", 1, false);
        assert!(report.is_detectable);
        assert_eq!(report.max_severity, SEVERITY_HIGH);
        assert!(
            report
                .findings
                .iter()
                .any(|f| matches!(f.class, DetectabilityClass::BareClassSelector))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| matches!(f.class, DetectabilityClass::CommonBaitClassName))
        );
    }

    #[test]
    fn guarded_class_selector_is_not_detectable_as_bare() {
        let report = classify_cosmetic_detectability(
            "##.ad-slot:not(.adsbox):not(.adsbygoogle)",
            "test-source",
            1,
            false,
        );
        // Should not be flagged as BareClassSelector because it contains `:not(`
        assert!(
            !report
                .findings
                .iter()
                .any(|f| matches!(f.class, DetectabilityClass::BareClassSelector))
        );
        // But may be flagged for GenericNoHostRestriction if no host restriction
        assert!(
            report
                .findings
                .iter()
                .any(|f| matches!(f.class, DetectabilityClass::GenericNoHostRestriction))
        );
        // Should NOT be flagged as CommonBaitClassName because it's not a bare selector
        assert!(
            !report
                .findings
                .iter()
                .any(|f| matches!(f.class, DetectabilityClass::CommonBaitClassName))
        );
    }

    #[test]
    fn guarded_selector_with_host_is_not_detectable() {
        let report = classify_cosmetic_detectability(
            "example.com##.ad-slot:not(.adsbox)",
            "test-source",
            1,
            true,
        );
        assert!(!report.is_detectable);
    }

    #[test]
    fn bare_id_selector_is_detectable() {
        let report = classify_cosmetic_detectability("###ad-banner", "test-source", 1, false);
        assert!(report.is_detectable);
        assert!(
            report
                .findings
                .iter()
                .any(|f| matches!(f.class, DetectabilityClass::BareIdSelector))
        );
    }

    #[test]
    fn common_bait_class_name_is_high_severity() {
        let report = classify_cosmetic_detectability("##.ad", "test-source", 1, false);
        assert!(report.is_detectable);
        let bait_finding = report
            .findings
            .iter()
            .find(|f| matches!(f.class, DetectabilityClass::CommonBaitClassName));
        assert!(bait_finding.is_some());
        assert_eq!(bait_finding.unwrap().severity, SEVERITY_HIGH);
    }

    #[test]
    fn exclusion_pattern_matching() {
        let exact = ExclusionPattern {
            pattern: "##.ad-slot".to_string(),
            mode: ExclusionMatchMode::Exact,
            sources: vec![],
            reason: None,
            require_match: true,
            detectability_class: None,
            severity: SEVERITY_MEDIUM,
        };
        assert!(exact.matches("##.ad-slot"));
        // Exact mode trims whitespace, so trailing space is normalized
        assert!(exact.matches("##.ad-slot "));
        assert!(!exact.matches("##.ad-slot:not(.adsbox)"));

        let prefix = ExclusionPattern {
            pattern: "##.ad-slot".to_string(),
            mode: ExclusionMatchMode::Prefix,
            sources: vec![],
            reason: None,
            require_match: true,
            detectability_class: None,
            severity: SEVERITY_MEDIUM,
        };
        assert!(prefix.matches("##.ad-slot"));
        assert!(prefix.matches("##.ad-slot:not(.adsbox)"));
        assert!(!prefix.matches("##.other"));

        let contains = ExclusionPattern {
            pattern: "ad-slot".to_string(),
            mode: ExclusionMatchMode::Contains,
            sources: vec![],
            reason: None,
            require_match: true,
            detectability_class: None,
            severity: SEVERITY_MEDIUM,
        };
        assert!(contains.matches("##.ad-slot"));
        assert!(contains.matches("example.com##.ad-slot"));
        assert!(!contains.matches("##.other"));
    }

    #[test]
    fn exclusion_pattern_source_restriction() {
        let pattern = ExclusionPattern {
            pattern: "##.ad-slot".to_string(),
            mode: ExclusionMatchMode::Exact,
            sources: vec!["ag-base".to_string()],
            reason: None,
            require_match: true,
            detectability_class: None,
            severity: SEVERITY_MEDIUM,
        };
        assert!(pattern.applies_to_source("ag-base"));
        assert!(!pattern.applies_to_source("other-source"));

        let unrestricted = ExclusionPattern {
            pattern: "##.ad-slot".to_string(),
            mode: ExclusionMatchMode::Exact,
            sources: vec![],
            reason: None,
            require_match: true,
            detectability_class: None,
            severity: SEVERITY_MEDIUM,
        };
        assert!(unrestricted.applies_to_source("any-source"));
    }

    #[test]
    fn scan_rules_for_detectability_works() {
        let rules = vec![
            ("##.ad-slot", "source-a", 1, false),
            ("##.ad-slot:not(.adsbox)", "source-a", 2, true),
            ("###ad-banner", "source-b", 3, false),
            ("example.com##.safe", "source-c", 4, true),
        ];
        let result = scan_rules_for_detectability(&rules);
        assert_eq!(result.total_scanned, 4);
        // Rule 1: bare class, no host, no guard, bait class -> detectable
        // Rule 2: guarded class, host restriction -> NOT detectable
        // Rule 3: bare ID, no host -> detectable
        // Rule 4: bare class, host restriction -> detectable (bare class + no guard)
        assert_eq!(result.detectable_count, 3);
        assert!(!result.is_clean());
    }
}
