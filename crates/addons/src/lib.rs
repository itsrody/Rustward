//! Warden's Addons: normal filter lists plus exact upstream exclusions.
//!
//! An addon's `rules` text is parsed as one synthetic source (`addon:<id>`), so it goes through the
//! same admission, dedup, rewrite, emit, and verification gates as every upstream rule. Exclusions
//! remove upstream rules by exact upstream or canonical text before ADMIT. This crate deliberately
//! has no private rule semantics.

use anyhow::{Result, bail};
use fetch::FetchedSource;
use model::{
    Addon, AddonExclusion, AdmissionResult, Config, ExclusionReason, ParsedOutcome, ParsedRecord,
    SourceConfig, SourceFormat,
    detectability::{DetectabilityScanResult, scan_rules_for_detectability},
};
use serde::Serialize;
use std::{collections::BTreeMap, path::Path};

#[derive(Debug, Clone, Serialize)]
pub struct AddonReport {
    pub loaded: usize,
    pub enabled: usize,
    pub exclusions_applied: usize,
    pub rules: usize,
    pub admitted_rules: usize,
    pub addons: Vec<AddonReportEntry>,
    /// Detectability scan results across all rules processed by addons.
    pub detectability: DetectabilityScanResult,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddonReportEntry {
    pub id: String,
    pub title: String,
    pub description: String,
    pub version: u32,
    pub enabled: bool,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub rules: usize,
    pub admitted_rules: usize,
    pub exclusions: Vec<AddonExclusionReport>,
    #[serde(skip)]
    rule_texts: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddonExclusionReport {
    pub text: String,
    pub mode: String,
    pub sources: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub require_match: bool,
    pub matched: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detectability_class: Option<String>,
    pub severity: u8,
}

impl AddonReport {
    fn new(config: &Config) -> Self {
        let addons: Vec<_> = config
            .addons
            .loaded
            .iter()
            .map(|addon| AddonReportEntry {
                id: addon.id.clone(),
                title: addon.title.clone(),
                description: addon.description.clone(),
                version: addon.version,
                enabled: addon.enabled,
                sha256: addon.source_sha256.clone(),
                path: addon
                    .source_path
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned()),
                rules: 0,
                admitted_rules: 0,
                exclusions: addon
                    .exclude
                    .iter()
                    .map(|exclusion| AddonExclusionReport {
                        text: exclusion.text.clone(),
                        mode: exclusion.mode.as_str().to_string(),
                        sources: exclusion.sources.clone(),
                        reason: exclusion.reason.clone(),
                        require_match: exclusion.require_match,
                        matched: 0,
                        detectability_class: exclusion
                            .detectability_class
                            .as_ref()
                            .map(|c| c.as_str().to_string()),
                        severity: exclusion.severity,
                    })
                    .collect(),
                rule_texts: Vec::new(),
            })
            .collect();
        Self {
            loaded: addons.len(),
            enabled: addons.iter().filter(|addon| addon.enabled).count(),
            exclusions_applied: 0,
            rules: 0,
            admitted_rules: 0,
            addons,
            detectability: DetectabilityScanResult::default(),
        }
    }

    fn entry_mut(&mut self, addon_id: &str) -> &mut AddonReportEntry {
        self.addons
            .iter_mut()
            .find(|entry| entry.id == addon_id)
            .expect("addon report entry exists")
    }
}

/// Apply enabled addons in deterministic id order.
///
/// Exclusions run first and may not overlap: two entries matching the same record is a config
/// error, not a silent last-writer-wins. A required exclusion that matches nothing fails the build
/// so an upstream refresh cannot make a patch inert without review. Addon rules are then parsed as
/// one normal synthetic source.
///
/// Before applying exclusions, all parsed rules are scanned for detectability patterns (bare
/// selectors, no host restriction, common bait class names, etc.). Findings are recorded in the
/// report's `detectability` field for audit purposes.
pub fn apply(
    mut records: Vec<ParsedRecord>,
    config: &Config,
    root: &Path,
) -> Result<(Vec<ParsedRecord>, AddonReport)> {
    let mut report = AddonReport::new(config);

    // Collect all parsed rules for detectability scanning before applying exclusions.
    let scan_rules: Vec<(&str, &str, usize, bool)> = records
        .iter()
        .filter_map(|record| match &record.outcome {
            ParsedOutcome::Network(rule) => Some((
                rule.text.as_str(),
                record.source_id.as_str(),
                record.line_no,
                !rule.domains.is_empty() || !rule.not_domains.is_empty(),
            )),
            ParsedOutcome::Cosmetic(rule) => {
                let has_host = !rule.hosts.is_empty() || !rule.entities.is_empty();
                Some((
                    rule.text.as_str(),
                    record.source_id.as_str(),
                    record.line_no,
                    has_host,
                ))
            }
            _ => None,
        })
        .collect();

    let detectability = scan_rules_for_detectability(&scan_rules);
    report.detectability = detectability;

    for record in &mut records {
        let mut matches: Vec<(&str, usize)> = Vec::new();
        for addon in config.addons.enabled() {
            for (exclusion_index, exclusion) in addon.exclude.iter().enumerate() {
                if exclusion.matches(record.raw_text.trim())
                    && exclusion.applies_to_source(&record.source_id)
                {
                    matches.push((addon.id.as_str(), exclusion_index));
                }
            }
        }
        let Some((addon_id, exclusion_index)) = matches.first().copied() else {
            continue;
        };
        if matches.len() > 1 {
            let overlapping: Vec<_> = matches
                .iter()
                .map(|(addon, index)| {
                    let addon = config
                        .addons
                        .loaded
                        .iter()
                        .find(|candidate| candidate.id == *addon)
                        .expect("matched addon exists");
                    format!("{}: {}", addon.id, addon.exclude[*index].text)
                })
                .collect();
            bail!(
                "addon exclusions overlap on {}:{} `{}`:\n  {}",
                record.source_id,
                record.line_no,
                record.raw_text,
                overlapping.join("\n  ")
            );
        }
        let addon = config
            .addons
            .loaded
            .iter()
            .find(|candidate| candidate.id == addon_id)
            .expect("matched addon exists");
        let exclusion = &addon.exclude[exclusion_index];
        record.outcome = ParsedOutcome::Unsupported {
            reason: ExclusionReason::AddonExcluded(exclusion_detail(addon, exclusion)),
            gap: None,
        };
        report.entry_mut(addon_id).exclusions[exclusion_index].matched += 1;
        report.exclusions_applied += 1;
    }

    let mut stale = Vec::new();
    for entry in report.addons.iter().filter(|entry| entry.enabled) {
        for exclusion in &entry.exclusions {
            if exclusion.require_match && exclusion.matched == 0 {
                stale.push(format!("{}: {}", entry.id, exclusion.text));
            }
        }
    }
    if !stale.is_empty() {
        bail!(
            "stale addon exclusion(s) matched no rule; review the patch or set `require_match = \
             false`:\n  {}",
            stale.join("\n  ")
        );
    }

    for addon in config.addons.enabled() {
        if addon.rules.trim().is_empty() {
            continue;
        }
        let parsed = parse::parse_sources(&[synthetic_source(addon)], root, config)?;
        let mut native_rules = 0;
        for record in parsed {
            match &record.outcome {
                ParsedOutcome::Network(rule) => {
                    report
                        .entry_mut(&addon.id)
                        .rule_texts
                        .push(rule.text.clone());
                    native_rules += 1;
                }
                ParsedOutcome::Cosmetic(rule) => {
                    report
                        .entry_mut(&addon.id)
                        .rule_texts
                        .push(rule.text.clone());
                    native_rules += 1;
                }
                ParsedOutcome::Unsupported { reason, .. } => bail!(
                    "addon `{}` rule `{}` is not a native rule ({}: {})",
                    addon.id,
                    record.raw_text,
                    reason.code(),
                    reason.detail()
                ),
                ParsedOutcome::Skipped { reason } => bail!(
                    "addon `{}` rule `{}` did not produce a filter rule ({reason})",
                    addon.id,
                    record.raw_text
                ),
                ParsedOutcome::Comment
                | ParsedOutcome::Metadata
                | ParsedOutcome::Directive
                | ParsedOutcome::Empty => {}
            }
            records.push(record);
        }
        let entry = report.entry_mut(&addon.id);
        entry.rules += native_rules;
        report.rules += native_rules;
    }

    Ok((records, report))
}

/// Confirm every addon-provided rule survived admission. An addon is reviewed, authored content, so
/// a rule that parses but is then excluded is a broken patch; publication fails instead of silently
/// dropping the author's intent. Upstream rules removed by an addon exclusion are not counted here.
pub fn finalize_rules(report: &mut AddonReport, admission: &AdmissionResult) -> Result<()> {
    for entry in report.addons.iter_mut().filter(|entry| entry.enabled) {
        if entry.rule_texts.is_empty() {
            continue;
        }
        let source_id = format!("addon:{}", entry.id);
        let mut rejected = Vec::new();
        for text in &entry.rule_texts {
            if !admission
                .accepted
                .iter()
                .any(|rule| rule.source_id() == source_id && rule.text() == text)
            {
                rejected.push(text.clone());
            }
        }
        if !rejected.is_empty() {
            bail!(
                "addon `{}` rule(s) were not admitted; fix the addon or remove them from `rules`:\n  \
                 {}",
                entry.id,
                rejected.join("\n  ")
            );
        }
        entry.admitted_rules = entry.rule_texts.len();
    }
    report.admitted_rules = report.addons.iter().map(|entry| entry.admitted_rules).sum();
    Ok(())
}

fn exclusion_detail(addon: &Addon, exclusion: &AddonExclusion) -> String {
    match &exclusion.reason {
        Some(reason) => format!("addon `{}`: {reason}", addon.id),
        None => format!("addon `{}` excludes this rule", addon.id),
    }
}

fn synthetic_source(addon: &Addon) -> FetchedSource {
    let id = format!("addon:{}", addon.id);
    FetchedSource {
        config: SourceConfig {
            id,
            url: format!("addon://{}", addon.id),
            path: None,
            sha256: None,
            include_sha256: BTreeMap::new(),
            dialect: addon.dialect,
            format: SourceFormat::Standard,
            priority: 0,
            enabled: true,
            trusted: false,
            permissions: 0,
            license: "Rustward addon".to_string(),
            last_modified: None,
        },
        text: addon.rules.clone(),
        sha256: String::new(),
        final_url: String::new(),
        includes: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::SourceConfig;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    const CONFIG: &str = r#"
[engine]
profile = "desktop"
adblock_version = "=0.13.7"

[output]
path = "Rustward.txt"

[cosmetic]
allow_vetted_scriptlets = false

[addons]
dir = "addons"

[[source]]
id = "local"
url = "file://local.txt"
path = "local.txt"
dialect = "ubo"
format = "standard"
priority = 100
enabled = true
trusted = false
permissions = 0
license = "test"
"#;

    fn root(name: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "rustward-addons-{name}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("addons")).expect("create root");
        fs::write(root.join("sources.toml"), CONFIG).expect("write config");
        root
    }

    fn addon(root: &Path, body: &str) {
        fs::write(root.join("addons/patch.toml"), body).expect("write addon");
    }

    fn source(text: &str) -> FetchedSource {
        FetchedSource {
            config: SourceConfig {
                id: "local".to_string(),
                url: "file://local.txt".to_string(),
                path: None,
                sha256: None,
                include_sha256: BTreeMap::new(),
                dialect: model::Dialect::Ubo,
                format: SourceFormat::Standard,
                priority: 100,
                enabled: true,
                trusted: false,
                permissions: 0,
                license: "test".to_string(),
                last_modified: None,
            },
            text: text.to_string(),
            sha256: String::new(),
            final_url: String::new(),
            includes: BTreeMap::new(),
        }
    }

    #[test]
    fn excludes_exact_text_with_source_scope_and_parses_addon_rules_as_one_source() {
        let root = root("apply");
        addon(
            &root,
            r#"
id = "patch"
rules = """
! addon list
||injected.example^$script
||injected-two.example^$script
"""
[[exclude]]
text = "bait.example##div[data-bait]"
sources = ["local"]
reason = "test bait"
"#,
        );
        let config = Config::load(&root.join("sources.toml")).expect("load config");
        let records = parse::parse_sources(
            &[source(
                "bait.example##div[data-bait]\nlookalike.example##div[data-bait]",
            )],
            &root,
            &config,
        )
        .expect("parse source");

        let (records, report) = apply(records, &config, &root).expect("apply addons");
        assert_eq!(report.exclusions_applied, 1);
        assert_eq!(report.rules, 2);
        assert!(matches!(
            records[0].outcome,
            ParsedOutcome::Unsupported {
                reason: ExclusionReason::AddonExcluded(_),
                ..
            }
        ));
        assert!(matches!(records[1].outcome, ParsedOutcome::Cosmetic(_)));
        let addon_rules: Vec<_> = records
            .iter()
            .filter(|record| record.source_id == "addon:patch")
            .filter_map(|record| match &record.outcome {
                ParsedOutcome::Network(rule) => Some(rule.text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            addon_rules,
            [
                "||injected.example^$script",
                "||injected-two.example^$script"
            ]
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn bare_bait_exclusion_keeps_the_guarded_variant_and_host_specific_rule() {
        let root = root("bare-bait");
        addon(
            &root,
            r###"
id = "patch"
[[exclude]]
text = "##.ad-slot"
reason = "bare selector defeats the adsbox guard"
"###,
        );
        let config = Config::load(&root.join("sources.toml")).expect("load config");
        let records = parse::parse_sources(
            &[source(
                "##.ad-slot\n##.ad-slot:not(.adsbox):not(.adsbygoogle)\nsite.example##.ad-slot",
            )],
            &root,
            &config,
        )
        .expect("parse source");
        let (records, report) = apply(records, &config, &root).expect("apply addons");
        assert_eq!(report.exclusions_applied, 1);
        assert!(matches!(
            records[0].outcome,
            ParsedOutcome::Unsupported {
                reason: ExclusionReason::AddonExcluded(_),
                ..
            }
        ));
        assert!(matches!(
            &records[1].outcome,
            ParsedOutcome::Cosmetic(rule) if rule.text == "##.ad-slot:not(.adsbox):not(.adsbygoogle)"
        ));
        assert!(matches!(
            &records[2].outcome,
            ParsedOutcome::Cosmetic(rule) if rule.text == "site.example##.ad-slot"
        ));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn stale_required_exclusion_fails() {
        let root = root("stale");
        addon(
            &root,
            r#"
id = "patch"
[[exclude]]
text = "missing.example##.ad"
"#,
        );
        let config = Config::load(&root.join("sources.toml")).expect("load config");
        let records = parse::parse_sources(&[source("present.example##.ad")], &root, &config)
            .expect("parse source");
        let error = apply(records, &config, &root).expect_err("stale patch must fail");
        assert!(error.to_string().contains("stale addon exclusion"));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn unsupported_addon_rule_fails_before_admission() {
        let root = root("bad-rule");
        addon(
            &root,
            "id = \"patch\"\nrules = \"||bad.example^$denyallow=first-party.example\"\n",
        );
        let config = Config::load(&root.join("sources.toml")).expect("load config");
        let error = apply(Vec::new(), &config, &root).expect_err("bad addon rule must fail");
        assert!(error.to_string().contains("addon `patch` rule"));
        fs::remove_dir_all(&root).ok();
    }
}
