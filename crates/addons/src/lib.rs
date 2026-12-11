//! Warden's Addons: apply declarative patches between PARSE and ADMIT.
//!
//! Exclusions remove rules by exact upstream or canonical text. Injections are re-parsed as a
//! synthetic source, so they pass the same admission, dedup, rewrite, emit, and verification gates
//! as every upstream rule. This crate deliberately has no private rule semantics.

use anyhow::{Result, bail};
use fetch::FetchedSource;
use model::{
    Addon, AddonExclusion, AddonInjection, AdmissionResult, Config, ExclusionReason, ParsedOutcome,
    ParsedRecord, SourceConfig, SourceFormat,
};
use serde::Serialize;
use std::{collections::BTreeMap, path::Path};

#[derive(Debug, Clone, Serialize)]
pub struct AddonReport {
    pub loaded: usize,
    pub enabled: usize,
    pub exclusions_applied: usize,
    pub injections: usize,
    pub addons: Vec<AddonReportEntry>,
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
    pub exclusions: Vec<AddonExclusionReport>,
    pub injections: Vec<AddonInjectionReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddonExclusionReport {
    pub text: String,
    pub sources: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub require_match: bool,
    pub matched: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddonInjectionReport {
    pub rule: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub admitted: Option<bool>,
    #[serde(skip)]
    pub canonical_text: Option<String>,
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
                exclusions: addon
                    .exclude
                    .iter()
                    .map(|exclusion| AddonExclusionReport {
                        text: exclusion.text.clone(),
                        sources: exclusion.sources.clone(),
                        reason: exclusion.reason.clone(),
                        require_match: exclusion.require_match,
                        matched: 0,
                    })
                    .collect(),
                injections: addon
                    .inject
                    .iter()
                    .map(|injection| AddonInjectionReport {
                        rule: injection.rule.clone(),
                        reason: injection.reason.clone(),
                        admitted: None,
                        canonical_text: None,
                    })
                    .collect(),
            })
            .collect();
        Self {
            loaded: addons.len(),
            enabled: addons.iter().filter(|addon| addon.enabled).count(),
            exclusions_applied: 0,
            injections: 0,
            addons,
        }
    }

    fn injection_report_mut(&mut self, addon_id: &str, index: usize) -> &mut AddonInjectionReport {
        self.addons
            .iter_mut()
            .find(|entry| entry.id == addon_id)
            .and_then(|entry| entry.injections.get_mut(index))
            .expect("addon injection report exists")
    }

    fn exclusion_report_mut(&mut self, addon_id: &str, index: usize) -> &mut AddonExclusionReport {
        self.addons
            .iter_mut()
            .find(|entry| entry.id == addon_id)
            .and_then(|entry| entry.exclusions.get_mut(index))
            .expect("addon exclusion report exists")
    }
}

/// Apply enabled addons in deterministic id order.
///
/// Exclusions run first and may not overlap: two entries matching the same record is a config
/// error, not a silent last-writer-wins. A required exclusion that matches nothing fails the build
/// so an upstream refresh cannot make a patch inert without review.
pub fn apply(
    mut records: Vec<ParsedRecord>,
    config: &Config,
    root: &Path,
) -> Result<(Vec<ParsedRecord>, AddonReport)> {
    let mut report = AddonReport::new(config);

    for record in &mut records {
        let mut matches: Vec<(&str, usize)> = Vec::new();
        for addon in config.addons.enabled() {
            for (exclusion_index, exclusion) in addon.exclude.iter().enumerate() {
                if exclusion_matches(record, exclusion) {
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
        report
            .exclusion_report_mut(&addon_id, exclusion_index)
            .matched += 1;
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
        for (index, injection) in addon.inject.iter().enumerate() {
            let source = synthetic_source(addon, injection);
            let parsed = parse::parse_sources(&[source], root, config)?;
            let [record] = parsed.as_slice() else {
                bail!(
                    "addon `{}` injection `{}` did not produce exactly one parsed record",
                    addon.id,
                    injection.rule
                );
            };
            let canonical_text = match &record.outcome {
                ParsedOutcome::Network(rule) => Some(rule.text.clone()),
                ParsedOutcome::Cosmetic(rule) => Some(rule.text.clone()),
                _ => {
                    bail!(
                        "addon `{}` injection `{}` is not a native network or cosmetic rule",
                        addon.id,
                        injection.rule
                    )
                }
            };
            let mut record = record.clone();
            // One synthetic source per addon, so number injections in file order to keep report
            // rows distinguishable.
            record.line_no = index + 1;
            report.injection_report_mut(&addon.id, index).canonical_text = canonical_text;
            records.push(record);
            report.injections += 1;
        }
    }

    Ok((records, report))
}

/// Confirm every injected rule survived admission. A patch that parses but is then excluded is a
/// broken patch, so publication fails instead of silently dropping the author's intent.
pub fn finalize_injections(report: &mut AddonReport, admission: &AdmissionResult) -> Result<()> {
    for entry in report.addons.iter_mut().filter(|entry| entry.enabled) {
        let source_id = format!("addon:{}", entry.id);
        for injection in &mut entry.injections {
            let admitted = match injection.canonical_text.as_deref() {
                Some(text) => admission
                    .accepted
                    .iter()
                    .any(|rule| rule.source_id() == source_id && rule.text() == text),
                None => false,
            };
            injection.admitted = Some(admitted);
            if !admitted {
                bail!(
                    "addon `{}` injection `{}` was not admitted; fix the rule or remove the addon",
                    entry.id,
                    injection.rule
                );
            }
        }
    }
    Ok(())
}

fn exclusion_matches(record: &ParsedRecord, exclusion: &AddonExclusion) -> bool {
    if !matches!(
        record.outcome,
        ParsedOutcome::Network(_) | ParsedOutcome::Cosmetic(_)
    ) {
        return false;
    }
    if !exclusion.sources.is_empty()
        && !exclusion
            .sources
            .iter()
            .any(|source| source == &record.source_id)
    {
        return false;
    }
    if record.raw_text.trim() == exclusion.text {
        return true;
    }
    match &record.outcome {
        ParsedOutcome::Network(rule) => rule.text == exclusion.text,
        ParsedOutcome::Cosmetic(rule) => rule.text == exclusion.text,
        _ => false,
    }
}

fn exclusion_detail(addon: &Addon, exclusion: &AddonExclusion) -> String {
    match &exclusion.reason {
        Some(reason) => format!("addon `{}`: {reason}", addon.id),
        None => format!("addon `{}` excludes this rule", addon.id),
    }
}

fn synthetic_source(addon: &Addon, injection: &AddonInjection) -> FetchedSource {
    let id = format!("addon:{}", addon.id);
    FetchedSource {
        config: SourceConfig {
            id,
            url: format!("addon://{}", addon.id),
            path: None,
            sha256: None,
            include_sha256: BTreeMap::new(),
            dialect: injection.dialect,
            format: SourceFormat::Standard,
            priority: 0,
            enabled: true,
            trusted: false,
            permissions: 0,
            license: "Rustward addon".to_string(),
            last_modified: None,
        },
        text: injection.rule.clone(),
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
    fn excludes_exact_text_with_source_scope_and_injects_native_rule() {
        let root = root("apply");
        addon(
            &root,
            r#"
id = "patch"
[[exclude]]
text = "bait.example##div[data-bait]"
sources = ["local"]
reason = "test bait"
[[inject]]
rule = "||injected.example^$script"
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
        assert_eq!(report.injections, 1);
        assert!(matches!(
            records[0].outcome,
            ParsedOutcome::Unsupported {
                reason: ExclusionReason::AddonExcluded(_),
                ..
            }
        ));
        assert!(matches!(records[1].outcome, ParsedOutcome::Cosmetic(_)));
        assert!(records.iter().any(|record| {
            record.source_id == "addon:patch"
                && matches!(&record.outcome, ParsedOutcome::Network(rule) if rule.text == "||injected.example^$script")
        }));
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
}
