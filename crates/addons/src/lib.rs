//! Warden's Addons: plugin-based filter list exclusions.
//!
//! An addon is a plugin that hooks into pipeline stages:
//!   - PARSE: addon rules are parsed and added to the rule list
//!   - ADMIT: addon exclusions remove matching rules from admission

use anyhow::Result;
use fetch::FetchedSource;
use model::{AddonExclusion, Config, Dialect, ParsedRecord};
use parse::parse_sources;
use plugin::{PipelineStage, Plugin};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Create addon plugins from config.
///
/// Each enabled addon becomes a plugin that hooks into:
///   - PARSE: addon rules are parsed and added to the rule list
///   - ADMIT: addon exclusions remove matching rules from admission
pub fn addon_plugins(config: &Config, root: &Path) -> Vec<Box<dyn Plugin>> {
    config
        .addons
        .loaded
        .iter()
        .filter(|addon| addon.enabled)
        .map(|addon| -> Box<dyn Plugin> {
            Box::new(AddonPlugin {
                id: addon.id.clone(),
                rules: addon.rules.clone(),
                exclusions: addon.exclude.clone(),
                root: root.to_path_buf(),
            })
        })
        .collect()
}

/// A Warden's Addon plugin that hooks into the pipeline.
#[derive(Debug, Clone)]
pub struct AddonPlugin {
    id: String,
    rules: String,
    exclusions: Vec<AddonExclusion>,
    root: PathBuf,
}

impl Plugin for AddonPlugin {
    fn id(&self) -> &str {
        &self.id
    }

    fn stages(&self) -> Vec<PipelineStage> {
        vec![PipelineStage::Parse, PipelineStage::Admit]
    }

    fn process(&self, stage: PipelineStage, data: &mut dyn std::any::Any) -> Result<()> {
        match stage {
            PipelineStage::Parse => {
                // Parse addon rules and add to records
                if let Some(records) = data.downcast_mut::<Vec<ParsedRecord>>() {
                    if !self.rules.trim().is_empty() {
                        let source = synthetic_source(&self.id, &self.rules)?;
                        let parsed = parse_sources(
                            &[source],
                            &self.root,
                            &Config::load(&self.root.join("config/sources.toml"))?,
                        )?;
                        records.extend(parsed);
                    }
                }
            }
            PipelineStage::Admit => {
                // Remove rules matching exclusions from admitted results.
                // Both `accepted` and `baseline` must be updated so the VERIFY baseline
                // matches the emitted list.
                if let Some(admission) = data.downcast_mut::<model::AdmissionResult>() {
                    let mut excluded_texts = BTreeSet::new();
                    admission.accepted.retain(|rule| {
                        let excluded = self
                            .exclusions
                            .iter()
                            .any(|exclusion| exclusion.matches(rule.text()));
                        if excluded {
                            excluded_texts.insert(rule.text().to_string());
                        }
                        !excluded
                    });
                    admission.baseline.retain(|rule| {
                        !self
                            .exclusions
                            .iter()
                            .any(|exclusion| exclusion.matches(rule.text()))
                    });
                    for text in excluded_texts {
                        // Find the exclusion reason for this text
                        let reason_text = self
                            .exclusions
                            .iter()
                            .find(|e| e.matches(&text))
                            .and_then(|e| e.reason.clone())
                            .unwrap_or_default();
                        let detail = format!("addon `{}`: {}", self.id, reason_text);
                        admission.excluded.push(model::ExclusionRecord {
                            source_id: "addon-exclusion".to_string(),
                            line_no: 0,
                            dialect: Dialect::Ubo,
                            text,
                            reason: model::ExclusionReason::AddonExcluded(detail),
                        });
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Creates a synthetic FetchedSource for an addon's rules text.
fn synthetic_source(addon_id: &str, rules: &str) -> Result<FetchedSource> {
    use model::SourceFormat;

    Ok(FetchedSource {
        config: model::SourceConfig {
            id: format!("addon:{}", addon_id),
            url: format!("addon://{}", addon_id),
            path: None,
            sha256: None,
            include_sha256: BTreeMap::new(),
            dialect: Dialect::Ubo,
            format: SourceFormat::Standard,
            priority: 0,
            enabled: true,
            trusted: false,
            permissions: 0,
            license: "Rustward addon".to_string(),
            last_modified: None,
        },
        text: rules.to_string(),
        sha256: String::new(),
        final_url: String::new(),
        includes: BTreeMap::new(),
    })
}

/// AddonReport provides summary information about addon processing.
#[derive(Debug, Clone, Serialize)]
pub struct AddonReport {
    pub loaded: usize,
    pub enabled: usize,
    pub exclusions_applied: usize,
    pub rules: usize,
    pub admitted_rules: usize,
    pub addons: Vec<AddonReportEntry>,
}

/// A summary entry for one addon patch.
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

/// Build an AddonReport from addon config.
pub fn addon_report(config: &Config) -> AddonReport {
    let addons: Vec<_> = config
        .addons
        .loaded
        .iter()
        .filter(|addon| addon.enabled)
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
            rules: addon.rules.lines().filter(|l| !l.trim().is_empty()).count(),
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
        })
        .collect();

    AddonReport {
        loaded: config.addons.loaded.len(),
        enabled: config.addons.loaded.iter().filter(|a| a.enabled).count(),
        exclusions_applied: 0,
        rules: config
            .addons
            .loaded
            .iter()
            .filter(|a| a.enabled)
            .map(|a| a.rules.lines().filter(|l| !l.trim().is_empty()).count())
            .sum(),
        admitted_rules: 0,
        addons,
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn exclusion_matching_exact() {
        let exclusion = model::AddonExclusion {
            text: "##.ad-slot".to_string(),
            mode: model::ExclusionMatchMode::Exact,
            sources: vec![],
            reason: Some("test".to_string()),
            require_match: true,
            detectability_class: None,
            severity: 4,
        };

        assert!(exclusion.matches("##.ad-slot"));
        assert!(!exclusion.matches("##.ad-slot:not(.adsbox)"));
        assert!(!exclusion.matches("##.other"));
    }

    #[test]
    fn exclusion_matching_prefix() {
        let exclusion = model::AddonExclusion {
            text: "##.ad-slot".to_string(),
            mode: model::ExclusionMatchMode::Prefix,
            sources: vec![],
            reason: Some("test".to_string()),
            require_match: true,
            detectability_class: None,
            severity: 4,
        };

        assert!(exclusion.matches("##.ad-slot"));
        assert!(exclusion.matches("##.ad-slot:not(.adsbox)"));
        assert!(!exclusion.matches("##.other"));
    }
}
