//! Warden's Plugin System
//!
//! Staged plugin architecture for the Rustward pipeline. Plugins are configured
//! with a name, stage, and function:
//!   - `exclusion`: removes upstream rules matching a pattern at ADMIT
//!   - `injection`: injects synthetic rules at PARSE
//!   - `detectability_policy`: applies detectability-based exclusion policy at ADMIT/DEDUP
//!
//! The engine remains the oracle; a plugin never gets a private matching or
//! rewriting path. Plugin exclusions are recorded as `PLUGIN_EXCLUDED`.
//!
//! The CLI applies plugin logic directly at the appropriate pipeline stages
//! rather than through `PluginManager::process`, keeping the plugin system
//! simple and the data flow one-directional.

use anyhow::Result;
use model::{Dialect, ExclusionReason, detectability::classify_cosmetic_detectability};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Pipeline stage identifiers that plugins can hook into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum PipelineStage {
    Parse,
    Admit,
    Dedup,
    Rewrite,
    Emit,
    Verify,
}

impl PipelineStage {
    /// All pipeline stages in execution order.
    pub const ALL: [PipelineStage; 6] = [
        PipelineStage::Parse,
        PipelineStage::Admit,
        PipelineStage::Dedup,
        PipelineStage::Rewrite,
        PipelineStage::Emit,
        PipelineStage::Verify,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Parse => "parse",
            Self::Admit => "admit",
            Self::Dedup => "dedup",
            Self::Rewrite => "rewrite",
            Self::Emit => "emit",
            Self::Verify => "verify",
        }
    }
}

/// Context passed to plugin hooks, containing mutable pipeline state.
#[derive(Debug, Clone)]
pub struct PluginContext {
    /// Current pipeline stage being executed.
    pub stage: PipelineStage,
    /// Build configuration.
    pub config: model::Config,
    /// Arbitrary plugin-to-plugin communication data.
    pub shared_state: BTreeMap<String, serde_json::Value>,
}

impl PluginContext {
    pub fn new(config: model::Config) -> Self {
        Self {
            stage: PipelineStage::Parse,
            config,
            shared_state: BTreeMap::new(),
        }
    }

    pub fn with_stage(mut self, stage: PipelineStage) -> Self {
        self.stage = stage;
        self
    }
}

/// Trait for pipeline plugins.
pub trait Plugin: std::fmt::Debug + Send + Sync {
    fn id(&self) -> &str;
    fn stages(&self) -> Vec<PipelineStage> {
        Vec::new()
    }
    fn before_stage(&self, _stage: PipelineStage, _context: &mut PluginContext) -> Result<()> {
        Ok(())
    }
    fn process(&self, _stage: PipelineStage, _data: &mut dyn std::any::Any) -> Result<()> {
        Ok(())
    }
    fn after_stage(&self, _stage: PipelineStage, _context: &mut PluginContext) -> Result<()> {
        Ok(())
    }
    fn should_skip(&self, _stage: PipelineStage) -> bool {
        false
    }
}

/// Manages plugin registration and dispatch to pipeline stages.
#[derive(Debug, Clone, Default)]
pub struct PluginManager {
    plugins_by_stage: BTreeMap<PipelineStage, Vec<Arc<dyn Plugin>>>,
    all_plugins: Vec<Arc<dyn Plugin>>,
}

impl PluginManager {
    pub fn new() -> Self {
        Self {
            plugins_by_stage: BTreeMap::new(),
            all_plugins: Vec::new(),
        }
    }

    pub fn register(&mut self, plugin: Box<dyn Plugin>) {
        let stages = plugin.stages().clone();
        let arc: Arc<dyn Plugin> = Arc::from(plugin);
        for stage in &stages {
            self.plugins_by_stage
                .entry(*stage)
                .or_default()
                .push(arc.clone());
        }
        self.all_plugins.push(arc);
    }

    pub fn plugins_for_stage(&self, stage: PipelineStage) -> Vec<&dyn Plugin> {
        let mut plugins: Vec<&dyn Plugin> = self
            .plugins_by_stage
            .get(&stage)
            .map(|plugins| plugins.iter().map(|p| p.as_ref()).collect())
            .unwrap_or_default();
        plugins.sort_by(|a, b| a.id().cmp(b.id()));
        plugins
    }

    pub fn all_plugins(&self) -> Vec<&dyn Plugin> {
        self.all_plugins.iter().map(|p| p.as_ref()).collect()
    }

    pub fn has_plugins_for_stage(&self, stage: PipelineStage) -> bool {
        self.plugins_by_stage.contains_key(&stage)
    }

    pub fn before_stage(&self, stage: PipelineStage, context: &mut PluginContext) -> Result<()> {
        for plugin in self.plugins_for_stage(stage) {
            plugin.before_stage(stage, context)?;
        }
        Ok(())
    }

    pub fn process(&self, stage: PipelineStage, data: &mut dyn std::any::Any) -> Result<()> {
        for plugin in self.plugins_for_stage(stage) {
            plugin.process(stage, data)?;
        }
        Ok(())
    }

    pub fn after_stage(&self, stage: PipelineStage, context: &mut PluginContext) -> Result<()> {
        for plugin in self.plugins_for_stage(stage) {
            plugin.after_stage(stage, context)?;
        }
        Ok(())
    }

    pub fn should_skip_stage(&self, stage: PipelineStage) -> bool {
        self.plugins_for_stage(stage)
            .iter()
            .any(|p| p.should_skip(stage))
    }
}

/// Built-in plugin: applies a detectability-based exclusion policy at stage 2 (ADMIT/DEDUP).
///
/// The plugin scans all admitted cosmetic rules for detectability:
/// - Detectable AND NOT rewritable → excluded as `PLUGIN_EXCLUDED`
/// - Detectable AND rewritable → kept (will be classified + rewritten at stages 3 & 4)
/// - Not detectable → kept unchanged
///
/// A rule is considered "rewritable" if its detectability can be removed by a safe
/// transformation (e.g. adding `:not()` guard to a bare selector). Rules that cannot
/// be safely rewritten (scriptlets, action operators) are excluded.
#[derive(Debug, Clone)]
pub struct DetectabilityPolicyPlugin {
    name: String,
    policy: model::PluginDetectabilityPolicy,
}

impl DetectabilityPolicyPlugin {
    pub fn new(name: String, policy: model::PluginDetectabilityPolicy) -> Self {
        Self { name, policy }
    }

    /// Determines whether a detectable cosmetic rule can be safely rewritten to
    /// a non-detectable form.
    pub fn is_rewritable(rule_text: &str) -> bool {
        // Scriptlet injection cannot be rewritten to native CSS.
        if rule_text.contains("+js(") || rule_text.contains("#?#") {
            return false;
        }
        // Action operators cannot be rewritten.
        if rule_text.contains(":style(") || rule_text.contains(":remove(") {
            return false;
        }
        // Bare selector without :not() guard can have a guard added → rewritable.
        if rule_text.contains("##") {
            let selector = rule_text.split("##").nth(1).unwrap_or("");
            if !selector.contains(":not(") && !selector.contains(":has(") {
                return true;
            }
        }
        // Other detectable patterns: conservative → not rewritable.
        false
    }

    fn apply_policy(&self, admission: &mut model::AdmissionResult) -> Result<()> {
        let mut excluded_texts = std::collections::BTreeSet::new();
        let mut kept_detectable = 0usize;

        admission.accepted.retain(|rule| {
            if let model::Rule::Cosmetic(cosmetic) = rule {
                // Only apply to cosmetic rules.
                let has_host = !cosmetic.hosts.is_empty() || !cosmetic.entities.is_empty();
                let report = classify_cosmetic_detectability(
                    &cosmetic.text,
                    &cosmetic.source_id,
                    cosmetic.line_no,
                    has_host,
                );

                if report.is_detectable && report.max_severity >= self.policy.min_severity {
                    // Check source restriction.
                    if !self.policy.sources.is_empty()
                        && !self.policy.sources.iter().any(|s| s == &cosmetic.source_id)
                    {
                        return true;
                    }

                    let rewritable = Self::is_rewritable(&cosmetic.text);

                    if self.policy.exclude_rewritable || !rewritable {
                        // Exclude this detectable rule.
                        excluded_texts.insert(cosmetic.text.clone());
                        return false;
                    }

                    // Rewritable detectable rule: keep for stage 3/4 rewrite.
                    kept_detectable += 1;
                }
            }
            true
        });

        admission
            .baseline
            .retain(|rule| !excluded_texts.contains(rule.text()));

        for text in excluded_texts {
            admission.excluded.push(model::ExclusionRecord {
                source_id: format!("plugin:{}", self.name),
                line_no: 0,
                dialect: Dialect::Ubo,
                text,
                reason: ExclusionReason::PluginExcluded(format!(
                    "plugin `{}`: detectable cosmetic rule excluded by detectability policy",
                    self.name
                )),
            });
        }

        Ok(())
    }
}

impl Plugin for DetectabilityPolicyPlugin {
    fn id(&self) -> &str {
        &self.name
    }

    fn stages(&self) -> Vec<PipelineStage> {
        vec![PipelineStage::Admit]
    }

    fn process(&self, stage: PipelineStage, data: &mut dyn std::any::Any) -> Result<()> {
        if stage != PipelineStage::Admit {
            return Ok(());
        }
        if let Some(admission) = data.downcast_mut::<model::AdmissionResult>() {
            self.apply_policy(admission)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct TestPlugin {
        id: String,
        stages: Vec<PipelineStage>,
    }

    impl TestPlugin {
        fn new(id: &str, stages: Vec<PipelineStage>) -> Self {
            Self {
                id: id.to_string(),
                stages,
            }
        }
    }

    impl Plugin for TestPlugin {
        fn id(&self) -> &str {
            &self.id
        }
        fn stages(&self) -> Vec<PipelineStage> {
            self.stages.clone()
        }
    }

    #[test]
    fn plugin_registration_and_stage_lookup() {
        let mut manager = PluginManager::new();
        let plugin = Box::new(TestPlugin::new("test-plugin", vec![PipelineStage::Admit]));
        manager.register(plugin);
        assert!(manager.has_plugins_for_stage(PipelineStage::Admit));
        assert!(!manager.has_plugins_for_stage(PipelineStage::Parse));
        assert_eq!(manager.plugins_for_stage(PipelineStage::Admit).len(), 1);
        assert_eq!(manager.plugins_for_stage(PipelineStage::Parse).len(), 0);
    }

    #[test]
    fn plugin_ordering_is_deterministic() {
        let mut manager = PluginManager::new();
        manager.register(Box::new(TestPlugin::new(
            "z-plugin",
            vec![PipelineStage::Admit],
        )));
        manager.register(Box::new(TestPlugin::new(
            "a-plugin",
            vec![PipelineStage::Admit],
        )));
        manager.register(Box::new(TestPlugin::new(
            "m-plugin",
            vec![PipelineStage::Admit],
        )));
        let plugins = manager.plugins_for_stage(PipelineStage::Admit);
        let ids: Vec<&str> = plugins.iter().map(|p| p.id()).collect();
        assert_eq!(ids, vec!["a-plugin", "m-plugin", "z-plugin"]);
    }

    #[test]
    fn should_skip_stage() {
        let mut manager = PluginManager::new();
        let plugin = Box::new(TestPlugin::new("skipper", vec![PipelineStage::Verify]));
        manager.register(plugin);
        assert!(!manager.should_skip_stage(PipelineStage::Admit));
        assert!(!manager.should_skip_stage(PipelineStage::Verify));
    }
}
