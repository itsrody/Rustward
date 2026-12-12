//! Warden's Plugin System
//!
//! Staged plugin architecture for the Rustward pipeline. Plugins are configured
//! with a name, stage, and function:
//!   - `exclusion`: removes upstream rules matching a pattern at ADMIT
//!   - `injection`: injects synthetic rules at PARSE
//!
//! The engine remains the oracle; a plugin never gets a private matching or
//! rewriting path. Plugin exclusions are recorded as `PLUGIN_EXCLUDED`.
//!
//! The CLI applies plugin logic directly at the appropriate pipeline stages
//! rather than through `PluginManager::process`, keeping the plugin system
//! simple and the data flow one-directional.

use anyhow::Result;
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
