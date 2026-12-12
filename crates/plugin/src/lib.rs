//! Warden's Plugin System
//!
//! Replaces the old addon system with a staged plugin architecture.
//! Each pipeline stage has plugin hooks. If no plugin is registered for a stage,
//! the stage runs normally. If plugins are registered, they modify the workflow
//! at each stage.
//!
//! # Plugin Stages
//!
//! Pipeline stages that plugins can hook into:
//!   - FETCH: Source loading and pin verification
//!   - PARSE: Rule parsing and directive evaluation
//!   - ADMIT: Golden-rule admission and resource trust
//!   - DEDUP: Exact/semantic deduplication
//!   - REWRITE: Canonicalization and union rewriting
//!   - EMIT: List emission and output formatting
//!   - VERIFY: Differential verification against admitted baseline

use anyhow::Result;
use model::Config;
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Pipeline stage identifiers that plugins can hook into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum PipelineStage {
    Fetch,
    Parse,
    Addons,
    Admit,
    Dedup,
    Rewrite,
    Emit,
    Verify,
}

impl PipelineStage {
    /// All pipeline stages in execution order.
    pub const ALL: [PipelineStage; 8] = [
        PipelineStage::Fetch,
        PipelineStage::Parse,
        PipelineStage::Addons,
        PipelineStage::Admit,
        PipelineStage::Dedup,
        PipelineStage::Rewrite,
        PipelineStage::Emit,
        PipelineStage::Verify,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fetch => "fetch",
            Self::Parse => "parse",
            Self::Addons => "addons",
            Self::Admit => "admit",
            Self::Dedup => "dedup",
            Self::Rewrite => "rewrite",
            Self::Emit => "emit",
            Self::Verify => "verify",
        }
    }
}

/// Context passed to plugin hooks, containing mutable pipeline state.
///
/// Plugins can read and modify this context to influence pipeline behavior.
#[derive(Debug, Clone)]
pub struct PluginContext {
    /// Current pipeline stage being executed.
    pub stage: PipelineStage,
    /// Build configuration (read-only, modifications via set_config).
    pub config: Config,
    /// Arbitrary plugin-to-plugin communication data.
    pub shared_state: BTreeMap<String, serde_json::Value>,
}

impl PluginContext {
    pub fn new(config: Config) -> Self {
        Self {
            stage: PipelineStage::Fetch,
            config,
            shared_state: BTreeMap::new(),
        }
    }

    pub fn with_stage(mut self, stage: PipelineStage) -> Self {
        self.stage = stage;
        self
    }
}

/// Trait for pipeline plugins. Each plugin implements hooks for pipeline stages.
///
/// Plugins are registered per-stage. When a stage executes, all plugins registered
/// for that stage are called in deterministic order (by plugin id).
pub trait Plugin: std::fmt::Debug + Send + Sync {
    /// Unique plugin identifier.
    fn id(&self) -> &str;

    /// Which pipeline stages this plugin hooks into.
    fn stages(&self) -> Vec<PipelineStage> {
        Vec::new()
    }

    /// Called before a stage runs. Can modify context/config.
    /// Returning an error aborts the pipeline.
    fn before_stage(&self, stage: PipelineStage, context: &mut PluginContext) -> Result<()> {
        let _ = (stage, context);
        Ok(())
    }

    /// Called during a stage to transform data.
    /// `data` is a type-erased mutable reference to stage-specific data.
    fn process(&self, stage: PipelineStage, data: &mut dyn Any) -> Result<()> {
        let _ = (stage, data);
        Ok(())
    }

    /// Called after a stage runs. Can inspect/modify results.
    fn after_stage(&self, stage: PipelineStage, context: &mut PluginContext) -> Result<()> {
        let _ = (stage, context);
        Ok(())
    }

    /// If true, the stage is skipped entirely (plugin handles it instead).
    fn should_skip(&self, stage: PipelineStage) -> bool {
        let _ = stage;
        false
    }
}

/// Manages plugin registration and dispatch to pipeline stages.
#[derive(Debug, Clone, Default)]
pub struct PluginManager {
    /// Plugins grouped by stage, sorted by plugin id for determinism.
    plugins_by_stage: BTreeMap<PipelineStage, Vec<Arc<dyn Plugin>>>,
    /// All registered plugins.
    all_plugins: Vec<Arc<dyn Plugin>>,
}

impl PluginManager {
    pub fn new() -> Self {
        Self {
            plugins_by_stage: BTreeMap::new(),
            all_plugins: Vec::new(),
        }
    }

    /// Register a plugin. The plugin is added to all stages it declares.
    pub fn register(&mut self, plugin: Box<dyn Plugin>) {
        let _id = plugin.id().to_string();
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

    /// Get plugins for a stage, sorted by plugin id.
    pub fn plugins_for_stage(&self, stage: PipelineStage) -> Vec<&dyn Plugin> {
        let mut plugins: Vec<&dyn Plugin> = self
            .plugins_by_stage
            .get(&stage)
            .map(|plugins| plugins.iter().map(|p| p.as_ref()).collect())
            .unwrap_or_default();
        plugins.sort_by(|a, b| a.id().cmp(b.id()));
        plugins
    }

    /// Get all registered plugins.
    pub fn all_plugins(&self) -> Vec<&dyn Plugin> {
        self.all_plugins.iter().map(|p| p.as_ref()).collect()
    }

    /// Check if any plugin is registered for a stage.
    pub fn has_plugins_for_stage(&self, stage: PipelineStage) -> bool {
        self.plugins_by_stage.contains_key(&stage)
    }

    /// Run before_stage hooks for all plugins registered for a stage.
    pub fn before_stage(&self, stage: PipelineStage, context: &mut PluginContext) -> Result<()> {
        for plugin in self.plugins_for_stage(stage) {
            plugin.before_stage(stage, context)?;
        }
        Ok(())
    }

    /// Run process hooks for all plugins registered for a stage.
    pub fn process(&self, stage: PipelineStage, data: &mut dyn Any) -> Result<()> {
        for plugin in self.plugins_for_stage(stage) {
            plugin.process(stage, data)?;
        }
        Ok(())
    }

    /// Run after_stage hooks for all plugins registered for a stage.
    pub fn after_stage(&self, stage: PipelineStage, context: &mut PluginContext) -> Result<()> {
        for plugin in self.plugins_for_stage(stage) {
            plugin.after_stage(stage, context)?;
        }
        Ok(())
    }

    /// Check if any plugin wants to skip a stage.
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
        before_called: std::sync::atomic::AtomicBool,
        process_called: std::sync::atomic::AtomicBool,
        after_called: std::sync::atomic::AtomicBool,
    }

    impl TestPlugin {
        fn new(id: &str, stages: Vec<PipelineStage>) -> Self {
            Self {
                id: id.to_string(),
                stages,
                before_called: std::sync::atomic::AtomicBool::new(false),
                process_called: std::sync::atomic::AtomicBool::new(false),
                after_called: std::sync::atomic::AtomicBool::new(false),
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

        fn before_stage(&self, stage: PipelineStage, _context: &mut PluginContext) -> Result<()> {
            let _ = stage;
            self.before_called
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn process(&self, stage: PipelineStage, _data: &mut dyn Any) -> Result<()> {
            let _ = stage;
            self.process_called
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn after_stage(&self, stage: PipelineStage, _context: &mut PluginContext) -> Result<()> {
            let _ = stage;
            self.after_called
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    impl Clone for TestPlugin {
        fn clone(&self) -> Self {
            TestPlugin {
                id: self.id.clone(),
                stages: self.stages.clone(),
                before_called: std::sync::atomic::AtomicBool::new(false),
                process_called: std::sync::atomic::AtomicBool::new(false),
                after_called: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    #[test]
    fn plugin_registration_and_stage_lookup() {
        let mut manager = PluginManager::new();
        let plugin = Box::new(TestPlugin::new("test-plugin", vec![PipelineStage::Admit]));
        manager.register(plugin);

        assert!(manager.has_plugins_for_stage(PipelineStage::Admit));
        assert!(!manager.has_plugins_for_stage(PipelineStage::Fetch));
        assert_eq!(manager.plugins_for_stage(PipelineStage::Admit).len(), 1);
        assert_eq!(manager.plugins_for_stage(PipelineStage::Fetch).len(), 0);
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
