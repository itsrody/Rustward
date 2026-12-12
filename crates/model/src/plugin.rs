//! Warden's Plugins: standardized plugin configuration for pipeline stages.
//!
//! A plugin is a pipeline-stage hook with a name, a stage, and a function.
//! Plugin functions are built into the `plugin` crate:
//!   - `exclusion`: removes upstream rules matching a pattern at ADMIT
//!   - `injection`: injects synthetic rules at PARSE
//!
//! The engine remains the oracle; a plugin never gets a private matching or
//! rewriting path. Plugin exclusions are recorded as `PLUGIN_EXCLUDED`.

use crate::{
    config::Dialect,
    detectability::{DetectabilityClass, ExclusionMatchMode},
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// A plugin declaration from config. Unknown fields are rejected.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plugin {
    pub name: String,
    /// Pipeline stage this plugin hooks into (`parse`, `admit`, `dedup`, `rewrite`, `emit`).
    pub stage: PipelineStage,
    /// Plugin function: `exclusion` or `injection`.
    pub function: PluginFunction,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Fields for `function = "exclusion"`.
    #[serde(default)]
    pub exclusion: Option<PluginExclusion>,
    /// Fields for `function = "injection"`.
    #[serde(default)]
    pub injection: Option<PluginInjection>,
    /// SHA-256 of the plugin file bytes. Filled by `Config::load`; part of the build ID.
    #[serde(skip)]
    pub source_sha256: String,
    #[serde(skip)]
    pub source_path: Option<PathBuf>,
}

impl Default for Plugin {
    fn default() -> Self {
        Self {
            name: String::new(),
            stage: PipelineStage::Admit,
            function: PluginFunction::Exclusion,
            enabled: true,
            exclusion: None,
            injection: None,
            source_sha256: String::new(),
            source_path: None,
        }
    }
}

/// Pipeline stage a plugin hooks into.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStage {
    Parse,
    #[default]
    Admit,
    Dedup,
    Rewrite,
    Emit,
}

impl std::fmt::Display for PipelineStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse => write!(f, "parse"),
            Self::Admit => write!(f, "admit"),
            Self::Dedup => write!(f, "dedup"),
            Self::Rewrite => write!(f, "rewrite"),
            Self::Emit => write!(f, "emit"),
        }
    }
}

/// Plugin function type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PluginFunction {
    #[default]
    Exclusion,
    Injection,
}

/// Fields for `function = "exclusion"`.
///
/// Removes an upstream rule when its trimmed text matches `text` using `mode`.
/// `sources` optionally restricts the patch to named source ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginExclusion {
    pub text: String,
    #[serde(default)]
    pub mode: ExclusionMatchMode,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
    /// Fail the build when no upstream rule matches.
    #[serde(default = "default_true")]
    pub require_match: bool,
    #[serde(default)]
    pub detectability_class: Option<DetectabilityClass>,
    #[serde(default = "default_medium_severity")]
    pub severity: u8,
}

/// Fields for `function = "injection"`.
///
/// Parses `rules` text as one synthetic source under `plugin:<name>` and adds
/// the resulting records to the parse output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginInjection {
    /// Filter-list text, parsed as one synthetic source under `plugin:<name>`.
    #[serde(default)]
    pub rules: String,
    #[serde(default = "default_plugin_dialect")]
    pub dialect: Dialect,
}

fn default_plugin_dialect() -> Dialect {
    Dialect::Ubo
}

fn default_true() -> bool {
    true
}

fn default_medium_severity() -> u8 {
    3
}

impl PluginExclusion {
    /// Checks whether this exclusion matches a given rule text using the configured match mode.
    pub fn matches(&self, text: &str) -> bool {
        self.mode.matches_pattern(&self.text, text)
    }

    /// Checks whether this exclusion applies to a given source ID.
    pub fn applies_to_source(&self, source_id: &str) -> bool {
        self.sources.is_empty() || self.sources.iter().any(|s| s == source_id)
    }
}

/// Plugin settings and the files loaded from `dir` (relative to the config file).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginsConfig {
    #[serde(default = "default_plugins_dir")]
    pub dir: PathBuf,
    #[serde(skip)]
    pub loaded: Vec<Plugin>,
}

fn default_plugins_dir() -> PathBuf {
    PathBuf::from("plugins")
}

impl Default for PluginsConfig {
    fn default() -> Self {
        Self {
            dir: default_plugins_dir(),
            loaded: Vec::new(),
        }
    }
}

impl PluginsConfig {
    pub fn enabled(&self) -> impl Iterator<Item = &Plugin> {
        self.loaded.iter().filter(|plugin| plugin.enabled)
    }

    pub fn enabled_names(&self) -> Vec<String> {
        self.enabled().map(|plugin| plugin.name.clone()).collect()
    }
}

/// Validates a plugin name: lowercase ASCII letters, digits, `.`, `_`, or `-`.
pub fn valid_plugin_id(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}
