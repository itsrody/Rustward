//! Warden's Addons: normal filter lists plus exact upstream exclusions.
//!
//! An addon is a small TOML file under the configured `addons.dir`. Its `rules` text is parsed as
//! one ordinary synthetic source (`addon:<id>`), so it passes the same parse/admit/verify pipeline
//! as every other list. It may also exclude upstream rules by exact canonical/upstream text before
//! ADMIT. The engine remains the oracle; an addon never gets a private matching or rewriting path.

use crate::{
    config::Dialect,
    detectability::{DetectabilityClass, ExclusionMatchMode},
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// A single addon file. Unknown fields are rejected so a typo cannot silently disable a patch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Addon {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_addon_version")]
    pub version: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Ordinary filter-list text, parsed as one synthetic source under `addon:<id>`.
    #[serde(default)]
    pub rules: String,
    #[serde(default = "default_addon_dialect")]
    pub dialect: Dialect,
    #[serde(default)]
    pub exclude: Vec<AddonExclusion>,
    /// SHA-256 of the addon file bytes. Filled by `Config::load`; part of the build ID.
    #[serde(skip)]
    pub source_sha256: String,
    #[serde(skip)]
    pub source_path: Option<PathBuf>,
}

fn default_addon_version() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

fn default_addon_dialect() -> Dialect {
    Dialect::Ubo
}

/// Removes an upstream rule when either its trimmed upstream text or its parsed canonical text is
/// exactly `text`. `sources` optionally restricts the patch to named source ids.
///
/// The `mode` field controls how `text` is matched against rule text:
/// - `Exact` (default): exact text match, preserving existing behavior
/// - `Prefix`: rule text starts with `text`
/// - `Suffix`: rule text ends with `text`
/// - `Contains`: rule text contains `text` anywhere
/// - `Regex`: `text` is treated as a regular expression
///
/// The optional `detectability_class` and `severity` fields record why a rule is considered
/// detectable by anti-adblock scripts, enabling audit and reporting of exclusion decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddonExclusion {
    pub text: String,
    #[serde(default)]
    pub mode: ExclusionMatchMode,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
    /// Fail the build when no upstream rule matches. This is the default: a stale anti-detection
    /// patch must be reviewed instead of silently doing nothing after an upstream refresh.
    #[serde(default = "default_true")]
    pub require_match: bool,
    /// Optional classification of why this rule is detectable by anti-adblock scripts.
    #[serde(default)]
    pub detectability_class: Option<DetectabilityClass>,
    /// Severity of the detectability finding (1=info, 5=critical). Default: medium (3).
    #[serde(default = "default_medium_severity")]
    pub severity: u8,
}

fn default_medium_severity() -> u8 {
    3
}

impl AddonExclusion {
    /// Checks whether this exclusion matches a given rule text using the configured match mode.
    pub fn matches(&self, text: &str) -> bool {
        self.mode.matches_pattern(&self.text, text)
    }

    /// Checks whether this exclusion applies to a given source ID.
    pub fn applies_to_source(&self, source_id: &str) -> bool {
        self.sources.is_empty() || self.sources.iter().any(|s| s == source_id)
    }
}

/// Addon settings and the files loaded from `dir` (relative to the config file's directory).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddonsConfig {
    #[serde(default = "default_addons_dir")]
    pub dir: PathBuf,
    #[serde(skip)]
    pub loaded: Vec<Addon>,
}

fn default_addons_dir() -> PathBuf {
    PathBuf::from("addons")
}

impl Default for AddonsConfig {
    fn default() -> Self {
        Self {
            dir: default_addons_dir(),
            loaded: Vec::new(),
        }
    }
}

impl AddonsConfig {
    pub fn enabled(&self) -> impl Iterator<Item = &Addon> {
        self.loaded.iter().filter(|addon| addon.enabled)
    }

    pub fn enabled_ids(&self) -> Vec<String> {
        self.enabled().map(|addon| addon.id.clone()).collect()
    }
}
