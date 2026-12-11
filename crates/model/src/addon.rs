//! Warden's Addons: declarative, reviewable patches applied between PARSE and ADMIT.
//!
//! An addon is a small TOML file under the configured `addons.dir`. It can do exactly two things:
//! exclude upstream rules by exact canonical/upstream text, and inject native rules that then pass
//! the same parse/admit/verify pipeline as every other rule. The engine remains the oracle; an
//! addon never gets a private matching or rewriting path.

use crate::config::Dialect;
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
    #[serde(default)]
    pub exclude: Vec<AddonExclusion>,
    #[serde(default)]
    pub inject: Vec<AddonInjection>,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddonExclusion {
    pub text: String,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
    /// Fail the build when no upstream rule matches. This is the default: a stale anti-detection
    /// patch must be reviewed instead of silently doing nothing after an upstream refresh.
    #[serde(default = "default_true")]
    pub require_match: bool,
}

/// A native rule authored by the addon. It is parsed and admitted exactly like a source rule, under
/// a synthetic source id (`addon:<id>`), so golden-rule, dedup, rewrite, and verification gates all
/// apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddonInjection {
    pub rule: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default = "default_addon_dialect")]
    pub dialect: Dialect,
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
