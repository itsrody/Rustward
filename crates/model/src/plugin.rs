//! Warden's Plugins: standardized plugin configuration for pipeline stages.
//!
//! A plugin is a pipeline-stage hook with a name, a stage, and a function.
//! Plugin functions are built into the `plugin` crate:
//!   - `exclusion`: removes upstream rules matching a pattern at ADMIT
//!   - `injection`: injects synthetic rules at PARSE
//!   - `detectability_policy`: applies detectability-based exclusion policy at ADMIT/DEDUP
//!   - `golden_rule_probe`: probes each admitted rule against the real engine at ADMIT,
//!     excluding rules whose engine decision does not match admission expectation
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
    /// Plugin function: `exclusion`, `injection`, `detectability_policy`,
    /// `golden_rule_probe`, `index_efficiency`, `cosmetic_tier_guardian`,
    /// `resource_realization`, `badfilter_barrier`, or `determinism_guard`.
    pub function: PluginFunction,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Fields for `function = "exclusion"`.
    #[serde(default)]
    pub exclusion: Option<PluginExclusion>,
    /// Fields for `function = "injection"`.
    #[serde(default)]
    pub injection: Option<PluginInjection>,
    /// Fields for `function = "detectability_policy"`.
    #[serde(default)]
    pub detectability_policy: Option<PluginDetectabilityPolicy>,
    /// Fields for `function = "golden_rule_probe"`.
    #[serde(default)]
    pub golden_rule_probe: Option<PluginGoldenRuleProbe>,
    /// Fields for `function = "index_efficiency"`.
    #[serde(default)]
    pub index_efficiency: Option<PluginIndexEfficiency>,
    /// Fields for `function = "cosmetic_tier_guardian"`.
    #[serde(default)]
    pub cosmetic_tier_guardian: Option<PluginCosmeticTierGuardian>,
    /// Fields for `function = "resource_realization"`.
    #[serde(default)]
    pub resource_realization: Option<PluginResourceRealization>,
    /// Fields for `function = "badfilter_barrier"`.
    #[serde(default)]
    pub badfilter_barrier: Option<PluginBadfilterBarrier>,
    /// Fields for `function = "determinism_guard"`.
    #[serde(default)]
    pub determinism_guard: Option<PluginDeterminismGuard>,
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
            detectability_policy: None,
            golden_rule_probe: None,
            index_efficiency: None,
            cosmetic_tier_guardian: None,
            resource_realization: None,
            badfilter_barrier: None,
            determinism_guard: None,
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
    /// Applies a detectability-based exclusion policy at stage 2 (ADMIT/DEDUP).
    /// Detectable cosmetic rules that cannot be safely rewritten are excluded;
    /// rules that can be rewritten to a non-detectable form are kept for
    /// classification and rewriting at stages 3 & 4.
    DetectabilityPolicy,
    /// Probes each admitted rule against the real engine at ADMIT.
    /// Rules whose engine decision does not match admission expectation are
    /// excluded as PLUGIN_EXCLUDED with a typed reason.
    GoldenRuleProbe,
    /// Checks index token buckets at stage 4 (REWRITE).
    /// Rules that would fall to token-0 fallback or whose only token is
    /// broad/negated $to= are excluded. Also flags rules that are not
    /// optimizer-eligible.
    IndexEfficiency,
    /// Re-parses every emitted cosmetic line at stage 6 (EMIT) and checks
    /// the cosmetic tier: native CSS, trusted procedural (has-text/matches-attr),
    /// no action operators, no scriptlets, no folded procedural operators.
    CosmeticTierGuardian,
    /// Proves each $redirect/scriptlet resource is realized by the engine
    /// at stage 2 (ADMIT). Checks name exists in pinned snapshot, permission 0
    /// for redirects, dependency closure, and engine realization.
    ResourceRealization,
    /// Audits that no $badfilter target EngineId is reintroduced by dedup
    /// (stage 3) or rewrite (stage 4). $badfilter is a hard barrier.
    BadfilterBarrier,
    /// Hashes the emitted text at stage 6 (EMIT) and compares against the
    /// build_id-derived hash to guarantee byte-identical deterministic output.
    DeterminismGuard,
}

/// Fields for `function = "detectability_policy"`.
///
/// Applies a detectability policy to cosmetic rules at stage 2:
///   - Rules classified as detectable AND ineligible for rewrite → excluded
///   - Rules classified as detectable AND rewritable → kept (for stage 3/4 rewrite)
///   - Rules not classified as detectable → kept unchanged
///   - `min_severity` sets the minimum severity threshold for exclusion (default: medium=3).
///   - `sources` optionally restricts the policy to named source ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginDetectabilityPolicy {
    /// Minimum detectability severity for exclusion (1=info, 5=critical).
    #[serde(default = "default_medium_severity")]
    pub min_severity: u8,
    /// Optional source IDs to restrict the policy to.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Exclude rules even if they could be rewritten (default: false,
    /// meaning rewritable detectable rules are kept for stage 3/4).
    #[serde(default)]
    pub exclude_rewritable: bool,
    /// Fail the build when no detectable rule matches (default: false,
    /// since this is a general policy, not a targeted patch).
    #[serde(default)]
    pub require_match: bool,
}

/// Fields for `function = "golden_rule_probe"`.
///
/// Probes each admitted network/cosmetic rule against the real adblock-rust engine
/// at ADMIT. A rule is excluded when its engine decision (should_block, important,
/// exception presence, redirect, rewritten_url) does not match its admission expectation,
/// or when the rule is not engine-realizable. Excluded rules are recorded as
/// `PLUGIN_EXCLUDED` with a typed reason, so VERIFY never sees a rule it cannot
/// reproduce.
///
/// `min_match_cases` sets how many probe requests per rule (default: 3). Higher
/// values probe more URL/type/method combinations but increase admission time.
/// `require_match` fails the build when no rule is probed (default: false).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginGoldenRuleProbe {
    /// Number of probe requests per admitted rule (default: 3).
    #[serde(default = "default_golden_rule_probe_match_cases")]
    pub min_match_cases: u8,
    /// Optional source IDs to restrict probing to.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Fail the build when no rule matches the probe (default: false).
    #[serde(default)]
    pub require_match: bool,
}

fn default_golden_rule_probe_match_cases() -> u8 {
    3
}

/// Fields for `function = "index_efficiency"`.
///
/// Checks index token buckets at stage 4 (REWRITE):
///     - Rules that would fall to token-0 fallback (no usable index token)
///       are excluded as PLUGIN_EXCLUDED.
///     - Rules whose only token is broad/negated $to= are flagged; the engine
///       builder drops them, so they waste index space.
///     - Rules that are not optimizer-eligible (have $domain, $to, $redirect,
///       $csp, or hostname anchor) are noted but not excluded.
///
/// `min_match_cases` sets probe requests per rule (default: 3).
/// `sources` optionally restricts to named source ids.
/// `require_match` fails the build when no rule would be flagged (default: false).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginIndexEfficiency {
    /// Minimum number of probe requests per rule (default: 3).
    #[serde(default = "default_index_efficiency_match_cases")]
    pub min_match_cases: u8,
    /// Optional source IDs to restrict the check to.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Exclude rules with no index token (default: true).
    #[serde(default = "default_true")]
    pub exclude_tokenless: bool,
    /// Exclude rules whose only token is broad/negated $to= (default: true).
    #[serde(default = "default_true")]
    pub exclude_broad_to: bool,
    /// Fail the build when no rule is flagged (default: false).
    #[serde(default)]
    pub require_match: bool,
}

fn default_index_efficiency_match_cases() -> u8 {
    3
}

/// Fields for `function = "cosmetic_tier_guardian"`.
///
/// Re-parses every emitted cosmetic line at stage 6 (EMIT) and checks the
/// cosmetic tier:
///   - Native CSS (ok)
///   - Trusted procedural: has-text/matches-attr, one operator, literal arg (ok)
///   - Action operators (:style, :remove, etc.) → excluded
///   - Scriptlets (##+js) → excluded
///   - Folded procedural operators (:has(:has-text), etc.) → excluded
///   - Unparsable cosmetic lines → excluded
///
/// `sources` optionally restricts to named source ids.
/// `require_match` fails the build when no rule is flagged (default: false).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginCosmeticTierGuardian {
    /// Optional source IDs to restrict the check to.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Fail the build when no rule is flagged (default: false).
    #[serde(default)]
    pub require_match: bool,
}

/// Fields for `function = "resource_realization"`.
///
/// Proves each $redirect/scriptlet resource is realized by the engine at
/// stage 2 (ADMIT):
///   - Name exists in pinned snapshot
///   - Permission 0 for redirects
///   - Dependency closure: every dependency is also injectable
///   - Engine realization: url_cosmetic_resources contains the invocation
///
/// `sources` optionally restricts to named source ids.
/// `require_match` fails the build when no resource is checked (default: false).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginResourceRealization {
    /// Optional source IDs to restrict the check to.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Fail the build when no resource is checked (default: false).
    #[serde(default)]
    pub require_match: bool,
}

/// Fields for `function = "badfilter_barrier"`.
///
/// Audits that no $badfilter target EngineId is reintroduced by dedup
/// (stage 3) or rewrite (stage 4). $badfilter is a hard barrier: no
/// rewrite, dedup, or subsumption may cross it.
///
/// `require_match` fails the build when no barrier violation is found
/// (default: false, since this is a guard, not a targeted patch).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginBadfilterBarrier {
    /// Fail the build when no barrier violation is found (default: false).
    #[serde(default)]
    pub require_match: bool,
}

/// Fields for `function = "determinism_guard"`.
///
/// Hashes the emitted text at stage 6 (EMIT) and compares against the
/// build_id-derived hash to guarantee byte-identical deterministic output.
/// If the hash differs, the build fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginDeterminismGuard {
    /// Fail the build when the hash does not match (default: true).
    #[serde(default = "default_true")]
    pub require_match: bool,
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
