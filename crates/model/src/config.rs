//! Configuration schema for Rustward.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use crate::{
    model::{FastOperator, RuleFamily},
    util::sha256_hex,
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    Abp,
    Adguard,
    Ubo,
    Hosts,
    Auto,
}

impl Default for Dialect {
    fn default() -> Self {
        Self::Auto
    }
}

impl Dialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Abp => "abp",
            Self::Adguard => "adguard",
            Self::Ubo => "ubo",
            Self::Hosts => "hosts",
            Self::Auto => "auto",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SourceFormat {
    Standard,
    Hosts,
}

impl Default for SourceFormat {
    fn default() -> Self {
        Self::Standard
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    pub profile: String,
    pub adblock_version: String,
    #[serde(default)]
    pub permissions: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputConfig {
    pub path: PathBuf,
    #[serde(default = "default_emit_order")]
    pub emit_order: String,
    #[serde(default)]
    pub inline_audit_comments: bool,
    #[serde(default = "default_list_title")]
    pub title: String,
    /// Explicit override for fixtures. When omitted, the CLI derives the header from the pinned
    /// `last_modified` values in `lists.lock`, falling back to the Unix epoch if none are present.
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default = "default_list_expires")]
    pub expires: String,
    #[serde(default = "default_list_description")]
    pub description: String,
}

fn default_emit_order() -> String {
    "compiler-friendly-v1".to_string()
}

fn default_list_title() -> String {
    "Rustward".to_string()
}

fn default_list_expires() -> String {
    "2 days".to_string()
}

fn default_list_description() -> String {
    "Rust-verified rules list for Brave Browser.".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyConfig {
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub corpus: Vec<String>,
    #[serde(default)]
    pub max_mismatches: usize,
    #[serde(default = "default_max_cases")]
    pub max_cases: usize,
    #[serde(default = "default_max_cosmetic_hosts")]
    pub max_cosmetic_hosts: usize,
    #[serde(default = "default_bench_iterations")]
    pub bench_iterations: usize,
    /// Exact emitted rules that are inherently tokenless in the pinned engine. Any other emitted
    /// network rule without a token bucket blocks publication.
    #[serde(default)]
    pub index_fallback_allowlist: Vec<String>,
}

fn default_max_cases() -> usize {
    5_000
}

fn default_max_cosmetic_hosts() -> usize {
    256
}

fn default_bench_iterations() -> usize {
    3
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            required: false,
            corpus: vec!["generated".to_string(), "fixtures".to_string()],
            max_mismatches: 0,
            max_cases: default_max_cases(),
            max_cosmetic_hosts: default_max_cosmetic_hosts(),
            bench_iterations: default_bench_iterations(),
            index_fallback_allowlist: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectivesConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub include_root: Option<PathBuf>,
}

impl Default for DirectivesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            env: Vec::new(),
            include_root: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenRuleConfig {
    #[serde(default = "default_true")]
    pub require_fast_native: bool,
    #[serde(default = "default_true")]
    pub require_official_resources: bool,
    #[serde(default = "default_true")]
    pub require_engine_trust: bool,
    #[serde(default = "default_true")]
    pub rewrite_or_exclude: bool,
    #[serde(default = "default_true")]
    pub retain_eligible_non_fusable: bool,
    #[serde(default = "default_true")]
    pub zero_violations: bool,
}

fn default_true() -> bool {
    true
}

impl Default for GoldenRuleConfig {
    fn default() -> Self {
        Self {
            require_fast_native: true,
            require_official_resources: true,
            require_engine_trust: true,
            rewrite_or_exclude: true,
            retain_eligible_non_fusable: true,
            zero_violations: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcesConfig {
    pub ubo: UboResourcesConfig,
    /// Additional official snapshot published by Brave for its adblock-rust engine. Resources
    /// from this snapshot join the same catalog as uBO's official assets and pass the same
    /// grade, permission, dependency, and engine-realization gates.
    #[serde(default)]
    pub brave: Option<BraveResourcesConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BraveResourcesConfig {
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub commit: String,
    #[serde(default)]
    pub snapshot_path: Option<PathBuf>,
    #[serde(default)]
    pub snapshot_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UboResourcesConfig {
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub commit: String,
    #[serde(default)]
    pub scriptlets_path: String,
    #[serde(default)]
    pub snapshot_path: Option<PathBuf>,
    #[serde(default)]
    pub snapshot_sha256: String,
    #[serde(default = "default_trust_bit")]
    pub trust_bit: u8,
    #[serde(default = "default_true")]
    pub allow_standard: bool,
    #[serde(default = "default_true")]
    pub allow_trusted: bool,
    #[serde(default = "default_true")]
    pub require_realization: bool,
}

fn default_trust_bit() -> u8 {
    1
}

/// A host-qualified cosmetic hide selector that ADMIT rejects as `DETECTABLE_FORMAT`.
///
/// Anti-adblock scripts build synthetic elements in the page and check whether a filter list hides
/// them. There is no generic syntax-level predicate for that; this is an explicit, reviewable
/// policy list. A rule is excluded only when it is a native CSS hide, is not generic, has no
/// negated/entity hosts, and its complete host set is listed here. Entries name exact hosts, so a
/// selector shared with an unrelated site is not widened into an exclusion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectableCosmeticExclusion {
    pub hosts: Vec<String>,
    pub selector: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CosmeticConfig {
    #[serde(default = "default_true")]
    pub allow_native_css: bool,
    #[serde(default = "default_light_operators")]
    pub light_procedural_allowlist: Vec<String>,
    #[serde(default)]
    pub allow_regex_procedural_args: bool,
    #[serde(default)]
    pub allow_chained_procedural: bool,
    #[serde(default)]
    pub allow_action_operators: bool,
    #[serde(default = "default_true")]
    pub allow_vetted_scriptlets: bool,
    #[serde(default)]
    pub allow_css_injection: bool,
    #[serde(default)]
    pub allow_js_injection: bool,
    /// Exact host/selector pairs dropped before admission as anti-detection bait.
    #[serde(default)]
    pub detectable_exclusions: Vec<DetectableCosmeticExclusion>,
}

fn default_light_operators() -> Vec<String> {
    vec!["has-text".to_string(), "matches-attr".to_string()]
}

impl Default for CosmeticConfig {
    fn default() -> Self {
        Self {
            allow_native_css: true,
            light_procedural_allowlist: default_light_operators(),
            allow_regex_procedural_args: false,
            allow_chained_procedural: false,
            allow_action_operators: false,
            allow_vetted_scriptlets: true,
            allow_css_injection: false,
            allow_js_injection: false,
            detectable_exclusions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteConfig {
    #[serde(default)]
    pub enabled: Vec<String>,
    #[serde(default)]
    pub regex_fusion: bool,
}

impl Default for RewriteConfig {
    fn default() -> Self {
        Self {
            enabled: Vec::new(),
            regex_fusion: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmitConfig {
    /// Admit patterns the engine flags as regex only because they contain `^` separators.
    /// These compile to bounded literal matchers rather than user-authored regular expressions.
    #[serde(default = "default_true")]
    pub literal_boundary_regex: bool,
    /// Normalize literal `:contains(...)` / `:-abp-contains(...)` selectors to `:has-text(...)`.
    #[serde(default = "default_true")]
    pub literal_contains_rewrite: bool,
    /// Normalize the AdGuard `$queryprune=name` alias to engine-native `$removeparam=name`.
    /// Only literal `[A-Za-z0-9_-]+` values are eligible; regex-valued inputs stay excluded.
    #[serde(default = "default_true")]
    pub queryprune_alias: bool,
    /// Slow or complex families removed in one batch before per-rule admission.
    #[serde(default = "default_exclude_families")]
    pub exclude_families: Vec<RuleFamily>,
    /// Semantic gaps that are knowingly accepted. All other `SemanticGap` rules are excluded.
    #[serde(default = "default_accepted_semantic_gaps")]
    pub accepted_semantic_gaps: Vec<String>,
}

fn default_exclude_families() -> Vec<RuleFamily> {
    vec![RuleFamily::NestedProcedural]
}

fn default_accepted_semantic_gaps() -> Vec<String> {
    vec![
        "all".to_string(),
        "dropped_method".to_string(),
        "dropped_scheme".to_string(),
    ]
}

impl Default for AdmitConfig {
    fn default() -> Self {
        Self {
            literal_boundary_regex: true,
            literal_contains_rewrite: true,
            queryprune_alias: true,
            exclude_families: default_exclude_families(),
            accepted_semantic_gaps: default_accepted_semantic_gaps(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceConfig {
    pub id: String,
    pub url: String,
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Pin for the raw source bytes. Required for HTTP(S) sources.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Pins for `!#include` files, keyed by the include token used in the list.
    #[serde(default)]
    pub include_sha256: BTreeMap<String, String>,
    #[serde(default)]
    pub dialect: Dialect,
    #[serde(default)]
    pub format: SourceFormat,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub trusted: bool,
    #[serde(default)]
    pub permissions: u8,
    #[serde(default)]
    pub license: String,
    /// Optional pinned metadata date for local sources. Remote sources normally use the HTTP
    /// `Last-Modified` header, which is also recorded in `lists.lock`.
    #[serde(default)]
    pub last_modified: Option<String>,
}

fn default_priority() -> i32 {
    50
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub engine: EngineConfig,
    pub output: OutputConfig,
    #[serde(default)]
    pub verify: VerifyConfig,
    #[serde(default)]
    pub directives: DirectivesConfig,
    #[serde(default)]
    pub golden_rule: GoldenRuleConfig,
    #[serde(default)]
    pub resources: Option<ResourcesConfig>,
    #[serde(default)]
    pub cosmetic: CosmeticConfig,
    #[serde(default)]
    pub rewrite: RewriteConfig,
    #[serde(default)]
    pub admit: AdmitConfig,
    #[serde(default)]
    pub source: Vec<SourceConfig>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes =
            fs::read(path).with_context(|| format!("failed to read config {}", path.display()))?;
        let text = String::from_utf8(bytes)
            .with_context(|| format!("config {} is not UTF-8", path.display()))?;
        let config: Self = toml::from_str(&text)
            .with_context(|| format!("failed to parse config {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    /// Reject cosmetic policy that cannot be honored. The procedural allowlist is limited to
    /// operators whose in-page evaluation is a single non-layout predicate; a typo or an
    /// unconfirmed operator must fail the build instead of silently broadening admission.
    fn validate(&self) -> Result<()> {
        let allowed = FastOperator::performance_confirmed_names();
        for name in &self.cosmetic.light_procedural_allowlist {
            if !FastOperator::performance_confirmed(name) {
                anyhow::bail!(
                    "cosmetic.light_procedural_allowlist contains `{name}`, which is not a \
                     performance-confirmed procedural operator; allowed: {}",
                    allowed.join(", ")
                );
            }
        }
        if self.cosmetic.allow_action_operators {
            anyhow::bail!(
                "cosmetic.allow_action_operators must stay disabled: action operators are not \
                 native CSS and are not admitted by the cosmetic tier gate"
            );
        }
        if self.cosmetic.allow_vetted_scriptlets {
            anyhow::bail!(
                "cosmetic.allow_vetted_scriptlets must stay disabled: scriptlet injection runs in \
                 page context, is fingerprintable, and is excluded as DETECTABLE_FORMAT"
            );
        }
        let mut exclusions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for exclusion in &self.cosmetic.detectable_exclusions {
            if exclusion.selector.trim().is_empty() || exclusion.selector.contains(['\n', '\r']) {
                anyhow::bail!(
                    "cosmetic.detectable_exclusions selector must be one non-empty line; got {:?}",
                    exclusion.selector
                );
            }
            if exclusion.hosts.is_empty() {
                anyhow::bail!(
                    "cosmetic.detectable_exclusions for `{}` must list at least one host",
                    exclusion.selector
                );
            }
            let seen_hosts = exclusions.entry(exclusion.selector.clone()).or_default();
            for host in &exclusion.hosts {
                if host.is_empty()
                    || !host.chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_')
                    })
                {
                    anyhow::bail!(
                        "cosmetic.detectable_exclusions host `{host}` for `{}` must be a \
                         lowercase ASCII hostname",
                        exclusion.selector
                    );
                }
                if !seen_hosts.insert(host.clone()) {
                    anyhow::bail!(
                        "cosmetic.detectable_exclusions repeats host `{host}` for selector `{}`",
                        exclusion.selector
                    );
                }
            }
        }
        Ok(())
    }

    pub fn config_hash(&self, path: &Path) -> Result<String> {
        let bytes = fs::read(path)?;
        let mut material = bytes;
        material.extend_from_slice(self.engine.adblock_version.as_bytes());
        material.extend_from_slice(self.output.emit_order.as_bytes());
        Ok(sha256_hex(&material))
    }

    pub fn profile_hash(&self, root: &Path) -> String {
        let profile_path = root.join("config/profiles.toml");
        let profile_bytes = fs::read(&profile_path).unwrap_or_default();
        let mut material = profile_bytes;
        material.extend_from_slice(self.engine.profile.as_bytes());
        material.extend_from_slice(&[self.engine.permissions]);
        sha256_hex(&material)
    }

    pub fn enabled_sources(&self) -> impl Iterator<Item = &SourceConfig> {
        self.source.iter().filter(|source| source.enabled)
    }

    pub fn rewrite_enabled(&self, family: &str) -> bool {
        self.rewrite.enabled.iter().any(|item| item == family)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(cosmetic_extra: &str) -> std::result::Result<Config, toml::de::Error> {
        let text = format!(
            r#"
[engine]
profile = "desktop"
adblock_version = "=0.13.7"

[output]
path = "Rustward.txt"

[cosmetic]
allow_vetted_scriptlets = false
{cosmetic_extra}
"#
        );
        toml::from_str(&text)
    }

    #[test]
    fn accepts_complete_host_selector_exclusion() {
        let config = config(
            r#"
[[cosmetic.detectable_exclusions]]
hosts = ["sextb.net"]
selector = "div[data-spots]"
"#,
        )
        .expect("parse config");
        config.validate().expect("valid exclusion");
    }

    #[test]
    fn rejects_missing_hosts_at_parse() {
        assert!(
            config("[[cosmetic.detectable_exclusions]]\nselector = \"div\"").is_err(),
            "hosts must be required"
        );
    }

    #[test]
    fn rejects_incomplete_or_ambiguous_exclusions() {
        for extra in [
            "[[cosmetic.detectable_exclusions]]\nhosts = []\nselector = \"div\"",
            "[[cosmetic.detectable_exclusions]]\nhosts = [\"Sextb.net\"]\nselector = \"div\"",
            "[[cosmetic.detectable_exclusions]]\nhosts = [\"a.com\", \"a.com\"]\nselector = \"div\"",
            "[[cosmetic.detectable_exclusions]]\nhosts = [\"a.com\"]\nselector = \"div\"\n\
             [[cosmetic.detectable_exclusions]]\nhosts = [\"a.com\"]\nselector = \"div\"",
            "[[cosmetic.detectable_exclusions]]\nhosts = [\"a.com\"]\nselector = \"div\\nspan\"",
        ] {
            let config = config(extra).expect("parse config");
            config.validate().expect_err("must reject");
        }
    }
}
