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
    plugin::{Plugin, PluginFunction, PluginsConfig},
    util::sha256_hex,
};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    Abp,
    Adguard,
    Ubo,
    Hosts,
    #[default]
    Auto,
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

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SourceFormat {
    #[default]
    Standard,
    Hosts,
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
    #[serde(default = "default_output_format")]
    pub format: OutputFormat,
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

fn default_output_format() -> OutputFormat {
    OutputFormat::Text
}

/// Output format for the published list. `Text` emits the human-readable
/// `Rustward.txt` filter list. `Dat` additionally emits the engine-native
/// flatbuffer-serialized `Rustward.dat` that can be loaded directly by
/// `Engine::deserialize()` with zero parse overhead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    Text,
    Dat,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectivesConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub include_root: Option<PathBuf>,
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
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RewriteConfig {
    #[serde(default)]
    pub enabled: Vec<String>,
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
    pub plugins: PluginsConfig,
    #[serde(default)]
    pub source: Vec<SourceConfig>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes =
            fs::read(path).with_context(|| format!("failed to read config {}", path.display()))?;
        let text = String::from_utf8(bytes)
            .with_context(|| format!("config {} is not UTF-8", path.display()))?;
        let mut config: Self = toml::from_str(&text)
            .with_context(|| format!("failed to parse config {}", path.display()))?;
        config.validate()?;
        config.load_plugins(path)?;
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
        Ok(())
    }

    /// Load every `*.toml` under `plugins.dir`, relative to the config file. The files are sorted by
    /// name so reports and build ids are deterministic regardless of directory iteration order.
    fn load_plugins(&mut self, config_path: &Path) -> Result<()> {
        let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
        let plugin_dir = config_dir.join(&self.plugins.dir);
        if plugin_dir.is_dir() {
            let mut paths: Vec<PathBuf> = fs::read_dir(&plugin_dir)
                .with_context(|| format!("failed to read plugins dir {}", plugin_dir.display()))?
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("toml"))
                .collect();
            paths.sort();
            for path in paths {
                let bytes = fs::read(&path)
                    .with_context(|| format!("failed to read plugin {}", path.display()))?;
                let text = String::from_utf8(bytes.clone())
                    .with_context(|| format!("plugin {} is not UTF-8", path.display()))?;
                let mut plugin: Plugin = toml::from_str(&text)
                    .with_context(|| format!("failed to parse plugin {}", path.display()))?;
                plugin.source_sha256 = sha256_hex(&bytes);
                plugin.source_path = Some(PathBuf::from(
                    path.strip_prefix(config_dir).unwrap_or(&path),
                ));
                self.plugins.loaded.push(plugin);
            }
        }
        self.plugins.loaded.sort_by(|a, b| a.name.cmp(&b.name));
        self.validate_plugins()
    }

    fn validate_plugins(&self) -> Result<()> {
        let source_ids: BTreeSet<&str> = self
            .source
            .iter()
            .map(|source| source.id.as_str())
            .collect();
        let mut plugin_names = BTreeSet::new();
        let mut exclusion_texts: BTreeMap<String, String> = BTreeMap::new();

        for plugin in &self.plugins.loaded {
            if !valid_plugin_id(&plugin.name) {
                anyhow::bail!(
                    "plugin name `{}` must be lowercase ASCII letters, digits, `.`, `_`, or `-`",
                    plugin.name
                );
            }
            if !plugin_names.insert(plugin.name.clone()) {
                anyhow::bail!("duplicate plugin name `{}`", plugin.name);
            }

            match &plugin.function {
                PluginFunction::Exclusion => {
                    let exclusion = plugin.exclusion.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "plugin `{}` has function `exclusion` but no exclusion fields",
                            plugin.name
                        )
                    })?;
                    if exclusion.text.trim() != exclusion.text
                        || exclusion.text.is_empty()
                        || exclusion.text.contains(['\n', '\r'])
                    {
                        anyhow::bail!(
                            "plugin `{}` exclusion text must be one exact non-empty line; got {:?}",
                            plugin.name,
                            exclusion.text
                        );
                    }
                    if let Some(reason) = &exclusion.reason {
                        if reason.contains(['\n', '\r']) {
                            anyhow::bail!(
                                "plugin `{}` exclusion reason must be one line",
                                plugin.name
                            );
                        }
                    }
                    let mut seen_sources = BTreeSet::new();
                    for source in &exclusion.sources {
                        if source.is_empty() || !source_ids.contains(source.as_str()) {
                            anyhow::bail!(
                                "plugin `{}` exclusion `{}` names unknown source `{}`",
                                plugin.name,
                                exclusion.text,
                                source
                            );
                        }
                        if !seen_sources.insert(source) {
                            anyhow::bail!(
                                "plugin `{}` exclusion `{}` repeats source `{}`",
                                plugin.name,
                                exclusion.text,
                                source
                            );
                        }
                    }
                    if let Some(other) =
                        exclusion_texts.insert(exclusion.text.clone(), plugin.name.clone())
                    {
                        anyhow::bail!(
                            "plugins `{other}` and `{}` both exclude `{}`",
                            plugin.name,
                            exclusion.text
                        );
                    }
                }
                PluginFunction::Injection => {
                    let injection = plugin.injection.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "plugin `{}` has function `injection` but no injection fields",
                            plugin.name
                        )
                    })?;
                    if injection.rules.trim().is_empty() {
                        anyhow::bail!(
                            "plugin `{}` has function `injection` but empty rules",
                            plugin.name
                        );
                    }
                }
                PluginFunction::DetectabilityPolicy => {
                    let policy = plugin.detectability_policy.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "plugin `{}` has function `detectability_policy` but no policy fields",
                            plugin.name
                        )
                    })?;
                    if policy.min_severity > 5 {
                        anyhow::bail!(
                            "plugin `{}` detectability min_severity must be 1-5, got {}",
                            plugin.name,
                            policy.min_severity
                        );
                    }
                    let mut seen_sources = BTreeSet::new();
                    for source in &policy.sources {
                        if source.is_empty() || !source_ids.contains(source.as_str()) {
                            anyhow::bail!(
                                "plugin `{}` policy source `{}` is unknown",
                                plugin.name,
                                source
                            );
                        }
                        if !seen_sources.insert(source) {
                            anyhow::bail!(
                                "plugin `{}` policy repeats source `{}`",
                                plugin.name,
                                source
                            );
                        }
                    }
                }
                PluginFunction::IndexEfficiency => {
                    let policy = plugin.index_efficiency.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "plugin `{}` has function `index_efficiency` but no policy fields",
                            plugin.name
                        )
                    })?;
                    if policy.min_match_cases == 0 {
                        anyhow::bail!(
                            "plugin `{}` index_efficiency min_match_cases must be at least 1",
                            plugin.name
                        );
                    }
                    let mut seen_sources = BTreeSet::new();
                    for source in &policy.sources {
                        if source.is_empty() || !source_ids.contains(source.as_str()) {
                            anyhow::bail!(
                                "plugin `{}` index_efficiency source `{}` is unknown",
                                plugin.name,
                                source
                            );
                        }
                        if !seen_sources.insert(source) {
                            anyhow::bail!(
                                "plugin `{}` index_efficiency repeats source `{}`",
                                plugin.name,
                                source
                            );
                        }
                    }
                }
                PluginFunction::CosmeticTierGuardian => {
                    let policy = plugin.cosmetic_tier_guardian.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "plugin `{}` has function `cosmetic_tier_guardian` but no policy fields",
                            plugin.name
                        )
                    })?;
                    let mut seen_sources = BTreeSet::new();
                    for source in &policy.sources {
                        if source.is_empty() || !source_ids.contains(source.as_str()) {
                            anyhow::bail!(
                                "plugin `{}` cosmetic_tier_guardian source `{}` is unknown",
                                plugin.name,
                                source
                            );
                        }
                        if !seen_sources.insert(source) {
                            anyhow::bail!(
                                "plugin `{}` cosmetic_tier_guardian repeats source `{}`",
                                plugin.name,
                                source
                            );
                        }
                    }
                }
                PluginFunction::ResourceRealization => {
                    let policy = plugin.resource_realization.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "plugin `{}` has function `resource_realization` but no policy fields",
                            plugin.name
                        )
                    })?;
                    let mut seen_sources = BTreeSet::new();
                    for source in &policy.sources {
                        if source.is_empty() || !source_ids.contains(source.as_str()) {
                            anyhow::bail!(
                                "plugin `{}` resource_realization source `{}` is unknown",
                                plugin.name,
                                source
                            );
                        }
                        if !seen_sources.insert(source) {
                            anyhow::bail!(
                                "plugin `{}` resource_realization repeats source `{}`",
                                plugin.name,
                                source
                            );
                        }
                    }
                }
                PluginFunction::BadfilterBarrier => {
                    let _ = plugin.badfilter_barrier.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "plugin `{}` has function `badfilter_barrier` but no barrier fields",
                            plugin.name
                        )
                    })?;
                }
                PluginFunction::DeterminismGuard => {
                    let _ = plugin.determinism_guard.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "plugin `{}` has function `determinism_guard` but no guard fields",
                            plugin.name
                        )
                    })?;
                }
                PluginFunction::FallbackWatchdog => {
                    let _ = plugin.fallback_watchdog.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "plugin `{}` has function `fallback_watchdog` but no watchdog fields",
                            plugin.name
                        )
                    })?;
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
        for plugin in &self.plugins.loaded {
            material.extend_from_slice(plugin.name.as_bytes());
            material.extend_from_slice(plugin.source_sha256.as_bytes());
        }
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

fn valid_plugin_id(id: &str) -> bool {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const BASE: &str = r#"
[engine]
profile = "desktop"
adblock_version = "=0.13.7"

[output]
path = "Rustward.txt"

[cosmetic]
allow_vetted_scriptlets = false

[plugins]
dir = "plugins"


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

    fn temp_root(name: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "rustward-plugin-config-{name}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp root");
        fs::write(root.join("sources.toml"), BASE).expect("write config");
        root
    }

    fn write_plugin(root: &Path, name: &str, body: &str) {
        let dir = root.join("plugins");
        fs::create_dir_all(&dir).expect("create plugins dir");
        fs::write(dir.join(name), body).expect("write plugin");
    }

    fn load(root: &Path) -> Result<Config> {
        Config::load(&root.join("sources.toml"))
    }

    #[test]
    fn loads_plugins_sorted_and_hashes_file_bytes() {
        let root = temp_root("sorted");
        write_plugin(
            &root,
            "b.toml",
            r#"
name = "b"
stage = "admit"
function = "exclusion"
[exclusion]
text = "b.example##.ad"
sources = ["local"]
"#,
        );
        write_plugin(
            &root,
            "a.toml",
            r#"
name = "a"
stage = "parse"
function = "injection"
[injection]
rules = "||a.example^"
"#,
        );

        let config = load(&root).expect("load config");
        let ids: Vec<_> = config
            .plugins
            .loaded
            .iter()
            .map(|plugin| plugin.name.as_str())
            .collect();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(
            config.plugins.loaded[0].source_path,
            Some(PathBuf::from("plugins/a.toml")),
            "report paths must be checkout-relative"
        );
        assert_eq!(
            config.plugins.loaded[0].source_sha256,
            sha256_hex(&fs::read(root.join("plugins/a.toml")).expect("read plugin"))
        );
        let before = config
            .config_hash(&root.join("sources.toml"))
            .expect("hash config");
        fs::write(
            root.join("plugins/a.toml"),
            "name = \"a\"\nstage = \"parse\"\nfunction = \"injection\"\n\n[injection]\nrules = \"||a.example^\"\n# reviewed change\n",
        )
        .expect("rewrite plugin");
        let after = load(&root)
            .expect("reload config")
            .config_hash(&root.join("sources.toml"))
            .expect("hash changed config");
        assert_ne!(before, after, "plugin bytes must affect the build id");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn missing_plugins_dir_is_ok() {
        let root = temp_root("missing-dir");
        assert!(
            load(&root).is_ok(),
            "a missing plugins.dir is OK when plugins are defined inline"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn rejects_duplicate_plugin_names() {
        let root = temp_root("duplicate-id");
        write_plugin(&root, "a.toml", "id = \"same\"\n");
        write_plugin(&root, "b.toml", "id = \"same\"\n");
        assert!(load(&root).is_err(), "duplicate names must be rejected");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn rejects_malformed_plugin_fields() {
        for (name, body) in [
            ("uppercase", "id = \"Bad\"\n"),
            ("zero-version", "id = \"x\"\nversion = 0\n"),
            ("empty-text", "id = \"x\"\n[[exclude]]\ntext = \"\"\n"),
            (
                "unknown-source",
                "id = \"x\"\n[[exclude]]\ntext = \"a##.ad\"\nsources = [\"missing\"]\n",
            ),
            (
                "duplicate-exclusion",
                "id = \"x\"\n[[exclude]]\ntext = \"a##.ad\"\n[[exclude]]\ntext = \"a##.ad\"\n",
            ),
            ("invalid-rules", "id = \"x\"\nrules = 1\n"),
            ("unknown-dialect", "id = \"x\"\ndialect = \"nope\"\n"),
            ("unknown-field", "id = \"x\"\nnot_a_field = true\n"),
        ] {
            let root = temp_root(name);
            write_plugin(&root, "addon.toml", body);
            assert!(load(&root).is_err(), "case `{name}` must be rejected");
            fs::remove_dir_all(&root).ok();
        }
    }

    #[test]
    fn loads_fallback_watchdog_without_unused_sampling_knobs() {
        let root = temp_root("fallback-watchdog");
        write_plugin(
            &root,
            "fallback-watchdog.toml",
            "name = \"fallback-watchdog\"\nstage = \"verify\"\nfunction = \"fallback_watchdog\"\n[fallback_watchdog]\nrequire_match = true\n",
        );
        let config = load(&root).expect("load watchdog plugin");
        let policy = config.plugins.loaded[0]
            .fallback_watchdog
            .as_ref()
            .expect("watchdog fields");
        assert!(policy.require_match);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn rejects_obsolete_fallback_watchdog_sampling_fields() {
        let root = temp_root("fallback-watchdog-legacy");
        write_plugin(
            &root,
            "fallback-watchdog.toml",
            "name = \"fallback-watchdog\"\nstage = \"verify\"\nfunction = \"fallback_watchdog\"\n[fallback_watchdog]\nsamples_per_rule = 3\nmax_samples = 10000\nrequire_match = true\n",
        );
        assert!(
            load(&root).is_err(),
            "obsolete sampling knobs must not silently deserialize"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn rejects_cross_plugin_overlap() {
        let root = temp_root("overlap");
        write_plugin(
            &root,
            "a.toml",
            "id = \"a\"\n[[exclude]]\ntext = \"a##.ad\"\n",
        );
        write_plugin(
            &root,
            "b.toml",
            "id = \"b\"\n[[exclude]]\ntext = \"a##.ad\"\n",
        );
        assert!(load(&root).is_err(), "overlapping plugins must be rejected");
        fs::remove_dir_all(&root).ok();
    }
}
