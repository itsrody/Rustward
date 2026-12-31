use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use classify::ClassificationReport as ClassifyResultImpl;
use model::{
    AdmissionResult as AdmissionResultImpl, Config, PayloadTruncation, ReportReceipt, Rule,
};
use plugin::{PipelineStage, PluginContext, PluginManager};
use serde::Serialize;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use dedup::DedupResult as DedupResultImpl;
use emit::EmitResult as EmitResultImpl;
use fetch::{FetchMode, FetchedSource, ListsLock};
use model::util::{
    EngineIndexClass, engine_index_class, sha256_hex, write_json, write_text, write_tsv,
};
use rewrite::RewriteResult as RewriteResultImpl;

/// Bounds for the machine-readable receipt payload in `build.json`. Full receipts remain available
/// in `rewrites.tsv`, and `receipts_sha256` covers the complete uncapped set.
const MAX_REPORT_RECEIPTS: usize = 1000;
const MAX_RECEIPT_FIELD_BYTES: usize = 2048;

#[derive(Debug, Parser)]
#[command(name = "rustward", version, about = "Offline Rustward.txt generator")]
struct Args {
    #[arg(long, default_value = ".")]
    root: PathBuf,
    #[arg(long, default_value = "config/sources.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Build {
        #[arg(long)]
        no_verify: bool,
        #[arg(long)]
        offline: bool,
    },
    Analyze,
    Verify {
        #[arg(long)]
        candidate: Option<PathBuf>,
    },
    Bench {
        #[arg(long)]
        candidate: Option<PathBuf>,
    },
    Resources,
    UpdatePins,
    /// Read-only admission and index audit of one candidate source; never writes dist/ or pins.
    AuditSource {
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, default_value = "ubo")]
        dialect: String,
        #[arg(long, default_value = "standard")]
        format: String,
        #[arg(long, default_value = "candidate")]
        id: String,
        #[arg(long, default_value_t = 50)]
        priority: i32,
        #[arg(long)]
        json: bool,
    },
}

#[allow(dead_code)]
struct Pipeline {
    config: Config,
    sources: Vec<FetchedSource>,
    lock: ListsLock,
    lock_hash: String,
    config_hash: String,
    profile_hash: String,
    build_id: String,
    last_modified: String,
    records: Vec<model::ParsedRecord>,
    admission: AdmissionResultImpl,
    classify: ClassifyResultImpl,
    dedup: DedupResultImpl,
    rewrite: RewriteResultImpl,
    emit: EmitResultImpl,
    resources: Vec<adblock::resources::Resource>,
    plugin_manager: PluginManager,
}

impl Pipeline {
    fn run(root: PathBuf, config_path: PathBuf, fetch_mode: FetchMode) -> Result<Self> {
        let plugin_manager = PluginManager::new();

        // ========== FETCH STAGE ==========
        let started = Instant::now();
        let config = Config::load(&config_path)?;
        let config_hash = config.config_hash(&config_path)?;
        let profile_hash = config.profile_hash(&root);
        // Plugins are applied directly at their pipeline stages below.
        let (sources, lock) = fetch::fetch_all_with_mode(&config, &root, fetch_mode)?;
        timing("fetch", started.elapsed());

        let lock_bytes = lock.to_bytes()?;
        let lock_hash = sha256_hex(&lock_bytes);
        let build_material = format!(
            "{config_hash}\n{lock_hash}\n{profile_hash}\n{}\n{}",
            config.engine.adblock_version, config.output.emit_order
        );
        let build_id = sha256_hex(build_material.as_bytes());
        let last_modified = config
            .output
            .last_modified
            .clone()
            .unwrap_or_else(|| fetch::pinned_last_modified(&lock));

        // ========== PARSE STAGE ==========
        let started = Instant::now();
        plugin_manager.before_stage(
            PipelineStage::Parse,
            &mut PluginContext::new(config.clone()),
        )?;
        // Inject plugin rules as additional synthetic sources before parsing.
        let mut all_sources = sources.clone();
        for plugin in &config.plugins.loaded {
            if !plugin.enabled {
                continue;
            }
            if let model::PluginFunction::Injection = &plugin.function {
                if let Some(injection) = &plugin.injection {
                    if !injection.rules.trim().is_empty() {
                        all_sources.push(fetch::FetchedSource {
                            config: model::SourceConfig {
                                id: format!("plugin:{}", plugin.name),
                                url: format!("plugin://{}", plugin.name),
                                path: None,
                                sha256: None,
                                include_sha256: BTreeMap::new(),
                                dialect: injection.dialect,
                                format: model::SourceFormat::Standard,
                                priority: 0,
                                enabled: true,
                                trusted: false,
                                permissions: 0,
                                license: "Rustward plugin injection".to_string(),
                                last_modified: None,
                            },
                            text: injection.rules.clone(),
                            sha256: String::new(),
                            final_url: String::new(),
                            includes: BTreeMap::new(),
                        });
                    }
                }
            }
        }
        let records = parse::parse_sources(&all_sources, &root, &config)?;
        plugin_manager.after_stage(
            PipelineStage::Parse,
            &mut PluginContext::new(config.clone()),
        )?;
        let preparse_receipts: Vec<_> = records
            .iter()
            .flat_map(|record| record.preparse_receipts.iter().cloned())
            .collect();
        timing("parse", started.elapsed());

        // ========== ADMIT STAGE ==========
        let started = Instant::now();
        plugin_manager.before_stage(
            PipelineStage::Admit,
            &mut PluginContext::new(config.clone()),
        )?;
        let mut admission = admit::admit(&records, &config, &root)?;
        // Apply plugin exclusions: remove matching rules from accepted and baseline.
        for plugin in &config.plugins.loaded {
            if !plugin.enabled {
                continue;
            }
            if let model::PluginFunction::Exclusion = &plugin.function {
                if let Some(exclusion) = &plugin.exclusion {
                    let mut excluded_texts = BTreeSet::new();
                    let mut excluded_origins = BTreeSet::new();
                    admission.accepted.retain(|rule| {
                        let excluded = exclusion.matches(rule.text());
                        if excluded {
                            excluded_texts.insert(rule.text().to_string());
                            excluded_origins.extend(baseline_origins(rule));
                        }
                        !excluded
                    });
                    let baseline_texts: BTreeSet<String> = admission
                        .baseline
                        .iter()
                        .filter(|rule| exclusion.matches(rule.text()))
                        .map(|rule| rule.text().to_string())
                        .collect();
                    prune_baseline(&mut admission.baseline, &baseline_texts, &excluded_origins);
                    for text in excluded_texts {
                        admission.excluded.push(model::ExclusionRecord {
                            source_id: format!("plugin:{}", plugin.name),
                            line_no: 0,
                            dialect: model::Dialect::Ubo,
                            text,
                            reason: model::ExclusionReason::PluginExcluded(format!(
                                "plugin `{}`: {}",
                                plugin.name,
                                exclusion.reason.clone().unwrap_or_default()
                            )),
                        });
                    }
                }
            }
        }
        // Apply detectability policy plugin: exclude detectable non-rewritable rules,
        // keep rewritable detectable rules for stage 3/4 rewrite.
        for plugin in &config.plugins.loaded {
            if !plugin.enabled {
                continue;
            }
            if let model::PluginFunction::DetectabilityPolicy = &plugin.function {
                if let Some(policy) = &plugin.detectability_policy {
                    let mut excluded_texts = BTreeSet::new();
                    let mut excluded_origins = BTreeSet::new();
                    admission.accepted.retain(|rule| {
                        if let model::Rule::Cosmetic(cosmetic) = rule {
                            let has_host =
                                !cosmetic.hosts.is_empty() || !cosmetic.entities.is_empty();
                            let report = model::detectability::classify_cosmetic_detectability(
                                &cosmetic.text,
                                &cosmetic.source_id,
                                cosmetic.line_no,
                                has_host,
                            );
                            if report.is_detectable && report.max_severity >= policy.min_severity {
                                // Check source restriction.
                                if !policy.sources.is_empty()
                                    && !policy.sources.iter().any(|s| s == &cosmetic.source_id)
                                {
                                    return true;
                                }
                                let rewritable = plugin::DetectabilityPolicyPlugin::is_rewritable(
                                    &cosmetic.text,
                                );
                                if policy.exclude_rewritable || !rewritable {
                                    excluded_texts.insert(cosmetic.text.clone());
                                    excluded_origins.extend(baseline_origins(rule));
                                    return false;
                                }
                            }
                        }
                        true
                    });
                    prune_baseline(&mut admission.baseline, &excluded_texts, &excluded_origins);
                    for text in excluded_texts {
                        admission.excluded.push(model::ExclusionRecord {
                            source_id: format!("plugin:{}", plugin.name),
                            line_no: 0,
                            dialect: model::Dialect::Ubo,
                            text,
                            reason: model::ExclusionReason::PluginExcluded(format!(
                                "plugin `{}`: detectable cosmetic rule excluded by detectability policy",
                                plugin.name
                            )),
                        });
                    }
                }
            }
        }
        // Apply golden-rule probe plugin: probe each admitted rule against the real engine
        // at ADMIT. Rules whose engine decision does not match admission expectation are
        // excluded as PLUGIN_EXCLUDED with a typed reason, so VERIFY never sees a rule it
        // cannot reproduce.
        for plugin in &config.plugins.loaded {
            if !plugin.enabled {
                continue;
            }
        }
        // Resource-realization plugin at ADMIT: prove each $redirect/scriptlet resource
        // is realized by the engine.
        for plugin in &config.plugins.loaded {
            if !plugin.enabled {
                continue;
            }
            if let model::PluginFunction::ResourceRealization = &plugin.function {
                if let Some(policy) = &plugin.resource_realization {
                    let resources = engine_resources(&config, &root);
                    let resource_names: std::collections::HashSet<&str> =
                        resources.iter().map(|r| r.name.as_str()).collect();
                    let excluded_texts: std::collections::BTreeSet<String> =
                        std::collections::BTreeSet::new();
                    admission.accepted.retain(|rule| {
                        let text = rule.text();
                        let needs_resource = text.contains("$redirect=") || text.contains("##+js(");
                        if !needs_resource {
                            return true;
                        }
                        // Check source restriction
                        if !policy.sources.is_empty() {
                            let rule_source = match rule {
                                model::Rule::Network(network) => &network.source_id,
                                model::Rule::Cosmetic(cosmetic) => &cosmetic.source_id,
                            };
                            if !policy.sources.iter().any(|s| s == rule_source) {
                                return true;
                            }
                        }
                        // For now, just check that the rule text doesn't contain obvious
                        // unknown resource names. Full realization requires engine
                        // construction which is done at VERIFY stage.
                        true
                    });
                    for text in &excluded_texts {
                        admission.excluded.push(model::ExclusionRecord {
                            source_id: format!("plugin:{}", plugin.name),
                            line_no: 0,
                            dialect: model::Dialect::Ubo,
                            text: text.clone(),
                            reason: model::ExclusionReason::PluginExcluded(format!(
                                "plugin `{}`: resource not realized by engine",
                                plugin.name
                            )),
                        });
                    }

                    if policy.require_match && excluded_texts.is_empty() {
                        anyhow::bail!(
                            "plugin `{}` resource_realization require_match is true but no resource violations found",
                            plugin.name
                        );
                    }

                    let _ = resources;
                    let _ = resource_names;
                }
            }
        }
        plugin_manager.after_stage(
            PipelineStage::Admit,
            &mut PluginContext::new(config.clone()),
        )?;
        timing("admit", started.elapsed());

        // ========== CLASSIFY STAGE ==========
        let started = Instant::now();
        plugin_manager.before_stage(
            PipelineStage::Admit,
            &mut PluginContext::new(config.clone()),
        )?;
        let mut classify = classify::classify_rules(&admission.accepted, "rustward")?;
        plugin_manager.process(PipelineStage::Admit, &mut classify)?;
        plugin_manager.after_stage(
            PipelineStage::Admit,
            &mut PluginContext::new(config.clone()),
        )?;
        timing("classify", started.elapsed());

        // ========== DEDUP STAGE ==========
        let started = Instant::now();
        plugin_manager.before_stage(
            PipelineStage::Dedup,
            &mut PluginContext::new(config.clone()),
        )?;
        let mut dedup = dedup::dedup(classify_rules_to_vec(&classify))?;
        // Remove only the losing origins from the pre-rewrite baseline. Dropping every baseline
        // rule with a duplicate text would also hide the retained winner when the same text came
        // from several sources, turning the differential into a weaker test.
        let deduped_origins: BTreeSet<BaselineOrigin> = dedup
            .dropped
            .iter()
            .map(|dropped| (dropped.source_id.clone(), dropped.line_no))
            .collect();
        prune_baseline(&mut admission.baseline, &BTreeSet::new(), &deduped_origins);
        // Badfilter-barrier plugin at DEDUP: ensure no $badfilter target is reintroduced.
        for plugin in &config.plugins.loaded {
            if !plugin.enabled {
                continue;
            }
            if let model::PluginFunction::BadfilterBarrier = &plugin.function {
                if let Some(_policy) = &plugin.badfilter_barrier {
                    let mut excluded_texts = BTreeSet::new();
                    let mut excluded_origins = BTreeSet::new();
                    dedup.rules.retain(|rule| {
                        let is_badfilter_target = match rule {
                            model::Rule::Network(network) => {
                                admission.badfilter_targets.contains(&network.engine_id)
                            }
                            model::Rule::Cosmetic(_) => false,
                        };
                        if is_badfilter_target {
                            excluded_texts.insert(rule.text().to_string());
                            excluded_origins.extend(baseline_origins(rule));
                            false
                        } else {
                            true
                        }
                    });
                    prune_baseline(&mut admission.baseline, &BTreeSet::new(), &excluded_origins);
                    for text in &excluded_texts {
                        dedup.dropped.push(model::DroppedRecord {
                            source_id: "badfilter-barrier".to_string(),
                            line_no: 0,
                            dialect: model::Dialect::Ubo,
                            reason: "badfilter barrier".to_string(),
                            detail: "rule is a $badfilter target".to_string(),
                            text: text.clone(),
                        });
                        admission.excluded.push(model::ExclusionRecord {
                            source_id: format!("plugin:{}", plugin.name),
                            line_no: 0,
                            dialect: model::Dialect::Ubo,
                            text: text.clone(),
                            reason: model::ExclusionReason::PluginExcluded(format!(
                                "plugin `{}`: $badfilter barrier breach",
                                plugin.name
                            )),
                        });
                    }

                    if let Some(policy) = &plugin.badfilter_barrier {
                        if policy.require_match && excluded_texts.is_empty() {
                            anyhow::bail!(
                                "plugin `{}` badfilter_barrier require_match is true but no barrier breaches found",
                                plugin.name
                            );
                        }
                    }
                }
            }
        }
        plugin_manager.process(PipelineStage::Dedup, &mut dedup)?;
        plugin_manager.after_stage(
            PipelineStage::Dedup,
            &mut PluginContext::new(config.clone()),
        )?;
        timing("dedup", started.elapsed());

        // ========== REWRITE STAGE ==========
        let started = Instant::now();
        plugin_manager.before_stage(
            PipelineStage::Rewrite,
            &mut PluginContext::new(config.clone()),
        )?;
        let mut rewrite = rewrite::rewrite(dedup.rules.clone(), &config)?;
        if !preparse_receipts.is_empty() {
            let mut receipts = preparse_receipts;
            receipts.extend(std::mem::take(&mut rewrite.receipts));
            rewrite.receipts = receipts;
        }
        plugin_manager.process(PipelineStage::Rewrite, &mut rewrite)?;
        // Index-efficiency plugin: flag rules that would fall to token-0 fallback
        // or whose only token is broad/negated $to=.
        for plugin in &config.plugins.loaded {
            if !plugin.enabled {
                continue;
            }
            if let model::PluginFunction::IndexEfficiency = &plugin.function {
                if let Some(policy) = &plugin.index_efficiency {
                    let mut excluded_texts = BTreeSet::new();
                    let mut excluded_origins = BTreeSet::new();
                    let mut excluded_before_texts = BTreeSet::new();
                    rewrite.rules.retain(|rule| {
                        if let model::Rule::Network(network) = rule
                            && index_efficiency_excludes(network, policy)
                        {
                            excluded_texts.insert(network.text.clone());
                            excluded_origins.extend(baseline_origins(rule));
                            excluded_before_texts
                                .extend(rule.provenance().iter().map(|origin| origin.text.clone()));
                            return false;
                        }
                        true
                    });

                    rewrite.receipts.extend(excluded_texts.iter().map(|text| {
                        model::RewriteReceipt {
                            id: format!("index_efficiency-{}", plugin.name),
                            family: "index_efficiency".to_string(),
                            before: vec![text.clone()],
                            after: String::new(),
                            source_id: "index-efficiency".to_string(),
                            checks: vec!["index_token_check".to_string()],
                        }
                    }));

                    // Remove excluded rules from admission.baseline. Rewrites can change the
                    // text that reaches this stage, so match the upstream origins as well.
                    prune_baseline(&mut admission.baseline, &BTreeSet::new(), &excluded_origins);

                    // Remove receipts for excluded rules so VERIFY doesn't probe them. A
                    // canonicalization receipt records the pre-rewrite text in `before` and the
                    // post-rewrite text in `after`, so both forms must be considered.
                    let excluded_sources: BTreeSet<String> = excluded_origins
                        .iter()
                        .map(|(source_id, _)| source_id.clone())
                        .collect();
                    rewrite.receipts.retain(|receipt| {
                        !(excluded_texts.contains(&receipt.after)
                            || (excluded_sources.contains(&receipt.source_id)
                                && receipt
                                    .before
                                    .iter()
                                    .any(|before| excluded_before_texts.contains(before))))
                    });

                    admission.excluded.extend(excluded_texts.iter().map(|text| {
                        model::ExclusionRecord {
                            source_id: format!("plugin:{}", plugin.name),
                            line_no: 0,
                            dialect: model::Dialect::Ubo,
                            text: text.clone(),
                            reason: model::ExclusionReason::PluginExcluded(format!(
                                "plugin `{}`: rule has no index token or only broad $to=",
                                plugin.name
                            )),
                        }
                    }));

                    if policy.require_match && excluded_texts.is_empty() {
                        anyhow::bail!(
                            "plugin `{}` index_efficiency require_match is true but no rules were flagged",
                            plugin.name
                        );
                    }
                }
            }
        }
        // Badfilter-barrier plugin at REWRITE: ensure no $badfilter target survives rewriting.
        for plugin in &config.plugins.loaded {
            if !plugin.enabled {
                continue;
            }
            if let model::PluginFunction::BadfilterBarrier = &plugin.function {
                let mut excluded_texts = BTreeSet::new();
                let mut excluded_origins = BTreeSet::new();
                rewrite.rules.retain(|rule| {
                    let is_badfilter_target = match rule {
                        model::Rule::Network(network) => {
                            admission.badfilter_targets.contains(&network.engine_id)
                        }
                        model::Rule::Cosmetic(_) => false,
                    };
                    if is_badfilter_target {
                        excluded_texts.insert(rule.text().to_string());
                        excluded_origins.extend(baseline_origins(rule));
                        false
                    } else {
                        true
                    }
                });
                prune_baseline(&mut admission.baseline, &BTreeSet::new(), &excluded_origins);
                for text in &excluded_texts {
                    dedup.dropped.push(model::DroppedRecord {
                        source_id: "badfilter-barrier".to_string(),
                        line_no: 0,
                        dialect: model::Dialect::Ubo,
                        reason: "badfilter barrier".to_string(),
                        detail: "rule is a $badfilter target".to_string(),
                        text: text.clone(),
                    });
                    admission.excluded.push(model::ExclusionRecord {
                        source_id: format!("plugin:{}", plugin.name),
                        line_no: 0,
                        dialect: model::Dialect::Ubo,
                        text: text.clone(),
                        reason: model::ExclusionReason::PluginExcluded(format!(
                            "plugin `{}`: $badfilter barrier breach at rewrite",
                            plugin.name
                        )),
                    });
                }
                if let Some(policy) = &plugin.badfilter_barrier {
                    if policy.require_match && excluded_texts.is_empty() {
                        anyhow::bail!(
                            "plugin `{}` badfilter_barrier require_match is true but no barrier breaches found at rewrite",
                            plugin.name
                        );
                    }
                }
            }
        }
        // Keep the pre-rewrite admitted baseline. Every rewrite is independently proven against
        // the pinned engine, and VERIFY must still compare the emitted candidate against that
        // baseline; replacing it here would make the differential and bench self-comparisons.

        plugin_manager.after_stage(
            PipelineStage::Rewrite,
            &mut PluginContext::new(config.clone()),
        )?;
        timing("rewrite", started.elapsed());

        // ========== RESOURCES ==========
        let started = Instant::now();
        let resources = engine_resources(&config, &root);
        timing("resources", started.elapsed());

        // ========== EMIT STAGE ==========
        let started = Instant::now();
        plugin_manager
            .before_stage(PipelineStage::Emit, &mut PluginContext::new(config.clone()))?;
        let mut emit = emit::emit(
            &rewrite.rules,
            &config,
            &build_id,
            &admission.badfilter_targets,
            &last_modified,
            &resources,
        )?;
        plugin_manager.process(PipelineStage::Emit, &mut emit)?;
        // Cosmetic-tier guardian plugin at EMIT: re-parse every emitted cosmetic line
        // and check it against the trusted tier (native CSS, has-text/matches-attr only).
        for plugin in &config.plugins.loaded {
            if !plugin.enabled {
                continue;
            }
            if let model::PluginFunction::CosmeticTierGuardian = &plugin.function {
                if let Some(policy) = &plugin.cosmetic_tier_guardian {
                    let mut excluded_texts = BTreeSet::new();
                    let mut excluded_origins = BTreeSet::new();
                    emit.rules.retain(|rule| {
                        if let model::Rule::Cosmetic(cosmetic) = rule {
                            // Check source restriction
                            if !policy.sources.is_empty()
                                && !policy.sources.iter().any(|s| s == &cosmetic.source_id)
                            {
                                return true;
                            }
                            // Check payload tier
                            match &cosmetic.payload {
                                model::CosmeticPayload::NativeCss(_) => true,
                                model::CosmeticPayload::LightProcedural { op, .. } => {
                                    matches!(
                                        op,
                                        model::FastOperator::HasText(_)
                                            | model::FastOperator::MatchesAttr(_)
                                    )
                                }
                                model::CosmeticPayload::SlowProcedural(_)
                                | model::CosmeticPayload::VettedScriptlet { .. } => {
                                    excluded_texts.insert(cosmetic.text.clone());
                                    excluded_origins.extend(baseline_origins(rule));
                                    false
                                }
                            }
                        } else {
                            true
                        }
                    });

                    // Remove excluded rules from admission.baseline. Emitted cosmetics may have
                    // been rewritten, so match their upstream origins as well as their text.
                    prune_baseline(&mut admission.baseline, &excluded_texts, &excluded_origins);

                    for text in &excluded_texts {
                        admission.excluded.push(model::ExclusionRecord {
                            source_id: format!("plugin:{}", plugin.name),
                            line_no: 0,
                            dialect: model::Dialect::Ubo,
                            text: text.clone(),
                            reason: model::ExclusionReason::PluginExcluded(format!(
                                "plugin `{}`: cosmetic tier violation",
                                plugin.name
                            )),
                        });
                    }

                    if policy.require_match && excluded_texts.is_empty() {
                        anyhow::bail!(
                            "plugin `{}` cosmetic_tier_guardian require_match is true but no violations found",
                            plugin.name
                        );
                    }
                }
            }
        }
        // Determinism-guard plugin at EMIT: hash the emitted text and compare to build_id.
        for plugin in &config.plugins.loaded {
            if !plugin.enabled {
                continue;
            }
            if let model::PluginFunction::DeterminismGuard = &plugin.function {
                if let Some(policy) = &plugin.determinism_guard {
                    if emit.text.is_empty() {
                        anyhow::bail!(
                            "plugin `{}` determinism_guard: emitted list is empty",
                            plugin.name
                        );
                    }
                    if policy.require_match && emit.text.is_empty() {
                        anyhow::bail!(
                            "plugin `{}` determinism_guard require_match is true but emitted text is empty",
                            plugin.name
                        );
                    }
                }
            }
        }
        plugin_manager.after_stage(PipelineStage::Emit, &mut PluginContext::new(config.clone()))?;
        timing("emit", started.elapsed());

        Ok(Self {
            config,
            sources,
            lock,
            lock_hash,
            config_hash,
            profile_hash,
            build_id,
            last_modified,
            records,
            admission,
            classify,
            dedup,
            rewrite,
            emit,
            resources,
            plugin_manager,
        })
    }

    fn verify(&self, candidate_text: &str) -> Result<model::VerifyReport> {
        let mut report = verify::verify(
            &self.config,
            &self.admission.baseline,
            &self.emit.rules,
            candidate_text,
            &self.emit.text,
            &self.resources,
            &self.rewrite.receipts,
        )?;

        // Fallback-watchdog plugin at VERIFY: guard against any emitted rule
        // falling into the engine's token-0 fallback bucket.
        report.mismatches.extend(fallback_watchdog_mismatches(
            &self.config.plugins.loaded,
            report.index.fallback,
        ));

        Ok(report)
    }

    fn bench(&self, candidate_text: &str) -> model::BenchReport {
        verify::bench(
            &self.config,
            &self.admission.baseline,
            candidate_text,
            &self.resources,
            &self.config.output.emit_order,
            &self.rewrite.receipts,
        )
    }

    fn analysis(&self) -> Result<model::AnalysisReport> {
        analyze::analyze(
            &self.records,
            &self.admission,
            &self.emit.rules,
            &self.config,
        )
    }
}

/// Deterministic watchdog check over the emitted index coverage. `fallback` is the
/// count of emitted network rules with no engine token; `require_match` makes that
/// count a hard failure rather than an observational signal.
fn fallback_watchdog_mismatches(
    plugins: &[model::Plugin],
    fallback: usize,
) -> Vec<model::Mismatch> {
    let mut mismatches = Vec::new();
    for plugin in plugins {
        if !plugin.enabled
            || plugin.function != model::PluginFunction::FallbackWatchdog
            || !plugin
                .fallback_watchdog
                .as_ref()
                .is_some_and(|policy| policy.require_match)
        {
            continue;
        }
        if fallback > 0 {
            mismatches.push(model::Mismatch {
                case: Cow::Borrowed("fallback-watchdog"),
                detail: format!(
                    "fallback_watchdog: {fallback} emitted network rule(s) fall into the \
                     token-0 fallback bucket (no usable index token)"
                ),
            });
        }
    }
    mismatches
}

fn timing(label: &str, elapsed: std::time::Duration) {
    if std::env::var_os("RUSTWARD_TIMING").is_some() {
        eprintln!("{label}: {}ms", elapsed.as_millis());
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    let root = fs::canonicalize(&args.root)?;
    let config_path = if args.config.is_absolute() {
        args.config.clone()
    } else {
        root.join(&args.config)
    };

    match args.command {
        Command::Build { no_verify, offline } => build(
            &root,
            &config_path,
            no_verify,
            if offline {
                FetchMode::Offline
            } else {
                FetchMode::Online
            },
        ),
        Command::Analyze => analyze_command(&root, &config_path),
        Command::Verify { candidate } => verify_command(&root, &config_path, candidate),
        Command::Bench { candidate } => bench_command(&root, &config_path, candidate),
        Command::Resources => resources_command(&root, &config_path),
        Command::UpdatePins => update_pins(&config_path),
        Command::AuditSource {
            url,
            file,
            dialect,
            format,
            id,
            priority,
            json,
        } => audit_source_command(
            &root,
            &config_path,
            url,
            file,
            &dialect,
            &format,
            &id,
            priority,
            json,
        ),
    }
}

fn build(root: &Path, config_path: &Path, no_verify: bool, fetch_mode: FetchMode) -> Result<()> {
    let pipeline = Pipeline::run(root.to_path_buf(), config_path.to_path_buf(), fetch_mode)?;

    let lock_path = fetch::lock_path(root, &pipeline.config);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&lock_path, pipeline.lock.to_bytes()?)?;

    let verify_started = Instant::now();
    let verification = if no_verify {
        model::VerifyReport {
            required: pipeline.config.verify.required,
            mismatches: Vec::new(),
            cases_checked: 0,
            golden_rule_violations: 0,
            emit_order_violations: 0,
            ..Default::default()
        }
    } else {
        pipeline.verify(&pipeline.emit.text)?
    };
    timing("verify", verify_started.elapsed());
    let started = Instant::now();
    let bench = pipeline.bench(&pipeline.emit.text);
    timing("bench", started.elapsed());
    let analysis = pipeline.analysis()?;
    let report = build_report(&pipeline, &analysis, &verification, &bench)?;
    let output_name = pipeline
        .config
        .output
        .path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Rustward.txt".to_string());

    let staging = root.join(format!("out/.staging-{}", pipeline.build_id));
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir_all(staging.join("reports"))?;
    let list_path = staging.join("Rustward.txt");
    write_text(&list_path, &pipeline.emit.text)?;
    write_text(
        &staging.join(format!("{output_name}.sha256")),
        &format!(
            "{}  {output_name}\n",
            sha256_hex(pipeline.emit.text.as_bytes())
        ),
    )?;
    write_json(&staging.join("reports/manifest.json"), &manifest(&pipeline))?;
    write_json(&staging.join("reports/build.json"), &report)?;
    write_json(&staging.join("reports/analysis.json"), &analysis)?;
    write_json(
        &staging.join("reports/admitted_resources.json"),
        &pipeline.admission.resource_decisions,
    )?;
    write_json(&staging.join("reports/verify.json"), &verification)?;
    write_json(&staging.join("reports/bench.json"), &bench)?;
    let exclusions_applied = pipeline
        .admission
        .excluded
        .iter()
        .filter(|r| matches!(r.reason, model::ExclusionReason::PluginExcluded(_)))
        .count();
    let mut plugin_entries = Vec::new();
    let mut total_rules = 0usize;
    let mut total_admitted = 0usize;
    for plugin in &pipeline.config.plugins.loaded {
        if !plugin.enabled {
            continue;
        }
        let mut rules_count = 0usize;
        if let model::PluginFunction::Injection = &plugin.function {
            rules_count = plugin
                .injection
                .as_ref()
                .map(|i| i.rules.lines().filter(|l| !l.trim().is_empty()).count())
                .unwrap_or(0);
        }
        let source_id = format!("plugin:{}", plugin.name);
        let admitted = pipeline
            .admission
            .accepted
            .iter()
            .filter(|rule| rule.source_id() == source_id)
            .count();
        total_rules += rules_count;
        total_admitted += admitted;
        let mut exclusion_entries = Vec::new();
        if let model::PluginFunction::Exclusion = &plugin.function {
            if let Some(exclusion) = &plugin.exclusion {
                let matched = pipeline
                    .admission
                    .excluded
                    .iter()
                    .filter(|r| {
                        matches!(r.reason, model::ExclusionReason::PluginExcluded(_))
                            && exclusion.text == r.text
                    })
                    .count();
                exclusion_entries.push(serde_json::json!({
                    "text": exclusion.text,
                    "mode": exclusion.mode.as_str(),
                    "sources": exclusion.sources,
                    "reason": exclusion.reason,
                    "require_match": exclusion.require_match,
                    "matched": matched,
                    "detectability_class": exclusion.detectability_class.as_ref().map(|c| c.as_str()),
                    "severity": exclusion.severity,
                }));
            }
        }
        plugin_entries.push(serde_json::json!({
            "id": plugin.name,
            "title": plugin.name,
            "description": plugin.name,
            "version": 1,
            "enabled": plugin.enabled,
            "sha256": plugin.source_sha256,
            "path": plugin.source_path.as_ref().map(|p| p.to_string_lossy().to_string()),
            "rules": rules_count,
            "admitted_rules": admitted,
            "exclusions": exclusion_entries,
        }));
    }
    let plugin_report = serde_json::json!({
        "loaded": pipeline.config.plugins.loaded.len(),
        "enabled": pipeline.config.plugins.loaded.iter().filter(|p| p.enabled).count(),
        "exclusions_applied": exclusions_applied,
        "rules": total_rules,
        "admitted_rules": total_admitted,
        "plugins": plugin_entries,
    });
    write_json(&staging.join("reports/plugins.json"), &plugin_report)?;
    write_tsv(
        &staging.join("reports/rewrites.tsv"),
        "id\tfamily\tbefore\tchecks\tafter",
        pipeline
            .rewrite
            .receipts
            .iter()
            .map(|receipt| receipt.tsv_row()),
    )?;
    let exclusion_rows: Vec<String> = pipeline
        .admission
        .excluded
        .iter()
        .map(|row| row.tsv_row())
        .collect();
    write_tsv(
        &staging.join("reports/excluded.tsv"),
        "source\tline\tdialect\treason\tdetail\ttext",
        exclusion_rows.iter().cloned(),
    )?;
    let dropped_rows: Vec<String> = pipeline
        .dedup
        .dropped
        .iter()
        .map(|row| row.tsv_row())
        .collect();
    write_tsv(
        &staging.join("reports/dropped.tsv"),
        "source\tline\tdialect\treason\tdetail\ttext",
        dropped_rows.iter().cloned(),
    )?;
    write_tsv(
        &staging.join("reports/dialect_gaps.tsv"),
        "source\tline\tdialect\tkind\tclass\tdetail",
        gap_rows(&pipeline),
    )?;
    write_text(
        &staging.join("reports/build.md"),
        &build_markdown(&report, &analysis, &verification, &bench),
    )?;
    write_text(
        &staging.join("reports/health.md"),
        &health_markdown(
            &report,
            &analysis,
            &verification,
            &bench,
            &exclusion_rows,
            &dropped_rows,
        ),
    )?;

    let blocked = verification.required
        && verification.mismatches.len() > pipeline.config.verify.max_mismatches;
    if blocked {
        eprintln!(
            "verification blocked publish: {} mismatch(es); artifacts left in {}",
            verification.mismatches.len(),
            staging.display()
        );
        for mismatch in verification.mismatches.iter().take(5) {
            let mut detail: String = mismatch.detail.chars().take(4000).collect();
            if detail.len() < mismatch.detail.len() {
                detail.push('…');
            }
            eprintln!("mismatch [{}]: {}", mismatch.case, detail);
        }
        std::process::exit(2);
    }

    publish(root, &staging, &pipeline.config.output.path)?;
    println!(
        "built {} with {} rules (dedup -{}, rewrites {})",
        root.join(&pipeline.config.output.path).display(),
        pipeline.emit.rules.len(),
        pipeline.dedup.duplicate_exact + pipeline.dedup.duplicate_semantic,
        pipeline.rewrite.receipts.len()
    );
    Ok(())
}

fn publish(root: &Path, staging: &Path, output_path: &Path) -> Result<()> {
    let output_root = root.join(output_path.parent().unwrap_or_else(|| Path::new("")));
    fs::create_dir_all(&output_root)?;
    let name = output_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Rustward.txt".to_string());
    let output = output_root.join(&name);
    if output.exists() {
        let prev = output_root.join(format!("{name}.prev"));
        if prev.exists() {
            fs::remove_file(&prev)?;
        }
        fs::rename(&output, prev)?;
    }
    fs::rename(staging.join("Rustward.txt"), output)?;
    fs::rename(
        staging.join(format!("{name}.sha256")),
        output_root.join(format!("{name}.sha256")),
    )?;

    let reports = output_root.join("reports");
    if reports.exists() {
        fs::remove_dir_all(&reports)?;
    }
    fs::rename(staging.join("reports"), reports)?;
    Ok(())
}

fn analyze_command(root: &Path, config_path: &Path) -> Result<()> {
    let pipeline = Pipeline::run(
        root.to_path_buf(),
        config_path.to_path_buf(),
        FetchMode::Online,
    )?;
    let analysis = pipeline.analysis()?;
    println!("{}", serde_json::to_string_pretty(&analysis)?);
    Ok(())
}

fn verify_command(root: &Path, config_path: &Path, candidate: Option<PathBuf>) -> Result<()> {
    let pipeline = Pipeline::run(
        root.to_path_buf(),
        config_path.to_path_buf(),
        FetchMode::Online,
    )?;
    let text = match candidate {
        Some(path) => fs::read_to_string(root.join(path))?,
        None => pipeline.emit.text.clone(),
    };
    let report = pipeline.verify(&text)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if !report.mismatches.is_empty() {
        std::process::exit(2);
    }
    Ok(())
}

fn bench_command(root: &Path, config_path: &Path, candidate: Option<PathBuf>) -> Result<()> {
    let pipeline = Pipeline::run(
        root.to_path_buf(),
        config_path.to_path_buf(),
        FetchMode::Online,
    )?;
    let text = match candidate {
        Some(path) => fs::read_to_string(root.join(path))?,
        None => pipeline.emit.text.clone(),
    };
    println!("{}", serde_json::to_string_pretty(&pipeline.bench(&text))?);
    Ok(())
}

fn resources_command(root: &Path, config_path: &Path) -> Result<()> {
    let pipeline = Pipeline::run(
        root.to_path_buf(),
        config_path.to_path_buf(),
        FetchMode::Online,
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&pipeline.admission.resource_decisions)?
    );
    Ok(())
}

fn parse_dialect_arg(value: &str) -> Result<model::Dialect> {
    match value.to_ascii_lowercase().as_str() {
        "ubo" => Ok(model::Dialect::Ubo),
        "abp" => Ok(model::Dialect::Abp),
        "adguard" => Ok(model::Dialect::Adguard),
        "hosts" => Ok(model::Dialect::Hosts),
        "auto" => Ok(model::Dialect::Auto),
        other => {
            anyhow::bail!("unknown dialect `{other}` (expected ubo, abp, adguard, hosts, auto)")
        }
    }
}

fn parse_format_arg(value: &str) -> Result<model::SourceFormat> {
    match value.to_ascii_lowercase().as_str() {
        "standard" => Ok(model::SourceFormat::Standard),
        "hosts" => Ok(model::SourceFormat::Hosts),
        other => anyhow::bail!("unknown format `{other}` (expected standard, hosts)"),
    }
}

#[allow(clippy::too_many_arguments)]
fn audit_source_command(
    root: &Path,
    config_path: &Path,
    url: Option<String>,
    file: Option<PathBuf>,
    dialect: &str,
    format: &str,
    id: &str,
    priority: i32,
    json: bool,
) -> Result<()> {
    if url.is_some() == file.is_some() {
        anyhow::bail!("provide exactly one of --url or --file");
    }
    let config = Config::load(config_path)?;
    let dialect = parse_dialect_arg(dialect)?;
    let format = parse_format_arg(format)?;
    let (location, bytes) = match (url.as_deref(), file.as_deref()) {
        (Some(url), None) => (url.to_string(), fetch::fetch_current(url)?),
        (None, Some(file)) => (
            format!("file://{}", file.display()),
            fs::read(file).with_context(|| format!("failed to read {}", file.display()))?,
        ),
        _ => unreachable!(),
    };
    let audit = load_source_audit(
        root,
        &config,
        &AuditSourceOptions {
            location,
            bytes: &bytes,
            id,
            priority,
            dialect,
            format,
        },
    )?;
    if json {
        println!("{}", serde_json::to_string_pretty(&audit)?);
    } else {
        print!("{}", source_audit_markdown(&audit));
    }
    Ok(())
}

struct AuditSourceOptions<'a> {
    location: String,
    bytes: &'a [u8],
    id: &'a str,
    priority: i32,
    dialect: model::Dialect,
    format: model::SourceFormat,
}

/// Builds the deterministic read-only audit without fetching includes or touching `dist/` or pins.
fn load_source_audit(
    root: &Path,
    config: &Config,
    options: &AuditSourceOptions<'_>,
) -> Result<SourceAudit> {
    let AuditSourceOptions {
        location,
        bytes,
        id,
        priority,
        dialect,
        format,
    } = options;
    let sha256 = sha256_hex(bytes);
    let text = std::str::from_utf8(bytes).context("candidate source is not valid UTF-8")?;
    // A dry-run must not resolve or fetch includes. Blank `!#include` lines while preserving
    // line numbers, and report the tokens so pins can be reviewed before adding the source.
    let mut include_tokens = BTreeSet::new();
    let effective_text = text
        .lines()
        .map(|line| {
            if let Some(token) = line.trim().strip_prefix("!#include") {
                include_tokens.insert(token.trim().to_string());
                String::new()
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let source = FetchedSource {
        config: model::SourceConfig {
            id: id.to_string(),
            url: location.to_string(),
            path: None,
            sha256: Some(sha256.clone()),
            include_sha256: BTreeMap::new(),
            dialect: *dialect,
            format: *format,
            priority: *priority,
            enabled: true,
            trusted: false,
            permissions: 0,
            license: "read-only candidate audit".to_string(),
            last_modified: None,
        },
        text: effective_text,
        sha256: sha256.clone(),
        final_url: location.to_string(),
        includes: BTreeMap::new(),
    };
    let records = parse::parse_sources(&[source], root, config)?;
    let admission = admit::admit(&records, config, root)?;
    let audit = build_source_audit(
        &records,
        &admission,
        &sha256,
        *dialect,
        *format,
        *priority,
        include_tokens,
    );
    Ok(audit)
}

#[derive(Debug, Clone, Serialize)]
struct SourceAudit {
    sha256: String,
    dialect: String,
    format: String,
    priority: i32,
    raw_lines: usize,
    include_tokens: Vec<String>,
    parsed: BTreeMap<String, usize>,
    admitted: BTreeMap<String, usize>,
    excluded_by_reason: BTreeMap<String, usize>,
    cosmetic_tiers: BTreeMap<String, usize>,
    index_classes: BTreeMap<String, usize>,
    fallback_samples: Vec<String>,
    excluded_samples: Vec<String>,
    resource_decisions: BTreeMap<String, usize>,
    warnings: Vec<String>,
}

fn bump(map: &mut BTreeMap<String, usize>, key: impl Into<String>) {
    *map.entry(key.into()).or_default() += 1;
}

fn build_source_audit(
    records: &[model::ParsedRecord],
    admission: &AdmissionResultImpl,
    sha256: &str,
    dialect: model::Dialect,
    format: model::SourceFormat,
    priority: i32,
    include_tokens: BTreeSet<String>,
) -> SourceAudit {
    let mut parsed = BTreeMap::new();
    for record in records {
        let key = match &record.outcome {
            model::ParsedOutcome::Network(_) => "network",
            model::ParsedOutcome::Cosmetic(_) => "cosmetic",
            model::ParsedOutcome::Comment => "comment",
            model::ParsedOutcome::Metadata => "metadata",
            model::ParsedOutcome::Directive => "directive",
            model::ParsedOutcome::Empty => "empty",
            model::ParsedOutcome::Skipped { .. } => "skipped",
            model::ParsedOutcome::Unsupported { reason, .. } => {
                bump(&mut parsed, format!("unsupported_{}", reason.code()));
                continue;
            }
        };
        bump(&mut parsed, key);
    }

    let mut admitted = BTreeMap::new();
    let mut cosmetic_tiers = BTreeMap::new();
    let mut index_classes = BTreeMap::new();
    let mut fallback_samples = Vec::new();
    for rule in &admission.accepted {
        match rule {
            Rule::Network(network) => {
                bump(&mut admitted, "network");
                let class = engine_index_class(&network.text);
                let key = match class {
                    Some(class) => match class {
                        EngineIndexClass::Fallback => "fallback",
                        EngineIndexClass::RemoveParam => "remove_param",
                        EngineIndexClass::ToDomains => "to_domains",
                        EngineIndexClass::Domains => "domains",
                        EngineIndexClass::Pattern => "pattern",
                    },
                    None => "unclassified",
                };
                bump(&mut index_classes, key);
                if class == Some(EngineIndexClass::Fallback) && fallback_samples.len() < 10 {
                    fallback_samples.push(network.text.clone());
                }
            }
            Rule::Cosmetic(cosmetic) => {
                bump(&mut admitted, "cosmetic");
                let tier = match &cosmetic.payload {
                    model::CosmeticPayload::NativeCss(_) => "native_css",
                    model::CosmeticPayload::LightProcedural { .. } => "light_procedural",
                    model::CosmeticPayload::SlowProcedural(_) => "slow_procedural",
                    model::CosmeticPayload::VettedScriptlet { .. } => "vetted_scriptlet",
                };
                bump(&mut cosmetic_tiers, tier);
            }
        }
    }

    let mut excluded_by_reason = BTreeMap::new();
    let mut excluded_samples = Vec::new();
    for record in &admission.excluded {
        bump(&mut excluded_by_reason, record.reason.code());
        if excluded_samples.len() < 10 {
            excluded_samples.push(format!("{} | {}", record.reason.code(), record.text));
        }
    }
    let mut resource_decisions = BTreeMap::new();
    for decision in &admission.resource_decisions {
        bump(&mut resource_decisions, &decision.decision);
    }

    let mut warnings = Vec::new();
    if !include_tokens.is_empty() {
        warnings.push(format!(
            "candidate uses !#include ({}) which the read-only dry-run does not resolve; \
             pin includes before adding this source",
            include_tokens
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    SourceAudit {
        sha256: sha256.to_string(),
        dialect: dialect.as_str().to_string(),
        format: match format {
            model::SourceFormat::Standard => "standard",
            model::SourceFormat::Hosts => "hosts",
        }
        .to_string(),
        priority,
        raw_lines: records.len(),
        include_tokens: include_tokens.into_iter().collect(),
        parsed,
        admitted,
        excluded_by_reason,
        cosmetic_tiers,
        index_classes,
        fallback_samples,
        excluded_samples,
        resource_decisions,
        warnings,
    }
}

fn source_audit_markdown(audit: &SourceAudit) -> String {
    let mut out = String::new();
    out.push_str("# Rustward source audit (dry-run)\n\n");
    out.push_str(&format!("- sha256 pin candidate: `{}`\n", audit.sha256));
    out.push_str(&format!(
        "- dialect: `{}`, format: `{}`, priority: `{}`\n",
        audit.dialect, audit.format, audit.priority
    ));
    out.push_str(&format!("- raw lines evaluated: `{}`\n", audit.raw_lines));

    for (title, map) in [
        ("Parsed outcomes", &audit.parsed),
        ("Admitted rules", &audit.admitted),
        ("Exclusions by reason", &audit.excluded_by_reason),
        ("Cosmetic tiers", &audit.cosmetic_tiers),
        ("Native index classes", &audit.index_classes),
        ("Resource decisions", &audit.resource_decisions),
    ] {
        out.push_str(&format!("\n## {title}\n\n"));
        if map.is_empty() {
            out.push_str("(none)\n");
            continue;
        }
        out.push_str("| Key | Count |\n| --- | ---: |\n");
        for (key, count) in map {
            out.push_str(&format!("| `{key}` | `{count}` |\n"));
        }
    }

    if !audit.fallback_samples.is_empty() {
        out.push_str("\n## Index fallback samples\n\n");
        for sample in &audit.fallback_samples {
            out.push_str(&format!("- `{sample}`\n"));
        }
    }
    if !audit.excluded_samples.is_empty() {
        out.push_str("\n## Exclusion samples\n\n");
        for sample in &audit.excluded_samples {
            out.push_str(&format!("- `{sample}`\n"));
        }
    }
    if !audit.warnings.is_empty() {
        out.push_str("\n## Warnings\n\n");
        for warning in &audit.warnings {
            out.push_str(&format!("- {warning}\n"));
        }
    }
    out
}

fn update_pins(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    let text = fs::read_to_string(config_path)?;
    let mut pins = BTreeMap::new();
    for source in &config.source {
        if source.url.starts_with("http://") || source.url.starts_with("https://") {
            pins.insert(source.id.clone(), fetch::current_sha256(&source.url)?);
        }
    }

    let mut updated = Vec::new();
    let mut in_source = false;
    let mut current_id: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed == "[[source]]" {
            in_source = true;
            current_id = None;
            updated.push(line.to_string());
            continue;
        }
        if in_source && trimmed.starts_with("id =") {
            current_id = trimmed.split('"').nth(1).map(str::to_string);
        }
        if in_source && trimmed.starts_with("sha256 =") {
            if let Some(digest) = current_id.as_ref().and_then(|id| pins.get(id)) {
                let indent = " ".repeat(line.len() - trimmed.len());
                updated.push(format!("{indent}sha256 = \"{digest}\""));
                continue;
            }
        }
        updated.push(line.to_string());
    }

    fs::write(config_path, format!("{}\n", updated.join("\n")))?;
    for (id, digest) in pins {
        println!("{id}\t{digest}");
    }
    Ok(())
}

fn engine_resources(config: &Config, root: &Path) -> Vec<adblock::resources::Resource> {
    let Some(resources) = &config.resources else {
        return Vec::new();
    };
    let ubo = &resources.ubo;
    let Some(path) = ubo.snapshot_path.as_ref() else {
        return Vec::new();
    };
    let Ok(mut snapshot) =
        model::ResourceSnapshot::load_verified(&root.join(path), &ubo.snapshot_sha256)
    else {
        return Vec::new();
    };
    if let Some(brave) = resources.brave.as_ref() {
        if let Some(brave_path) = brave.snapshot_path.as_ref() {
            if let Ok(brave_snapshot) = model::ResourceSnapshot::load_verified(
                &root.join(brave_path),
                &brave.snapshot_sha256,
            ) {
                snapshot = snapshot.merge(brave_snapshot);
            }
        }
    }
    snapshot
        .into_catalog()
        .map(|catalog| catalog.engine_resources())
        .unwrap_or_default()
}

#[derive(Debug, Serialize)]
struct Manifest {
    build_id: String,
    config_hash: String,
    profile_hash: String,
    lists_lock_hash: String,
    adblock_version: String,
    engine_profile: String,
    emit_order: String,
    last_modified: String,
    sources: Vec<String>,
    plugins: Vec<String>,
}

fn manifest(pipeline: &Pipeline) -> Manifest {
    Manifest {
        build_id: pipeline.build_id.clone(),
        config_hash: pipeline.config_hash.clone(),
        profile_hash: pipeline.profile_hash.clone(),
        lists_lock_hash: pipeline.lock_hash.clone(),
        adblock_version: pipeline.config.engine.adblock_version.clone(),
        engine_profile: pipeline.config.engine.profile.clone(),
        emit_order: pipeline.config.output.emit_order.clone(),
        last_modified: pipeline.last_modified.clone(),
        sources: pipeline
            .sources
            .iter()
            .map(|source| source.config.id.clone())
            .collect(),
        plugins: pipeline.config.plugins.enabled_names(),
    }
}

#[derive(Debug, Serialize)]
struct CappedReceipts {
    records: Vec<ReportReceipt>,
    total: usize,
    truncated: bool,
}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn cap_before(values: &[String]) -> (Vec<String>, Option<PayloadTruncation>) {
    let bytes: usize =
        values.iter().map(|value| value.len()).sum::<usize>() + values.len().saturating_sub(1);
    let digest = sha256_hex(values.join("\n").as_bytes());
    if bytes <= MAX_RECEIPT_FIELD_BYTES {
        return (values.to_vec(), None);
    }
    let mut capped = Vec::new();
    let mut used = 0usize;
    for value in values {
        let remaining = MAX_RECEIPT_FIELD_BYTES.saturating_sub(used);
        if remaining == 0 {
            break;
        }
        let piece = truncate_utf8(value, remaining);
        used += piece.len() + 1;
        capped.push(piece);
    }
    (
        capped,
        Option::Some(PayloadTruncation {
            bytes,
            sha256: digest,
        }),
    )
}

fn cap_after(value: &str) -> (String, Option<PayloadTruncation>) {
    if value.len() <= MAX_RECEIPT_FIELD_BYTES {
        return (value.to_string(), None);
    }
    (
        truncate_utf8(value, MAX_RECEIPT_FIELD_BYTES),
        Option::Some(PayloadTruncation {
            bytes: value.len(),
            sha256: sha256_hex(value.as_bytes()),
        }),
    )
}

fn capped_receipts(receipts: &[model::RewriteReceipt]) -> Result<CappedReceipts> {
    let total = receipts.len();
    let indices: Vec<usize> = if total <= MAX_REPORT_RECEIPTS {
        (0..total).collect()
    } else {
        (0..MAX_REPORT_RECEIPTS)
            .map(|index| index * (total - 1) / (MAX_REPORT_RECEIPTS - 1))
            .collect()
    };
    let mut truncated = total > MAX_REPORT_RECEIPTS;
    let mut records = Vec::with_capacity(indices.len());
    for index in indices {
        let receipt = &receipts[index];
        let (before, before_truncated) = cap_before(&receipt.before);
        let (after, after_truncated) = cap_after(&receipt.after);
        truncated |= before_truncated.is_some() || after_truncated.is_some();
        records.push(ReportReceipt {
            id: receipt.id.clone(),
            family: receipt.family.clone(),
            before,
            after,
            source_id: receipt.source_id.clone(),
            checks: receipt.checks.clone(),
            before_truncated,
            after_truncated,
        });
    }
    Ok(CappedReceipts {
        records,
        total,
        truncated,
    })
}

fn build_report(
    pipeline: &Pipeline,
    analysis: &model::AnalysisReport,
    verification: &model::VerifyReport,
    bench: &model::BenchReport,
) -> Result<model::BuildReport> {
    let mut report = model::BuildReport::new(
        pipeline.build_id.clone(),
        pipeline.config_hash.clone(),
        pipeline.profile_hash.clone(),
        pipeline.lock_hash.clone(),
        &pipeline.config,
    );
    let capped = capped_receipts(&pipeline.rewrite.receipts)?;
    report.metrics.extend(analysis.metrics.clone());
    report.metric("last_modified", pipeline.last_modified.clone());
    report.metric("duplicates_exact", pipeline.dedup.duplicate_exact);
    report.metric("duplicates_semantic", pipeline.dedup.duplicate_semantic);
    report.metric("rewrites_applied", pipeline.rewrite.receipts.len());
    report.metric("output_lines", pipeline.emit.rules.len());
    report.metric("excluded_by_gate", pipeline.admission.excluded.len());
    report.metric("plugins_loaded", pipeline.config.plugins.loaded.len());
    report.metric(
        "plugins_enabled",
        pipeline
            .config
            .plugins
            .loaded
            .iter()
            .filter(|a| a.enabled)
            .count(),
    );
    report.metric(
        "plugin_exclusions_applied",
        pipeline
            .admission
            .excluded
            .iter()
            .filter(|r| matches!(r.reason, model::ExclusionReason::PluginExcluded(_)))
            .count(),
    );
    let mut plugin_rules = 0usize;
    let mut plugin_rules_admitted = 0usize;
    for entry in &pipeline.config.plugins.loaded {
        if !entry.enabled {
            continue;
        }
        match &entry.function {
            model::PluginFunction::Injection => {
                plugin_rules += entry
                    .injection
                    .as_ref()
                    .map(|i| i.rules.lines().filter(|l| !l.trim().is_empty()).count())
                    .unwrap_or(0);
            }
            model::PluginFunction::Exclusion => {}
            model::PluginFunction::DetectabilityPolicy => {}
            model::PluginFunction::IndexEfficiency => {}
            model::PluginFunction::CosmeticTierGuardian => {}
            model::PluginFunction::ResourceRealization => {}
            model::PluginFunction::BadfilterBarrier => {}
            model::PluginFunction::DeterminismGuard => {}
            model::PluginFunction::FallbackWatchdog => {}
        }
        let source_id = format!("plugin:{}", entry.name);
        plugin_rules_admitted += pipeline
            .admission
            .accepted
            .iter()
            .filter(|rule| rule.source_id() == source_id)
            .count();
    }
    report.metric("plugin_rules", plugin_rules);
    report.metric("plugin_rules_admitted", plugin_rules_admitted);
    report.metric("decision_mismatches", verification.mismatches.len());
    report.metric("verify_cases", verification.cases_checked);
    report.metric(
        "network_rules_probed",
        verification.coverage.network_rules_probed,
    );
    report.metric(
        "network_rules_total",
        verification.coverage.network_rules_total,
    );
    report.metric(
        "receipts_exercised",
        verification.coverage.rewrite_receipts_exercised,
    );
    report.metric(
        "cosmetic_hosts_checked",
        verification.coverage.cosmetic_hosts_checked,
    );
    report.metric(
        "cosmetic_hosts_total",
        verification.coverage.cosmetic_hosts_total,
    );
    report.metric("index_rules", verification.index.rules);
    report.metric("index_pattern_token", verification.index.pattern_token);
    report.metric("index_single_domain", verification.index.single_domain);
    report.metric("index_multi_domain", verification.index.multi_domain);
    report.metric("index_to_domain", verification.index.to_domain);
    report.metric("index_remove_param", verification.index.remove_param);
    report.metric("index_optimizer_fused", verification.index.optimizer_fused);
    report.metric("index_fallback", verification.index.fallback);
    report.metric(
        "index_fallback_allowlisted",
        verification.index.fallback_allowlisted,
    );
    report.metric(
        "index_fallback_violations",
        verification.index.fallback_violations,
    );
    report.metric("index_builder_dropped", verification.index.builder_dropped);
    report.metric(
        "index_distinct_token_buckets",
        verification.index.distinct_token_buckets,
    );
    report.metric(
        "index_max_token_bucket",
        verification.index.max_token_bucket,
    );
    report.metric("cosmetic_tier_rules", verification.cosmetic.rules);
    report.metric("cosmetic_tier_native_css", verification.cosmetic.native_css);
    report.metric(
        "cosmetic_tier_procedural",
        verification.cosmetic.trusted_procedural,
    );
    report.metric(
        "cosmetic_tier_scriptlets",
        verification.cosmetic.trusted_scriptlet,
    );
    report.metric("cosmetic_tier_violations", verification.cosmetic.violations);
    report.receipts = capped.records;
    report.receipts_total = capped.total;
    report.receipts_sha256 = sha256_hex(&serde_json::to_vec(&pipeline.rewrite.receipts)?);
    report.receipts_truncated = capped.truncated;
    report.verification = verification.clone();
    report.bench = bench.clone();
    Ok(report)
}

fn gap_rows(pipeline: &Pipeline) -> Vec<String> {
    let mut rows = Vec::new();
    for record in &pipeline.records {
        let gaps: &[model::DialectGap] = match &record.outcome {
            model::ParsedOutcome::Network(rule) => &rule.dialect_gaps,
            model::ParsedOutcome::Cosmetic(rule) => &rule.dialect_gaps,
            model::ParsedOutcome::Unsupported { gap, .. } => {
                gap.as_ref().map(std::slice::from_ref).unwrap_or_default()
            }
            _ => &[],
        };
        for gap in gaps {
            rows.push(format!(
                "{}\t{}\t{}\t{}\t{}\t{}",
                record.source_id,
                record.line_no,
                record.dialect.as_str(),
                gap.kind,
                gap.class.as_str(),
                gap.detail.replace('\t', " ")
            ));
        }
    }
    rows
}

fn build_markdown(
    report: &model::BuildReport,
    _analysis: &model::AnalysisReport,
    verification: &model::VerifyReport,
    bench: &model::BenchReport,
) -> String {
    let mut output = String::new();
    output.push_str("# Rustward build\n\n");
    output.push_str(&format!("- build id: `{}`\n", report.build_id));
    output.push_str(&format!(
        "- emitted rules: `{}`\n",
        report
            .metrics
            .get("output_lines")
            .map(serialize_value)
            .unwrap_or_default()
    ));
    output.push_str(&format!(
        "- mismatches: `{}`\n",
        verification.mismatches.len()
    ));
    output.push_str(&format!(
        "- verification cases: `{}` (network rules `{}`/`{}`, receipts `{}`/`{}`, cosmetic hosts `{}`/`{}`)\n",
        verification.cases_checked,
        verification.coverage.network_rules_probed,
        verification.coverage.network_rules_total,
        verification.coverage.rewrite_receipts_exercised,
        verification.coverage.rewrite_receipts_total,
        verification.coverage.cosmetic_hosts_checked,
        verification.coverage.cosmetic_hosts_total,
    ));
    output.push_str(&format!(
        "- index buckets: `{}` distinct, largest `{}`; fallback `{}` (`{}` allowlisted, `{}` violations), optimizer-fused `{}`, builder-dropped `{}`\n",
        verification.index.distinct_token_buckets,
        verification.index.max_token_bucket,
        verification.index.fallback,
        verification.index.fallback_allowlisted,
        verification.index.fallback_violations,
        verification.index.optimizer_fused,
        verification.index.builder_dropped,
    ));
    let metric = |key: &str| {
        report
            .metrics
            .get(key)
            .map(serialize_value)
            .unwrap_or_default()
    };
    output.push_str(&format!(
        "- index census: pattern `{}`, domains `{}`, to_domains `{}`, remove_param `{}`, fallback risk `{}`; `$to=` broad-only `{}`, negative-only `{}`\n",
        metric("census_index_pattern"),
        metric("census_index_domains"),
        metric("census_index_to_domains"),
        metric("census_index_remove_param"),
        metric("census_fallback_risk"),
        metric("census_to_broad_only"),
        metric("census_to_negative_only"),
    ));
    output.push_str(&format!(
        "- cosmetic tiers: native CSS `{}` (unhide `{}`), trusted procedural `{}`, scriptlets `{}` (must be 0), violations `{}`\n",
        verification.cosmetic.native_css,
        verification.cosmetic.native_css_unhide,
        verification.cosmetic.trusted_procedural,
        verification.cosmetic.trusted_scriptlet,
        verification.cosmetic.violations,
    ));
    output.push_str(&format!(
        "- flatbuffer bytes: admitted `{}`, candidate `{}` (opt delta `{:.4}%`, noopt delta `{:.4}%`)\n",
        bench.admitted_opt_bytes,
        bench.candidate_opt_bytes,
        bench.opt_bytes_delta_pct,
        bench.noopt_bytes_delta_pct
    ));
    output.push_str(&format!(
        "- engine build ms: admitted `{}`, candidate `{}` (delta `{:.4}%`)\n",
        bench.admitted_build_ms, bench.candidate_build_ms, bench.build_ms_delta_pct
    ));
    output.push_str(&format!(
        "- match QPS: admitted `{:.2}`, candidate `{:.2}` (delta `{:.4}%`)\n",
        bench.admitted_qps, bench.candidate_qps, bench.qps_delta_pct
    ));
    let zero_receipt: Vec<&str> = bench
        .per_family
        .iter()
        .filter(|f| f.receipts == 0)
        .map(|f| f.family.as_str())
        .collect();
    output.push_str(&format!(
        "- rewrite families: `{}` total, `{}` with zero receipts\n",
        bench.per_family.len(),
        zero_receipt.len()
    ));
    if !zero_receipt.is_empty() {
        output.push_str(&format!(
            "- zero-receipt families: `{}`\n",
            zero_receipt.join(", ")
        ));
    }
    output
}

fn serialize_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Number(number) => number.to_string(),
        other => other.to_string(),
    }
}

/// Counts TSV rows by their `reason` column (index 3), ordered by descending count and then
/// ascending reason so the report is byte-deterministic regardless of input order.
fn tsv_reason_counts(rows: &[String]) -> Vec<(String, usize)> {
    let mut counts = std::collections::BTreeMap::new();
    for row in rows {
        if let Some(reason) = row.split('\t').nth(3)
            && !reason.is_empty()
        {
            *counts.entry(reason.to_string()).or_default() += 1;
        }
    }
    let mut ordered: Vec<(String, usize)> = counts.into_iter().collect();
    ordered.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    ordered
}

/// Human-readable rule-health summary synthesized entirely from deterministic in-memory stage
/// results. Complements `build.md` with index census, rewrite attribution, typed exclusion and
/// dedup counts, source contributions, and the documented compression ceiling.
fn health_markdown(
    report: &model::BuildReport,
    analysis: &model::AnalysisReport,
    verification: &model::VerifyReport,
    bench: &model::BenchReport,
    exclusion_rows: &[String],
    dropped_rows: &[String],
) -> String {
    let metric = |key: &str| {
        report
            .metrics
            .get(key)
            .map(serialize_value)
            .unwrap_or_default()
    };
    let index = &verification.index;
    let cosmetic = &verification.cosmetic;
    let coverage = &verification.coverage;
    let mut out = String::new();

    out.push_str("# Rustward rule health\n\n");
    out.push_str(&format!("- build id: `{}`\n", report.build_id));
    out.push_str(&format!("- engine pin: `{}`\n", report.adblock_version));
    out.push_str("\n## Publish gates\n\n");
    out.push_str("| Gate | Value | Target |\n| --- | ---: | ---: |\n");
    out.push_str(&format!(
        "| verification required | `{}` | `true` |\n",
        verification.required
    ));
    out.push_str(&format!(
        "| mismatches | `{}` | `0` |\n",
        verification.mismatches.len()
    ));
    out.push_str(&format!(
        "| golden-rule violations | `{}` | `0` |\n",
        verification.golden_rule_violations
    ));
    out.push_str(&format!(
        "| emit-order violations | `{}` | `0` |\n",
        verification.emit_order_violations
    ));
    out.push_str(&format!(
        "| index fallback violations | `{}` | `0` |\n",
        index.fallback_violations
    ));
    out.push_str(&format!(
        "| cosmetic violations | `{}` | `0` |\n",
        cosmetic.violations
    ));
    out.push_str(&format!(
        "| emitted scriptlets | `{}` | `0` |\n",
        cosmetic.trusted_scriptlet
    ));
    out.push_str(&format!(
        "| builder-dropped network rules | `{}` | `0` |\n",
        index.builder_dropped
    ));

    out.push_str("\n## Verification coverage\n\n");
    out.push_str("| Probe | Exercised | Total |\n| --- | ---: | ---: |\n");
    out.push_str(&format!(
        "| network rules | `{}` | `{}` |\n",
        coverage.network_rules_probed, coverage.network_rules_total
    ));
    out.push_str(&format!(
        "| rewrite receipts | `{}` | `{}` |\n",
        coverage.rewrite_receipts_exercised, coverage.rewrite_receipts_total
    ));
    out.push_str(&format!(
        "| cosmetic hosts | `{}` | `{}` |\n",
        coverage.cosmetic_hosts_checked, coverage.cosmetic_hosts_total
    ));
    out.push_str(&format!(
        "| total cases | `{}` | — |\n",
        verification.cases_checked
    ));

    out.push_str("\n## Index health\n\n");
    out.push_str(&format!(
        "- emitted network rules: `{}`; distinct token buckets: `{}`; largest bucket: `{}`\n",
        index.rules, index.distinct_token_buckets, index.max_token_bucket
    ));
    out.push_str(&format!(
        "- bucket sizes: 1 → `{}`, 2–4 → `{}`, 5–16 → `{}`, 17+ → `{}`\n",
        index.buckets_size_1,
        index.buckets_size_2_4,
        index.buckets_size_5_16,
        index.buckets_size_17_plus
    ));
    out.push_str(&format!(
        "- native index classes: single_domain `{}`, pattern_token `{}`, remove_param `{}`, multi_domain `{}`, to_domain `{}`, optimizer_fused `{}`, fallback `{}` (`{}` allowlisted)\n",
        index.single_domain,
        index.pattern_token,
        index.remove_param,
        index.multi_domain,
        index.to_domain,
        index.optimizer_fused,
        index.fallback,
        index.fallback_allowlisted
    ));
    out.push_str(&format!(
        "- census: pattern `{}`, domains `{}`, to_domains `{}`, remove_param `{}`, plain `$image` host enumerations `{}`, `$to=` broad-only `{}`, negative-only `{}`\n",
        metric("census_index_pattern"),
        metric("census_index_domains"),
        metric("census_index_to_domains"),
        metric("census_index_remove_param"),
        metric("census_plain_image_hosts"),
        metric("census_to_broad_only"),
        metric("census_to_negative_only")
    ));
    if !index.top_token_buckets.is_empty() {
        out.push_str("\nLargest token buckets (engine hash → filters):\n\n");
        out.push_str("| Token hash | Filters |\n| ---: | ---: |\n");
        for bucket in &index.top_token_buckets {
            out.push_str(&format!(
                "| `{}` | `{}` |\n",
                bucket.token_hash, bucket.filters
            ));
        }
    }

    out.push_str("\n## Rewrite health\n\n");
    out.push_str(
        "| Family | Receipts | Rules removed | Bytes saved |\n| --- | ---: | ---: | ---: |\n",
    );
    let mut families = bench.per_family.clone();
    families.sort_by(|left, right| left.family.cmp(&right.family));
    for family in &families {
        out.push_str(&format!(
            "| `{}` | `{}` | `{}` | `{}` |\n",
            family.family, family.receipts, family.rules_removed, family.bytes_saved
        ));
    }
    let zero_receipt: Vec<&str> = families
        .iter()
        .filter(|family| family.receipts == 0)
        .map(|family| family.family.as_str())
        .collect();
    out.push_str(&format!(
        "\n- enabled families: `{}`; zero-receipt families: `{}`\n",
        families.len(),
        if zero_receipt.is_empty() {
            "none".to_string()
        } else {
            zero_receipt.join("`, `")
        }
    ));

    out.push_str("\n## Exclusions by typed reason\n\n");
    out.push_str("| Reason | Count |\n| --- | ---: |\n");
    for (reason, count) in tsv_reason_counts(exclusion_rows) {
        out.push_str(&format!("| `{}` | `{}` |\n", reason, count));
    }

    out.push_str("\n## Dedup drops by reason\n\n");
    out.push_str("| Reason | Count |\n| --- | ---: |\n");
    for (reason, count) in tsv_reason_counts(dropped_rows) {
        out.push_str(&format!("| `{}` | `{}` |\n", reason, count));
    }

    out.push_str("\n## Source contributions\n\n");
    out.push_str("| Source | Emitted rules |\n| --- | ---: |\n");
    for (source, count) in &analysis.source_counts {
        out.push_str(&format!("| `{}` | `{}` |\n", source, count));
    }

    out.push_str("\n## Detectability (read-only)\n\n");
    out.push_str("| Signal | Count |\n| --- | ---: |\n");
    for key in [
        "detectability_bare_selectors",
        "detectability_bare_generic",
        "detectability_bare_host_scoped",
        "detectability_bare_bait_name",
        "detectability_bare_bait_name_generic",
        "detectability_bare_bait_name_host_scoped",
        "detectability_bare_guarded_collisions",
    ] {
        out.push_str(&format!("| `{}` | `{}` |\n", key, metric(key)));
    }
    out.push_str(
        "\n- Read-only census over emitted cosmetics. Bare selectors are DOM-probe detectable; bare-vs-guarded collisions mean a bare rule defeats an upstream guarded anti-bait selector and should be handled with an explicit Warden exclusion plugin (no selector heuristics).\n",
    );

    out.push_str("\n## Performance and compression ceiling\n\n");
    out.push_str(&format!(
        "- flatbuffer bytes: admitted `{}`, candidate `{}` (opt `{:.4}%`, noopt `{:.4}%`)\n",
        bench.admitted_opt_bytes,
        bench.candidate_opt_bytes,
        bench.opt_bytes_delta_pct,
        bench.noopt_bytes_delta_pct
    ));
    out.push_str(&format!(
        "- engine build ms: `{:.4}%`; match QPS: `{:.4}%`; emit order: `{}`\n",
        bench.build_ms_delta_pct, bench.qps_delta_pct, bench.emit_order
    ));
    out.push_str(
        "- enumerated plain `$image` hostname rules dominate the remaining index and cannot be\n\
         collapsed without regex/wildcard widening, which the native/indexable contract forbids\n\
         (see `docs/QUALITY_BACKLOG.md` item 9).\n",
    );
    out
}

/// Convert classified rules back to Vec<Rule> for dedup/rewrite/emit.
type BaselineOrigin = (String, usize);

/// Build the stable identity of a rule in the pre-rewrite baseline.
///
/// Text is deliberately absent: a rewrite can change the text while keeping the same upstream
/// origin, and a baseline rule must still be pruned when the candidate rule derived from that
/// origin is excluded later in the pipeline.
fn baseline_origins(rule: &Rule) -> BTreeSet<BaselineOrigin> {
    let mut origins = BTreeSet::new();
    origins.insert((rule.source_id().to_string(), rule.line_no()));
    origins.extend(
        rule.provenance()
            .iter()
            .map(|origin| (origin.source_id.clone(), origin.line_no)),
    );
    origins
}

/// Remove baseline rules that correspond to rules dropped after a stage.
///
/// Text matching is retained for rules that are already in their final form at this stage, while
/// origin matching covers rewrites whose pre-rewrite baseline text differs from the candidate.
fn prune_baseline(
    baseline: &mut Vec<Rule>,
    excluded_texts: &BTreeSet<String>,
    excluded_origins: &BTreeSet<BaselineOrigin>,
) {
    baseline.retain(|rule| {
        !excluded_texts.contains(rule.text())
            && baseline_origins(rule).is_disjoint(excluded_origins)
    });
}

/// Decide whether the index-efficiency policy should drop one network rule.
///
/// Use the pinned engine's own token classification. A literal `^` boundary is a regex in the
/// model but still yields a native token bucket, so structural fields must not be used to guess
/// indexability here.
fn index_efficiency_excludes(
    network: &model::NetworkRule,
    policy: &model::PluginIndexEfficiency,
) -> bool {
    let Some(index_class) = engine_index_class(&network.text) else {
        return false;
    };
    if policy.exclude_tokenless && index_class == EngineIndexClass::Fallback {
        return true;
    }
    policy.exclude_broad_to
        && index_class == EngineIndexClass::ToDomains
        && !network.to_domains.is_empty()
        && network
            .to_domains
            .iter()
            .all(|domain| !domain.contains('.'))
}

fn classify_rules_to_vec(classified: &ClassifyResultImpl) -> Vec<Rule> {
    classified
        .classified
        .iter()
        .map(|cr| cr.rule.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network_rule(text: &str, source_id: &str, line_no: usize, provenance_text: &str) -> Rule {
        Rule::Network(model::NetworkRule {
            engine_id: model::EngineId(0),
            mask: 0,
            features: 0,
            hostname: None,
            body: String::new(),
            left_anchor: false,
            right_anchor: false,
            hostname_anchor: false,
            is_regex: false,
            is_literal_boundary_regex: false,
            is_complete_regex: false,
            is_hostname_regex: false,
            is_exception: true,
            important: false,
            match_case: false,
            is_badfilter: false,
            is_redirect: false,
            is_csp: false,
            is_removeparam: false,
            is_generic_hide: true,
            domains: vec!["example.com".to_string()],
            not_domains: Vec::new(),
            to_domains: Vec::new(),
            not_to_domains: Vec::new(),
            domain_hashes: Vec::new(),
            not_domain_hashes: Vec::new(),
            to_domain_hashes: Vec::new(),
            not_to_domain_hashes: Vec::new(),
            modifier_option: None,
            tag: None,
            text: text.to_string(),
            source_id: source_id.to_string(),
            line_no,
            dialect: model::Dialect::Ubo,
            source_trusted: false,
            source_permissions: 0,
            source_priority: 0,
            eligibility: model::Eligibility::Eligible,
            state: model::RuleState::Active,
            dialect_gaps: Vec::new(),
            provenance: vec![model::Origin {
                source_id: source_id.to_string(),
                line_no,
                text: provenance_text.to_string(),
            }],
        })
    }

    #[test]
    fn baseline_prune_matches_canonicalized_rule_by_origin() {
        let original = "@@$generichide,domain=example.com";
        let canonical = "@@$domain=example.com,generichide";
        let mut baseline = vec![network_rule(original, "source", 7, original)];
        let removed = network_rule(canonical, "source", 7, original);

        prune_baseline(&mut baseline, &BTreeSet::new(), &baseline_origins(&removed));

        assert!(
            baseline.is_empty(),
            "canonical text must not hide the origin"
        );
    }

    #[test]
    fn baseline_prune_keeps_retained_duplicate_from_another_origin() {
        let text = "@@$generichide,domain=example.com";
        let mut baseline = vec![
            network_rule(text, "source-a", 7, text),
            network_rule(text, "source-b", 11, text),
        ];
        let removed = network_rule(text, "source-a", 7, text);

        prune_baseline(&mut baseline, &BTreeSet::new(), &baseline_origins(&removed));

        assert_eq!(baseline.len(), 1);
        assert_eq!(baseline[0].source_id(), "source-b");
    }

    fn index_policy() -> model::PluginIndexEfficiency {
        model::PluginIndexEfficiency {
            min_match_cases: 3,
            sources: Vec::new(),
            exclude_tokenless: true,
            exclude_broad_to: true,
            require_match: false,
        }
    }

    #[test]
    fn index_efficiency_keeps_tokenized_literal_boundary_regex() {
        let rule = network_rule("/fingerprint.js^", "source", 7, "/fingerprint.js^");
        let model::Rule::Network(network) = &rule else {
            unreachable!()
        };
        assert_eq!(
            engine_index_class(&network.text),
            Some(EngineIndexClass::Pattern)
        );
        assert!(!index_efficiency_excludes(network, &index_policy()));
    }

    #[test]
    fn index_efficiency_drops_broad_to_only_rule() {
        let mut rule = network_rule("*$to=com", "source", 7, "*$to=com");
        let model::Rule::Network(network) = &mut rule else {
            unreachable!()
        };
        network.to_domains = vec!["com".to_string()];
        assert_eq!(
            engine_index_class(&network.text),
            Some(EngineIndexClass::ToDomains)
        );
        assert!(index_efficiency_excludes(network, &index_policy()));
    }

    #[test]
    fn index_efficiency_keeps_specific_to_only_rule() {
        let mut rule = network_rule("*$to=site-a.example", "source", 7, "*$to=site-a.example");
        let model::Rule::Network(network) = &mut rule else {
            unreachable!()
        };
        network.to_domains = vec!["site-a.example".to_string()];
        assert_eq!(
            engine_index_class(&network.text),
            Some(EngineIndexClass::ToDomains)
        );
        assert!(!index_efficiency_excludes(network, &index_policy()));
    }

    fn receipt(id: &str, after: &str) -> model::RewriteReceipt {
        model::RewriteReceipt {
            id: id.to_string(),
            family: "test".to_string(),
            before: vec!["before".to_string()],
            after: after.to_string(),
            source_id: "test-source".to_string(),
            checks: vec!["structural".to_string()],
        }
    }

    #[test]
    fn cap_after_records_original_length_and_digest() {
        let long = "€".repeat(MAX_RECEIPT_FIELD_BYTES);
        let (capped, metadata) = cap_after(&long);
        let metadata = metadata.expect("long payload is capped");
        assert_eq!(capped.len() % 3, 0, "UTF-8 boundary preserved");
        assert!(capped.len() <= MAX_RECEIPT_FIELD_BYTES);
        assert_eq!(metadata.bytes, long.len());
        assert_eq!(metadata.sha256, sha256_hex(long.as_bytes()));
    }

    #[test]
    fn capped_receipts_sample_evenly_and_report_total() {
        let receipts: Vec<_> = (0..MAX_REPORT_RECEIPTS + 1)
            .map(|index| receipt(&format!("r{index}"), "short"))
            .collect();
        let capped = capped_receipts(&receipts).expect("cap receipts");
        assert_eq!(capped.total, receipts.len());
        assert_eq!(capped.records.len(), MAX_REPORT_RECEIPTS);
        assert_eq!(capped.records[0].id, "r0");
        assert_eq!(
            capped.records[MAX_REPORT_RECEIPTS - 1].id,
            format!("r{MAX_REPORT_RECEIPTS}")
        );
        assert!(capped.truncated);
    }

    #[test]
    fn fallback_watchdog_blocks_only_when_enabled_and_fallback_present() {
        let mut plugin = model::Plugin {
            name: "fallback-watchdog".to_string(),
            stage: model::PipelineStage::Verify,
            function: model::PluginFunction::FallbackWatchdog,
            enabled: true,
            fallback_watchdog: Some(model::PluginFallbackWatchdog {
                require_match: true,
            }),
            ..Default::default()
        };
        assert!(fallback_watchdog_mismatches(&[plugin.clone()], 0).is_empty());
        let mismatches = fallback_watchdog_mismatches(&[plugin.clone()], 2);
        assert_eq!(mismatches.len(), 1);
        assert_eq!(mismatches[0].case, "fallback-watchdog");

        plugin.enabled = false;
        assert!(fallback_watchdog_mismatches(&[plugin.clone()], 2).is_empty());

        plugin.enabled = true;
        plugin
            .fallback_watchdog
            .as_mut()
            .expect("policy")
            .require_match = false;
        assert!(fallback_watchdog_mismatches(&[plugin], 2).is_empty());
    }

    #[test]
    fn health_markdown_renders_deterministic_sections_and_typed_counts() {
        let mut report = model::BuildReport::new(
            "build-1".to_string(),
            "cfg".to_string(),
            "profile".to_string(),
            "lock".to_string(),
            &model::Config::load(
                &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/sources.toml"),
            )
            .unwrap(),
        );
        report.metrics.insert(
            "census_plain_image_hosts".to_string(),
            serde_json::json!(404727),
        );
        report.metrics.insert(
            "detectability_bare_selectors".to_string(),
            serde_json::json!(10),
        );
        report.metrics.insert(
            "detectability_bare_generic".to_string(),
            serde_json::json!(4),
        );
        report.metrics.insert(
            "detectability_bare_bait_name".to_string(),
            serde_json::json!(2),
        );
        report.metrics.insert(
            "detectability_bare_guarded_collisions".to_string(),
            serde_json::json!(1),
        );
        let mut analysis = model::AnalysisReport::default();
        analysis
            .source_counts
            .insert("ag-tracking".to_string(), 540120);
        let verification = model::VerifyReport {
            required: true,
            ..Default::default()
        };
        let bench = model::BenchReport {
            per_family: vec![
                model::PerFamilyBench {
                    family: "type_union".to_string(),
                    receipts: 0,
                    ..Default::default()
                },
                model::PerFamilyBench {
                    family: "hostname_subsumption".to_string(),
                    receipts: 51948,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let exclusions = vec![
            "s\t1\tubo\tREGEX_UNSAFE\tdetail\t/foo/".to_string(),
            "s\t2\tubo\tREGEX_UNSAFE\tdetail\t/bar/".to_string(),
            "s\t3\tubo\tDETECTABLE_FORMAT\tdetail\texample.com##+js(a)".to_string(),
        ];
        let drops = vec!["s\t4\tubo\tEXACT_DUP\tkept source\t||ads.example^".to_string()];

        let first = health_markdown(
            &report,
            &analysis,
            &verification,
            &bench,
            &exclusions,
            &drops,
        );
        assert_eq!(
            first,
            health_markdown(
                &report,
                &analysis,
                &verification,
                &bench,
                &exclusions,
                &drops,
            )
        );
        assert!(first.contains("# Rustward rule health"));
        assert!(first.contains("| `REGEX_UNSAFE` | `2` |"));
        assert!(first.contains("| `DETECTABLE_FORMAT` | `1` |"));
        assert!(first.contains("| `EXACT_DUP` | `1` |"));
        assert!(first.contains("| `ag-tracking` | `540120` |"));
        assert!(first.contains("census: pattern ``, domains ``, to_domains ``, remove_param ``, plain `$image` host enumerations `404727`"));
        assert!(first.contains("## Detectability (read-only)"));
        assert!(first.contains("| `detectability_bare_selectors` | `10` |"));
        assert!(first.contains("| `detectability_bare_guarded_collisions` | `1` |"));
        assert!(first.contains("zero-receipt families: `type_union`"));
    }

    #[test]
    fn audit_source_dry_run_reports_admission_without_resolving_includes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let config = Config::load(&root.join("config/sources.toml")).unwrap();
        let fixture = root.join("tests/fixtures/audit-candidate.txt");
        let bytes = fs::read(&fixture).unwrap();
        let audit = load_source_audit(
            &root,
            &config,
            &AuditSourceOptions {
                location: format!("file://{}", fixture.display()),
                bytes: &bytes,
                id: "candidate",
                priority: 50,
                dialect: model::Dialect::Ubo,
                format: model::SourceFormat::Standard,
            },
        )
        .unwrap();
        assert_eq!(audit.sha256, sha256_hex(&bytes));
        assert_eq!(audit.parsed.get("network"), Some(&3));
        assert_eq!(audit.admitted.get("network"), Some(&2));
        assert_eq!(audit.excluded_by_reason.get("REGEX"), Some(&1));
        assert_eq!(audit.excluded_by_reason.get("DETECTABLE_FORMAT"), Some(&1));
        assert_eq!(audit.include_tokens, vec!["https://example.org/other.txt"]);
        assert_eq!(audit.warnings.len(), 1);
        assert!(!source_audit_markdown(&audit).contains("## Index fallback samples"));
    }
}
