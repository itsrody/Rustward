//! Cosmetic tier coverage for the emitted list.
//!
//! The golden rule admits native CSS hide/unhide selectors and one performance-confirmed
//! procedural operator on a plain CSS subject. Scriptlet injection is excluded as
//! `DETECTABLE_FORMAT` because it runs in page context and is fingerprintable. This module
//! re-parses the emitted text with the pinned engine and re-checks resource trust over the final
//! catalog, so the published list cannot drift into action operators, slow procedural operators,
//! folded procedural selectors, scriptlets, or under-permissioned resources.

use adblock::{
    filters::cosmetic::{CosmeticFilterMask, CosmeticFilterOperator},
    lists::{FilterFormat, ParseOptions, ParsedLine, parse_filter},
    resources::{PermissionMask, Resource},
};
use model::{Config, CosmeticCoverage, util::is_literal_arg};
use std::collections::BTreeSet;

const MAX_SAMPLES: usize = 8;

/// Classify every emitted cosmetic line and report any rule outside the admitted tiers.
pub fn coverage(candidate_text: &str, resources: &[Resource], config: &Config) -> CosmeticCoverage {
    let mut report = CosmeticCoverage::default();
    let permissions = PermissionMask::from_bits(config.engine.permissions);
    let opts = ParseOptions {
        format: FilterFormat::Standard,
        permissions,
        ..Default::default()
    };

    for line in candidate_text.lines() {
        if line.starts_with('!') || line.starts_with('[') {
            continue;
        }
        let Some(line) = cosmetic_line(line) else {
            continue;
        };
        let parsed = match parse_filter(line, true, opts) {
            Ok(ParsedLine::Cosmetic(filter)) => filter,
            Ok(ParsedLine::Network(_)) => continue,
            Err(_) => {
                report.unparsed += 1;
                push_sample(&mut report, line);
                continue;
            }
        };
        report.rules += 1;

        if parsed.mask.contains(CosmeticFilterMask::SCRIPT_INJECT) {
            if config.cosmetic.allow_vetted_scriptlets
                && scriptlet_is_trusted(&parsed.selector, resources, permissions)
            {
                report.trusted_scriptlet += 1;
            } else {
                report.untrusted_scriptlet += 1;
                push_sample(&mut report, line);
            }
            continue;
        }

        if parsed.action.is_some() {
            report.action_operators += 1;
            push_sample(&mut report, line);
            continue;
        }

        let unhide = parsed.mask.contains(CosmeticFilterMask::UNHIDE);
        if let Some(selector) = plain_css_selector(&parsed.selector) {
            if model::util::has_nested_procedural_selector(selector) {
                report.folded_procedural += 1;
                push_sample(&mut report, line);
            } else {
                report.native_css += 1;
                if unhide {
                    report.native_css_unhide += 1;
                }
            }
            continue;
        }

        if let Some((operator, value)) = lightweight_operator(&parsed.selector) {
            let allowed = config
                .cosmetic
                .light_procedural_allowlist
                .iter()
                .any(|name| name == operator);
            if allowed && !unhide && is_literal_arg(value) {
                report.trusted_procedural += 1;
                *report.by_operator.entry(operator.to_string()).or_default() += 1;
                continue;
            }
        }

        report.untrusted_procedural += 1;
        push_sample(&mut report, line);
    }

    report.violations = report.action_operators
        + report.untrusted_procedural
        + report.untrusted_scriptlet
        + report.folded_procedural
        + report.unparsed;
    report
}

/// Returns the emitted line when it is shaped like a cosmetic rule. Network rules are still handed
/// to `parse_filter` and skipped if the engine reads them as network filters.
fn cosmetic_line(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    ["##", "#@#", "#?#", "#@?#", "#$#", "#@$#", "#%#", "#@%#"]
        .iter()
        .any(|separator| line.contains(separator))
        .then_some(line)
}

fn plain_css_selector(selector: &[CosmeticFilterOperator]) -> Option<&str> {
    match selector {
        [CosmeticFilterOperator::CssSelector(css)] => Some(css),
        _ => None,
    }
}

fn lightweight_operator(selector: &[CosmeticFilterOperator]) -> Option<(&'static str, &str)> {
    let [CosmeticFilterOperator::CssSelector(_), operator] = selector else {
        return None;
    };
    match operator {
        CosmeticFilterOperator::HasText(value) => Some(("has-text", value)),
        CosmeticFilterOperator::MatchesAttr(value) => Some(("matches-attr", value)),
        _ => None,
    }
}

fn scriptlet_is_trusted(
    selector: &[CosmeticFilterOperator],
    resources: &[Resource],
    permissions: PermissionMask,
) -> bool {
    let Some(CosmeticFilterOperator::CssSelector(invocation)) = selector.first() else {
        return false;
    };
    let name = invocation
        .split_once(',')
        .map(|(name, _)| name.trim())
        .unwrap_or_else(|| invocation.trim());
    let Some(resource) = find_resource(resources, name) else {
        return false;
    };
    if !resource.kind.supports_scriptlet_injection()
        || !resource.permission.is_injectable_by(permissions)
    {
        return false;
    }
    let mut seen = BTreeSet::new();
    dependencies_are_trusted(resources, &resource.dependencies, permissions, &mut seen)
}

fn dependencies_are_trusted(
    resources: &[Resource],
    dependencies: &[String],
    permissions: PermissionMask,
    seen: &mut BTreeSet<String>,
) -> bool {
    for dependency in dependencies {
        if !seen.insert(dependency.clone()) {
            continue;
        }
        let Some(resource) = find_resource(resources, dependency) else {
            return false;
        };
        if !resource.permission.is_injectable_by(permissions)
            || !dependencies_are_trusted(resources, &resource.dependencies, permissions, seen)
        {
            return false;
        }
    }
    true
}

fn find_resource<'a>(resources: &'a [Resource], name: &str) -> Option<&'a Resource> {
    resources.iter().find(|resource| {
        resource.name == name || resource.aliases.iter().any(|alias| alias == name)
    })
}

fn push_sample(report: &mut CosmeticCoverage, line: &str) {
    if report.samples.len() < MAX_SAMPLES {
        report.samples.push(line.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adblock::resources::{MimeType, PermissionMask, Resource, ResourceType};
    use model::Config;
    use std::path::Path;

    fn config() -> Config {
        Config::load(Path::new("../../config/sources.toml")).expect("config")
    }

    fn resource(name: &str, permission: u8) -> Resource {
        Resource {
            name: name.to_string(),
            aliases: vec![format!("{name}.js")],
            kind: ResourceType::Mime(MimeType::ApplicationJavascript),
            content: String::new(),
            dependencies: Vec::new(),
            permission: PermissionMask::from_bits(permission),
        }
    }

    #[test]
    fn native_css_and_trusted_operators_pass() {
        let text = "\
! comment
example.com##.ad
example.com#@#.ad
example.com#@?#.Overlay:has(> div)
example.com##.card:has(> .ad)
example.com##.ad:has-text(Sponsored)
example.com##.ad:matches-attr(data-ad)
";
        let report = coverage(text, &[], &config());
        assert_eq!(report.rules, 6);
        assert_eq!(report.native_css, 4);
        assert_eq!(report.native_css_unhide, 2);
        assert_eq!(report.trusted_procedural, 2);
        assert_eq!(report.by_operator.get("has-text"), Some(&1));
        assert_eq!(report.by_operator.get("matches-attr"), Some(&1));
        assert_eq!(report.violations, 0);
    }

    #[test]
    fn action_and_unconfirmed_procedural_operators_are_violations() {
        let text = "\
example.com##.ad:style(color:red)
example.com##.ad:matches-css(display:block)
example.com##.ad:upward(2)
example.com##.ad:xpath(//div)
example.com##.ad:has-text(/Sponsored/)
example.com##.ad:has-text(Ad) span
";
        let report = coverage(text, &[], &config());
        assert_eq!(report.rules, 6);
        assert_eq!(report.action_operators, 1);
        assert_eq!(report.untrusted_procedural, 5);
        assert_eq!(report.violations, 6);
    }

    #[test]
    fn folded_procedural_selector_is_a_violation() {
        let text = "\
example.com##div:is(.ad:has-text(Sponsored))
example.com##div:has(> h2:contains(Ad))
example.com##div:not(.ad:matches-attr(data-ad))
";
        let report = coverage(text, &[], &config());
        assert_eq!(report.folded_procedural, 3);
        assert_eq!(report.native_css, 0);
        assert_eq!(report.violations, 3);
    }

    #[test]
    fn scriptlets_are_violations_when_the_tier_is_disabled() {
        let config = config();
        assert!(!config.cosmetic.allow_vetted_scriptlets);
        let text = "\
example.com##+js(abort-on-property-read, foo)
example.com##+js(missing-scriptlet)
";
        let report = coverage(text, &[resource("abort-on-property-read", 0)], &config);
        assert_eq!(report.trusted_scriptlet, 0);
        assert_eq!(report.untrusted_scriptlet, 2);
        assert_eq!(report.violations, 2);
    }

    #[test]
    fn scriptlets_require_official_injectable_resources_when_enabled() {
        let mut config = config();
        config.cosmetic.allow_vetted_scriptlets = true;
        let trusted = resource("abort-on-property-read", 0);
        let gated = resource("trusted-only", 1);
        let text = "\
example.com##+js(abort-on-property-read, foo)
example.com##+js(trusted-only)
example.com##+js(missing-scriptlet)
";
        let trusted_report = coverage(text, &[trusted], &config);
        assert_eq!(trusted_report.trusted_scriptlet, 1);
        assert_eq!(trusted_report.untrusted_scriptlet, 2);
        assert_eq!(trusted_report.violations, 2);

        // The emitted list is loaded with the engine permission mask, so a gated resource is only
        // trusted when that mask grants its permission bits.
        let mut permissive = config;
        permissive.engine.permissions = 1;
        let trusted_report = coverage(
            text,
            &[resource("abort-on-property-read", 0), gated],
            &permissive,
        );
        assert_eq!(trusted_report.trusted_scriptlet, 2);
        assert_eq!(trusted_report.untrusted_scriptlet, 1);
    }

    #[test]
    fn operator_gate_matches_the_shared_allowlist() {
        assert!(model::FastOperator::performance_confirmed("has-text"));
        assert!(model::FastOperator::performance_confirmed("matches-attr"));
        assert!(!model::FastOperator::performance_confirmed("matches-css"));
        assert!(!model::FastOperator::performance_confirmed("upward"));
        assert!(!model::FastOperator::performance_confirmed("xpath"));
    }
}
