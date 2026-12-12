use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn copy_fixture_tree(root: &Path) {
    let source = repo_root();
    for relative in [
        "tests/fixtures/sources.toml",
        "tests/fixtures/plugins/fixture-injected.toml",
        "tests/fixtures/plugins/fixture-patches.toml",
        "config/profiles.toml",
        "config/resources/ubo-official.json",
        "config/resources/brave-official.json",
        "tests/fixtures/basic.txt",
        "tests/fixtures/hosts.txt",
    ] {
        let destination_relative = if relative == "tests/fixtures/sources.toml" {
            "config/sources.toml".to_string()
        } else if let Some(plugin) = relative.strip_prefix("tests/fixtures/plugins/") {
            format!("config/plugins/{plugin}")
        } else {
            relative.to_string()
        };
        let destination = root.join(destination_relative);
        fs::create_dir_all(destination.parent().expect("parent")).expect("create parent");
        fs::copy(source.join(relative), &destination).expect("copy fixture");
    }
}

fn run_build(root: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rustward"))
        .args(["--root"])
        .arg(root)
        .args(["--config", "config/sources.toml", "build"])
        .output()
        .expect("run rustward")
}

#[test]
fn fixture_build_is_verified_deterministic_and_golden_rule_clean() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("rustward-fixture-{}-{unique}", std::process::id()));
    fs::create_dir_all(&root).expect("create temp root");
    copy_fixture_tree(&root);

    let first = run_build(&root);
    assert!(
        first.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    let list_path = root.join("Rustward.txt");
    let first_list = fs::read_to_string(&list_path).expect("read list");
    assert!(first_list.starts_with("! Title: Rustward\n"));
    assert!(first_list.contains("! Last modified: Sat, 14 Nov 2026 13:05:16 +0000\n"));
    assert!(first_list.contains("! Expires: 2 days\n"));
    assert!(first_list.contains("! Description: Rust-verified rules list for Brave Browser.\n"));
    assert!(first_list.contains("||ads.example^$image,script"));
    assert!(first_list.contains("||tracker.example^$domain=site-a.example|site-b.example"));
    assert!(
        first_list
            .contains("@@||analytics.example/tracker.js$domain=site-a.example|site-b.example")
    );
    assert!(first_list.contains("@@||scripts.example/lib.js$image,script"));
    assert!(first_list.contains("example.com,other.example##.ad"));
    assert!(first_list.contains("contains.example##.promo:has-text(Legacy Ad)"));
    assert!(first_list.contains("example.com##.ad:matches-attr(data-ad)"));
    assert!(first_list.contains("lookalike.example##div[data-bait-spot]"));
    assert!(first_list.contains("bait.example##div[data-bait-other]"));
    assert!(!first_list.contains("bait.example##div[data-bait-spot]"));
    assert!(first_list.contains("||addon-injected.example^$script"));
    assert!(first_list.contains("extended-unhide.example#@?#.ad:has(> span)"));
    assert!(!first_list.contains("contains-regex.example"));
    assert!(!first_list.contains("has-text(/Sponsored/)"));
    assert!(!first_list.contains(":upward("));
    assert!(!first_list.contains(":remove("));
    assert!(!first_list.contains(":is("));
    assert!(!first_list.contains("nested-has.example"));
    assert!(!first_list.contains("+js("));
    assert!(first_list.contains("||redirect-a.example^$script,redirect=noopjs:10"));
    assert!(first_list.contains("||redirect-b.example^$script,redirect=fuckadblock.js-3.2.0:5"));
    assert!(
        first_list.contains(
            "||redirect-path.example/pagead/js/adsbygoogle.js^$script,redirect=noopjs:10"
        )
    );
    assert!(first_list.contains("ads.example.net$image"));
    assert!(!first_list.contains("ads.example.net.au$image"));
    assert!(!first_list.contains("email.ads.example.net$image"));
    assert!(first_list.contains("||neutral.example^$removeparam=utm_source"));
    assert!(!first_list.contains("queryprune"));
    assert!(!first_list.contains("unknown-redirect"));
    assert!(!first_list.contains("unknown-scriptlet"));
    assert!(!first_list.contains("matches-css"));
    assert!(!first_list.contains("denyallow"));
    assert!(!first_list.contains("inactive.example"));
    assert!(!first_list.contains("badfilter"));
    assert!(!first_list.contains("cancelled.example"));
    assert!(!first_list.contains("exception-cancelled.example"));

    let excluded = fs::read_to_string(root.join("reports/excluded.tsv")).expect("read excluded");
    assert!(excluded.contains("BATCH_EXCLUDED"));
    assert!(excluded.contains("redirect resource unknown-redirect"));
    assert!(excluded.contains("DETECTABLE_FORMAT"));
    assert!(excluded.contains("PLUGIN_EXCLUDED"));
    assert!(excluded.contains("bait.example##div[data-bait-spot]"));
    assert!(excluded.contains("plugin `fixture-patches`: fixture anti-detection bait"));
    assert!(!excluded.contains("lookalike.example##div[data-bait-spot]"));
    assert!(excluded.contains("example.com##+js(abort-on-property-read, adblockWasFound)"));
    assert!(excluded.contains("example.com##+js(brave-fix)"));
    assert!(excluded.contains("example.com##.ad:matches-css(display: none)"));
    assert!(excluded.contains("example.com##.ad:has-text(/Sponsored/)"));
    assert!(excluded.contains("example.com##.ad:upward(1)"));
    assert!(excluded.contains("example.com##.ad:remove()"));
    assert!(excluded.contains("example.com##div:is(.ad:has-text(Sponsored))"));
    assert!(excluded.contains("nested-has.example##.ad:has(> h2:contains(Ad))"));
    assert!(excluded.contains("contains-regex.example##.promo:contains(/Legacy/i)"));
    assert!(excluded.contains("||cname-tracker.example^$cname"));
    assert!(!excluded.contains("127.0.0.1 localhost"));
    assert!(!excluded.contains("255.255.255.255 broadcasthost"));
    assert!(!excluded.contains("::1 ip6-loopback"));

    let dropped = fs::read_to_string(root.join("reports/dropped.tsv")).expect("read dropped");
    assert!(dropped.contains("DUPLICATE_EXACT"));
    assert!(dropped.contains("kept local-basic:4"));
    assert!(dropped.contains("||ads.example^$script"));
    assert!(!dropped.contains("BATCH_EXCLUDED"));
    assert_ne!(dropped, excluded);

    let manifest: Value = serde_json::from_slice(
        &fs::read(root.join("reports/manifest.json")).expect("read manifest"),
    )
    .expect("parse manifest");
    assert_eq!(manifest["last_modified"], "Sat, 14 Nov 2026 13:05:16 +0000");
    assert_eq!(
        manifest["plugins"],
        serde_json::json!(["fixture-injected", "fixture-patches"])
    );

    let plugins_report: Value = serde_json::from_slice(
        &fs::read(root.join("reports/plugins.json")).expect("read plugins report"),
    )
    .expect("parse plugins report");
    assert_eq!(plugins_report["loaded"], 2);
    assert_eq!(plugins_report["enabled"], 2);
    assert_eq!(plugins_report["exclusions_applied"], 1);
    assert_eq!(plugins_report["rules"], 1);
    assert_eq!(plugins_report["admitted_rules"], 1);
    let plugin = &plugins_report["plugins"][0];
    assert_eq!(plugin["id"], "fixture-injected");
    assert_eq!(plugin["rules"], 1);
    assert_eq!(plugin["admitted_rules"], 1);
    assert_eq!(plugin["exclusions"].as_array().unwrap().len(), 0);
    let plugin = &plugins_report["plugins"][1];
    assert_eq!(plugin["id"], "fixture-patches");
    assert_eq!(plugin["rules"], 0);
    assert_eq!(plugin["admitted_rules"], 0);
    assert_eq!(plugin["exclusions"][0]["matched"], 1);

    let analysis: Value = serde_json::from_slice(
        &fs::read(root.join("reports/analysis.json")).expect("read analysis"),
    )
    .expect("parse analysis");
    assert_eq!(analysis["metrics"]["parse_errors"], 5);
    assert_eq!(analysis["metrics"]["plugin_excluded"], 1);
    assert!(analysis["metrics"]["hosts_skips"].as_u64().unwrap_or(0) >= 3);
    assert!(analysis["metrics"]["comments"].as_u64().unwrap_or(0) >= 3);

    let dialect_gaps =
        fs::read_to_string(root.join("reports/dialect_gaps.tsv")).expect("read dialect_gaps");
    assert!(
        dialect_gaps.contains("\tcname\t"),
        "expected cname dialect gap row"
    );

    for artifact in [
        "Rustward.txt.sha256",
        "lists.lock",
        "reports/manifest.json",
        "reports/build.json",
        "reports/build.md",
        "reports/analysis.json",
        "reports/rewrites.tsv",
        "reports/dropped.tsv",
        "reports/excluded.tsv",
        "reports/dialect_gaps.tsv",
        "reports/plugins.json",
        "reports/verify.json",
        "reports/bench.json",
    ] {
        assert!(root.join(artifact).exists(), "missing artifact {artifact}");
    }

    let verify: Value =
        serde_json::from_slice(&fs::read(root.join("reports/verify.json")).expect("read verify"))
            .expect("parse verify");
    assert_eq!(verify["required"], true);
    assert_eq!(
        verify["mismatches"].as_array().expect("mismatches").len(),
        0
    );
    assert_eq!(verify["golden_rule_violations"], 0);
    assert_eq!(verify["emit_order_violations"], 0);
    let coverage = &verify["coverage"];
    assert!(coverage["network_rules_total"].as_u64().unwrap_or(0) > 0);
    assert!(coverage["network_rules_probed"].as_u64().unwrap_or(0) > 0);
    assert!(coverage["rewrite_receipts_total"].as_u64().unwrap_or(0) > 0);
    assert!(coverage["rewrite_receipts_exercised"].as_u64().unwrap_or(0) > 0);
    assert!(coverage["cosmetic_hosts_total"].as_u64().unwrap_or(0) > 0);
    assert!(coverage["cosmetic_hosts_checked"].as_u64().unwrap_or(0) > 0);
    let index = &verify["index"];
    assert_eq!(index["fallback_violations"], 0);
    assert_eq!(index["builder_dropped"], 0);
    assert!(index["rules"].as_u64().unwrap_or(0) > 0);
    assert_eq!(index["pattern_token"], index["rules"]);
    assert!(index["distinct_token_buckets"].as_u64().unwrap_or(0) > 0);
    let cosmetic = &verify["cosmetic"];
    assert_eq!(cosmetic["violations"], 0);
    assert_eq!(cosmetic["action_operators"], 0);
    assert_eq!(cosmetic["untrusted_procedural"], 0);
    assert_eq!(cosmetic["untrusted_scriptlet"], 0);
    assert!(cosmetic["native_css"].as_u64().unwrap_or(0) > 0);
    assert!(cosmetic["trusted_procedural"].as_u64().unwrap_or(0) > 0);
    assert_eq!(cosmetic["trusted_scriptlet"], 0);
    assert_eq!(
        cosmetic["rules"].as_u64().unwrap_or(0),
        cosmetic["native_css"].as_u64().unwrap_or(0)
            + cosmetic["trusted_procedural"].as_u64().unwrap_or(0)
            + cosmetic["trusted_scriptlet"].as_u64().unwrap_or(0)
    );

    let build: Value =
        serde_json::from_slice(&fs::read(root.join("reports/build.json")).expect("read build"))
            .expect("parse build");
    assert_eq!(build["metrics"]["rewrites_applied"], 9);
    assert_eq!(build["metrics"]["plugins_loaded"], 2);
    assert_eq!(build["metrics"]["plugins_enabled"], 2);
    assert_eq!(build["metrics"]["plugin_exclusions_applied"], 1);
    assert_eq!(build["metrics"]["plugin_rules"], 1);
    assert_eq!(build["metrics"]["plugin_rules_admitted"], 1);
    assert_eq!(build["metrics"]["badfilter_resolved"], 2);
    assert_eq!(build["metrics"]["badfilter_targets_pruned"], 2);
    assert_eq!(
        build["metrics"]["last_modified"],
        "Sat, 14 Nov 2026 13:05:16 +0000"
    );
    assert_eq!(build["receipts_total"], 9);
    assert_eq!(build["receipts"].as_array().expect("receipts").len(), 9);
    assert_eq!(build["receipts_truncated"], false);
    assert!(
        !build["receipts_sha256"]
            .as_str()
            .expect("digest")
            .is_empty()
    );

    let rewrites = fs::read_to_string(root.join("reports/rewrites.tsv")).expect("read rewrites");
    assert!(rewrites.contains("type_union"));
    assert!(rewrites.contains("domain_union"));
    assert!(rewrites.contains("exception_domain_union"));
    assert!(rewrites.contains("exception_type_union"));
    assert!(rewrites.contains("cosmetic_host_union"));
    assert!(rewrites.contains("d6_literal_contains"));
    assert!(rewrites.contains("d8_queryprune"));
    assert!(rewrites.contains("||neutral.example^$queryprune=utm_source"));
    assert!(rewrites.contains("pattern_subsumption"));
    assert!(rewrites.contains("ads.example.net.au$image"));
    assert!(rewrites.contains("email.ads.example.net$image"));

    // Benchmark timings and QPS are intentionally excluded; every deterministic artifact must be
    // byte-identical across two builds from the same pinned inputs.
    let deterministic_artifacts = [
        "Rustward.txt",
        "Rustward.txt.sha256",
        "lists.lock",
        "reports/manifest.json",
        "reports/analysis.json",
        "reports/rewrites.tsv",
        "reports/dropped.tsv",
        "reports/excluded.tsv",
        "reports/dialect_gaps.tsv",
        "reports/plugins.json",
        "reports/verify.json",
    ];
    let first_bytes: Vec<(&str, Vec<u8>)> = deterministic_artifacts
        .iter()
        .map(|artifact| {
            (
                *artifact,
                fs::read(root.join(artifact)).expect("read artifact"),
            )
        })
        .collect();

    let second = run_build(&root);
    assert!(
        second.status.success(),
        "second build failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(
        fs::read_to_string(&list_path).expect("read rebuilt list"),
        first_list,
        "build is not deterministic"
    );
    for (artifact, expected) in &first_bytes {
        assert_eq!(
            &fs::read(root.join(artifact)).expect("read rebuilt artifact"),
            expected,
            "artifact {artifact} is not deterministic"
        );
    }

    let second_build: Value = serde_json::from_slice(
        &fs::read(root.join("reports/build.json")).expect("read rebuilt build report"),
    )
    .expect("parse rebuilt build report");
    for key in [
        "build_id",
        "config_hash",
        "profile_hash",
        "lists_lock_hash",
        "metrics",
        "receipts",
        "receipts_total",
        "receipts_sha256",
        "receipts_truncated",
        "verification",
    ] {
        assert_eq!(second_build[key], build[key], "build field {key} changed");
    }

    fs::remove_dir_all(&root).ok();
}
