//! Hashing, normalization, and small shared helpers.

use adblock::{
    filters::network::{
        FilterPart, NetworkFilter, NetworkFilterMask as Mask, NetworkFilterMaskHelper,
    },
    lists::{ParseOptions, ParsedLine, parse_filter},
    utils::fast_hash,
};
use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::model::{CosmeticRule, NetworkRule, Rule};

pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_digest(data))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

/// Normalizes a downloaded list: UTF-8, BOM removal, CRLF -> LF, no trailing whitespace.
pub fn normalize_list(bytes: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(bytes).context("list is not valid UTF-8")?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    Ok(text
        .lines()
        .map(|line| line.trim_end())
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Escapes that adblock's non-complete-regex compiler treats as literal punctuation. A backslash
/// before anything else (`\d`, `\n`, `\p{...}`, …) is real regex syntax and must stay excluded.
pub const SAFE_LITERAL_ESCAPES: &[char] =
    &['|', '.', '$', '+', '?', '{', '}', '(', ')', '[', ']', '/'];

/// Returns `false` when `text` contains a backslash escape that would invoke real regex syntax.
pub fn has_safe_literal_escapes(text: &str) -> bool {
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            continue;
        }
        match chars.next() {
            Some(next) if SAFE_LITERAL_ESCAPES.contains(&next) => {}
            _ => return false,
        }
    }
    true
}

/// Removes redundant punctuation escapes from a non-complete network pattern. adblock escapes the
/// same characters when compiling the pattern, so `\.` and `.` are equivalent here; emitting the
/// unescaped form keeps the literal-boundary family deterministic and fusable.
pub fn unescape_literal_body(text: &str) -> Option<String> {
    if !has_safe_literal_escapes(text) {
        return None;
    }
    let mut output = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                output.push(next);
            }
        } else {
            output.push(ch);
        }
    }
    Some(output)
}

/// Canonicalize network option aliases and ordering (D3/D4) without changing engine semantics.
/// Returns `None` for rules that have no `$` options or carry an opaque modifier payload.
pub fn canonical_network_text(text: &str) -> Option<String> {
    let (prefix, options) = text.rsplit_once('$')?;
    if prefix.contains('$') || options.is_empty() || options.contains('$') {
        return None;
    }
    let prefix = unescape_literal_body(prefix)?;

    let mut canonical: Vec<String> = options
        .split(',')
        .map(|option| {
            let (negated, body) = match option.strip_prefix('~') {
                Some(body) => (true, body),
                None => (false, option),
            };
            let (name, value) = match body.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (body, None),
            };
            let name = match name {
                "3p" => "third-party",
                "1p" => "first-party",
                "ghide" => "generichide",
                "object-subrequest" => "object",
                "css" => "stylesheet",
                "frame" => "subdocument",
                "xhr" => "xmlhttprequest",
                "beacon" => "ping",
                "doc" => "document",
                "from" => "domain",
                other => other,
            };
            let value = value.map(|value| {
                if matches!(name, "domain" | "to") {
                    canonical_domain_list(value)
                } else {
                    value.to_string()
                }
            });
            let mut result = String::new();
            if negated {
                result.push('~');
            }
            result.push_str(name);
            if let Some(value) = value {
                result.push('=');
                result.push_str(&value);
            }
            result
        })
        .collect();
    canonical.sort();
    // If `$all` is present (positive), every other content-type option is redundant:
    // `$all` already includes all network types plus document, so `$all,script` == `$all`.
    collapse_all_option(&mut canonical);
    Some(format!("{prefix}${}", canonical.join(",")))
}

/// Index bucket class chosen by the pinned engine for one network rule.
///
/// This mirrors `NetworkFilter::get_tokens` from adblock-rust 0.13.7. It is intentionally a
/// classification only: the `TokenSelector` in `verify::index` still owns the full bucket census.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EngineIndexClass {
    Fallback,
    RemoveParam,
    ToDomains,
    Domains,
    Pattern,
}

/// Returns the engine index class for `text`, or `None` when the engine cannot parse it.
pub fn engine_index_class(text: &str) -> Option<EngineIndexClass> {
    let Ok(ParsedLine::Network(filter)) = parse_filter(text, false, ParseOptions::default()) else {
        return None;
    };
    Some(classify_engine_filter(&filter))
}

const MAX_ENGINE_TOKENS: usize = 256;

fn classify_engine_filter(filter: &NetworkFilter<'_>) -> EngineIndexClass {
    let mut tokens = Vec::new();
    let mut from_removeparam = false;

    if filter.opt_not_domains.is_none()
        && let Some(domains) = filter.opt_domains.as_ref()
        && let [_] = domains.as_slice()
    {
        return EngineIndexClass::Domains;
    }

    if let FilterPart::Simple(part) = &filter.filter
        && !filter.is_complete_regex()
    {
        let skip_last = (filter.is_plain() || filter.is_regex()) && !filter.is_right_anchor();
        mirror_tokenize(
            part.as_ref(),
            filter.is_right_anchor(),
            skip_last,
            &mut tokens,
        );
    }

    if !filter.mask.contains(Mask::IS_HOSTNAME_REGEX)
        && let Some(hostname) = filter.hostname.as_ref()
    {
        mirror_tokenize(hostname, false, false, &mut tokens);
    } else if filter.mask.contains(Mask::IS_HOSTNAME_REGEX)
        && let Some(hostname) = filter.hostname.as_ref()
        && let Some(last_dot) = hostname.rfind('.')
    {
        mirror_tokenize(&hostname[..last_dot], false, false, &mut tokens);
    }

    if tokens.is_empty()
        && filter.is_removeparam()
        && let Some(option) = filter.modifier_option
        && option
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        mirror_tokenize(&option.to_ascii_lowercase(), false, false, &mut tokens);
        from_removeparam = !tokens.is_empty();
    }

    if tokens.is_empty() {
        if let Some(domains) = filter.opt_domains.as_ref()
            && !domains.is_empty()
            && domains.len() <= MAX_ENGINE_TOKENS
        {
            return EngineIndexClass::Domains;
        }
        if let Some(domains) = filter.opt_to_domains.as_ref()
            && !domains.is_empty()
            && domains.len() <= MAX_ENGINE_TOKENS
        {
            return EngineIndexClass::ToDomains;
        }
        return EngineIndexClass::Fallback;
    }

    if filter.for_http() && !filter.for_https() {
        tokens.push(fast_hash("http"));
    } else if filter.for_https() && !filter.for_http() {
        tokens.push(fast_hash("https"));
    }
    if from_removeparam {
        EngineIndexClass::RemoveParam
    } else {
        EngineIndexClass::Pattern
    }
}

/// Mirrors `utils::fast_tokenizer_no_regex` token boundaries used by `get_tokens`.
fn mirror_tokenize(pattern: &str, skip_first: bool, skip_last: bool, out: &mut Vec<u64>) {
    let mut inside = false;
    let mut start = 0;
    let mut preceding = None;
    for (index, ch) in pattern.char_indices() {
        if out.len() + 1 >= MAX_ENGINE_TOKENS {
            return;
        }
        if ch.is_alphanumeric() {
            if !inside {
                inside = true;
                start = index;
            }
        } else if inside {
            inside = false;
            if (start != 0 || !skip_first)
                && index - start > 1
                && ch != '*'
                && preceding != Some('*')
            {
                out.push(fast_hash(&pattern[start..index]));
            }
            preceding = Some(ch);
        } else {
            preceding = Some(ch);
        }
    }
    if !skip_last && inside && pattern.len() - start > 1 && preceding != Some('*') {
        out.push(fast_hash(&pattern[start..]));
    }
}

/// If `$all` is present (positive, non-negated), drop all content-type options since `$all`
/// already includes every network type plus document (`FROM_ALL_TYPES`). Options that are not
/// content types (`domain`, `to`, `third-party`, `first-party`, `important`, `tag`, `redirect`,
/// `removeparam`, `generichide`, `csp`, `method`, `badfilter`, `rewrite`, etc.) are preserved.
fn collapse_all_option(options: &mut Vec<String>) {
    let has_all = options.iter().any(|opt| opt == "all");
    if !has_all {
        return;
    }
    const CONTENT_TYPES: &[&str] = &[
        "script",
        "image",
        "stylesheet",
        "subdocument",
        "xmlhttprequest",
        "font",
        "media",
        "object",
        "other",
        "ping",
        "websocket",
        "document",
    ];
    options.retain(|opt| {
        let name = opt.split('=').next().unwrap_or(opt);
        name == "all" || !CONTENT_TYPES.contains(&name)
    });
}

fn canonical_domain_list(value: &str) -> String {
    let (positive, negative): (Vec<&str>, Vec<&str>) = value
        .split('|')
        .partition(|domain| !domain.starts_with('~'));
    // `~a|a` and `a|~a` can differ by last-match-wins semantics, so preserve mixed lists.
    if positive.is_empty() || negative.is_empty() {
        let mut values: Vec<String> = value.split('|').map(|domain| domain.to_string()).collect();
        values.sort();
        values.dedup();
        values.join("|")
    } else {
        value.to_string()
    }
}

/// Conservative literal check for lightweight cosmetic operator arguments.
pub fn is_literal_arg(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    // A leading `/` is how uBO writes a regex literal, with optional flags after the closing
    // slash (`/download/i`). Reject the whole shape rather than only `/.../`, otherwise flagged
    // regex arguments are mistaken for literals.
    if value.starts_with('/') || value.starts_with("regex:") {
        return false;
    }
    !value.chars().any(|c| {
        matches!(
            c,
            '\\' | '^' | '$' | '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
        )
    })
}

/// Procedural operators that the pinned engine folds into a plain `CssSelector` when they appear
/// inside another functional pseudo-class (for example `:has()`, `:not()`, `:is()`, `:where()`,
/// `:nth-child(... of ...)`) instead of returning them as top-level operators. A bare native
/// `:has()`/`:not()` is deliberately absent: standard CSS nesting is fine, and a top-level
/// procedural operator is handled by the normal operator path. Only the source text reveals a
/// nested procedural token, because the engine returns the whole selector as one `CssSelector`.
const NESTED_PROCEDURAL_MARKERS: &[&str] = &[
    ":contains(",
    ":has-text(",
    ":-abp-",
    ":matches-attr(",
    ":matches-css",
    ":matches-path(",
    ":matches-prop(",
    ":min-text-length(",
    ":others(",
    ":shadow(",
    ":upward(",
    ":watch-attr(",
    ":xpath(",
    ":if(",
    ":if-not(",
];

/// Returns true when a procedural operator occurs inside a functional pseudo-class. The engine
/// may fold such a selector into one `CssSelector`, making it look native while hiding a
/// procedural check the engine will not run as an operator (and a browser will not understand).
pub fn has_nested_procedural_selector(selector: &str) -> bool {
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (index, ch) in selector.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '(' if !in_single && !in_double => depth += 1,
            ')' if !in_single && !in_double => depth = depth.saturating_sub(1),
            ':' if depth > 0 && !in_single && !in_double => {
                if NESTED_PROCEDURAL_MARKERS
                    .iter()
                    .any(|marker| selector[index..].starts_with(marker))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    fs::write(path, bytes)?;
    Ok(())
}

pub fn write_text(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, text.as_bytes())?;
    Ok(())
}

pub fn write_tsv<T: AsRef<str>>(
    path: &Path,
    header: &str,
    rows: impl IntoIterator<Item = T>,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut output = String::from(header);
    output.push('\n');
    for row in rows {
        output.push_str(row.as_ref());
        output.push('\n');
    }
    fs::write(path, output.as_bytes())?;
    Ok(())
}

pub fn network_semantic_key(rule: &NetworkRule) -> String {
    // `engine_id` covers mask, features, modifier, all four domain lists, pattern, and
    // hostname. The engine deliberately omits `tag` and source list permissions, so add
    // them here to avoid collapsing rules that behave differently in the engine.
    let tag = rule.tag.as_deref().unwrap_or("");
    let mut data = Vec::with_capacity(8 + 1 + tag.len() + 4);
    data.extend_from_slice(&rule.engine_id.as_u64().to_be_bytes());
    data.push(0);
    data.extend_from_slice(tag.as_bytes());
    data.push(0);
    data.extend_from_slice(&rule.source_permissions.to_be_bytes());
    hex::encode(sha256_digest(&data))
}

pub fn cosmetic_semantic_key(rule: &CosmeticRule) -> Result<String> {
    let key = (
        &rule.hosts,
        &rule.not_hosts,
        &rule.entities,
        &rule.not_entities,
        &rule.payload,
        &rule.selector_ops,
        &rule.action,
        &rule.action_detail,
        rule.generic,
        rule.permission,
        rule.source_permissions,
    );
    Ok(hex::encode(sha256_digest(&serde_json::to_vec(&key)?)))
}

pub fn semantic_key(rule: &Rule) -> Result<String> {
    match rule {
        Rule::Network(network) => Ok(network_semantic_key(network)),
        Rule::Cosmetic(cosmetic) => cosmetic_semantic_key(cosmetic),
    }
}

pub fn sorted_unique(values: &mut Vec<String>) {
    values.sort();
    values.dedup();
}

/// Current UTC time in the RFC 2822 form used by filter-list metadata headers.
pub fn build_timestamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    format_rfc2822(seconds)
}

/// Formats Unix seconds as `Thu, 19 Nov 2026 12:34:56 +0000`.
pub fn format_rfc2822(seconds: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000",
        WEEKDAYS[days.rem_euclid(7) as usize],
        day,
        MONTHS[(month - 1) as usize],
        year,
        seconds_of_day / 3600,
        (seconds_of_day % 3600) / 60,
        seconds_of_day % 60,
    )
}

/// Howard Hinnant's civil-from-days algorithm, valid for the Unix epoch and beyond.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::{
        EngineIndexClass, canonical_domain_list, canonical_network_text, engine_index_class,
        format_rfc2822, is_literal_arg, unescape_literal_body,
    };

    #[test]
    fn formats_known_timestamps() {
        assert_eq!(format_rfc2822(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(
            format_rfc2822(1_794_661_516),
            "Sat, 14 Nov 2026 13:05:16 +0000"
        );
    }

    #[test]
    fn canonicalizes_network_aliases_and_option_order() {
        assert_eq!(
            canonical_network_text("||ads.example^$xhr,3p,domain=b.example|a.example"),
            Some("||ads.example^$domain=a.example|b.example,third-party,xmlhttprequest".into())
        );
        assert_eq!(
            canonical_network_text("@@||ads.example^$ghide,image"),
            Some("@@||ads.example^$generichide,image".into())
        );
        assert_eq!(
            canonical_network_text("||ads.example^$from=site.example,script"),
            Some("||ads.example^$domain=site.example,script".into())
        );
        assert_eq!(canonical_network_text("||ads.example^"), None);
        assert_eq!(
            canonical_network_text(r"||ads.example/path\.php^$script"),
            Some("||ads.example/path.php^$script".into())
        );
    }

    #[test]
    fn unescapes_only_literal_punctuation() {
        assert_eq!(
            unescape_literal_body(r"||ads.example/path\.php\+a^"),
            Some("||ads.example/path.php+a^".to_string())
        );
        assert_eq!(unescape_literal_body(r"||ads.example/path\d^"), None);
        assert_eq!(
            unescape_literal_body("||ads.example^"),
            Some("||ads.example^".into())
        );
    }

    #[test]
    fn preserves_mixed_negated_domain_lists() {
        assert_eq!(
            canonical_domain_list("b.example|~a.example"),
            "b.example|~a.example"
        );
        assert_eq!(
            canonical_domain_list("b.example|a.example|a.example"),
            "a.example|b.example"
        );
    }

    #[test]
    fn classifies_engine_index_buckets_from_rule_text() {
        assert_eq!(
            engine_index_class("||ads.example^$script"),
            Some(EngineIndexClass::Pattern)
        );
        assert_eq!(
            engine_index_class("*$domain=site.example"),
            Some(EngineIndexClass::Domains)
        );
        assert_eq!(
            engine_index_class("*$domain=a.example|b.example"),
            Some(EngineIndexClass::Domains)
        );
        assert_eq!(
            engine_index_class("*$to=site.example"),
            Some(EngineIndexClass::ToDomains)
        );
        assert_eq!(
            engine_index_class("*$removeparam=utm_source"),
            Some(EngineIndexClass::RemoveParam)
        );
        assert_eq!(
            engine_index_class("*$script"),
            Some(EngineIndexClass::Fallback)
        );
    }

    #[test]
    fn rejects_regex_literal_arguments_with_or_without_flags() {
        assert!(is_literal_arg("Sponsored"));
        assert!(is_literal_arg("href"));
        assert!(!is_literal_arg("/Sponsored/"));
        assert!(!is_literal_arg("/Sponsored/i"));
        assert!(!is_literal_arg("regex:Sponsored"));
    }
}
