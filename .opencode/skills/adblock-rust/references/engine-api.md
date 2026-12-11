# adblock-rust 0.13.7 — engine API and semantics

Source of truth: `~/.cargo/registry/src/index.crates.io-*/adblock-0.13.7/`.
Rustward feature set: `css-validation`, `debug-info` (`Cargo.toml`).

## Public surface Rustward uses

```rust
pub use engine::Engine;
pub use lists::FilterSet;
```

### FilterSet (`src/lists.rs`)

```rust
pub struct FilterSet { /* debug, list_sources */ }

impl FilterSet {
    pub fn new(debug: bool) -> Self;
    pub fn add_filter_list(&mut self, list_text: String, opts: ParseOptions) -> AddedFiltersRecord;
    pub fn add_filters(&mut self, filters: impl IntoIterator<Item = impl AsRef<str>>, opts: ParseOptions);
    pub fn add_filter(&mut self, filter: &str, opts: ParseOptions);
    pub fn into_content_blocking(self) -> Result<(Vec<String>, Vec<String>), ...>; // feature-gated
}
```

`ParseOptions`:

```rust
pub struct ParseOptions {
    pub format: FilterFormat,       // Standard | Hosts
    pub rule_types: RuleTypes,      // All | NetworkOnly | CosmeticOnly
    pub permissions: PermissionMask,
}
```

`AddedFiltersRecord { source_index, metadata: FilterListMetadata }`. In debug mode,
`source_index` maps structured `FilterRuleDebugInfo` back to a list.

`FilterListMetadata` comes from leading `!` comments: `title`, `homepage`, `expires`,
`redirect`, `last_modified`. `read_list_metadata(list)` reads only until the first non-comment.

### Parsing a single line (`src/lists.rs`)

```rust
pub fn parse_filter<'a>(
    line: &'a str,
    debug: bool,
    opts: ParseOptions,
) -> Result<ParsedLine<'a>, FilterParseError>;

pub enum ParsedLine<'a> {
    Network(NetworkFilter<'a>),
    Cosmetic(CosmeticFilter),
}
```

There is **no** `Comment`/`Empty`/`Metadata` variant. Comments and blank lines return
`FilterParseError::Unsupported` / `Empty`; Rustward must treat those as expected, not errors.

`FilterParseError`:

```rust
Network(NetworkFilterError)
Cosmetic(CosmeticFilterError)
Unsupported
Empty
InvalidExpiresInterval
```

`NetworkFilter` fields Rustward reads (public):

```rust
mask: NetworkFilterMask
features_mask: NetworkFilterFeaturesMask
filter: FilterPart               // Empty | Simple(Cow<str>) | AnyOf(...)
hostname: Option<Cow<str>>
opt_domains: Option<Vec<Hash>>
opt_not_domains: Option<Vec<Hash>>
opt_to_domains: Option<Vec<Hash>>
opt_not_to_domains: Option<Vec<Hash>>
modifier_option: Option<Cow<str>>
tag: Option<Cow<str>>
```

`NetworkFilter::get_id() -> Hash` is the engine's semantic identity used for `$badfilter` pruning.
It excludes the `BAD_FILTER` bit but **does include** parsed options. It does **not** include
`tag`, so Rustward's own semantic key must add `tag` explicitly.

`NetworkFilterMask` bits include `FROM_IMAGE`, `FROM_MEDIA`, `FROM_OBJECT`, `FROM_OTHER`,
`FROM_PING`, `FROM_SCRIPT`, `FROM_STYLESHEET`, `FROM_SUBDOCUMENT`, `FROM_WEBSOCKET`,
`FROM_XMLHTTPREQUEST`, `FROM_FONT`, `FROM_DOCUMENT`, `FROM_ALL_TYPES`, plus behavior bits such as
`IS_IMPORTANT`, `MATCH_CASE`, `IS_REGEX`, `IS_HOSTNAME_REGEX`, `IS_LEFT_ANCHOR`, `IS_RIGHT_ANCHOR`,
`IS_EXCEPTION`, `IS_CSP`, `IS_REMOVEPARAM`, `HAS_TO_OPTION`. Compare whole masks, not textual
modifier lists.

### Request (`src/request.rs`)

```rust
pub fn new(url: &str, source_url: &str, request_type: &str, method: &str)
    -> Result<Request, RequestError>;

pub fn preparsed(
    url: &str, hostname: &str, source_hostname: &str,
    request_type: &str, third_party: bool, method: &str,
) -> Request;
```

`RequestError`: `HostnameParseError`, `SourceHostnameParseError`, `UnicodeDecodingError`.
`RequestType`: `Beacon, Csp, Document, Dtd, Fetch, Font, Image, Media, Object, Other, Ping,
Script, Stylesheet, Subdocument, Websocket, Xlst, Xmlhttprequest`.

Accepted string aliases (important for probes):

| Input | RequestType |
| --- | --- |
| `beacon` | `Ping` |
| `csp_report` | `Csp` |
| `document`, `main_frame` | `Document` |
| `font` | `Font` |
| `image`, `imageset` | `Image` |
| `media` | `Media` |
| `object`, `object_subrequest` | `Object` |
| `ping` | `Ping` |
| `script` | `Script` |
| `stylesheet` | `Stylesheet` |
| `sub_frame`, `subdocument` | `Subdocument` |
| `websocket` | `Websocket` |
| `xhr`, `xmlhttprequest` | `Xmlhttprequest` |
| anything else | `Other` |

`RequestMethod`: `Connect, Delete, Get, Head, Options, Patch, Post, Put, Other`. Unknown non-empty
methods map to `Other`; an empty method is `None`.

Third-party is computed from the registrable domain of URL vs source URL (public suffix list).
`preparsed` trusts caller-supplied `third_party`, hostname, and source hostname — use only when
those are already correct.

### Engine (`src/engine.rs`)

```rust
impl Engine {
    pub fn new_with_filter_set(set: FilterSet) -> Self;             // optimize = true
    pub fn new_with_filter_set_no_optimize(set: FilterSet) -> Self;

    pub fn check_network_request(&self, req: &Request) -> BlockerResult;
    pub fn check_network_request_subset(
        &self, req: &Request,
        previously_matched_rule: bool,
        force_check_exceptions: bool,
    ) -> BlockerResult;
    pub fn get_csp_directives(&self, req: &Request) -> Option<String>;

    pub fn use_resources(&mut self, resources: impl IntoIterator<Item = Resource>);
    pub fn use_resource_storage<R: ResourceStorageBackend + 'static + Sync + Send>(&mut self, r: R);

    pub fn url_cosmetic_resources(&self, url: &str) -> UrlSpecificResources;
    pub fn hidden_class_id_selectors(
        &self,
        classes: impl IntoIterator<Item = impl AsRef<str>>,
        ids: impl IntoIterator<Item = impl AsRef<str>>,
        exceptions: &HashSet<String>,
    ) -> Vec<String>;

    pub fn set_regex_discard_policy(&self, policy: RegexManagerDiscardPolicy);
    pub fn serialize(&self) -> Vec<u8>;                              // DAT v7
    pub fn deserialize(&mut self, serialized: &[u8]) -> Result<(), DeserializationError>;

    #[cfg(feature = "debug-info")]
    pub fn get_debug_info(&self) -> EngineDebugInfo;
}
```

`EngineDebugInfo { regex_debug_info, flatbuffer_size, source_info }`; `SourceInfo { title,
homepage, network_filter_count, cosmetic_filter_count, parse_error, invalid_lines }`.
`flatbuffer_size` is the primary memory metric.

`Engine::default()` is an empty, optimized engine. `Engine` is `Send + Sync` unless the
`single-thread` feature is enabled. The desktop/mobile profiles enable `single-thread`.

Tag APIs (`use_tags`, `enable_tags`, `disable_tags`, `tag_exists`) exist but are **deprecated**:
rebuild the list/engine without the tagged rules instead. Do not introduce new `$tag` dependencies.

### BlockerResult (`src/blocker.rs`)

```rust
pub struct BlockerResult {
    pub filter: Option<FilterRuleDebugInfo>,    // blocking rule match
    pub exception: Option<FilterRuleDebugInfo>, // exception match
    pub important: bool,                        // `$important` matched; exceptions do not apply
    pub redirect: Option<String>,               // redirect/redirect-rule body
    pub rewritten_url: Option<String>,          // $removeparam result
}

impl BlockerResult {
    pub fn should_block(&self) -> bool {
        self.important || (self.filter.is_some() && self.exception.is_none())
    }
}
```

`redirect` can be present without blocking (`$redirect-rule`), so never derive “blocked” from
`redirect.is_some()`. `rewritten_url` is meaningful only if the request is not blocked.

`FilterRuleDebugInfo { raw_line: Option<String>, source_location: Option<SourceLocation> }`.
Debug info requires `FilterSet::new(true)` and the `debug-info` feature; it is for reproduction,
not for differential equality.

### Cosmetic results (`src/cosmetic_filter_cache.rs`)

```rust
pub struct UrlSpecificResources {
    pub hide_selectors: HashSet<String>,
    pub procedural_actions: HashSet<String>, // JSON for procedural/action rules
    pub exceptions: HashSet<String>,
    pub injected_script: String,
    pub generichide: bool,
}
```

Workflow for a page:

1. `url_cosmetic_resources(page_url)`.
2. If `!generichide`, pass page class/id names to `hidden_class_id_selectors` with
   `&resources.exceptions`.
3. Apply `hide_selectors`; apply `procedural_actions` only through a content script that
   understands the JSON; inject `injected_script`.

`injected_script` is the only proof that a scriptlet survived resource lookup, permission checks,
and dependencies. An empty string means it was silently dropped.

## Parsing and matching semantics that matter

### Pattern parsing is not a union

- `ads|banner` is **one** `FilterPart::Simple("ads|banner")` literal.
- `||a.com^|b.com^` parses hostname `a.com` and body `^|b.com^`.
- `-ad-`, `-ads-`, `-advert-` do not combine into a union; concatenating them changes semantics.

Only the engine's internal optimizer creates `AnyOf` groups, and only for rules that satisfy all
optimizer conditions.

### The optimizer is narrow (`src/optimizer.rs`)

`is_filter_optimizable_by_patterns` requires:

- no `$domain=` / `$from=`,
- no `$to=` / negated destination,
- not `||`-hostname-anchored,
- not `$redirect`, not `$csp`.

`fb_network_builder` additionally requires no usable index token (`FilterTokens::Empty`), and
`$removeparam` explicitly disables optimization. Optimization only fuses across identical mask
bits and identical complete-regex status. It never fuses different option payloads.

Consequence: `||host^`, `$domain`, redirects, CSP, removeparam, and cosmetics get no engine-side
fusion. Rustward's union rewrites (identical mask + domain/type union) are the value-add, and they
must be proven by reparsing and by engine decisions.

### Bare hostname vs hostname anchor

```
"example.com"        -> mask includes IS_REGEX (no anchor), hostname=None,
                        filter=Simple("example.com")
                        matches https://x.com/?q=example.com
                        does NOT match https://example.com/
"||example.com^"     -> hostname=Some("example.com"), filter=Empty
                        matches https://example.com/
                        does NOT match https://x.com/?q=example.com
```

Do not silently “upgrade” a bare hostname to `||...^`. The engine reads them differently, and
changing the shape is a behavior change that needs an explicit differential probe, not a source-
intent assumption.

### Implicit types

A bare `||host^` with no type options gets `FROM_ALL_TYPES`, which includes document-like
matching. Always compare parsed masks; never infer effective types from the visible modifiers.

### `$domain` / `$from` hashing

Values are hashed **literally**:

- entity syntax `example.*` is stored as the literal string `example.*` (it will not match
  `sub.example.com`),
- regex domain values (`/.../`) are dropped; an all-regex list errors with `NoSupportedDomains`.

Rustward reports these as semantic gaps; it never expands them.

### `$to` (0.13.6+)

- Positive values match the destination hostname; subdomains are covered by hostname hashing.
- Negated-only `$to=~x` has no positive bucket and is effectively inert.
- When specific positives exist, broad single-label positives (`com`, `net`, …) are dropped.
- A filter with only broad positives and no other index token is skipped by the builder.
- `$to` is part of `get_id()` via tagged length-prefixed domain lists, so `$domain=x` and `$to=x`
  never collide.

### `$removeparam`

- Parameter grammar is `^[a-zA-Z0-9_-]+$`; regex values are `RemoveparamRegexUnsupported`.
- Default applicable types are document, subdocument, and xhr. A type option narrows further.
- Cannot be used on exceptions (`RemoveparamWithException`).
- The result is `BlockerResult.rewritten_url`; compare it.

### `$csp`

- Only document/subdocument responses receive directives.
- Multiple matched policies join with `,`.
- `$csp` plus a content type is a parse error (`CspWithContentType`).
- Compare `get_csp_directives()`, not `should_block()`.

### `$redirect` / `$redirect-rule`

- `$rewrite=abp-resource:...` is parsed identically to `$redirect`.
- The value is a resource name (optionally `name:priority`); priority is stripped before lookup.
- `$redirect` implies a block; `$redirect-rule` only supplies a redirect body and requires another
  blocking rule. The engine does not encode that distinction in `BlockerResult` beyond `filter`.
- `$redirect` requires a resource that supports redirects (MIME-backed, permission 0).

### `$match-case`

- Valid only with a full regex body. On a plain pattern it errors
  (`MatchCaseWithoutFullRegex`). Do not lowercase or otherwise “repair” such rules.

### `$badfilter`

- `get_id()` of `P$script` equals `get_id()` of `P$script,badfilter`; the badfilter line removes the
  target during build.
- `P$script$badfilter` is a *different mask* and does not target `P$script`; use the comma form.
- Badfilter is a hard barrier: do not rewrite, dedup, or subsume either side.

### Regex classification

`IS_REGEX` is set for `*` and `^`. For non-complete patterns the engine escapes punctuation and
expands `^` to a separator class, so `^`-separated literals remain bounded literal matchers.
`IS_HOSTNAME_REGEX` (wildcards in hostnames) and complete `/.../` regexes are genuinely regex.
Rustward admits literal-boundary regex only when the body has no `*`, `/.../`, or hostname wildcard,
and after canonicalizing redundant punctuation escapes.

### Hosts format

`FilterFormat::Hosts` / hosts-list parsing canonicalizes entries to `||hostname^` equivalents.
Lines starting with `#` are comments; local/broadcast mappings are expected skips. Hosts entries
inherit `FROM_ALL_TYPES` unless the source profile says otherwise, so document matching matters.

## Serialization / DAT

- `Engine::serialize()` emits DAT v7 (since 0.13.4).
- Same crate version + checksum match: flatbuffer verification is skipped for load speed.
- Different crate version: flatbuffer verification runs; the format is **not** guaranteed
  readable across minor bumps. Treat DAT as a cache, never as a portable artifact.
- `DeserializationError` is re-exported at `adblock::engine::DeserializationError` (since 0.13.1).
- DAT changed at 0.13.0 (v4), 0.13.1 (v5, rustc-hash), 0.13.3 (v6), 0.13.4 (v7). Any pin bump
  across these boundaries invalidates old serialized engines.

## Version history highlights (why APIs look the way they do)

| Version | Change relevant to Rustward |
| --- | --- |
| 0.13.7 | Fixed dropped generic cosmetic rules from a hash-index stale-slot remap |
| 0.13.6 | Full `$to=` matching |
| 0.13.5 | Fix infix hostname-anchor offset |
| 0.13.4 | DAT v7; `%` token delimiter; skip same-version flatbuffer verify |
| 0.13.3 | Preliminary `$to` parse; DAT v6; regex-domain content-blocking fix |
| 0.13.2 | `UrlSpecificResources: Default`; `set_regex_discard_policy(&self)` |
| 0.13.1 | DAT v5; re-export `DeserializationError` |
| 0.13.0 | `$method`; structured debug info; DAT v4; `$tag` deprecated; `BlockerResult.matched` and `EngineOptions` removed |
| 0.12.6 | ABP-flavor injection; `$rewrite` alias |
| 0.12.2 | Stopped stripping `www.` |
| 0.12.0 | `FilterTokens`/`get_tokens`/`NetworkMatchable` made crate-internal |
| 0.11.0 | `ResourceStorageBackend`; `Engine::add_resource` removed; DAT v2 |
| 0.10.0 | `serialize` name restored; cross-version DAT compatibility removed |
| 0.9.8 | `$all` |
| 0.9.0 | Procedural cosmetics; scriptlet dependencies |
| 0.8.0 | Permissioned/trusted scriptlets; actions; `Request`-based network API |
