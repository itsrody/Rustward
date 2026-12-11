# Resources, scriptlets, redirects, and trust

Rustward emits filter text, but executable payloads (scriptlets and redirects) only work if the
consumer loads the exact `Resource` catalog the engine expects. This file records the engine model
and the Rustward gate built on it.

## Engine `Resource` model (0.13.7)

```rust
pub struct Resource {
    pub name: String,                 // canonical identifier, often a filename
    pub aliases: Vec<String>,         // alternate identifiers
    pub kind: ResourceType,
    pub content: String,              // base64 (standard, padded)
    pub dependencies: Vec<String>,    // canonical names only, not aliases
    pub permission: PermissionMask,   // 8-bit trust domain
}

pub enum ResourceType {
    Mime(MimeType),
    Template,                          // scriptlet template with {{1}}, {{2}}, ...
}
```

`MimeType`: `TextCss`, `ImageGif`, `TextHtml`, `ApplicationJavascript`, `ApplicationJson`,
`AudioMp3`, `VideoMp4`, `ImagePng`, `TextPlain`, `TextXml`, `FnJavascript`, `Unknown`.
`MimeType::from_extension` maps `.css/.gif/.html/.js/.json/.mp3/.mp4/.png/.txt/.xml`; anything
else is `Unknown` (`application/octet-stream` when serialized).

Capability matrix:

| Resource type | Redirect-capable | Scriptlet-injectable |
| --- | --- | --- |
| `Mime(TextCss/ImageGif/TextHtml/ApplicationJson/AudioMp3/VideoMp4/ImagePng/TextPlain/TextXml)` | yes | no |
| `Mime(ApplicationJavascript)` | yes | yes |
| `Mime(FnJavascript)` | no | no (dependency only) |
| `Template` | no | yes |

`ResourceType::supports_redirect()` and `supports_scriptlet_injection()` are the engine's own
predicates; use them instead of duplicating the table.

## Permissions (`PermissionMask`)

- `PermissionMask(u8)` with `from_bits`, `to_bits`, `Default` = 0.
- `is_injectable_by(filter_mask)` is true when every required bit is present in the filter mask:
  `!filter_mask.0 & self.0 == 0`.
- A resource with **any** customized permission cannot be used for redirects. Only permission-0
  resources are redirect candidates.
- `ParseOptions.permissions` grants the bits for a list's filters. Rustward uses explicit
  per-source `trusted`/`permissions`; it never infers trust from a title.
- Upstream `requiresTrust: true` metadata maps to a nonzero permission bit. `grade` is snapshot
  metadata: the pinned uBO snapshot has 34 `trusted` scriptlets, but `google-ima-dai.js` is
  permission 1 with grade `standard`. The gate must use `permission`, not the grade label.
  Rustward grants trust bits only to configured trusted sources.
- Dependencies are part of the requirement: every resource in the transitive closure must also be
  injectable by the source's mask. A missing or untrusted dependency fails the gate.

## Scriptlet injection path

`##+js(name, args...)` parses to a `SCRIPT_INJECT` cosmetic rule. At page time:

1. `url_cosmetic_resources(page_url)` resolves the hostname rules.
2. `ResourceStorage::get_scriptlet_resources` looks up the resource by name/alias.
3. It checks `kind.supports_scriptlet_injection()`, permission bits, and dependencies.
4. Template placeholders are substituted and concatenated into `injected_script`.

Failures are **silent**: a missing resource, wrong MIME, missing dependency, or insufficient
permission produces an empty/omitted invocation rather than an error. Therefore name-and-snapshot
lookup is not enough; admission must also prove realization in `injected_script`.

Scriptlet names are case-sensitive identifiers. Preserve the official spelling; aliases such as
`no-setTimeout-if` and `addEventListener-defuser` are real catalog entries.

`Template` is the canonical scriptlet kind; `application/javascript` is also accepted for
compatibility. `fn/javascript` resources are function dependencies and must never be emitted as a
standalone injection or redirect.

## Redirect path

`$redirect=name[:priority]` / `$redirect-rule=name[:priority]`:

- Strip the trailing `:N` priority before catalog lookup.
- The resource must be redirect-capable (MIME-backed), permission 0, and realized by the engine.
- `$redirect` implies blocking; `$redirect-rule` only supplies `BlockerResult.redirect` and relies
  on another blocking rule.
- `$rewrite=abp-resource:<alias>` is the same parsed structure; the alias resolves through the
  catalog.
- `none` is the upstream “do not redirect” sentinel, not a resource. Do not emit it as a name.
- Build probe URLs from the parsed literal body (including `^` separator and `*` wildcard
  spellings) instead of always probing a generic path; let the engine decide whether a redirect is
  actually produced.

## Official snapshots (pinned, content-addressed)

`config/resources/ubo-official.json` and `brave-official.json` are verified against
`snapshot_sha256` in `config/sources.toml`, then merged into one catalog. The merge rejects duplicate
names or aliases across origins. Each snapshot records source, commit, resource name, aliases,
grade, kind, content (+ encoding), dependencies, permission, and a canonical digest.

`crates/model/src/resources.rs`:

- `ResourceSnapshot::load_verified(path, expected_sha256)`
- `ResourceCatalog::new` (duplicate rejection)
- `ResourceCatalog::find` (handles `.js` / stem variants)
- `ResourceCatalog::dependency_closure(name)` — transitive, sorted, errors on a missing name
- `OfficialResource::engine_resource` — maps `ResourceKind` to the engine `Resource`

Pinned uBO catalog (commit `3cca944b...`): the merged snapshot has 200 resources — 47 redirect
resources with their 40 aliases, plus 153 scriptlet entries (including `.fn` function dependencies)
and 275 aliases total. `redirect-resources.js` lists 48 entries; `click2load.html` is skipped
because it declares `params`. The pinned Brave catalog adds 25 custom scriptlets and no redirect
resources. `google-ima-dai.js` is upstream `requiresTrust: true`, so its snapshot permission is 1
and redirects to `google-ima3-dai`/`google-ima-dai` stay excluded for untrusted lists.

Names absent from both snapshots (`gemius`, `metrika-yandex-tag`, `ati-smarttag`, …) stay excluded.
There is no “shim” registry in adblock-rust: shim-like placeholders are ordinary `Resource` values
and follow the same redirect/scriptlet gate.

## D11 scriptlet admission gate

Current policy excludes every `##+js(...)` rule as `DETECTABLE_FORMAT`: in-page JavaScript mutates
globals, descriptors, timers, and storage that a page can observe, so `allow_vetted_scriptlets =
false` and `Config::load` rejects `true`. D11 still defines the gate that must pass if the tier is
ever re-enabled:

Admit `##+js(...)` only when all hold:

1. **Official provenance + grade.** Name/alias exists in a verified official snapshot. Record the
   publisher, commit, digest, aliases, dependencies, and grade.
2. **Trust closure.** `resource.permission.is_injectable_by(source.permissions)` for the resource
   and every dependency; kind is injectable.
3. **Realization.** After engine construction, `url_cosmetic_resources(host).injected_script`
   contains the invocation. Compare the multiset of `try { ... } catch` blocks (not concatenation
   order) during differential verification.

Failures map to `UNKNOWN_RESOURCE` (missing name/dependency), `ENGINE_TRUST` (grade, permission,
kind, or realization), or ordinary parse/policy reasons. Details go to `excluded.tsv` with the
scriptlet/redirect distinction.

## Redirect admission gate

Same provenance/trust requirements, plus:

- resource is redirect-capable and permission 0;
- any `:N` suffix is stripped before lookup;
- the engine actually yields `BlockerResult.redirect` for a representative request;
- no hand-written payloads, no third-party names, no `none`.

## Rules for changing the catalog

- Never hand-edit `engine_resources` output or trust bits.
- Refresh snapshots only from pinned upstream commits; update the SHA-256 pin and rebuild.
- Add/remove a resource only with a coverage-test update in
  `crates/model/tests/resource_shim_coverage.rs` for names, aliases, kinds, and dependencies.
- Duplicate names/aliases across catalogs are a hard error, not a precedence choice.
- Preserve `.js`/stem alias variants; engine lookups use both spellings.
- Any permission change is a security change: verify `is_injectable_by` and realization for both
  positive and negative probes.
- Do not reintroduce an excluded name just because it exists upstream. Official membership is
  necessary, not sufficient.
