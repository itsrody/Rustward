# Option and dialect support — adblock-rust 0.13.7

Legend: **OK** = parsed and matched natively; **CAVEAT** = parsed, but the engine's semantics are
narrower than the source syntax implies; **ERR** = engine rejects the rule; **GATE** = parsed but
admitted only through a Rustward policy gate (D11 / lightweight allowlist).

Never decide from this table alone. Confirm with `parse_filter` and a real engine request; the
table records verified 0.13.7 behavior and the Rustward policy built on it.

## Network options

| Option / alias | Engine | Notes | Rustward action |
| --- | --- | --- | --- |
| `$domain=`, `$from=` | OK / CAVEAT | Values hashed literally. `example.*` is a literal string, not an entity. Regex values are dropped; all-regex lists error `NoSupportedDomains`. | Canonicalize alias. Report entity/regex values as `entity_domain` gaps. Never expand. |
| `$to=` | CAVEAT | Positives match destination host (subdomains included). Negated-only is inert. Broad single-label positives are dropped when specific positives exist. | R3 only for positives. Reject negative-only forms. |
| `$third-party`, `$3p` | OK | Negation flips the stored bit. | Keep. |
| `$first-party`, `$1p` | OK | Alias family of third-party. | Keep. |
| `$script`, `$image`, `$stylesheet`/`$css`, `$subdocument`/`$frame`, `$xmlhttprequest`/`$xhr`, `$font`, `$media`, `$object`/`$object-subrequest`, `$ping`/`$beacon`, `$websocket`, `$other`, `$document`/`$doc` | OK | Each sets a `FROM_*` mask bit. Negation removes the bit. | Union only with identical remaining mask/options. Compare final masks. |
| `$all` | CAVEAT | Maps to `FROM_ALL_TYPES` only; broader popup/document/inline behavior is not engine-native. | Keep only under `accepted_semantic_gaps = ["all", ...]`; record `all` gap. Do not emulate the missing bits. |
| `$important` | OK | Makes a match override exceptions. `BlockerResult.important`. | Keep; compare `important` in verification. |
| `$badfilter` | OK | Removes the target with the same `get_id()`. Comma form (`P$script,badfilter`). `P$script$badfilter` has a different mask. | Hard barrier: no rewrite/dedup/subsumption; exclude both lines from output, retain both in baseline. |
| `$generichide`, `$ghide` | CAVEAT | Valid only on exceptions (`GenericHideWithoutException`). | Keep on `@@` rules; sets `UrlSpecificResources.generichide`. |
| `$csp` | OK / CAVEAT | Document/subdocument only. Blocking `$csp=...` adds a directive; empty blocking `$csp` adds nothing; empty on an exception disables all CSP injections for matching pages. Multiple directives joined by `,`. `CspWithContentType` if a type option is present. | Keep only native payloads; compare `get_csp_directives()`. |
| `$redirect=`, `$rewrite=` | OK / GATE | `$rewrite` is an alias of `$redirect`; `abp-resource:` values resolve through resource aliases. Value is `name[:priority]`; priority stripped before lookup. `$redirect` implies a block. | Resource must be official, permission 0, redirect-capable, and realized. |
| `$redirect-rule=` | OK / GATE | Supplies `BlockerResult.redirect` without requiring this rule to block. | Same redirect gate; verify with a blocking companion. |
| `$removeparam=` | OK | Parameter regex `^[a-zA-Z0-9_-]+$` only. Defaults to document/subdocument/xhr; type options narrow. Exceptions forbidden. | Keep literal names and `$queryprune` alias; compare `rewritten_url`. |
| `$match-case` | CAVEAT / ERR | Only valid with a complete `/regex/` body; plain pattern errors `MatchCaseWithoutFullRegex`. | Do not repair. Excluded as `MatchCase`; record `match-case` gap. |
| `$method=` | CAVEAT | Only GET/HEAD/POST retained; unknown methods dropped, and an all-unknown list errors `UnrecognisedOption`. | Keep only when a supported method remains; record `dropped_method` gap. |
| `$tag=` | Deprecated | Parsed, but `Engine` tag APIs are deprecated. Tags are not in `get_id()`. | Do not introduce. Prefer list-level inclusion/exclusion. |
| `$denyallow=` | ERR | `UnrecognisedOption`. | Exclude; `UnsupportedSyntax("denyallow is not engine-native")`; `denyallow` gap. Never map to `$to=~`. |
| `$cname` | ERR | `UnrecognisedOption`; no engine-native CNAME handling. | Exclude; `UnsupportedSyntax("$cname is not engine-native")`; `cname` gap. Never rewrite. |
| `$empty` | ERR | `UnrecognisedOption`. | Exclude with `ParseError`/`UnsupportedSyntax`. |
| `$popup`, `$elemhide`, `$genericblock`, `$specifichide`, `$header`, `$replace`, `$urltransform`, `$permissions`, `$urlskip`, `$webrtc`, `$inline-script`, `$inline-font` | ERR | No parse arm. | Exclude. Do not emulate by widening another option. |
| `$scheme=` | ERR | No parse arm in 0.13.7. | Exclude; if a future engine accepts it, revisit the matrix and probes. |

### Aliases and canonicalization

- `$from` → `$domain`
- `$rewrite` → `$redirect` (ABP spelling; `abp-resource:` values resolve through the engine's
  resource aliases)
- `$css` → `$stylesheet`, `$frame` → `$subdocument`, `$xhr` → `$xmlhttprequest`,
  `$beacon` → `$ping`, `$doc` → `$document`, `$ghide` → `$generichide`,
  `$object-subrequest` → `$object`
- `$3p`/`$1p` → `$third-party`/`$first-party`
- `$queryprune` → `$removeparam` (Rustward preparse normalizer, literal values only)

`$badfilter` pruning uses parsed fields, not text. A rewrite that changes mask/options must not
cross a badfilter target.

## Network parse errors Rustward maps explicitly

`crates/parse/src/lib.rs::classify_parse_error`:

| Text/error | ExclusionReason |
| --- | --- |
| `#$#` | `UnsupportedSyntax("CSS injection (#$#) is excluded")` |
| `#%#` | `UnsupportedSyntax("JS injection (#%#) is excluded")` |
| `$cname` or error mentions `cname` | `UnsupportedSyntax("$cname is not engine-native")` |
| `$denyallow` | `UnsupportedSyntax("denyallow is not engine-native")` |
| `$match-case` or error mentions `match-case` | `MatchCase` |
| starts with `/` and contains `/` | `Regex` |
| anything else | `ParseError(<engine Display>)` |

Add a new arm only when the engine's behavior justifies a distinct, auditable reason. Do not map
unknown failures to “unsupported” to silence them.

## Dialect gaps recorded by `detect_network_gaps`

| Gap kind | Class | Meaning |
| --- | --- | --- |
| `denyallow` | Unsupported | Engine rejects the option |
| `cname` | Unsupported | No engine-native handling |
| `all` | SemanticGap | Engine type mask is narrower than the broadest reading of `$all` |
| `rewrite` | Canonicalized | Alias maps to `$redirect` |
| `queryprune` | Canonicalized | Alias maps to `$removeparam` |
| `match-case` | SemanticGap | Forces regex machinery; plain form is invalid |
| `entity_domain` | SemanticGap | `example.*` hashed literally |
| `dropped_method` | SemanticGap | Engine keeps only GET/HEAD/POST |
| `dropped_scheme` | SemanticGap | Reserved for source syntax whose scheme values are narrowed |
| `ubo_bare_hostname` | SemanticGap | Bare hostname is a substring pattern, not a host anchor |

## Cosmetic filters

Engine parsing (`src/filters/cosmetic.rs`) with `css-validation`:

| Form | Parsed result | Policy |
| --- | --- | --- |
| `host##.ad` | `[CssSelector(".ad")]` | OK — fast native CSS |
| `host##div.ad > span:has(a)` | `[CssSelector("div.ad > span:has(a)")]` | OK — native CSS, including `:has`/`:not`/`:is`/`:where`/attributes |
| `host##.ad:has-text(foo)` | `[CssSelector(".ad"), HasText("foo")]` | GATE — one lightweight operator, literal arg only |
| `host##.ad:matches-attr(data-ad)` | `[CssSelector(".ad"), MatchesAttr("data-ad")]` | GATE — one lightweight operator, literal name only |
| `host##.ad:matches-css(...)` | `[..., MatchesCss(...)]` | Exclude — `matches-css` gap |
| `host##.ad:matches-path(...)` | `[..., MatchesPath(...)]` | Exclude — `matches-path` gap |
| `host##.ad:min-text-length(20)` | `[..., MinTextLength("20")]` | Exclude — `min-text-length` gap |
| `host##.ad:upward(2)` | `[..., Upward("2")]` | Exclude — `upward` gap |
| `host##.ad:xpath(//div)` | `[..., Xpath("//div")]` | Exclude — `xpath` gap |
| `host##.ad:style(color:red)` | `action = Style(...)` | Exclude — action operator |
| `host##.ad:remove()` | `action = Remove` | Exclude — action operator |
| `host##.ad:remove-attr(onclick)` | `action = RemoveAttr(...)` | Exclude — action operator |
| `host##.ad:remove-class(advert)` | `action = RemoveClass(...)` | Exclude — action operator |
| `host##+js(name, args...)` | `SCRIPT_INJECT` mask | GATE — D11 official resource + permission closure + realization |
| `host#?#div:-abp-contains(foo)` | `[CssSelector("div"), HasText("foo")]` | GATE — ABP extended form, literal only |
| `host#$#.ad { color:red }` | `Cosmetic(UnsupportedSyntax)` | Exclude — CSS injection |
| `host#%#...` | `UnsupportedSyntax` | Exclude — JS injection |
| `host##^...` (HTML filter) | `HtmlFilteringUnsupported` | Exclude |
| `##.ad` (generic hide) | parsed generic | OK |
| `#@#.ad` (generic unhide) | `GenericUnhide` | Exclude |
| `##+js(...)` (no hostname) | `GenericScriptInject` | Exclude |
| `##.ad:has-text(x)` (no hostname) | `GenericAction` | Exclude |
| `host##.a, .b:has-text(x)` | `ProceduralFilterWithMultipleSelectors` | Exclude |
| AdGuard `$#@#` / location modifiers | `LocationModifiersUnsupported` / modifiers ignored | Exclude or record gap |

Additional cosmetic shapes Rustward rejects before admission:

- empty hostname token in a cosmetic host list (`a.com,,b.com`) → `UNSUPPORTED_SYNTAX`, kind
  `ubo_cosmetic_syntax`. The host set is ambiguous and not worth indexing.
- procedural operator nested inside another functional pseudo-class (`:has`, `:not`, `:is`,
  `:where`) → `UNSUPPORTED_SYNTAX`, kind `ubo_cosmetic_syntax`. The engine can fold it into one
  `CssSelector`, hiding a procedural check behind a native-looking rule.
- `nested_procedural` family is batch-excluded by ADMIT; do not re-enable without new probes.
- any procedural shape other than one `has-text`/`matches-attr` after a plain CSS subject is carried
  as `CosmeticPayload::SlowProcedural` and rejected at ADMIT as `SLOW_COSMETIC_OPERATOR`. It is never
  classified as `NativeCss` just because the engine folded it.

`verify` enforces the same two emitted tiers over the text: native CSS and confirmed procedural
(`has-text`/`matches-attr`, one operator, literal argument). Any action operator,
unconfirmed/folded procedural shape, scriptlet, unparsable cosmetic line, or missing/untrusted
resource increments `cosmetic.violations` and blocks publication. `Config::load` rejects an unknown
`light_procedural_allowlist` entry, `allow_action_operators = true`, or
`allow_vetted_scriptlets = true`.

Anti-adblock bait detection is handled only by explicit Warden's Addons (`config/addons/*.toml`).
An addon exclusion matches exact upstream or parsed canonical rule text, optionally scoped by source
id, and drops it between PARSE and ADMIT as `ADDON_EXCLUDED`. A required exclusion that matches
nothing fails the build, and the patch never widens to another host or selector. There is no
selector heuristic. An addon's `rules` text is a normal filter list parsed as synthetic source
`addon:<id>`; its rules must pass the normal admission gates or the build fails.

These names are diagnostic labels from the current parser, not a compatibility target.

## Dialect intent is not a target

The engine's reading is the only reading. There are no intent baselines or dialect bridges for
source intent that the engine does not share:

| Source form | Engine reading | Policy |
| --- | --- | --- |
| bare `example.com` | substring pattern | Keep as the engine reads it; do not widen to `||example.com^` for intent |
| `$rewrite=abp-resource:x` | identical to `$redirect=x` | Keep; it is native alias resolution |
| `$denyallow=x` | rejected | Exclude; no equivalent |
| negative-only `$to=~x` | inert | Exclude/report; no equivalent |
| entity `example.*` | literal `example.*` | Report; never expand |
| `$all` | `FROM_ALL_TYPES` | Accept only as a documented narrower native mask |
| `$match-case` plain | error | Exclude; no repair |
| `#?#...:-abp-contains` | `has-text` | Literal-only syntax normalization, with the pre-rewrite form as baseline |
| `:contains()` literal | `has-text` | Normalize only literal args |

Anything not listed as native stays excluded.
