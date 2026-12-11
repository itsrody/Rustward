# Engine-native indexing and performance

Rustward's product is not a dialect-compatible list. It is an adblock-rust-native list compiled
from many third-party sources, with load time, memory, and match throughput at least as good as a
well-maintained single-source list.

Use this file when changing emission order, rewrites, admission, or verification, and before
claiming a performance improvement.

## What the engine actually builds

`NetworkRulesBuilder` (`src/filters/fb_network_builder.rs`) splits filters into separate
`NetworkFilterList`s:

| List | Contents |
| --- | --- |
| `Csp` | `$csp` filters |
| `Exceptions` | `@@` filters (including generichide and redirect exceptions) |
| `Importants` | `$important` |
| `Redirects` | `$redirect` / `$redirect-rule` |
| `RemoveParam` | `$removeparam` |
| `Filters` | ordinary blocking filters, plus `$redirect` that also blocks |
| `GenericHide` | `$generichide` |
| `TaggedFiltersAll` | `$tag` filters |

Each list has three flat multimaps plus a fallback bucket:

- **filter map** — selected token hash → matching filters;
- **opt-domains map** — `$domain` / `$from` hash → filters (source hostname lookup);
- **opt-to-domains map** — positive `$to` hash → filters (destination hostname lookup);
- **token 0 fallback** — filters with no usable index token; scanned for most requests.

`TokenSelector` picks the **least-used** token from a filter's candidates and deliberately
penalizes common tokens (`https`, `http`, `www`, `com`, plus 36 more such as `js`, `css`, `ad`,
`google`). A filter with a single positive `$domain` is indexed by that domain. Pattern/hostname
tokens are preferred over `$to`; `$to` is used only when there is no better token.

The engine drops some filters at build time:

- all positive `$to` values are broad single-label destinations (e.g. `com`) with no other key;
- only negated `$to` values exist and the filter has no other key.

They still parse, and Rustward may still emit them when another token key keeps them indexed, but a
filter whose only key is broad or negated `$to` is dropped and never enters a token map. The
`index.builder_dropped` field in `verify.json` counts such emitted rules; `$to=com` or `$to=live`
with a pattern/hostname token is indexable and is not dropped.

## What the optimizer fuses

`optimizer::is_filter_optimizable_by_patterns` requires **all** of:

- no `$domain` / `$from`,
- no `$to` / negated `$to`,
- not a `||host^` hostname anchor,
- not `$redirect`,
- not `$csp`.

`fb_network_builder` adds: the filter must have no usable token (`FilterTokens::Empty`), and the
`RemoveParam` list is never optimized. Optimizable filters are grouped by exact mask plus
complete-regex status and fused into one `AnyOf` pattern filter.

Consequences for Rustward:

- Hostname anchors, domain-scoped rules, redirects, CSP, and removeparam are not fused by the
  engine. Rustward's own union/subsumption rewrites are the only way to compress them.
- A rule that gains a usable token becomes indexed but leaves the optimizer; that is usually a
  win for QPS and a loss for raw flatbuffer size. Measure both.
- A rule that loses its only token falls into the fallback bucket, which is scanned constantly.
  Avoid producing such rules unless they are rare and necessary.

## Matching order

`Blocker::check_parameterised` checks:

1. `$important`;
2. tagged filters;
3. ordinary filters;
4. exceptions, only if something matched or exceptions are forced.

Redirects are checked separately; `$removeparam` only runs when the URL has a query string; CSP is
queried only for document/subdocument. This is why verification compares the full decision tuple,
not just `should_block()`.

Within a list, the backing flatbuffer order is explicitly non-deterministic; any matching rule in
the same bucket is functionally equivalent for the decision. Emit order therefore must **not** be
used to change matching outcomes. It exists for determinism, build locality, and readable diffs.

## What `compiler-friendly-v1` changes

For network rules, `crates/emit` sorts by:

```
(bucket, index_class, mask, features, hostname, body, domains, modifier)
```

Cosmetic rules use the same leading bucket and index-class slot, then host/payload/selector/text
ordering, so each section stays stable.

`index_class` groups rules by the engine's preferred key, in order:

1. exactly one positive `$domain`;
2. hostname or literal body token;
3. `$removeparam` with a body;
4. multiple positive domains;
5. `$to` destinations;
6. everything else.

The section buckets (`badfilter`, exceptions, important, csp, redirect, removeparam, generic hide,
tagged, filter, generic css, host css, procedural/unhide, scriptlet) put rules with the same
engine-side handling together. This makes the emitted text stable and groups related parse/index
work. It does not reorder the engine's runtime buckets.

## Performance contract

`verify::bench` builds admitted and candidate engines optimized and no-optimize, then records:

- flatbuffer bytes (optimized and no-optimize),
- engine construction time,
- match QPS over the generated verification corpus, measured on the optimized engines.

Representative published run (21 sources, pin `=0.13.7`; upstream pins move and runner speed
varies, so compare deltas rather than absolute QPS):

| Metric | Admitted baseline | Candidate | Delta |
| --- | --- | --- | --- |
| optimized flatbuffer bytes | 48,952,405 | 44,049,253 | -10.0% |
| no-optimize flatbuffer bytes | 48,952,469 | 44,049,317 | -10.0% |
| engine build time | 532 ms | 462 ms | -13.2% |
| match QPS | 301,996 | 308,385 | +2.1% |

Targets from `docs/ARCHITECTURE.md`:

- rule-count reduction of 30–60% versus the raw union,
- no-optimize flatbuffer reduction ≥ 20%,
- build time no worse than raw, target ≥ 10% faster,
- zero decision mismatches,
- deterministic, byte-identical output for the same inputs and lockfile.

The current no-optimize reduction is ~10%, below the ≥20% target. Closing that gap without
weakening verification is the main index-efficiency work remaining.

The benchmark corpus is generated from admitted rules and rewrite receipts, not real traffic. Use
it for relative comparisons across commits, not as an absolute QPS claim.

## Evaluating a change

```sh
# full build includes verify + bench and writes dist/reports/bench.json
cargo run --release --quiet -- build

# focused benchmark (still runs the pipeline)
cargo run --release --quiet -- bench

jq '.mismatches, .golden_rule_violations, .emit_order_violations, .index.fallback_violations' dist/reports/verify.json
cat dist/reports/bench.json
wc -l dist/Rustward.txt
```

Accept a performance change only when:

1. the four verification invariants (`mismatches`, `golden_rule_violations`,
   `emit_order_violations`, `index.fallback_violations`) stay at zero;
2. candidate QPS is not below the admitted baseline;
3. candidate bytes and build time are not worse, unless a larger rule set is an explicit,
   measured trade;
4. the rule-count and per-family rewrite counts explain the delta.

For a suspected regression, rebuild with the relevant rewrite family disabled and compare. If QPS
drops only after a family is enabled, the rewrite is producing unindexable or fallback-heavy rules,
not “too many rules”.

## Anti-patterns

- **Reordering for match speed.** The engine's runtime order is its own bucket/token structure;
  reshuffling text does not change match order, and non-determinism within a bucket means order is
  not a semantic lever.
- **Optimizing raw line count alone.** Fewer, larger `AnyOf` rules can be slower if they lose
  selective tokens. Track bytes and QPS.
- **Emitting dead `$to`.** Negated-only and broad-only `$to` values are skipped or inert; exclude
  them instead of carrying them.
- **Widening to a hostname anchor without a token.** `||host^` cannot be engine-fused; union it
  yourself or leave it indexed by a pattern token.
- **Adding full regex, hostname wildcards, or path wildcards.** They are expensive, unfusable, and
  often policy-excluded already.
- **Assuming scriptlet concatenation order is stable.** The differential normalizes independent
  `try { ... } catch` blocks and top-level declarations.
- **Treating another blocker's behavior as the reference.** Only the pinned engine and the
  verification corpus decide correctness.
