# Rustward rule health

- build id: `7e9774dbee4bb74790e95e4ecfb300423601aad764dcff9a60a692bb8a97142d`
- engine pin: `=0.13.7`

## Publish gates

| Gate | Value | Target |
| --- | ---: | ---: |
| verification required | `true` | `true` |
| mismatches | `0` | `0` |
| golden-rule violations | `0` | `0` |
| emit-order violations | `0` | `0` |
| index fallback violations | `0` | `0` |
| cosmetic violations | `0` | `0` |
| emitted scriptlets | `0` | `0` |
| builder-dropped network rules | `0` | `0` |

## Verification coverage

| Probe | Exercised | Total |
| --- | ---: | ---: |
| network rules | `249935` | `541168` |
| rewrite receipts | `59693` | `60524` |
| cosmetic hosts | `2048` | `62669` |
| total cases | `500000` | — |

## Index health

- emitted network rules: `488154`; distinct token buckets: `373983`; largest bucket: `71`
- bucket sizes: 1 → `327550`, 2–4 → `37236`, 5–16 → `8917`, 17+ → `280`
- native index classes: single_domain `3573`, pattern_token `484091`, remove_param `469`, multi_domain `20`, to_domain `1`, optimizer_fused `0`, fallback `0` (`0` allowlisted)
- census: pattern `484091`, domains `3593`, to_domains `1`, remove_param `469`, plain `$image` host enumerations `40035`, `$to=` broad-only `14`, negative-only `79`

Largest token buckets (engine hash → filters):

| Token hash | Filters |
| ---: | ---: |
| `10492094168622311185` | `71` |
| `409590361198618372` | `55` |
| `15079471654539309368` | `45` |
| `12991495896069176398` | `38` |
| `5569953039464453881` | `36` |
| `10344145012973566029` | `36` |
| `10725157707449831131` | `36` |
| `1297663995991446722` | `34` |
| `12097728291511174386` | `34` |
| `12945568846639626905` | `34` |

## Rewrite health

| Family | Receipts | Rules removed | Bytes saved |
| --- | ---: | ---: | ---: |
| `d6_literal_contains` | `361` | `0` | `0` |
| `domain_subsumption` | `96` | `96` | `6133` |
| `domain_union` | `32` | `48` | `1456` |
| `exception_domain_union` | `244` | `1628` | `73429` |
| `exception_mask_subsumption` | `19` | `19` | `1018` |
| `exception_type_union` | `0` | `0` | `0` |
| `hostname_subsumption` | `47595` | `47595` | `1167600` |
| `index_efficiency` | `14` | `14` | `342` |
| `mask_subsumption` | `1790` | `1790` | `37170` |
| `network_canonicalization` | `9111` | `0` | `0` |
| `pattern_subsumption` | `1259` | `1259` | `49143` |
| `to_domain_union` | `0` | `0` | `0` |
| `type_union` | `3` | `3` | `73` |

- enabled families: `13`; zero-receipt families: `exception_type_union`, `to_domain_union`

## Exclusions by typed reason

| Reason | Count |
| --- | ---: |
| `DETECTABLE_FORMAT` | `31275` |
| `REGEX` | `8631` |
| `ACTION_OPERATOR` | `7117` |
| `PARSE_ERROR` | `1888` |
| `UNSUPPORTED_SYNTAX` | `580` |
| `BATCH_EXCLUDED` | `528` |
| `SEMANTIC_GAP_POLICY` | `482` |
| `BADFILTER_RESOLVED` | `304` |
| `BADFILTER_TARGET` | `272` |
| `ENGINE_TRUST` | `81` |
| `SLOW_COSMETIC_OPERATOR` | `56` |
| `PLUGIN_EXCLUDED` | `35` |
| `UNKNOWN_RESOURCE` | `8` |
| `MATCH_CASE` | `2` |

## Dedup drops by reason

| Reason | Count |
| --- | ---: |
| `DUPLICATE_EXACT` | `106493` |
| `DUPLICATE_SEMANTIC` | `15120` |

## Source contributions

| Source | Emitted rules |
| --- | ---: |
| `ag-annoyances` | `23617` |
| `ag-base` | `34741` |
| `ag-mobile-ads` | `6979` |
| `ag-social` | `10289` |
| `ag-tracking` | `176920` |
| `ag-url-tracking` | `2320` |
| `dan-pollock-hosts` | `16` |
| `easylist-cookie` | `21273` |
| `easyprivacy` | `4443` |
| `fanboy-annoyances` | `8581` |
| `malicious-url` | `24510` |
| `oisd-big` | `156258` |
| `peter-lowe-hosts` | `1` |
| `phishing-url` | `37298` |
| `scam-blocklist` | `890` |
| `stevenblack-fakenews-gambling` | `47413` |
| `ubo-annoyances-cookies` | `133` |
| `ubo-annoyances-min` | `668` |
| `ubo-badware` | `3876` |
| `ubo-badware-min` | `1` |
| `ubo-filters-min` | `9751` |
| `ubo-privacy-min` | `698` |
| `ubo-privacy-removeparam` | `89` |
| `ubo-quick-fixes` | `122` |
| `ubo-resource-abuse` | `22` |
| `ubo-unbreak` | `1389` |

## Detectability (read-only)

| Signal | Count |
| --- | ---: |
| `detectability_bare_selectors` | `57464` |
| `detectability_bare_generic` | `21876` |
| `detectability_bare_host_scoped` | `35588` |
| `detectability_bare_bait_name` | `3687` |
| `detectability_bare_bait_name_generic` | `1456` |
| `detectability_bare_bait_name_host_scoped` | `2231` |
| `detectability_bare_guarded_collisions` | `36` |

- Read-only census over emitted cosmetics. Bare selectors are DOM-probe detectable; bare-vs-guarded collisions mean a bare rule defeats an upstream guarded anti-bait selector and should be handled with an explicit Warden exclusion plugin (no selector heuristics).

## Performance and compression ceiling

- flatbuffer bytes: admitted `32749325`, candidate `30363853` (opt `-7.2840%`, noopt `-7.2840%`)
- engine build ms: `-11.3260%`; match QPS: `1.5523%`; emit order: `compiler-friendly-v1`
- enumerated plain `$image` hostname rules dominate the remaining index and cannot be
collapsed without regex/wildcard widening, which the native/indexable contract forbids
(see `docs/QUALITY_BACKLOG.md` item 9).
