# Rustward rule health

- build id: `7fb355b464bb549f9e05925f9c866f8ec80f614df7d296c4c07534333af6a72d`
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
| network rules | `249944` | `907831` |
| rewrite receipts | `60857` | `64081` |
| cosmetic hosts | `2048` | `43748` |
| total cases | `500000` | — |

## Index health

- emitted network rules: `850770`; distinct token buckets: `685350`; largest bucket: `69`
- bucket sizes: 1 → `609635`, 2–4 → `64060`, 5–16 → `11289`, 17+ → `366`
- native index classes: single_domain `3456`, pattern_token `846825`, remove_param `469`, multi_domain `19`, to_domain `1`, optimizer_fused `0`, fallback `0` (`0` allowlisted)
- census: pattern `846825`, domains `3475`, to_domains `1`, remove_param `469`, plain `$image` host enumerations `404411`, `$to=` broad-only `14`, negative-only `79`

Largest token buckets (engine hash → filters):

| Token hash | Filters |
| ---: | ---: |
| `10492094168622311185` | `69` |
| `409590361198618372` | `55` |
| `15079471654539309368` | `46` |
| `10704866345399413568` | `44` |
| `10725157707449831131` | `38` |
| `1297663995991446722` | `37` |
| `5569953039464453881` | `36` |
| `12991495896069176398` | `36` |
| `12945568846639626905` | `35` |
| `14559643981168687497` | `35` |

## Rewrite health

| Family | Receipts | Rules removed | Bytes saved |
| --- | ---: | ---: | ---: |
| `d6_literal_contains` | `184` | `0` | `0` |
| `domain_subsumption` | `85` | `85` | `5379` |
| `domain_union` | `30` | `46` | `1381` |
| `exception_domain_union` | `228` | `1585` | `71618` |
| `exception_mask_subsumption` | `22` | `22` | `1188` |
| `exception_type_union` | `0` | `0` | `0` |
| `hostname_subsumption` | `51416` | `51416` | `1262628` |
| `index_efficiency` | `14` | `14` | `342` |
| `mask_subsumption` | `1750` | `1750` | `36226` |
| `network_canonicalization` | `8768` | `0` | `0` |
| `pattern_subsumption` | `1581` | `1581` | `61444` |
| `to_domain_union` | `0` | `0` | `0` |
| `type_union` | `3` | `3` | `73` |

- enabled families: `13`; zero-receipt families: `exception_type_union`, `to_domain_union`

## Exclusions by typed reason

| Reason | Count |
| --- | ---: |
| `DETECTABLE_FORMAT` | `28717` |
| `REGEX` | `8189` |
| `ACTION_OPERATOR` | `6360` |
| `PARSE_ERROR` | `1807` |
| `SEMANTIC_GAP_POLICY` | `475` |
| `BATCH_EXCLUDED` | `421` |
| `UNSUPPORTED_SYNTAX` | `377` |
| `BADFILTER_RESOLVED` | `304` |
| `BADFILTER_TARGET` | `269` |
| `ENGINE_TRUST` | `81` |
| `SLOW_COSMETIC_OPERATOR` | `54` |
| `PLUGIN_EXCLUDED` | `24` |
| `UNKNOWN_RESOURCE` | `8` |
| `MATCH_CASE` | `2` |

## Dedup drops by reason

| Reason | Count |
| --- | ---: |
| `DUPLICATE_EXACT` | `97488` |
| `DUPLICATE_SEMANTIC` | `15396` |

## Source contributions

| Source | Emitted rules |
| --- | ---: |
| `ag-annoyances` | `23837` |
| `ag-base` | `33540` |
| `ag-tracking` | `540157` |
| `ag-url-tracking` | `2314` |
| `dan-pollock-hosts` | `17` |
| `easyprivacy` | `4410` |
| `fanboy-annoyances` | `9122` |
| `malicious-url` | `24510` |
| `oisd-big` | `156154` |
| `peter-lowe-hosts` | `19` |
| `phishing-url` | `37662` |
| `scam-blocklist` | `888` |
| `stevenblack-fakenews-gambling` | `50380` |
| `ubo-annoyances-cookies` | `137` |
| `ubo-annoyances-min` | `668` |
| `ubo-badware` | `3820` |
| `ubo-badware-min` | `1` |
| `ubo-filters-min` | `9715` |
| `ubo-privacy-min` | `718` |
| `ubo-privacy-removeparam` | `89` |
| `ubo-quick-fixes` | `116` |
| `ubo-unbreak` | `1387` |

## Performance and compression ceiling

- flatbuffer bytes: admitted `50729973`, candidate `48161061` (opt `-5.0639%`, noopt `-5.0639%`)
- engine build ms: `-7.4468%`; match QPS: `-4.3605%`; emit order: `compiler-friendly-v1`
- enumerated plain `$image` hostname rules dominate the remaining index and cannot be
collapsed without regex/wildcard widening, which the native/indexable contract forbids
(see `docs/QUALITY_BACKLOG.md` item 9).
