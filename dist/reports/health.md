# Rustward rule health

- build id: `f6383f16e5b6688d2d28c9e333b880a73acf8f1a20986d8e53daadcf99595b0a`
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
| network rules | `249941` | `909057` |
| rewrite receipts | `61041` | `64970` |
| cosmetic hosts | `2048` | `62518` |
| total cases | `500000` | — |

## Index health

- emitted network rules: `851618`; distinct token buckets: `685409`; largest bucket: `71`
- bucket sizes: 1 → `609511`, 2–4 → `64207`, 5–16 → `11314`, 17+ → `377`
- native index classes: single_domain `3590`, pattern_token `847539`, remove_param `469`, multi_domain `19`, to_domain `1`, optimizer_fused `0`, fallback `0` (`0` allowlisted)
- census: pattern `847539`, domains `3609`, to_domains `1`, remove_param `469`, plain `$image` host enumerations `404411`, `$to=` broad-only `14`, negative-only `79`

Largest token buckets (engine hash → filters):

| Token hash | Filters |
| ---: | ---: |
| `10492094168622311185` | `71` |
| `409590361198618372` | `55` |
| `15079471654539309368` | `47` |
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
| `d6_literal_contains` | `362` | `0` | `0` |
| `domain_subsumption` | `96` | `96` | `6114` |
| `domain_union` | `31` | `47` | `1426` |
| `exception_domain_union` | `242` | `1626` | `73509` |
| `exception_mask_subsumption` | `21` | `21` | `1124` |
| `exception_type_union` | `0` | `0` | `0` |
| `hostname_subsumption` | `51600` | `51600` | `1268025` |
| `index_efficiency` | `14` | `14` | `342` |
| `mask_subsumption` | `1778` | `1778` | `36903` |
| `network_canonicalization` | `9132` | `0` | `0` |
| `pattern_subsumption` | `1691` | `1691` | `63847` |
| `to_domain_union` | `0` | `0` | `0` |
| `type_union` | `3` | `3` | `73` |

- enabled families: `13`; zero-receipt families: `exception_type_union`, `to_domain_union`

## Exclusions by typed reason

| Reason | Count |
| --- | ---: |
| `DETECTABLE_FORMAT` | `31353` |
| `REGEX` | `8598` |
| `ACTION_OPERATOR` | `7087` |
| `PARSE_ERROR` | `1889` |
| `UNSUPPORTED_SYNTAX` | `583` |
| `BATCH_EXCLUDED` | `547` |
| `SEMANTIC_GAP_POLICY` | `483` |
| `BADFILTER_RESOLVED` | `304` |
| `BADFILTER_TARGET` | `273` |
| `ENGINE_TRUST` | `81` |
| `SLOW_COSMETIC_OPERATOR` | `56` |
| `PLUGIN_EXCLUDED` | `24` |
| `UNKNOWN_RESOURCE` | `8` |
| `MATCH_CASE` | `2` |

## Dedup drops by reason

| Reason | Count |
| --- | ---: |
| `DUPLICATE_EXACT` | `103227` |
| `DUPLICATE_SEMANTIC` | `15268` |

## Source contributions

| Source | Emitted rules |
| --- | ---: |
| `ag-annoyances` | `23572` |
| `ag-base` | `33610` |
| `ag-mobile-ads` | `6952` |
| `ag-social` | `10446` |
| `ag-tracking` | `539363` |
| `ag-url-tracking` | `2314` |
| `dan-pollock-hosts` | `17` |
| `easylist-cookie` | `21261` |
| `easyprivacy` | `4438` |
| `fanboy-annoyances` | `8578` |
| `malicious-url` | `24510` |
| `oisd-big` | `155624` |
| `peter-lowe-hosts` | `18` |
| `phishing-url` | `37377` |
| `scam-blocklist` | `890` |
| `stevenblack-fakenews-gambling` | `50112` |
| `ubo-annoyances-cookies` | `133` |
| `ubo-annoyances-min` | `669` |
| `ubo-badware` | `3821` |
| `ubo-badware-min` | `1` |
| `ubo-filters-min` | `9706` |
| `ubo-privacy-min` | `695` |
| `ubo-privacy-removeparam` | `89` |
| `ubo-quick-fixes` | `116` |
| `ubo-resource-abuse` | `22` |
| `ubo-unbreak` | `1387` |

## Performance and compression ceiling

- flatbuffer bytes: admitted `52803509`, candidate `50215133` (opt `-4.9019%`, noopt `-4.9019%`)
- engine build ms: `0.4249%`; match QPS: `-1.9099%`; emit order: `compiler-friendly-v1`
- enumerated plain `$image` hostname rules dominate the remaining index and cannot be
collapsed without regex/wildcard widening, which the native/indexable contract forbids
(see `docs/QUALITY_BACKLOG.md` item 9).
