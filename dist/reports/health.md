# Rustward rule health

- build id: `9aae8a2bf70813b77f8ffa1725f0c8cd44df1825e74c5fc15e57eb5c6acae788`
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
| network rules | `249942` | `902951` |
| rewrite receipts | `60035` | `61379` |
| cosmetic hosts | `2048` | `62555` |
| total cases | `500000` | — |

## Index health

- emitted network rules: `849086`; distinct token buckets: `683324`; largest bucket: `71`
- bucket sizes: 1 → `607609`, 2–4 → `64059`, 5–16 → `11280`, 17+ → `376`
- native index classes: single_domain `3580`, pattern_token `845016`, remove_param `469`, multi_domain `20`, to_domain `1`, optimizer_fused `0`, fallback `0` (`0` allowlisted)
- census: pattern `845016`, domains `3600`, to_domains `1`, remove_param `469`, plain `$image` host enumerations `404411`, `$to=` broad-only `14`, negative-only `79`

Largest token buckets (engine hash → filters):

| Token hash | Filters |
| ---: | ---: |
| `10492094168622311185` | `71` |
| `409590361198618372` | `55` |
| `15079471654539309368` | `47` |
| `10704866345399413568` | `44` |
| `10725157707449831131` | `38` |
| `12991495896069176398` | `38` |
| `1297663995991446722` | `37` |
| `5569953039464453881` | `36` |
| `10344145012973566029` | `36` |
| `12945568846639626905` | `35` |

## Rewrite health

| Family | Receipts | Rules removed | Bytes saved |
| --- | ---: | ---: | ---: |
| `d6_literal_contains` | `363` | `0` | `0` |
| `domain_subsumption` | `96` | `96` | `6133` |
| `domain_union` | `31` | `47` | `1426` |
| `exception_domain_union` | `242` | `1623` | `73343` |
| `exception_mask_subsumption` | `20` | `20` | `1062` |
| `exception_type_union` | `0` | `0` | `0` |
| `hostname_subsumption` | `48032` | `48032` | `1175119` |
| `index_efficiency` | `14` | `14` | `342` |
| `mask_subsumption` | `1777` | `1777` | `36891` |
| `network_canonicalization` | `9110` | `0` | `0` |
| `pattern_subsumption` | `1691` | `1691` | `63847` |
| `to_domain_union` | `0` | `0` | `0` |
| `type_union` | `3` | `3` | `73` |

- enabled families: `13`; zero-receipt families: `exception_type_union`, `to_domain_union`

## Exclusions by typed reason

| Reason | Count |
| --- | ---: |
| `DETECTABLE_FORMAT` | `31275` |
| `REGEX` | `8596` |
| `ACTION_OPERATOR` | `7077` |
| `PARSE_ERROR` | `1887` |
| `UNSUPPORTED_SYNTAX` | `583` |
| `BATCH_EXCLUDED` | `530` |
| `SEMANTIC_GAP_POLICY` | `482` |
| `BADFILTER_RESOLVED` | `304` |
| `BADFILTER_TARGET` | `272` |
| `ENGINE_TRUST` | `81` |
| `SLOW_COSMETIC_OPERATOR` | `56` |
| `PLUGIN_EXCLUDED` | `24` |
| `UNKNOWN_RESOURCE` | `8` |
| `MATCH_CASE` | `2` |

## Dedup drops by reason

| Reason | Count |
| --- | ---: |
| `DUPLICATE_EXACT` | `103791` |
| `DUPLICATE_SEMANTIC` | `15216` |

## Source contributions

| Source | Emitted rules |
| --- | ---: |
| `ag-annoyances` | `23485` |
| `ag-base` | `33744` |
| `ag-mobile-ads` | `6972` |
| `ag-social` | `10365` |
| `ag-tracking` | `539392` |
| `ag-url-tracking` | `2314` |
| `dan-pollock-hosts` | `16` |
| `easylist-cookie` | `21279` |
| `easyprivacy` | `4396` |
| `fanboy-annoyances` | `8586` |
| `malicious-url` | `24510` |
| `oisd-big` | `155533` |
| `peter-lowe-hosts` | `18` |
| `phishing-url` | `37286` |
| `scam-blocklist` | `890` |
| `stevenblack-fakenews-gambling` | `47637` |
| `ubo-annoyances-cookies` | `133` |
| `ubo-annoyances-min` | `669` |
| `ubo-badware` | `3821` |
| `ubo-badware-min` | `1` |
| `ubo-filters-min` | `9702` |
| `ubo-privacy-min` | `696` |
| `ubo-privacy-removeparam` | `89` |
| `ubo-quick-fixes` | `99` |
| `ubo-resource-abuse` | `22` |
| `ubo-unbreak` | `1388` |

## Performance and compression ceiling

- flatbuffer bytes: admitted `52523821`, candidate `50098837` (opt `-4.6169%`, noopt `-4.6169%`)
- engine build ms: `-2.3843%`; match QPS: `-2.1424%`; emit order: `compiler-friendly-v1`
- enumerated plain `$image` hostname rules dominate the remaining index and cannot be
collapsed without regex/wildcard widening, which the native/indexable contract forbids
(see `docs/QUALITY_BACKLOG.md` item 9).
