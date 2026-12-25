# Rustward rule health

- build id: `028cebec24a6f874ff5496fa57e214018bea660f52746e6f8b21316d705162cc`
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
| network rules | `249945` | `906173` |
| rewrite receipts | `61023` | `63477` |
| cosmetic hosts | `2048` | `43670` |
| total cases | `500000` | — |

## Index health

- emitted network rules: `849000`; distinct token buckets: `684962`; largest bucket: `69`
- bucket sizes: 1 → `609389`, 2–4 → `63968`, 5–16 → `11250`, 17+ → `355`
- native index classes: single_domain `2683`, pattern_token `845872`, remove_param `426`, multi_domain `18`, to_domain `1`, optimizer_fused `0`, fallback `0` (`0` allowlisted)
- census: pattern `845872`, domains `2701`, to_domains `1`, remove_param `426`, plain `$image` host enumerations `404411`, `$to=` broad-only `14`, negative-only `79`

Largest token buckets (engine hash → filters):

| Token hash | Filters |
| ---: | ---: |
| `10492094168622311185` | `69` |
| `409590361198618372` | `55` |
| `15079471654539309368` | `46` |
| `10704866345399413568` | `44` |
| `1297663995991446722` | `37` |
| `10725157707449831131` | `36` |
| `896956961223998759` | `35` |
| `1008296413597696130` | `34` |
| `14559643981168687497` | `34` |
| `15508949361372897816` | `34` |

## Rewrite health

| Family | Receipts | Rules removed | Bytes saved |
| --- | ---: | ---: | ---: |
| `d6_literal_contains` | `184` | `0` | `0` |
| `domain_subsumption` | `92` | `92` | `5390` |
| `domain_union` | `30` | `46` | `1381` |
| `exception_domain_union` | `223` | `1570` | `70967` |
| `exception_mask_subsumption` | `13` | `13` | `727` |
| `exception_type_union` | `0` | `0` | `0` |
| `hostname_subsumption` | `51948` | `51948` | `1274973` |
| `index_efficiency` | `14` | `14` | `342` |
| `mask_subsumption` | `1776` | `1776` | `36574` |
| `network_canonicalization` | `7613` | `0` | `0` |
| `pattern_subsumption` | `1581` | `1581` | `61444` |
| `to_domain_union` | `0` | `0` | `0` |
| `type_union` | `3` | `3` | `73` |

- enabled families: `13`; zero-receipt families: `exception_type_union`, `to_domain_union`

## Exclusions by typed reason

| Reason | Count |
| --- | ---: |
| `DETECTABLE_FORMAT` | `28144` |
| `REGEX` | `7528` |
| `ACTION_OPERATOR` | `6264` |
| `PARSE_ERROR` | `1483` |
| `SEMANTIC_GAP_POLICY` | `438` |
| `BATCH_EXCLUDED` | `394` |
| `UNSUPPORTED_SYNTAX` | `342` |
| `BADFILTER_RESOLVED` | `115` |
| `ENGINE_TRUST` | `52` |
| `SLOW_COSMETIC_OPERATOR` | `50` |
| `BADFILTER_TARGET` | `29` |
| `PLUGIN_EXCLUDED` | `24` |
| `UNKNOWN_RESOURCE` | `7` |
| `MATCH_CASE` | `2` |

## Dedup drops by reason

| Reason | Count |
| --- | ---: |
| `DUPLICATE_EXACT` | `95310` |
| `DUPLICATE_SEMANTIC` | `15390` |

## Source contributions

| Source | Emitted rules |
| --- | ---: |
| `ag-annoyances` | `23837` |
| `ag-base` | `33587` |
| `ag-tracking` | `540119` |
| `dan-pollock-hosts` | `17` |
| `easyprivacy` | `4409` |
| `fanboy-annoyances` | `9119` |
| `malicious-url` | `24510` |
| `oisd-big` | `156081` |
| `peter-lowe-hosts` | `20` |
| `phishing-url` | `37663` |
| `scam-blocklist` | `888` |
| `stevenblack-fakenews-gambling` | `50009` |
| `ubo-annoyances-cookies` | `137` |
| `ubo-annoyances-min` | `670` |
| `ubo-badware` | `3820` |
| `ubo-badware-min` | `1` |
| `ubo-filters-min` | `9715` |
| `ubo-privacy-min` | `838` |
| `ubo-privacy-removeparam` | `2205` |

## Performance and compression ceiling

- flatbuffer bytes: admitted `50583957`, candidate `47999989` (opt `-5.1083%`, noopt `-5.1083%`)
- engine build ms: `-4.6312%`; match QPS: `-0.9471%`; emit order: `compiler-friendly-v1`
- enumerated plain `$image` hostname rules dominate the remaining index and cannot be
collapsed without regex/wildcard widening, which the native/indexable contract forbids
(see `docs/QUALITY_BACKLOG.md` item 9).
