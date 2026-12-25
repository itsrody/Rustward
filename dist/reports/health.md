# Rustward rule health

- build id: `d46b31388d47df721150940d474032177a4d02ee8a249959de5f442868e70b9d`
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
| network rules | `249945` | `906217` |
| rewrite receipts | `61024` | `63513` |
| cosmetic hosts | `2048` | `43679` |
| total cases | `500000` | — |

## Index health

- emitted network rules: `849036`; distinct token buckets: `684972`; largest bucket: `69`
- bucket sizes: 1 → `609397`, 2–4 → `63969`, 5–16 → `11250`, 17+ → `356`
- native index classes: single_domain `2693`, pattern_token `845897`, remove_param `426`, multi_domain `19`, to_domain `1`, optimizer_fused `0`, fallback `0` (`0` allowlisted)
- census: pattern `845897`, domains `2712`, to_domains `1`, remove_param `426`, plain `$image` host enumerations `404411`, `$to=` broad-only `14`, negative-only `79`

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
| `mask_subsumption` | `1777` | `1777` | `36599` |
| `network_canonicalization` | `7648` | `0` | `0` |
| `pattern_subsumption` | `1581` | `1581` | `61444` |
| `to_domain_union` | `0` | `0` | `0` |
| `type_union` | `3` | `3` | `73` |

- enabled families: `13`; zero-receipt families: `exception_type_union`, `to_domain_union`

## Exclusions by typed reason

| Reason | Count |
| --- | ---: |
| `DETECTABLE_FORMAT` | `28410` |
| `REGEX` | `7545` |
| `ACTION_OPERATOR` | `6286` |
| `PARSE_ERROR` | `1509` |
| `SEMANTIC_GAP_POLICY` | `450` |
| `BATCH_EXCLUDED` | `414` |
| `UNSUPPORTED_SYNTAX` | `346` |
| `BADFILTER_RESOLVED` | `120` |
| `SLOW_COSMETIC_OPERATOR` | `54` |
| `ENGINE_TRUST` | `53` |
| `BADFILTER_TARGET` | `31` |
| `PLUGIN_EXCLUDED` | `24` |
| `UNKNOWN_RESOURCE` | `8` |
| `MATCH_CASE` | `2` |

## Dedup drops by reason

| Reason | Count |
| --- | ---: |
| `DUPLICATE_EXACT` | `95319` |
| `DUPLICATE_SEMANTIC` | `15390` |

## Source contributions

| Source | Emitted rules |
| --- | ---: |
| `ag-annoyances` | `23837` |
| `ag-base` | `33580` |
| `ag-tracking` | `540119` |
| `dan-pollock-hosts` | `17` |
| `easyprivacy` | `4409` |
| `fanboy-annoyances` | `9119` |
| `malicious-url` | `24510` |
| `oisd-big` | `156078` |
| `peter-lowe-hosts` | `20` |
| `phishing-url` | `37662` |
| `scam-blocklist` | `888` |
| `stevenblack-fakenews-gambling` | `50009` |
| `ubo-annoyances-cookies` | `137` |
| `ubo-annoyances-min` | `670` |
| `ubo-badware` | `3820` |
| `ubo-badware-min` | `1` |
| `ubo-filters-min` | `9715` |
| `ubo-privacy-min` | `838` |
| `ubo-privacy-removeparam` | `2205` |
| `ubo-quick-fixes` | `116` |

## Performance and compression ceiling

- flatbuffer bytes: admitted `50595093`, candidate `48011021` (opt `-5.1074%`, noopt `-5.1074%`)
- engine build ms: `-4.7525%`; match QPS: `-3.6852%`; emit order: `compiler-friendly-v1`
- enumerated plain `$image` hostname rules dominate the remaining index and cannot be
collapsed without regex/wildcard widening, which the native/indexable contract forbids
(see `docs/QUALITY_BACKLOG.md` item 9).
