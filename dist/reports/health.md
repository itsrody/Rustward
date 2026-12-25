# Rustward rule health

- build id: `e8968c1bddc2cf622865d7115405257a72a723dee67ff6f0f3dcb1b36e260ec8`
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
| network rules | `249943` | `907694` |
| rewrite receipts | `60872` | `64020` |
| cosmetic hosts | `2048` | `43748` |
| total cases | `500000` | — |

## Index health

- emitted network rules: `850638`; distinct token buckets: `685298`; largest bucket: `69`
- bucket sizes: 1 → `609603`, 2–4 → `64041`, 5–16 → `11288`, 17+ → `366`
- native index classes: single_domain `3442`, pattern_token `846750`, remove_param `426`, multi_domain `19`, to_domain `1`, optimizer_fused `0`, fallback `0` (`0` allowlisted)
- census: pattern `846750`, domains `3461`, to_domains `1`, remove_param `426`, plain `$image` host enumerations `404411`, `$to=` broad-only `14`, negative-only `79`

Largest token buckets (engine hash → filters):

| Token hash | Filters |
| ---: | ---: |
| `10492094168622311185` | `69` |
| `409590361198618372` | `55` |
| `15079471654539309368` | `46` |
| `10704866345399413568` | `44` |
| `1297663995991446722` | `37` |
| `5569953039464453881` | `36` |
| `10725157707449831131` | `36` |
| `12991495896069176398` | `36` |
| `14559643981168687497` | `35` |
| `1008296413597696130` | `34` |

## Rewrite health

| Family | Receipts | Rules removed | Bytes saved |
| --- | ---: | ---: | ---: |
| `d6_literal_contains` | `184` | `0` | `0` |
| `domain_subsumption` | `85` | `85` | `5379` |
| `domain_union` | `30` | `46` | `1381` |
| `exception_domain_union` | `228` | `1585` | `71618` |
| `exception_mask_subsumption` | `22` | `22` | `1188` |
| `exception_type_union` | `0` | `0` | `0` |
| `hostname_subsumption` | `51412` | `51412` | `1262469` |
| `index_efficiency` | `14` | `14` | `342` |
| `mask_subsumption` | `1749` | `1749` | `36185` |
| `network_canonicalization` | `8712` | `0` | `0` |
| `pattern_subsumption` | `1581` | `1581` | `61444` |
| `to_domain_union` | `0` | `0` | `0` |
| `type_union` | `3` | `3` | `73` |

- enabled families: `13`; zero-receipt families: `exception_type_union`, `to_domain_union`

## Exclusions by typed reason

| Reason | Count |
| --- | ---: |
| `DETECTABLE_FORMAT` | `28717` |
| `REGEX` | `7952` |
| `ACTION_OPERATOR` | `6360` |
| `PARSE_ERROR` | `1603` |
| `SEMANTIC_GAP_POLICY` | `468` |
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
| `DUPLICATE_EXACT` | `95252` |
| `DUPLICATE_SEMANTIC` | `15393` |

## Source contributions

| Source | Emitted rules |
| --- | ---: |
| `ag-annoyances` | `23837` |
| `ag-base` | `33540` |
| `ag-tracking` | `540157` |
| `dan-pollock-hosts` | `17` |
| `easyprivacy` | `4410` |
| `fanboy-annoyances` | `9122` |
| `malicious-url` | `24510` |
| `oisd-big` | `156098` |
| `peter-lowe-hosts` | `19` |
| `phishing-url` | `37662` |
| `scam-blocklist` | `888` |
| `stevenblack-fakenews-gambling` | `50380` |
| `ubo-annoyances-cookies` | `137` |
| `ubo-annoyances-min` | `670` |
| `ubo-badware` | `3820` |
| `ubo-badware-min` | `1` |
| `ubo-filters-min` | `9715` |
| `ubo-privacy-min` | `839` |
| `ubo-privacy-removeparam` | `2204` |
| `ubo-quick-fixes` | `116` |
| `ubo-unbreak` | `1387` |

## Performance and compression ceiling

- flatbuffer bytes: admitted `50723253`, candidate `48154645` (opt `-5.0640%`, noopt `-5.0640%`)
- engine build ms: `-5.1485%`; match QPS: `-6.2758%`; emit order: `compiler-friendly-v1`
- enumerated plain `$image` hostname rules dominate the remaining index and cannot be
collapsed without regex/wildcard widening, which the native/indexable contract forbids
(see `docs/QUALITY_BACKLOG.md` item 9).
