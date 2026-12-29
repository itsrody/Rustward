# Rustward rule health

- build id: `32753c5d415436519dcd356ee7cd79c789334f92734c879ba08123f9fd1c9518`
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
| network rules | `249938` | `540466` |
| rewrite receipts | `59798` | `60794` |
| cosmetic hosts | `2048` | `62608` |
| total cases | `500000` | — |

## Index health

- emitted network rules: `487183`; distinct token buckets: `373252`; largest bucket: `71`
- bucket sizes: 1 → `326925`, 2–4 → `37139`, 5–16 → `8907`, 17+ → `281`
- native index classes: single_domain `3576`, pattern_token `483117`, remove_param `469`, multi_domain `20`, to_domain `1`, optimizer_fused `0`, fallback `0` (`0` allowlisted)
- census: pattern `483117`, domains `3596`, to_domains `1`, remove_param `469`, plain `$image` host enumerations `40034`, `$to=` broad-only `14`, negative-only `79`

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
| `exception_domain_union` | `241` | `1620` | `73143` |
| `exception_mask_subsumption` | `20` | `20` | `1062` |
| `exception_type_union` | `0` | `0` | `0` |
| `hostname_subsumption` | `47879` | `47879` | `1173506` |
| `index_efficiency` | `14` | `14` | `342` |
| `mask_subsumption` | `1783` | `1783` | `37013` |
| `network_canonicalization` | `9106` | `0` | `0` |
| `pattern_subsumption` | `1259` | `1259` | `49143` |
| `to_domain_union` | `0` | `0` | `0` |
| `type_union` | `3` | `3` | `73` |

- enabled families: `13`; zero-receipt families: `exception_type_union`, `to_domain_union`

## Exclusions by typed reason

| Reason | Count |
| --- | ---: |
| `DETECTABLE_FORMAT` | `31256` |
| `REGEX` | `8599` |
| `ACTION_OPERATOR` | `7107` |
| `PARSE_ERROR` | `1884` |
| `UNSUPPORTED_SYNTAX` | `582` |
| `BATCH_EXCLUDED` | `530` |
| `SEMANTIC_GAP_POLICY` | `482` |
| `BADFILTER_RESOLVED` | `304` |
| `BADFILTER_TARGET` | `271` |
| `ENGINE_TRUST` | `81` |
| `SLOW_COSMETIC_OPERATOR` | `56` |
| `PLUGIN_EXCLUDED` | `24` |
| `UNKNOWN_RESOURCE` | `8` |
| `MATCH_CASE` | `2` |

## Dedup drops by reason

| Reason | Count |
| --- | ---: |
| `DUPLICATE_EXACT` | `105563` |
| `DUPLICATE_SEMANTIC` | `15418` |

## Source contributions

| Source | Emitted rules |
| --- | ---: |
| `ag-annoyances` | `23537` |
| `ag-base` | `34436` |
| `ag-mobile-ads` | `6971` |
| `ag-social` | `10333` |
| `ag-tracking` | `176881` |
| `ag-url-tracking` | `2319` |
| `dan-pollock-hosts` | `16` |
| `easylist-cookie` | `21282` |
| `easyprivacy` | `4440` |
| `fanboy-annoyances` | `8582` |
| `malicious-url` | `24510` |
| `oisd-big` | `155657` |
| `peter-lowe-hosts` | `18` |
| `phishing-url` | `37263` |
| `scam-blocklist` | `890` |
| `stevenblack-fakenews-gambling` | `47459` |
| `ubo-annoyances-cookies` | `133` |
| `ubo-annoyances-min` | `668` |
| `ubo-badware` | `3824` |
| `ubo-badware-min` | `1` |
| `ubo-filters-min` | `9720` |
| `ubo-privacy-min` | `698` |
| `ubo-privacy-removeparam` | `89` |
| `ubo-quick-fixes` | `106` |
| `ubo-resource-abuse` | `22` |
| `ubo-unbreak` | `1388` |

## Performance and compression ceiling

- flatbuffer bytes: admitted `32702789`, candidate `30306445` (opt `-7.3276%`, noopt `-7.3276%`)
- engine build ms: `-8.9716%`; match QPS: `2.9257%`; emit order: `compiler-friendly-v1`
- enumerated plain `$image` hostname rules dominate the remaining index and cannot be
collapsed without regex/wildcard widening, which the native/indexable contract forbids
(see `docs/QUALITY_BACKLOG.md` item 9).
