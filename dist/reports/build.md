# Rustward build

- build id: `eb4edb8155210ef44d7ee77c68fb051f9faddd174d384c547ab5ee65bb0ded24`
- emitted rules: `897604`
- mismatches: `0`
- verification cases: `500000` (network rules `249945`/`906135`, receipts `61022`/`63475`, cosmetic hosts `2048`/`43667`)
- index buckets: `684938` distinct, largest `69`; fallback `0` (`0` allowlisted, `0` violations), optimizer-fused `0`, builder-dropped `0`
- index census: pattern `845835`, domains `2701`, to_domains `1`, remove_param `426`, fallback risk ``; `$to=` broad-only `14`, negative-only `79`
- cosmetic tiers: native CSS `48350` (unhide `3615`), trusted procedural `291`, scriptlets `0` (must be 0), violations `0`
- flatbuffer bytes: admitted `50582213`, candidate `47998285` (opt delta `-5.1084%`, noopt delta `-5.1084%`)
- engine build ms: admitted `629`, candidate `604` (delta `-3.9746%`)
- match QPS: admitted `245579.10`, candidate `236927.01` (delta `-3.5231%`)
- rewrite families: `13` total, `3` with zero receipts
- zero-receipt families: `exception_mask_subsumption, exception_type_union, to_domain_union`
