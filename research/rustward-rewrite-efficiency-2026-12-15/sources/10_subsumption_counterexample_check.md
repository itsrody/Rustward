# Source 10 — Adversarial subsumption counterexample check

Date: 2026-12-15
Type: local executable probe against pinned `adblock = "=0.13.7"`
Purpose: test whether the adversarial F4 hostname/pattern “overblocking” examples apply to the actual Rustward rewrite, whose baseline is `[broad, narrow]` and whose candidate is `[broad]`.

## Method

A scratch crate at `/tmp/rw_adv` depends on the pinned crate and builds two optimized engines per family:

- hostname before: `||example.com^ads.js\n||sub.example.com^ads.js\n`
- hostname after: `||example.com^ads.js\n`
- pattern before: `/ads.example./\n/ads.example.au/\n`
- pattern after: `/ads.example./\n`

Each request was evaluated with `Engine::check_network_request_subset(&request, false, true)`; source URL `https://x.test/`, type `script`, method `GET`.

## Verbatim output

```text
hostname before sub: blocked=true important=false exception=false
hostname after sub: blocked=true important=false exception=false
hostname before sibling: blocked=true important=false exception=false
hostname after sibling: blocked=true important=false exception=false
pattern before au: blocked=true important=false exception=false
pattern after au: blocked=true important=false exception=false
pattern before uk: blocked=true important=false exception=false
pattern after uk: blocked=true important=false exception=false
```

## Interpretation

F4’s examples compared a narrow rule alone with a broad rule alone. That is not Rustward’s rewrite shape: the broad rule is retained in both engines, and only the redundant narrow rule is removed. For these cases the decision tuple was identical on the narrow target and on sibling/neighbor URLs. This refutes the specific overblocking objection as stated; it does not prove every future hostname/pattern subsumption is safe, so the existing structural preconditions and `network_equivalence` gate remain mandatory.

Credibility: High for the exact probes (pinned engine executable); scope limited to the listed before/after shapes.
