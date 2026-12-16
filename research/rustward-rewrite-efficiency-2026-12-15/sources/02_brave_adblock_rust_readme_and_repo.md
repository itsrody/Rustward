# Source 02: Brave adblock-rust README / repo (official)

- URL: https://github.com/brave/adblock-rust (README fetched raw: https://raw.githubusercontent.com/brave/adblock-rust/master/README.md)
- Publisher: Brave (GitHub repo brave/adblock-rust)
- Date: fetched 2026-12-15; README content current on master at fetch time (no explicit doc date in file)
- Type: official project documentation
- Credibility: 0.95 (official upstream project)
- Recency: 0.8 (current master README; not a versioned performance note)
- Bias/risk: promotional/feature-oriented; little low-level optimization guidance

## Verbatim quotes (README)

> `adblock-rust` is the engine powering [Brave](https://brave.com)'s native adblocker, available as a library for anyone to use. It features:
> 
> - Network blocking
> - Cosmetic filtering
> - Resource replacements
> - Hosts syntax
> - uBlock Origin syntax extensions
> - iOS content-blocking syntax conversion
> - Compiling to native code or WASM
> - Rust bindings ([crates](https://crates.io/crates/adblock))
> - JS bindings ([npm](https://npmjs.com/adblock-rs))
> - Community-maintained Python bindings ([pypi](https://pypi.org/project/adblock/))
> - High performance!

> #### Thread safety (`single-thread`)
> 
> The `single-thread` feature enables optimizations for rule matching speed and the amount of memory used by the engine.
> This feature can be disabled to make the engine `Send + Sync`, although it is recommended to only access the engine on a single thread to maintain optimal performance.

## Notes
- README confirms engine targets uBO syntax extensions and resource replacements, but gives no rule-authoring optimization guidance. Performance claims are high-level.
