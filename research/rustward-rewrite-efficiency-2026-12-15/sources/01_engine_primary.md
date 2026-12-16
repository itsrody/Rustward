# S01 — adblock-rust 0.13.7 pinned engine source (primary oracle)

## Metadata
- Source type: primary source code (local Cargo registry)
- Package: `adblock = "=0.13.7"` (pinned by Rustward)
- Local root: `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7`
- Retrieved: 2026-12-15 (local filesystem read)
- Scope: network filter parsing/canonicalization, tokenization/indexing, flatbuffer builder, optimizer, blocker matching, request/decision tuple, regex/token helpers, flatbuffer schema.
- Credibility: **High** (actual engine implementation used by Rustward).
- Recency: **High for the pin** (exact pinned version); not a claim about newer adblock-rust versions.
- Bias: **Low** (implementation truth; no marketing). Risk is misreading, so claims below cite lines and verbatim quotes.

## Files / line anchors examined
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/filters/network.rs` (parse, masks, ID/hash, domains/$to broad handling, get_tokens, modifier flags)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/filters/fb_network_builder.rs` (list routing, token->bucket insertion, domain/to maps, fallback, badfilter pruning, optimize/serialize)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/optimizer.rs` (fusion eligibility/grouping)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/filters/token_selector.rs` (least-used token selection)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/blocker.rs` (check order, decision tuple, redirect priority, removeparam, CSP)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/engine.rs` (public check/CSP API)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/network_filter_list.rs` (bucket lookup order, check/check_all)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/filters/fb_network.rs` (flat filter view / match preconditions)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/flatbuffers/fb_network_filter.fbs` (serialized fields/structure)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/filters/network_matchers.rs` (option/domain/pattern matching semantics)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/utils.rs` (tokenization)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/request.rs` (request type/method/URL fields)
- `/Users/itsrody/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/adblock-0.13.7/src/regex_manager.rs` (regex compilation/match-all)

## Verbatim evidence

### 1) Filter ID / badfilter identity excludes BADFILTER bit
`src/filters/network.rs` lines 1219-1275, 438-443, 1227-1252:
```rust
 438	    fn eq(&self, other: &Self) -> bool {
 439	        self.id == other.id
 440	    }
 441	}
 442	
 443	/// Filters are sorted by ID to preserve a stable ordering of data in the serialized format.
```
```rust
1219	pub(crate) trait NetworkMatchable {
1220	    fn matches(&self, request: &request::Request, regex_manager: &mut RegexManager) -> bool;
1221	}
1222	
1223	// ---------------------------------------------------------------------------
1224	// Filter parsing
1225	// ---------------------------------------------------------------------------
1226	
1227	#[inline]
1228	fn write_str_to_hasher(hasher: &mut impl Hasher, s: &str) {
1229	    hasher.write_usize(s.len());
1230	    hasher.write(s.as_bytes());
1231	}
1232	
1233	#[allow(clippy::too_many_arguments)]
1234	fn compute_filter_id(
1235	    modifier_option: Option<&str>,
1236	    mask: NetworkFilterMask,
1237	    features_mask: NetworkFilterFeaturesMask,
1238	    filter: &FilterPart<'_>,
1239	    hostname: Option<&str>,
1240	    opt_domains: Option<&Vec<Hash>>,
1241	    opt_not_domains: Option<&Vec<Hash>>,
1242	    opt_to_domains: Option<&Vec<Hash>>,
1243	    opt_to_not_domains: Option<&Vec<Hash>>,
1244	) -> Hash {
1245	    let mut hasher = FxHasher::default();
1246	
1247	    hasher.write_u64(u64::from(mask.bits()));
1248	
1249	    // Exclude BAD_FILTER from the hash
1250	    let features_mask_bits = features_mask.bits() & !NetworkFilterFeaturesMask::BAD_FILTER.bits();
1251	    hasher.write_u64(u64::from(features_mask_bits));
1252	
1253	    if let Some(s) = modifier_option {
1254	        write_str_to_hasher(&mut hasher, s);
1255	    }
1256	
1257	    // Each domain list is tagged and length-prefixed, so that e.g. `$domain=x`, `$domain=~x`,
1258	    // `$to=x` and `$to=~x` never hash to the same id.
1259	    let domain_lists = [
1260	        (1u64, opt_domains),
1261	        (2u64, opt_not_domains),
1262	        (3u64, opt_to_domains),
1263	        (4u64, opt_to_not_domains),
1264	    ];
1265	    for (tag, domains) in domain_lists {
1266	        if let Some(domains) = domains {
1267	            hasher.write_u64(tag);
1268	            hasher.write_usize(domains.len());
1269	            for d in domains {
1270	                hasher.write_u64(*d);
1271	            }
1272	        }
1273	    }
1274	
1275	    match filter {
```
```rust
 657	                    }
 658	                    NetworkFilterOption::Badfilter => {
 659	                        features_mask.set(NetworkFilterFeaturesMask::BAD_FILTER, true)
 660	                    }
 661	                    NetworkFilterOption::Important => {
 662	                        mask.set(NetworkFilterMask::IS_IMPORTANT, true)
 663	                    }
 664	                    NetworkFilterOption::MatchCase => mask.set(NetworkFilterMask::MATCH_CASE, true),
```

### 2) Domain/$to parsing, broad $to handling, canonicalized option masks
`src/filters/network.rs` lines 489-580, 642-700, 738-777, 902-968:
```rust
 489	fn hash_pipe_delimited_domains(
 490	    domains: Vec<(bool, &str)>,
 491	    opt_domains: &mut Option<Vec<Hash>>,
 492	    opt_not_domains: &mut Option<Vec<Hash>>,
 493	) {
 494	    let mut opt_domains_array: Vec<Hash> = vec![];
 495	    let mut opt_not_domains_array: Vec<Hash> = vec![];
 496	
 497	    for (enabled, domain) in domains {
 498	        let domain_hash = utils::fast_hash(domain);
 499	        if !enabled {
 500	            opt_not_domains_array.push(domain_hash);
 501	        } else {
 502	            opt_domains_array.push(domain_hash);
 503	        }
 504	    }
 505	
 506	    finish_hashed_domains(
 507	        opt_domains_array,
 508	        opt_not_domains_array,
 509	        opt_domains,
 510	        opt_not_domains,
 511	    );
 512	}
 513	
 514	/// Hashes `$to=` domains.
 515	///
 516	/// Single-label positives (`com`, `net`, …) are too common to use as index keys:
 517	/// - If any specific positive exists, broad positives are dropped entirely (they are not
 518	///   matched either), e.g. `$to=domain.com|net` only matches `domain.com`.
 519	/// - If positives are only broad, they are kept for match-time checks; the filter builder then
 520	///   keeps the filter only if it can be indexed by something else (pattern/hostname tokens or
 521	///   `$domain=`/`$from=`).
 522	///
 523	/// Returns `true` when the stored positives are only broad single-label destinations.
 524	fn hash_pipe_delimited_to_domains(
 525	    domains: Vec<(bool, &str)>,
 526	    opt_domains: &mut Option<Vec<Hash>>,
 527	    opt_not_domains: &mut Option<Vec<Hash>>,
 528	) -> bool {
 529	    let mut specific: Vec<Hash> = vec![];
 530	    let mut broad: Vec<Hash> = vec![];
 531	    let mut opt_not_domains_array: Vec<Hash> = vec![];
 532	
 533	    for (enabled, domain) in domains {
 534	        if !enabled {
 535	            opt_not_domains_array.push(utils::fast_hash(domain));
 536	            continue;
 537	        }
 538	        let domain_hash = utils::fast_hash(domain);
 539	        if is_broad_to_domain(domain) {
 540	            broad.push(domain_hash);
 541	        } else {
 542	            specific.push(domain_hash);
 543	        }
 544	    }
 545	
 546	    let only_broad = specific.is_empty() && !broad.is_empty();
 547	    let opt_domains_array = if specific.is_empty() { broad } else { specific };
 548	
 549	    finish_hashed_domains(
 550	        opt_domains_array,
 551	        opt_not_domains_array,
 552	        opt_domains,
 553	        opt_not_domains,
 554	    );
 555	    only_broad
 556	}
 557	
 558	fn is_broad_to_domain(domain: &str) -> bool {
 559	    crate::url_parser::is_public_suffix(domain)
 560	}
 561	
 562	fn finish_hashed_domains(
 563	    mut opt_domains_array: Vec<Hash>,
 564	    mut opt_not_domains_array: Vec<Hash>,
 565	    opt_domains: &mut Option<Vec<Hash>>,
 566	    opt_not_domains: &mut Option<Vec<Hash>>,
 567	) {
 568	    if !opt_domains_array.is_empty() {
 569	        opt_domains_array.sort_unstable();
 570	        // Some rules have duplicate domain options - avoid including duplicates
 571	        opt_domains_array.dedup();
 572	        *opt_domains = Some(opt_domains_array);
 573	    }
 574	    if !opt_not_domains_array.is_empty() {
 575	        opt_not_domains_array.sort_unstable();
 576	        // Some rules have duplicate domain options - avoid including duplicates
 577	        opt_not_domains_array.dedup();
 578	        *opt_not_domains = Some(opt_not_domains_array);
 579	    }
 580	}
```
```rust
 642	            options.into_iter().for_each(|option| {
 643	                match option {
 644	                    NetworkFilterOption::Domain(domains) => {
 645	                        hash_pipe_delimited_domains(
 646	                            domains,
 647	                            &mut opt_domains,
 648	                            &mut opt_not_domains,
 649	                        );
 650	                    }
 651	                    NetworkFilterOption::To(domains) => {
 652	                        to_only_broad = hash_pipe_delimited_to_domains(
 653	                            domains,
 654	                            &mut opt_to_domains,
 655	                            &mut opt_not_to_domains,
 656	                        );
 657	                    }
 658	                    NetworkFilterOption::Badfilter => {
 659	                        features_mask.set(NetworkFilterFeaturesMask::BAD_FILTER, true)
 660	                    }
 661	                    NetworkFilterOption::Important => {
 662	                        mask.set(NetworkFilterMask::IS_IMPORTANT, true)
 663	                    }
 664	                    NetworkFilterOption::MatchCase => mask.set(NetworkFilterMask::MATCH_CASE, true),
 665	                    NetworkFilterOption::ThirdParty(false)
 666	                    | NetworkFilterOption::FirstParty(true) => {
 667	                        mask.set(NetworkFilterMask::THIRD_PARTY, false)
 668	                    }
 669	                    NetworkFilterOption::ThirdParty(true)
 670	                    | NetworkFilterOption::FirstParty(false) => {
 671	                        mask.set(NetworkFilterMask::FIRST_PARTY, false)
 672	                    }
 673	                    NetworkFilterOption::Tag(value) => tag = Some(value),
 674	                    NetworkFilterOption::Redirect(value) => {
 675	                        features_mask.set(NetworkFilterFeaturesMask::IS_REDIRECT, true);
 676	                        features_mask.set(NetworkFilterFeaturesMask::ALSO_BLOCK_REDIRECT, true);
 677	                        modifier_option = Some(value);
 678	                    }
 679	                    NetworkFilterOption::RedirectRule(value) => {
 680	                        features_mask.set(NetworkFilterFeaturesMask::IS_REDIRECT, true);
 681	                        modifier_option = Some(value);
 682	                    }
 683	                    NetworkFilterOption::Removeparam(value) => {
 684	                        features_mask.set(NetworkFilterFeaturesMask::IS_REMOVEPARAM, true);
 685	                        modifier_option = Some(value);
 686	                    }
 687	                    NetworkFilterOption::Csp(value) => {
 688	                        features_mask.set(NetworkFilterFeaturesMask::IS_CSP, true);
 689	                        // CSP rules can never have content types, and should always match against
 690	                        // subdocument and document rules. Rules do not match against document
 691	                        // requests by default, so this must be explicitly added.
 692	                        mask.set(NetworkFilterMask::FROM_DOCUMENT, true);
 693	                        modifier_option = value;
 694	                    }
 695	                    NetworkFilterOption::Generichide => {
 696	                        features_mask.set(NetworkFilterFeaturesMask::GENERIC_HIDE, true)
 697	                    }
 698	                    NetworkFilterOption::Document => {
 699	                        cpt_mask_positive.set(NetworkFilterMask::FROM_DOCUMENT, true)
 700	                    }
```
```rust
 738	        mask |= cpt_mask_positive;
 739	
 740	        // If any negated "network" types were set, then implicitly enable all network types.
 741	        // The negated types will be applied later.
 742	        //
 743	        // This doesn't apply to removeparam filters.
 744	        if !features_mask.contains(NetworkFilterFeaturesMask::IS_REMOVEPARAM)
 745	            && (cpt_mask_negative & NetworkFilterMask::FROM_NETWORK_TYPES)
 746	                != NetworkFilterMask::NONE
 747	        {
 748	            mask |= NetworkFilterMask::FROM_NETWORK_TYPES;
 749	        }
 750	        // If no positive types were set, then the filter should apply to all network types.
 751	        if (cpt_mask_positive & NetworkFilterMask::FROM_ALL_TYPES).is_empty() {
 752	            // Removeparam is again a special case.
 753	            if features_mask.contains(NetworkFilterFeaturesMask::IS_REMOVEPARAM) {
 754	                mask |= NetworkFilterMask::FROM_DOCUMENT
 755	                    | NetworkFilterMask::FROM_SUBDOCUMENT
 756	                    | NetworkFilterMask::FROM_XMLHTTPREQUEST;
 757	            } else {
 758	                mask |= NetworkFilterMask::FROM_NETWORK_TYPES;
 759	            }
 760	        }
 761	
 762	        match parsed.pattern.left_anchor {
 763	            Some(NetworkFilterLeftAnchor::DoublePipe) => {
 764	                mask.set(NetworkFilterMask::IS_HOSTNAME_ANCHOR, true)
 765	            }
 766	            Some(NetworkFilterLeftAnchor::SinglePipe) => {
 767	                mask.set(NetworkFilterMask::IS_LEFT_ANCHOR, true)
 768	            }
 769	            None => (),
 770	        }
 771	
 772	        // TODO these need to actually be handled differently than trailing `^`.
 773	        let mut end_url_anchor = false;
 774	        if let Some(NetworkFilterRightAnchor::SinglePipe) = parsed.pattern.right_anchor {
 775	            mask.set(NetworkFilterMask::IS_RIGHT_ANCHOR, true);
 776	            end_url_anchor = true;
 777	        }
```
```rust
 902	        let filter = if filter_index_end > filter_index_start {
 903	            let filter_str = &pattern[filter_index_start..filter_index_end];
 904	            mask.set(NetworkFilterMask::IS_REGEX, check_is_regex(filter_str));
 905	            if mask.contains(NetworkFilterMask::MATCH_CASE) {
 906	                Some(Cow::Borrowed(filter_str))
 907	            } else {
 908	                Some(cow_ascii_lowercase(filter_str))
 909	            }
 910	        } else {
 911	            None
 912	        };
 913	
 914	        // TODO: ignore hostname anchor is not hostname provided
 915	
 916	        let hostname_decoded = hostname.map(decode_hostname).transpose()?;
 917	
 918	        if features_mask.contains(NetworkFilterFeaturesMask::GENERIC_HIDE) && !parsed.exception {
 919	            return Err(NetworkFilterError::GenericHideWithoutException);
 920	        }
 921	
 922	        if features_mask.contains(NetworkFilterFeaturesMask::IS_REMOVEPARAM) && parsed.exception {
 923	            return Err(NetworkFilterError::RemoveparamWithException);
 924	        }
 925	
 926	        // uBlock Origin would block main document `https://example.com` requests with all of the
 927	        // following filters:
 928	        // - ||example.com
 929	        // - ||example.com/
 930	        // - example.com
 931	        // - https://example.com
 932	        // However, it relies on checking the URL post-match against information from the matched
 933	        // filter, which isn't saved in Brave unless running with filter lists compiled in "debug"
 934	        // mode. Instead, we apply the implicit document matching more strictly, only for hostname
 935	        // filters of the form `||example.com^`.
 936	        if (cpt_mask_positive & NetworkFilterMask::FROM_ALL_TYPES).is_empty()
 937	            && (cpt_mask_negative & NetworkFilterMask::FROM_ALL_TYPES).is_empty()
 938	            && mask.contains(NetworkFilterMask::IS_HOSTNAME_ANCHOR)
 939	            && mask.contains(NetworkFilterMask::IS_RIGHT_ANCHOR)
 940	            && !end_url_anchor
 941	            && !features_mask.contains(NetworkFilterFeaturesMask::IS_REMOVEPARAM)
 942	        {
 943	            mask |= NetworkFilterMask::FROM_ALL_TYPES;
 944	        }
 945	        // Finally, apply any explicitly negated request types
 946	        mask &= !cpt_mask_negative;
 947	
 948	        if !method_mask_positive.is_empty() || !method_mask_negative.is_empty() {
 949	            mask |= method_mask_positive;
 950	            if (method_mask_negative & NetworkFilterMask::FROM_ANY_METHODS)
 951	                != NetworkFilterMask::NONE
 952	                && (method_mask_positive & NetworkFilterMask::FROM_ANY_METHODS).is_empty()
 953	            {
 954	                mask |= NetworkFilterMask::FROM_ANY_METHODS;
 955	            }
 956	            mask &= !method_mask_negative;
 957	        }
 958	
 959	        if features_mask.contains(NetworkFilterFeaturesMask::GENERIC_HIDE)
 960	            && mask.intersects(NetworkFilterMask::FROM_ANY_METHODS)
 961	        {
 962	            return Err(NetworkFilterError::MethodWithGenerichide);
 963	        }
 964	
 965	        if opt_to_domains.is_some() || opt_not_to_domains.is_some() {
 966	            mask |= NetworkFilterMask::HAS_TO_OPTION;
 967	        }
 968	
```

### 3) Pattern canonicalization / hostname-anchor decomposition / protocol folding
`src/filters/network.rs` lines 780-914, 935-947:
```rust
 780	
 781	        let is_regex = check_is_regex(pattern);
 782	        mask.set(NetworkFilterMask::IS_REGEX, is_regex);
 783	
 784	        if pattern.starts_with('/') && pattern.ends_with('/') && pattern.len() > 1 {
 785	            #[cfg(feature = "full-regex-handling")]
 786	            {
 787	                mask.set(NetworkFilterMask::IS_COMPLETE_REGEX, true);
 788	            }
 789	
 790	            #[cfg(not(feature = "full-regex-handling"))]
 791	            {
 792	                return Err(NetworkFilterError::FullRegexUnsupported);
 793	            }
 794	        } else if !(mask & NetworkFilterMask::MATCH_CASE).is_empty() {
 795	            return Err(NetworkFilterError::MatchCaseWithoutFullRegex);
 796	        }
 797	
 798	        let (mut filter_index_start, mut filter_index_end) = (0, pattern.len());
 799	
 800	        if let Some(NetworkFilterLeftAnchor::DoublePipe) = parsed.pattern.left_anchor {
 801	            if is_regex {
 802	                // Split at the first '/', '*' or '^' character to get the hostname
 803	                // and then the pattern.
 804	                // TODO - this could be made more efficient if we could match between two
 805	                // indices. Once again, we have to do more work than is really needed.
 806	                static SEPARATOR: LazyLock<Regex> = LazyLock::new(|| Regex::new("[/^*]").unwrap());
 807	                if let Some(first_separator) = SEPARATOR.find(pattern) {
 808	                    let first_separator_start = first_separator.start();
 809	                    // NOTE: `first_separator` shall never be -1 here since `IS_REGEX` is true.
 810	                    // This means there must be at least an occurrence of `*` or `^`
 811	                    // somewhere.
 812	
 813	                    // If the first separator is a wildcard, included in hostname
 814	                    if first_separator_start < pattern.len()
 815	                        && pattern[first_separator_start..=first_separator_start].starts_with('*')
 816	                    {
 817	                        mask.set(NetworkFilterMask::IS_HOSTNAME_REGEX, true);
 818	                    }
 819	
 820	                    hostname = Some(&pattern.as_bytes()[..first_separator_start]);
 821	                    filter_index_start = first_separator_start;
 822	
 823	                    // If the only symbol remaining for the selector is '^' then ignore it
 824	                    // but set the filter as right anchored since there should not be any
 825	                    // other label on the right
 826	                    if filter_index_end - filter_index_start == 1
 827	                        && pattern[filter_index_start..].starts_with('^')
 828	                    {
 829	                        mask.set(NetworkFilterMask::IS_REGEX, false);
 830	                        filter_index_start = filter_index_end;
 831	                        mask.set(NetworkFilterMask::IS_RIGHT_ANCHOR, true);
 832	                    } else {
 833	                        mask.set(NetworkFilterMask::IS_LEFT_ANCHOR, true);
 834	                        mask.set(
 835	                            NetworkFilterMask::IS_REGEX,
 836	                            check_is_regex(&pattern[filter_index_start..filter_index_end]),
 837	                        );
 838	                    }
 839	                }
 840	            } else {
 841	                // Look for next /
 842	                let slash_index = find_char(b'/', pattern.as_bytes());
 843	                slash_index
 844	                    .map(|i| {
 845	                        hostname = Some(&pattern.as_bytes()[..i]);
 846	                        filter_index_start += i;
 847	                        mask.set(NetworkFilterMask::IS_LEFT_ANCHOR, true);
 848	                    })
 849	                    .or_else(|| {
 850	                        hostname = Some(pattern.as_bytes());
 851	                        filter_index_start = filter_index_end;
 852	                        None
 853	                    });
 854	            }
 855	        }
 856	
 857	        // Remove trailing '*'
 858	        if filter_index_end > filter_index_start && pattern.ends_with('*') {
 859	            filter_index_end -= 1;
 860	        }
 861	
 862	        // Remove leading '*' if the filter is not hostname anchored.
 863	        if filter_index_end > filter_index_start && pattern[filter_index_start..].starts_with('*') {
 864	            mask.set(NetworkFilterMask::IS_LEFT_ANCHOR, false);
 865	            filter_index_start += 1;
 866	        }
 867	
 868	        // Transform filters on protocol (http, https, ws)
 869	        if mask.contains(NetworkFilterMask::IS_LEFT_ANCHOR) {
 870	            if filter_index_end == filter_index_start + 5
 871	                && pattern[filter_index_start..].starts_with("ws://")
 872	            {
 873	                mask.set(NetworkFilterMask::FROM_WEBSOCKET, true);
 874	                mask.set(NetworkFilterMask::FROM_HTTP, false);
 875	                mask.set(NetworkFilterMask::FROM_HTTPS, false);
 876	                mask.set(NetworkFilterMask::IS_LEFT_ANCHOR, false);
 877	                filter_index_start = filter_index_end;
 878	            } else if filter_index_end == filter_index_start + 7
 879	                && pattern[filter_index_start..].starts_with("http://")
 880	            {
 881	                mask.set(NetworkFilterMask::FROM_HTTP, true);
 882	                mask.set(NetworkFilterMask::FROM_HTTPS, false);
 883	                mask.set(NetworkFilterMask::IS_LEFT_ANCHOR, false);
 884	                filter_index_start = filter_index_end;
 885	            } else if filter_index_end == filter_index_start + 8
 886	                && pattern[filter_index_start..].starts_with("https://")
 887	            {
 888	                mask.set(NetworkFilterMask::FROM_HTTPS, true);
 889	                mask.set(NetworkFilterMask::FROM_HTTP, false);
 890	                mask.set(NetworkFilterMask::IS_LEFT_ANCHOR, false);
 891	                filter_index_start = filter_index_end;
 892	            } else if filter_index_end == filter_index_start + 8
 893	                && pattern[filter_index_start..].starts_with("http*://")
 894	            {
 895	                mask.set(NetworkFilterMask::FROM_HTTPS, true);
 896	                mask.set(NetworkFilterMask::FROM_HTTP, true);
 897	                mask.set(NetworkFilterMask::IS_LEFT_ANCHOR, false);
 898	                filter_index_start = filter_index_end;
 899	            }
 900	        }
 901	
 902	        let filter = if filter_index_end > filter_index_start {
 903	            let filter_str = &pattern[filter_index_start..filter_index_end];
 904	            mask.set(NetworkFilterMask::IS_REGEX, check_is_regex(filter_str));
 905	            if mask.contains(NetworkFilterMask::MATCH_CASE) {
 906	                Some(Cow::Borrowed(filter_str))
 907	            } else {
 908	                Some(cow_ascii_lowercase(filter_str))
 909	            }
 910	        } else {
 911	            None
 912	        };
 913	
 914	        // TODO: ignore hostname anchor is not hostname provided
```
```rust
 935	        // filters of the form `||example.com^`.
 936	        if (cpt_mask_positive & NetworkFilterMask::FROM_ALL_TYPES).is_empty()
 937	            && (cpt_mask_negative & NetworkFilterMask::FROM_ALL_TYPES).is_empty()
 938	            && mask.contains(NetworkFilterMask::IS_HOSTNAME_ANCHOR)
 939	            && mask.contains(NetworkFilterMask::IS_RIGHT_ANCHOR)
 940	            && !end_url_anchor
 941	            && !features_mask.contains(NetworkFilterFeaturesMask::IS_REMOVEPARAM)
 942	        {
 943	            mask |= NetworkFilterMask::FROM_ALL_TYPES;
 944	        }
 945	        // Finally, apply any explicitly negated request types
 946	        mask &= !cpt_mask_negative;
 947	
```

### 4) Token selection (`get_tokens`) and token classes
`src/filters/network.rs` lines 1060-1157:
```rust
1060	    /// Returns the tokens that the filter matches to.
1061	    ///
1062	    /// For `!FilterTokens::Empty`, the result is stored in the given `tokens_buffer`.
1063	    pub(crate) fn get_tokens(&self, tokens_buffer: &mut TokensBuffer) -> FilterTokens {
1064	        tokens_buffer.clear();
1065	
1066	        // A single positive `$domain=` is the most selective key available.
1067	        if self.opt_not_domains.is_none()
1068	            && let Some(domains) = self.opt_domains.as_ref()
1069	            && let [domain] = domains.as_slice()
1070	        {
1071	            tokens_buffer.push(*domain);
1072	            return FilterTokens::OptDomains;
1073	        }
1074	
1075	        // Pattern/hostname tokens are preferred over `$to=` buckets (`$to=` is only used below
1076	        // when there are no such tokens): they are more selective, and it keeps broad
1077	        // destinations like `to=com` as match-time checks.
1078	
1079	        // Get tokens from filter
1080	        match &self.filter {
1081	            FilterPart::Simple(f) if !self.is_complete_regex() => {
1082	                let skip_last_token =
1083	                    (self.is_plain() || self.is_regex()) && !self.is_right_anchor();
1084	                let skip_first_token = self.is_right_anchor();
1085	
1086	                utils::tokenize_filter_to(
1087	                    f.as_ref(),
1088	                    skip_first_token,
1089	                    skip_last_token,
1090	                    tokens_buffer,
1091	                );
1092	            }
1093	            FilterPart::AnyOf(_) => (), // across AnyOf set of filters no single token is guaranteed to match to a request
1094	            _ => (),
1095	        }
1096	
1097	        // Append tokens from hostname, if any
1098	        if !self.mask.contains(NetworkFilterMask::IS_HOSTNAME_REGEX) {
1099	            if let Some(hostname) = self.hostname.as_ref() {
1100	                utils::tokenize_to(hostname.as_ref(), tokens_buffer);
1101	            }
1102	        } else if let Some(hostname) = self.hostname.as_ref() {
1103	            // Find last dot to tokenize the prefix
1104	            let last_dot_pos = hostname.rfind('.');
1105	            if let Some(last_dot_pos) = last_dot_pos {
1106	                utils::tokenize_to(&hostname.as_ref()[..last_dot_pos], tokens_buffer);
1107	            }
1108	        }
1109	
1110	        if tokens_buffer.is_empty()
1111	            && self
1112	                .features_mask
1113	                .contains(NetworkFilterFeaturesMask::IS_REMOVEPARAM)
1114	            && let Some(removeparam) = &self.modifier_option
1115	            && VALID_PARAM.is_match(removeparam.as_ref())
1116	        {
1117	            utils::tokenize_to(&removeparam.to_ascii_lowercase(), tokens_buffer);
1118	        }
1119	
1120	        // If we got no tokens for the filter/hostname part, then we will dispatch
1121	        // this filter in multiple buckets based on the domains option.
1122	        if tokens_buffer.is_empty() {
1123	            if let Some(opt_domains) = self.opt_domains.as_ref()
1124	                && !opt_domains.is_empty()
1125	            {
1126	                let cap = tokens_buffer.remaining_capacity();
1127	                if opt_domains.len() <= cap {
1128	                    tokens_buffer.extend(opt_domains.iter().copied());
1129	                    return FilterTokens::OptDomains;
1130	                }
1131	                // Too many domains to bucket individually; fall back to the catch-all
1132	                // bucket (token 0).
1133	            } else if let Some(opt_to_domains) = self.opt_to_domains.as_ref()
1134	                && !opt_to_domains.is_empty()
1135	            {
1136	                let cap = tokens_buffer.remaining_capacity();
1137	                if opt_to_domains.len() <= cap {
1138	                    tokens_buffer.extend(opt_to_domains.iter().copied());
1139	                    return FilterTokens::OptToDomains;
1140	                }
1141	            }
1142	            FilterTokens::Empty
1143	        } else {
1144	            // Add optional token for protocol
1145	            if self.for_http() && !self.for_https() {
1146	                tokens_buffer.push(utils::fast_hash("http"));
1147	            } else if self.for_https() && !self.for_http() {
1148	                tokens_buffer.push(utils::fast_hash("https"));
1149	            }
1150	
1151	            if tokens_buffer.is_empty() {
1152	                FilterTokens::Empty
1153	            } else {
1154	                FilterTokens::Other
1155	            }
1156	        }
1157	    }
```

### 5) Tokenization details (what becomes a token)
`src/utils.rs` lines 70-126:
```rust
  70	            }
  71	            preceding_ch = Some(c);
  72	        } else {
  73	            preceding_ch = Some(c);
  74	        }
  75	    }
  76	
  77	    if !skip_last_token && inside && pattern.len() - start > 1 && (preceding_ch != Some('*')) {
  78	        let hash = fast_hash(&pattern[start..]);
  79	        tokens_buffer.push(hash);
  80	    }
  81	}
  82	
  83	pub(crate) fn tokenize_pooled(pattern: &str, tokens_buffer: &mut TokensBuffer) {
  84	    fast_tokenizer_no_regex(pattern, &is_allowed_filter, false, false, tokens_buffer);
  85	}
  86	
  87	pub fn tokenize(pattern: &str) -> Vec<Hash> {
  88	    let mut tokens_buffer = TokensBuffer::default();
  89	    tokenize_to(pattern, &mut tokens_buffer);
  90	    tokens_buffer.into_iter().collect()
  91	}
  92	
  93	pub(crate) fn tokenize_to(pattern: &str, tokens_buffer: &mut TokensBuffer) {
  94	    fast_tokenizer_no_regex(pattern, &is_allowed_filter, false, false, tokens_buffer);
  95	}
  96	
  97	#[cfg(test)]
  98	pub(crate) fn tokenize_filter(
  99	    pattern: &str,
 100	    skip_first_token: bool,
 101	    skip_last_token: bool,
 102	) -> Vec<Hash> {
 103	    let mut tokens_buffer = TokensBuffer::default();
 104	    tokenize_filter_to(
 105	        pattern,
 106	        skip_first_token,
 107	        skip_last_token,
 108	        &mut tokens_buffer,
 109	    );
 110	    tokens_buffer.into_iter().collect()
 111	}
 112	
 113	pub(crate) fn tokenize_filter_to(
 114	    pattern: &str,
 115	    skip_first_token: bool,
 116	    skip_last_token: bool,
 117	    tokens_buffer: &mut TokensBuffer,
 118	) {
 119	    fast_tokenizer_no_regex(
 120	        pattern,
 121	        &is_allowed_filter,
 122	        skip_first_token,
 123	        skip_last_token,
 124	        tokens_buffer,
 125	    );
 126	}
```

### 6) Builder routing: token maps, domain/to maps, fallback bucket, drops, badfilter pruning, optimization gate
`src/filters/fb_network_builder.rs` lines 1-120, 185-260, 261-405:
```rust
   1	//! Structures to store network filters to flatbuffer
   2	
   3	use std::collections::{HashMap, HashSet};
   4	
   5	use flatbuffers::WIPOffset;
   6	
   7	use crate::filters::fb_builder::EngineFlatBuilder;
   8	use crate::filters::fb_network::NO_SOURCE_LINE_INFO;
   9	use crate::filters::network::{FilterTokens, NetworkFilter};
  10	use crate::filters::token_selector::TokenSelector;
  11	use crate::utils::TokensBuffer;
  12	
  13	use crate::filters::network::NetworkFilterMaskHelper;
  14	use crate::flatbuffers::containers::flat_multimap::FlatMultiMapBuilder;
  15	use crate::flatbuffers::containers::flat_serialize::{FlatBuilder, FlatSerialize};
  16	use crate::optimizer;
  17	use crate::utils::{Hash, ShortHash, to_short_hash};
  18	
  19	use super::flat::fb;
  20	
  21	pub(crate) enum NetworkFilterListId {
  22	    Csp = 0,
  23	    Exceptions = 1,
  24	    Importants = 2,
  25	    Redirects = 3,
  26	    RemoveParam = 4,
  27	    Filters = 5,
  28	    GenericHide = 6,
  29	    TaggedFiltersAll = 7,
  30	    Size = 8,
  31	}
  32	
  33	struct NetworkFilterFlatEntry<'a> {
  34	    filter: WIPOffset<fb::NetworkFilter<'a>>,
  35	    id: Hash,
  36	}
  37	
  38	#[derive(Debug, Clone)]
  39	pub(crate) struct NetworkFilterDebugData {
  40	    pub(crate) source_index: u32,
  41	    pub(crate) line_number: u32,
  42	}
  43	
  44	impl Default for NetworkFilterDebugData {
  45	    fn default() -> Self {
  46	        Self {
  47	            source_index: NO_SOURCE_LINE_INFO,
  48	            line_number: NO_SOURCE_LINE_INFO,
  49	        }
  50	    }
  51	}
  52	
  53	struct NetworkFilterListBuilder<'a, 'f> {
  54	    filter_map_builder: FlatMultiMapBuilder<ShortHash, NetworkFilterFlatEntry<'a>>,
  55	    opt_domains_map_builder: FlatMultiMapBuilder<ShortHash, NetworkFilterFlatEntry<'a>>,
  56	    opt_to_domains_map_builder: FlatMultiMapBuilder<ShortHash, NetworkFilterFlatEntry<'a>>,
  57	    token_frequencies: TokenSelector,
  58	    filters_to_optimize: HashMap<ShortHash, Vec<NetworkFilter<'f>>>,
  59	    tokens_buffer: TokensBuffer,
  60	    optimize: bool,
  61	}
  62	
  63	pub(crate) struct NetworkRulesBuilder<'a, 'f> {
  64	    lists: Vec<NetworkFilterListBuilder<'a, 'f>>,
  65	    bad_filter_ids: HashSet<Hash>,
  66	}
  67	
  68	impl<'a, 'f> FlatSerialize<'a, EngineFlatBuilder<'a>>
  69	    for (NetworkFilter<'f>, NetworkFilterDebugData)
  70	{
  71	    type Output = WIPOffset<fb::NetworkFilter<'a>>;
  72	
  73	    fn serialize(
  74	        (network_filter, debug_data): (NetworkFilter<'f>, NetworkFilterDebugData),
  75	        builder: &mut EngineFlatBuilder<'a>,
  76	    ) -> WIPOffset<fb::NetworkFilter<'a>> {
  77	        let opt_domains = network_filter.opt_domains.as_ref().map(|v| {
  78	            let mut o: Vec<u32> = v
  79	                .iter()
  80	                .map(|x| builder.get_or_insert_unique_domain_hash(x))
  81	                .collect();
  82	            o.sort_unstable();
  83	            o.dedup();
  84	            FlatSerialize::serialize(o, builder)
  85	        });
  86	
  87	        let opt_not_domains = network_filter.opt_not_domains.as_ref().map(|v| {
  88	            let mut o: Vec<u32> = v
  89	                .iter()
  90	                .map(|x| builder.get_or_insert_unique_domain_hash(x))
  91	                .collect();
  92	            o.sort_unstable();
  93	            o.dedup();
  94	            FlatSerialize::serialize(o, builder)
  95	        });
  96	
  97	        let opt_to_domains = network_filter.opt_to_domains.as_ref().map(|v| {
  98	            let mut o: Vec<u32> = v
  99	                .iter()
 100	                .map(|x| builder.get_or_insert_unique_domain_hash(x))
 101	                .collect();
 102	            o.sort_unstable();
 103	            o.dedup();
 104	            FlatSerialize::serialize(o, builder)
 105	        });
 106	
 107	        let opt_not_to_domains = network_filter.opt_not_to_domains.as_ref().map(|v| {
 108	            let mut o: Vec<u32> = v
 109	                .iter()
 110	                .map(|x| builder.get_or_insert_unique_domain_hash(x))
 111	                .collect();
 112	            o.sort_unstable();
 113	            o.dedup();
 114	            FlatSerialize::serialize(o, builder)
 115	        });
 116	
 117	        let modifier_option = network_filter
 118	            .modifier_option
 119	            .map(|s| builder.create_string(s));
 120	
```
```rust
 185	    fn add_filter(
 186	        &mut self,
 187	        network_filter: NetworkFilter<'f>,
 188	        debug_data: NetworkFilterDebugData,
 189	        builder: &mut EngineFlatBuilder<'a>,
 190	    ) {
 191	        let multi_tokens = network_filter.get_tokens(&mut self.tokens_buffer);
 192	
 193	        // `$to=` must not end up in a near-universal bucket. Skip the filter if:
 194	        //  1) All its positive `$to=` destinations are too common (e.g. `$to=com`) and there is no
 195	        //     more selective key (pattern/hostname tokens or `$domain=`/`$from=`);
 196	        //  2) it has only excluded `$to=~` destinations and would land in the catch-all bucket.
 197	        if network_filter.to_only_broad
 198	            && matches!(
 199	                multi_tokens,
 200	                FilterTokens::OptToDomains | FilterTokens::Empty
 201	            )
 202	        {
 203	            return;
 204	        }
 205	        if network_filter.opt_to_domains.is_none()
 206	            && network_filter.opt_not_to_domains.is_some()
 207	            && multi_tokens == FilterTokens::Empty
 208	        {
 209	            return;
 210	        }
 211	
 212	        let id = network_filter.get_id();
 213	
 214	        if !self.optimize
 215	            || !optimizer::is_filter_optimizable_by_patterns(&network_filter)
 216	            || multi_tokens != FilterTokens::Empty
 217	        {
 218	            // Serialize now (even if it matches to a bad filter later);
 219	            // Although store the id for later bad-filter pruning.
 220	            let filter = FlatSerialize::serialize((network_filter, debug_data), builder);
 221	            match multi_tokens {
 222	                FilterTokens::Empty => {
 223	                    self.token_frequencies.record_usage(0);
 224	                    self.filter_map_builder
 225	                        .insert(0, NetworkFilterFlatEntry { filter, id });
 226	                }
 227	                FilterTokens::Other => {
 228	                    let token = self
 229	                        .token_frequencies
 230	                        .select_least_used_token(self.tokens_buffer.as_slice());
 231	                    self.token_frequencies.record_usage(token);
 232	                    self.filter_map_builder
 233	                        .insert(to_short_hash(token), NetworkFilterFlatEntry { filter, id });
 234	                }
 235	                FilterTokens::OptDomains => {
 236	                    for token in &self.tokens_buffer {
 237	                        self.opt_domains_map_builder
 238	                            .insert(to_short_hash(*token), NetworkFilterFlatEntry { filter, id });
 239	                    }
 240	                }
 241	                FilterTokens::OptToDomains => {
 242	                    for token in &self.tokens_buffer {
 243	                        self.opt_to_domains_map_builder
 244	                            .insert(to_short_hash(*token), NetworkFilterFlatEntry { filter, id });
 245	                    }
 246	                }
 247	            }
 248	        } else {
 249	            // Defer serialization to the optimizer (pattern map only).
 250	            assert_eq!(multi_tokens, FilterTokens::Empty);
 251	
 252	            self.token_frequencies.record_usage(0);
 253	            self.filters_to_optimize
 254	                .entry(0)
 255	                .or_default()
 256	                .push(network_filter.clone());
 257	        }
 258	    }
 259	}
 260	
```
```rust
 261	impl<'a, 'f> NetworkRulesBuilder<'a, 'f> {
 262	    pub fn new(optimize: bool) -> Self {
 263	        let lists = (0..NetworkFilterListId::Size as usize)
 264	            .map(|list_id| {
 265	                // Don't optimize removeparam, since it can fuse filters without respecting distinct
 266	                let optimize = optimize && list_id != NetworkFilterListId::RemoveParam as usize;
 267	                NetworkFilterListBuilder::new(optimize)
 268	            })
 269	            .collect::<Vec<_>>();
 270	        Self {
 271	            lists,
 272	            bad_filter_ids: HashSet::with_capacity(1024),
 273	        }
 274	    }
 275	
 276	    pub fn add_filter(
 277	        &mut self,
 278	        filter: NetworkFilter<'f>,
 279	        debug_data: NetworkFilterDebugData,
 280	        builder: &mut EngineFlatBuilder<'a>,
 281	    ) {
 282	        if filter.is_badfilter() {
 283	            // Note: `get_id()` doesn't include BAD_FILTER bit.
 284	            self.bad_filter_ids.insert(filter.get_id());
 285	            return;
 286	        }
 287	
 288	        // Redirects are independent of blocking behavior.
 289	        if filter.is_redirect() {
 290	            self.add_filter_internal(
 291	                filter.clone(),
 292	                debug_data.clone(),
 293	                NetworkFilterListId::Redirects,
 294	                builder,
 295	            );
 296	        }
 297	        type FilterId = NetworkFilterListId;
 298	
 299	        let list_id: FilterId = if filter.is_csp() {
 300	            FilterId::Csp
 301	        } else if filter.is_removeparam() {
 302	            FilterId::RemoveParam
 303	        } else if filter.is_generic_hide() {
 304	            FilterId::GenericHide
 305	        } else if filter.is_exception() {
 306	            FilterId::Exceptions
 307	        } else if filter.is_important() {
 308	            FilterId::Importants
 309	        } else if filter.tag.is_some() && !filter.is_redirect() {
 310	            // `tag` + `redirect` is unsupported for now.
 311	            FilterId::TaggedFiltersAll
 312	        } else if (filter.is_redirect() && filter.also_block_redirect()) || !filter.is_redirect() {
 313	            FilterId::Filters
 314	        } else {
 315	            return;
 316	        };
 317	
 318	        self.add_filter_internal(filter, debug_data, list_id, builder);
 319	    }
 320	
 321	    fn add_filter_internal(
 322	        &mut self,
 323	        network_filter: NetworkFilter<'f>,
 324	        debug_data: NetworkFilterDebugData,
 325	        list_id: NetworkFilterListId,
 326	        builder: &mut EngineFlatBuilder<'a>,
 327	    ) {
 328	        self.lists[list_id as usize].add_filter(network_filter, debug_data, builder);
 329	    }
 330	}
 331	
 332	impl<'a> FlatSerialize<'a, EngineFlatBuilder<'a>> for NetworkFilterFlatEntry<'a> {
 333	    type Output = WIPOffset<fb::NetworkFilter<'a>>;
 334	
 335	    fn serialize(
 336	        value: Self,
 337	        _builder: &mut EngineFlatBuilder<'a>,
 338	    ) -> WIPOffset<fb::NetworkFilter<'a>> {
 339	        value.filter
 340	    }
 341	}
 342	
 343	impl<'a, 'f> FlatSerialize<'a, EngineFlatBuilder<'a>> for NetworkRulesBuilder<'a, 'f> {
 344	    type Output =
 345	        WIPOffset<flatbuffers::Vector<'a, flatbuffers::ForwardsUOffset<fb::NetworkFilterList<'a>>>>;
 346	
 347	    fn serialize(value: Self, builder: &mut EngineFlatBuilder<'a>) -> Self::Output {
 348	        let mut serialized_lists = vec![];
 349	
 350	        for mut rule_list in value.lists {
 351	            if !rule_list.filters_to_optimize.is_empty() {
 352	                // Sort entries for deterministic iteration order.
 353	                let mut optimizable_entries: Vec<_> =
 354	                    rule_list.filters_to_optimize.drain().collect();
 355	                optimizable_entries.sort_unstable_by_key(|(token, _)| *token);
 356	
 357	                for (token, mut v) in optimizable_entries {
 358	                    v.retain(|f| !value.bad_filter_ids.contains(&f.get_id()));
 359	                    let optimized = optimizer::optimize(v);
 360	
 361	                    for filter in optimized {
 362	                        let id = filter.get_id();
 363	                        let filter =
 364	                            FlatSerialize::serialize((filter, Default::default()), builder);
 365	                        rule_list
 366	                            .filter_map_builder
 367	                            .insert(token, NetworkFilterFlatEntry { filter, id });
 368	                    }
 369	                }
 370	            }
 371	
 372	            // Prune already-serialized entries that were cancelled by a $badfilter.
 373	            rule_list
 374	                .filter_map_builder
 375	                .retain_by_value(|entry| !value.bad_filter_ids.contains(&entry.id));
 376	            rule_list
 377	                .opt_domains_map_builder
 378	                .retain_by_value(|entry| !value.bad_filter_ids.contains(&entry.id));
 379	            rule_list
 380	                .opt_to_domains_map_builder
 381	                .retain_by_value(|entry| !value.bad_filter_ids.contains(&entry.id));
 382	
 383	            let flat_filter_map =
 384	                FlatMultiMapBuilder::finish(rule_list.filter_map_builder, builder);
 385	            let flat_opt_domains_map =
 386	                FlatMultiMapBuilder::finish(rule_list.opt_domains_map_builder, builder);
 387	            let flat_opt_to_domains_map =
 388	                FlatMultiMapBuilder::finish(rule_list.opt_to_domains_map_builder, builder);
 389	
 390	            serialized_lists.push(fb::NetworkFilterList::create(
 391	                builder.raw_builder(),
 392	                &fb::NetworkFilterListArgs {
 393	                    filter_map_index: Some(flat_filter_map.keys),
 394	                    filter_map_values: Some(flat_filter_map.values),
 395	                    opt_domains_map_index: Some(flat_opt_domains_map.keys),
 396	                    opt_domains_map_values: Some(flat_opt_domains_map.values),
 397	                    opt_to_domains_map_index: Some(flat_opt_to_domains_map.keys),
 398	                    opt_to_domains_map_values: Some(flat_opt_to_domains_map.values),
 399	                },
 400	            ));
 401	        }
 402	
 403	        FlatSerialize::serialize(serialized_lists, builder)
 404	    }
 405	}
```

### 7) TokenSelector prefers least-used token; bad/common tokens penalized
`src/filters/token_selector.rs` lines 1-133:
```rust
   1	//! Token selector for optimizing filter storage by choosing least-used tokens
   2	
   3	use crate::utils::{Hash, ShortHash, to_short_hash};
   4	use std::collections::HashMap;
   5	use std::hash::BuildHasherDefault;
   6	
   7	// Two groups of tokens that better be avoided during token selection.
   8	// The list was built by logging each token that triggered .matches() call
   9	// for some network filter in the benchmark.
  10	const WORST_TOKENS: [&str; 4] = ["https", "http", "www", "com"];
  11	const BAD_TOKENS: [&str; 36] = [
  12	    "uk",
  13	    "net",
  14	    "org",
  15	    "io",
  16	    "de",
  17	    "fr",
  18	    "es",
  19	    "it",
  20	    "nl",
  21	    "se",
  22	    "ru",
  23	    "pl",
  24	    "co",
  25	    "js",
  26	    "css",
  27	    "img",
  28	    "jpg",
  29	    "html",
  30	    "png",
  31	    "cdn",
  32	    "static",
  33	    "images",
  34	    "api",
  35	    "wp",
  36	    "ad",
  37	    "ads",
  38	    "content",
  39	    "doubleclick",
  40	    "analytics",
  41	    "assets",
  42	    "id",
  43	    "min",
  44	    "amazon",
  45	    "google",
  46	    "googlesyndication",
  47	    "googleapis",
  48	];
  49	
  50	const WORST_TOKEN_USAGE: usize = usize::MAX / 2;
  51	const BAD_TOKEN_USAGE: usize = usize::MAX / 4;
  52	
  53	/// A no-op hasher for [`ShortHash`] keys (`u32`) that are already hash values.
  54	/// Returns the key itself, skipping any real hashing work.
  55	#[derive(Default)]
  56	struct PreHashedHasher(u64);
  57	
  58	impl std::hash::Hasher for PreHashedHasher {
  59	    #[inline]
  60	    fn write(&mut self, _bytes: &[u8]) {
  61	        unreachable!("PreHashedHasher only supports u32 keys via write_u32");
  62	    }
  63	
  64	    #[inline]
  65	    fn write_u32(&mut self, i: u32) {
  66	        self.0 = i as u64;
  67	    }
  68	
  69	    #[inline]
  70	    fn finish(&self) -> u64 {
  71	        self.0
  72	    }
  73	}
  74	/// Selects the optimal token for filter storage by tracking usage frequencies.
  75	/// Tokens that are used less frequently are preferred for better efficiency.
  76	pub(crate) struct TokenSelector {
  77	    usage: HashMap<ShortHash, usize, BuildHasherDefault<PreHashedHasher>>,
  78	}
  79	
  80	impl TokenSelector {
  81	    /// Creates a new TokenSelector with pre-populated commonly-used tokens.
  82	    pub fn new(capacity: usize) -> Self {
  83	        let mut usage = HashMap::with_capacity_and_hasher(
  84	            capacity + WORST_TOKENS.len() + BAD_TOKENS.len(),
  85	            Default::default(),
  86	        );
  87	        let mut store_token = |token: &str, count: usize| {
  88	            usage.insert(to_short_hash(crate::utils::fast_hash(token)), count);
  89	        };
  90	
  91	        for token in WORST_TOKENS {
  92	            store_token(token, WORST_TOKEN_USAGE);
  93	        }
  94	
  95	        for token in BAD_TOKENS {
  96	            store_token(token, BAD_TOKEN_USAGE);
  97	        }
  98	
  99	        Self { usage }
 100	    }
 101	
 102	    /// Selects the least-used token from the provided list of tokens.
 103	    /// Returns the token with the lowest current usage count.
 104	    pub fn select_least_used_token(&self, tokens: &[Hash]) -> Hash {
 105	        let mut best_token = 0;
 106	        let mut best_token_used = usize::MAX;
 107	        for &token in tokens {
 108	            if token == 0 {
 109	                // 0 is already used as a fallback token.
 110	                continue;
 111	            }
 112	
 113	            match self.usage.get(&to_short_hash(token)) {
 114	                Some(&count) => {
 115	                    if count < best_token_used {
 116	                        best_token_used = count;
 117	                        best_token = token;
 118	                    }
 119	                }
 120	                None => {
 121	                    // Token never seen before - this is optimal
 122	                    return token;
 123	                }
 124	            }
 125	        }
 126	        best_token
 127	    }
 128	
 129	    /// Records that a token has been used, incrementing its usage count.
 130	    pub fn record_usage(&mut self, token: Hash) {
 131	        *self.usage.entry(to_short_hash(token)).or_insert(0) += 1;
 132	    }
 133	}
```

### 8) Optimizer: only tokenless, no-domain/no-to, non-hostname-anchor, non-redirect, non-CSP; fuses by mask+is_complete_regex
`src/optimizer.rs` lines 1-146:
```rust
   1	use crate::filters::network::{
   2	    FilterPart, NetworkFilter, NetworkFilterMask, NetworkFilterMaskHelper,
   3	};
   4	use itertools::*;
   5	use std::borrow::Cow;
   6	use std::collections::HashMap;
   7	
   8	trait Optimization {
   9	    fn fusion<'a>(&self, filters: Vec<NetworkFilter<'a>>) -> NetworkFilter<'a>;
  10	    fn group_by_criteria(&self, filter: &NetworkFilter<'_>) -> String;
  11	    fn select(&self, filter: &NetworkFilter<'_>) -> bool;
  12	}
  13	
  14	pub fn is_filter_optimizable_by_patterns(filter: &NetworkFilter<'_>) -> bool {
  15	    filter.opt_domains.is_none()
  16	        && filter.opt_not_domains.is_none()
  17	        && filter.opt_to_domains.is_none()
  18	        && filter.opt_not_to_domains.is_none()
  19	        && !filter.is_hostname_anchor()
  20	        && !filter.is_redirect()
  21	        && !filter.is_csp()
  22	}
  23	
  24	/// Fuse `NetworkFilter`s together by applying optimizations sequentially.
  25	pub fn optimize<'a>(filters: Vec<NetworkFilter<'a>>) -> Vec<NetworkFilter<'a>> {
  26	    let mut optimized: Vec<NetworkFilter<'a>> = Vec::new();
  27	
  28	    /*
  29	    let union_domain_group = UnionDomainGroup {};
  30	    let (fused, unfused) = apply_optimisation(&union_domain_group, filters);
  31	    optimized.extend(fused);
  32	    */
  33	
  34	    let simple_pattern_group = SimplePatternGroup {};
  35	    let (fused, unfused) = apply_optimisation(&simple_pattern_group, filters);
  36	    optimized.extend(fused);
  37	
  38	    // Append whatever is still left unfused
  39	    optimized.extend(unfused);
  40	
  41	    // Re-sort the list, now that the order has been perturbed
  42	    optimized.sort_by_key(|f| f.id);
  43	    optimized
  44	}
  45	
  46	fn apply_optimisation<'a, T: Optimization>(
  47	    optimization: &T,
  48	    filters: Vec<NetworkFilter<'a>>,
  49	) -> (Vec<NetworkFilter<'a>>, Vec<NetworkFilter<'a>>) {
  50	    let (positive, mut negative): (Vec<NetworkFilter<'a>>, Vec<NetworkFilter<'a>>) =
  51	        filters.into_iter().partition_map(|f| {
  52	            if optimization.select(&f) {
  53	                Either::Left(f)
  54	            } else {
  55	                Either::Right(f)
  56	            }
  57	        });
  58	
  59	    let mut to_fuse: HashMap<String, Vec<NetworkFilter<'a>>> =
  60	        HashMap::with_capacity(positive.len());
  61	    positive
  62	        .into_iter()
  63	        .for_each(|f| insert_dup(&mut to_fuse, optimization.group_by_criteria(&f), f));
  64	
  65	    let mut fused = Vec::with_capacity(to_fuse.len());
  66	    for (_, group) in to_fuse {
  67	        if group.len() > 1 {
  68	            // println!("Fusing {} filters together", group.len());
  69	            fused.push(optimization.fusion(group));
  70	        } else {
  71	            group.into_iter().for_each(|f| negative.push(f));
  72	        }
  73	    }
  74	
  75	    fused.shrink_to_fit();
  76	
  77	    (fused, negative)
  78	}
  79	
  80	fn insert_dup<K, V>(map: &mut HashMap<K, Vec<V>>, k: K, v: V)
  81	where
  82	    K: std::cmp::Ord + std::hash::Hash,
  83	{
  84	    map.entry(k).or_default().push(v)
  85	}
  86	
  87	struct SimplePatternGroup {}
  88	
  89	impl Optimization for SimplePatternGroup {
  90	    // Group simple patterns, into a single filter
  91	
  92	    fn fusion<'a>(&self, filters: Vec<NetworkFilter<'a>>) -> NetworkFilter<'a> {
  93	        let base_filter = &filters[0]; // FIXME: can technically panic, if filters list is empty
  94	        let mut filter = base_filter.clone();
  95	
  96	        let is_regex = filters.iter().any(NetworkFilter::is_regex);
  97	        let is_complete_regex = filters.iter().any(|f| f.is_complete_regex());
  98	        filter.mask.set(NetworkFilterMask::IS_REGEX, is_regex);
  99	        filter
 100	            .mask
 101	            .set(NetworkFilterMask::IS_COMPLETE_REGEX, is_complete_regex);
 102	
 103	        let combined_raw_line = filters
 104	            .iter()
 105	            .filter_map(|f| f.raw_line.as_deref())
 106	            .join(" <+> ");
 107	        if !combined_raw_line.is_empty() {
 108	            filter.raw_line = Some(Cow::Owned(combined_raw_line));
 109	        }
 110	
 111	        // if any filter is empty (meaning matches anything), the entire combiation matches anything
 112	        if filters
 113	            .iter()
 114	            .any(|f| matches!(f.filter, FilterPart::Empty))
 115	        {
 116	            filter.filter = FilterPart::Empty;
 117	        } else {
 118	            let mut flat_patterns: Vec<Cow<'a, str>> = Vec::with_capacity(filters.len());
 119	            for f in filters {
 120	                match f.filter {
 121	                    FilterPart::Empty => (),
 122	                    FilterPart::Simple(s) => flat_patterns.push(s),
 123	                    FilterPart::AnyOf(s) => flat_patterns.extend(s),
 124	                }
 125	            }
 126	
 127	            if flat_patterns.is_empty() {
 128	                filter.filter = FilterPart::Empty;
 129	            } else if flat_patterns.len() == 1 {
 130	                filter.filter = FilterPart::Simple(flat_patterns.into_iter().next().unwrap())
 131	            } else {
 132	                filter.filter = FilterPart::AnyOf(flat_patterns)
 133	            }
 134	        }
 135	
 136	        filter
 137	    }
 138	
 139	    fn group_by_criteria(&self, filter: &NetworkFilter<'_>) -> String {
 140	        format!("{:b}:{:?}", filter.mask, filter.is_complete_regex())
 141	    }
 142	    fn select(&self, filter: &NetworkFilter<'_>) -> bool {
 143	        is_filter_optimizable_by_patterns(filter)
 144	    }
 145	}
 146	
```

### 9) Network list lookup order and check/check_all semantics
`src/network_filter_list.rs` lines 68-225:
```rust
  68	    fn is_empty(&self) -> bool {
  69	        self.list.filter_map_index().is_empty()
  70	            && self.list.opt_domains_map_index().is_empty()
  71	            && self.list.opt_to_domains_map_index().is_empty()
  72	    }
  73	
  74	    /// Returns the first found filter, if any, that matches the given request. The backing storage
  75	    /// has a non-deterministic order, so this should be used for any category of filters where a
  76	    /// match from each would be functionally equivalent. For example, if two different exception
  77	    /// filters match a certain request, it doesn't matter _which_ one is matched - the request
  78	    /// will be excepted either way.
  79	    pub fn check(
  80	        &self,
  81	        request: &Request,
  82	        active_tags: &HashSet<String>,
  83	        regex_manager: &mut RegexManager,
  84	    ) -> Option<CheckResult> {
  85	        if self.is_empty() {
  86	            return None;
  87	        }
  88	
  89	        let mut found = None;
  90	        self.match_filters(
  91	            &self.get_opt_domains_map(),
  92	            request.source_hostname_hashes.as_deref().unwrap_or(&[]),
  93	            request,
  94	            active_tags,
  95	            regex_manager,
  96	            |result| {
  97	                found = Some(result);
  98	                true
  99	            },
 100	        );
 101	
 102	        if found.is_some() {
 103	            return found;
 104	        }
 105	
 106	        self.match_filters(
 107	            &self.get_opt_to_domains_map(),
 108	            request.hostname_hashes.as_deref().unwrap_or(&[]),
 109	            request,
 110	            active_tags,
 111	            regex_manager,
 112	            |result| {
 113	                found = Some(result);
 114	                true
 115	            },
 116	        );
 117	
 118	        if found.is_some() {
 119	            return found;
 120	        }
 121	
 122	        // Pattern / hostname / catch-all / fallback buckets. Check only for URL tokens.
 123	        self.match_filters(
 124	            &self.get_filter_map(),
 125	            &request.request_tokens,
 126	            request,
 127	            active_tags,
 128	            regex_manager,
 129	            |result| {
 130	                found = Some(result);
 131	                true
 132	            },
 133	        );
 134	
 135	        found
 136	    }
 137	
 138	    /// Returns _all_ filters that match the given request. This should be used for any category of
 139	    /// filters where a match from each may carry unique information. For example, if two different
 140	    /// `$csp` filters match a certain request, they may each carry a distinct CSP directive, and
 141	    /// each directive should be combined for the final result.
 142	    pub fn check_all(
 143	        &self,
 144	        request: &Request,
 145	        active_tags: &HashSet<String>,
 146	        regex_manager: &mut RegexManager,
 147	    ) -> Vec<CheckResult> {
 148	        let mut filters: Vec<CheckResult> = vec![];
 149	
 150	        if self.is_empty() {
 151	            return filters;
 152	        }
 153	
 154	        self.match_filters(
 155	            &self.get_opt_domains_map(),
 156	            request.source_hostname_hashes.as_deref().unwrap_or(&[]),
 157	            request,
 158	            active_tags,
 159	            regex_manager,
 160	            |result| {
 161	                filters.push(result);
 162	                false
 163	            },
 164	        );
 165	
 166	        self.match_filters(
 167	            &self.get_opt_to_domains_map(),
 168	            request.hostname_hashes.as_deref().unwrap_or(&[]),
 169	            request,
 170	            active_tags,
 171	            regex_manager,
 172	            |result| {
 173	                filters.push(result);
 174	                false
 175	            },
 176	        );
 177	
 178	        self.match_filters(
 179	            &self.get_filter_map(),
 180	            &request.request_tokens,
 181	            request,
 182	            active_tags,
 183	            regex_manager,
 184	            |result| {
 185	                filters.push(result);
 186	                false
 187	            },
 188	        );
 189	
 190	        filters
 191	    }
 192	
 193	    /// Invokes `on_match` for each matching filter. Returns `true` if `on_match` requested an early
 194	    /// stop by returning `true`.
 195	    fn match_filters(
 196	        &self,
 197	        filter_map: &FlatNetworkFilterMap<'_>,
 198	        tokens: &[Hash],
 199	        request: &Request,
 200	        active_tags: &HashSet<String>,
 201	        regex_manager: &mut RegexManager,
 202	        mut on_match: impl FnMut(CheckResult) -> bool,
 203	    ) -> bool {
 204	        for token in tokens {
 205	            if let Some(iter) = filter_map.get(to_short_hash(*token)) {
 206	                for fb_filter in iter {
 207	                    let filter = FlatNetworkFilter::new(&fb_filter, self.filter_data_context);
 208	
 209	                    // if matched, also needs to be tagged with an active tag (or not tagged at all)
 210	                    if filter.matches(request, regex_manager)
 211	                        && filter.tag().is_none_or(|t| active_tags.contains(t))
 212	                        && on_match(CheckResult {
 213	                            filter_mask: filter.mask,
 214	                            modifier_option: filter.modifier_option(),
 215	                            debug_data: filter.get_rule_debug_info(),
 216	                        })
 217	                    {
 218	                        return true;
 219	                    }
 220	                }
 221	            }
 222	        }
 223	        false
 224	    }
 225	}
```

### 10) Flat filter match preconditions (options, $domain/$from, $to gated by HAS_TO_OPTION)
`src/filters/fb_network.rs` lines 260-315:
```rust
 260	    #[inline]
 261	    fn has_flag(&self, v: NetworkFilterMask) -> bool {
 262	        self.mask.contains(v)
 263	    }
 264	}
 265	
 266	impl NetworkMatchable for FlatNetworkFilter<'_> {
 267	    fn matches(&self, request: &Request, regex_manager: &mut RegexManager) -> bool {
 268	        use crate::filters::network_matchers::{
 269	            check_excluded_domains_mapped, check_included_domains_mapped, check_options,
 270	            check_pattern,
 271	        };
 272	        if !check_options(self.mask, request) {
 273	            return false;
 274	        }
 275	        if !check_included_domains_mapped(
 276	            self.include_domains(),
 277	            request.source_hostname_hashes.as_deref(),
 278	            &self.filter_data_context.unique_domains_hashes_map,
 279	        ) {
 280	            return false;
 281	        }
 282	        if !check_excluded_domains_mapped(
 283	            self.exclude_domains(),
 284	            request.source_hostname_hashes.as_deref(),
 285	            &self.filter_data_context.unique_domains_hashes_map,
 286	        ) {
 287	            return false;
 288	        }
 289	        // `$to=` is rare: avoid reading the optional flatbuffer fields unless the filter has it.
 290	        if self.mask.contains(NetworkFilterMask::HAS_TO_OPTION) {
 291	            if !check_included_domains_mapped(
 292	                self.include_to_domains(),
 293	                request.hostname_hashes.as_deref(),
 294	                &self.filter_data_context.unique_domains_hashes_map,
 295	            ) {
 296	                return false;
 297	            }
 298	            if !check_excluded_domains_mapped(
 299	                self.exclude_to_domains(),
 300	                request.hostname_hashes.as_deref(),
 301	                &self.filter_data_context.unique_domains_hashes_map,
 302	            ) {
 303	                return false;
 304	            }
 305	        }
 306	        check_pattern(
 307	            self.mask,
 308	            self.patterns().iter(),
 309	            self.hostname(),
 310	            self.key,
 311	            request,
 312	            regex_manager,
 313	        )
 314	    }
 315	}
```

### 11) Pattern/anchor/regex/domain matching semantics
`src/filters/network_matchers.rs` lines 26-75, 360-464:
```rust
  26	fn is_anchored_by_hostname(
  27	    filter_hostname: &str,
  28	    hostname: &str,
  29	    wildcard_filter_hostname: bool,
  30	) -> bool {
  31	    let filter_hostname_len = filter_hostname.len();
  32	    // Corner-case, if `filterHostname` is empty, then it's a match
  33	    if filter_hostname_len == 0 {
  34	        return true;
  35	    }
  36	    let hostname_len = hostname.len();
  37	
  38	    if filter_hostname_len > hostname_len {
  39	        // `filterHostname` cannot be longer than actual hostname
  40	        false
  41	    } else if filter_hostname_len == hostname_len {
  42	        // If they have the same len(), they should be equal
  43	        filter_hostname == hostname
  44	    } else if let Some(match_index) = memmem::find(hostname.as_bytes(), filter_hostname.as_bytes())
  45	    {
  46	        if match_index == 0 {
  47	            // `filter_hostname` is a prefix of `hostname` and needs to match full a label.
  48	            //
  49	            // Examples (filter_hostname, hostname):
  50	            //   * (foo, foo.com)
  51	            //   * (sub.foo, sub.foo.com)
  52	            wildcard_filter_hostname
  53	                || filter_hostname.ends_with('.')
  54	                || hostname[filter_hostname_len..].starts_with('.')
  55	        } else if match_index == hostname_len - filter_hostname_len {
  56	            // `filter_hostname` is a suffix of `hostname`.
  57	            //
  58	            // Examples (filter_hostname, hostname):
  59	            //    * (foo.com, sub.foo.com)
  60	            //    * (com, foo.com)
  61	            filter_hostname.starts_with('.') || hostname[match_index - 1..].starts_with('.')
  62	        } else {
  63	            // `filter_hostname` is infix of `hostname` and needs match full labels
  64	            (wildcard_filter_hostname
  65	                || filter_hostname.ends_with('.')
  66	                || hostname[match_index + filter_hostname_len..].starts_with('.'))
  67	                && (filter_hostname.starts_with('.')
  68	                    || hostname[match_index - 1..].starts_with('.'))
  69	        }
  70	    } else {
  71	        // No match
  72	        false
  73	    }
  74	}
  75	
```
```rust
 360	/// Efficiently checks if a certain network filter matches against a network
 361	/// request.
 362	pub fn check_pattern<'a, FiltersIter>(
 363	    mask: NetworkFilterMask,
 364	    filters: FiltersIter,
 365	    hostname: Option<&'a str>,
 366	    key: u64,
 367	    request: &request::Request,
 368	    regex_manager: &mut RegexManager,
 369	) -> bool
 370	where
 371	    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
 372	{
 373	    if mask.is_hostname_anchor() {
 374	        if mask.is_regex() {
 375	            check_pattern_hostname_anchor_regex_filter(
 376	                mask,
 377	                filters,
 378	                hostname,
 379	                key,
 380	                request,
 381	                regex_manager,
 382	            )
 383	        } else if mask.is_right_anchor() && mask.is_left_anchor() {
 384	            check_pattern_hostname_left_right_anchor_filter(mask, filters, hostname, request)
 385	        } else if mask.is_right_anchor() {
 386	            check_pattern_hostname_right_anchor_filter(mask, filters, hostname, request)
 387	        } else if mask.is_left_anchor() {
 388	            check_pattern_hostname_left_anchor_filter(mask, filters, hostname, request)
 389	        } else {
 390	            check_pattern_hostname_anchor_filter(mask, filters, hostname, request)
 391	        }
 392	    } else if mask.is_regex() || mask.is_complete_regex() {
 393	        check_pattern_regex_filter(mask, filters, key, request, regex_manager)
 394	    } else if mask.is_left_anchor() && mask.is_right_anchor() {
 395	        check_pattern_left_right_anchor_filter(mask, filters, request)
 396	    } else if mask.is_left_anchor() {
 397	        check_pattern_left_anchor_filter(mask, filters, request)
 398	    } else if mask.is_right_anchor() {
 399	        check_pattern_right_anchor_filter(mask, filters, request)
 400	    } else {
 401	        check_pattern_plain_filter_filter(mask, filters, request)
 402	    }
 403	}
 404	
 405	#[inline]
 406	pub fn check_options(mask: NetworkFilterMask, request: &request::Request) -> bool {
 407	    // We first check requests based on type, protocol and party. This is really
 408	    // cheap and should be done first.
 409	    mask.check_cpt_allowed(&request.request_type)
 410	        && (mask.first_party() || request.is_third_party)
 411	        && (mask.third_party() || !request.is_third_party)
 412	        && (!request.is_https || mask.for_https())
 413	        && (!request.is_http || mask.for_http())
 414	        && NetworkFilterMask::check_method_allowed(mask, request.method.as_ref())
 415	}
 416	
 417	#[inline]
 418	pub fn check_included_domains_mapped(
 419	    opt_domains: Option<&[u32]>,
 420	    hostname_hashes: Option<&[Hash]>,
 421	    mapping: &HashMap<Hash, u32>,
 422	) -> bool {
 423	    // Hostname must be among these domains to match
 424	    if let Some(included_domains) = opt_domains.as_ref() {
 425	        if let Some(hashes) = hostname_hashes {
 426	            if hashes.iter().all(|h| {
 427	                mapping
 428	                    .get(h)
 429	                    .is_none_or(|index| !utils::bin_lookup(included_domains, *index))
 430	            }) {
 431	                return false;
 432	            }
 433	        } else {
 434	            // If there are domain restrictions but no hostname, we can't apply the rule
 435	            return false;
 436	        }
 437	    }
 438	    true
 439	}
 440	
 441	#[inline]
 442	pub fn check_excluded_domains_mapped(
 443	    opt_not_domains: Option<&[u32]>,
 444	    hostname_hashes: Option<&[Hash]>,
 445	    mapping: &HashMap<Hash, u32>,
 446	) -> bool {
 447	    if let Some(excluded_domains) = opt_not_domains.as_ref() {
 448	        if let Some(hashes) = hostname_hashes {
 449	            if hashes.iter().any(|h| {
 450	                mapping
 451	                    .get(h)
 452	                    .is_some_and(|index| utils::bin_lookup(excluded_domains, *index))
 453	            }) {
 454	                return false;
 455	            }
 456	        } else {
 457	            // If there are domain restrictions but no hostname
 458	            // (i.e. about:blank for source), apply the rule anyway.
 459	            return true;
 460	        }
 461	    }
 462	
 463	    true
 464	}
```

### 12) Blocker decision order/tuple, redirect priority, removeparam, CSP
`src/blocker.rs` lines 18-68, 176-310, 312-450:
```rust
  18	/// Describes how a particular network request should be handled.
  19	#[derive(Debug, Serialize, Default)]
  20	pub struct BlockerResult {
  21	    /// Represents any matched blocking rule.
  22	    /// If you just need to check whether or not to block the request, use
  23	    /// [BlockerResult::should_block].
  24	    ///
  25	    /// If `Some`, the request should be blocked, but this may be invalidated
  26	    /// if an exception was also matched.
  27	    ///
  28	    /// If debugging was _not_ enabled (see [`crate::FilterSet::new`]), rule
  29	    /// info will be limited.
  30	    pub filter: Option<FilterRuleDebugInfo>,
  31	    /// Represents any matched exception rule.
  32	    /// If `Some`, this means that there was a match, but the request should
  33	    /// _not_ be blocked.
  34	    ///
  35	    /// If debugging was _not_ enabled (see [`crate::FilterSet::new`]), rule
  36	    /// info will be limited.
  37	    pub exception: Option<FilterRuleDebugInfo>,
  38	    /// Important is used to signal that a rule with the `important` option
  39	    /// matched. An `important` match means that exceptions should not apply
  40	    /// and no further checking is neccesary--the request should be blocked
  41	    /// (empty body or cancelled).
  42	    ///
  43	    /// Brave Browser keeps multiple instances of [`Blocker`], so `important`
  44	    /// here is used to correct behaviour between them: checking should stop
  45	    /// instead of moving to the next instance iff an `important` rule matched.
  46	    pub important: bool,
  47	    /// Specifies what to load instead of the original request, rather than
  48	    /// just blocking it outright. This can come from a filter with a `redirect`
  49	    /// or `redirect-rule` option. If present, the field will contain the body
  50	    /// of the redirect to be injected.
  51	    ///
  52	    /// Note that the presence of a redirect does _not_ imply that the request
  53	    /// should be blocked. The `redirect-rule` option can produce a redirection
  54	    /// that's only applied if another blocking filter matches a request.
  55	    pub redirect: Option<String>,
  56	    /// `removeparam` may remove URL parameters. If the original request URL was
  57	    /// modified at all, the new version will be here. This should be used
  58	    /// as long as the request is not blocked.
  59	    pub rewritten_url: Option<String>,
  60	}
  61	
  62	impl BlockerResult {
  63	    /// Should the request be blocked?
  64	    pub fn should_block(&self) -> bool {
  65	        self.important || (self.filter.is_some() && self.exception.is_none())
  66	    }
  67	}
  68	
```
```rust
 176	    pub fn check_parameterised(
 177	        &self,
 178	        request: &Request,
 179	        resources: &ResourceStorage,
 180	        matched_rule: bool,
 181	        force_check_exceptions: bool,
 182	    ) -> BlockerResult {
 183	        let mut regex_manager = self.borrow_regex_manager();
 184	        if !request.is_supported {
 185	            return BlockerResult::default();
 186	        }
 187	
 188	        // Check the filters in the following order:
 189	        // 1. $important (not subject to exceptions)
 190	        // 2. redirection ($redirect=resource)
 191	        // 3. normal filters - if no match by then
 192	        // 4. exceptions - if any non-important match of forced
 193	
 194	        // Always check important filters
 195	        let important_filter = self
 196	            .importants()
 197	            .check(request, get_no_tags(), &mut regex_manager);
 198	
 199	        // only check the rest of the rules if not previously matched
 200	        let filter = if important_filter.is_none() && !matched_rule {
 201	            self.tagged_filters_all()
 202	                .check(request, &self.tags_enabled, &mut regex_manager)
 203	                .or_else(|| {
 204	                    self.filters()
 205	                        .check(request, get_no_tags(), &mut regex_manager)
 206	                })
 207	        } else {
 208	            important_filter
 209	        };
 210	
 211	        let exception = match filter.as_ref() {
 212	            // if no other rule matches, only check exceptions if forced to
 213	            None if matched_rule || force_check_exceptions => {
 214	                self.exceptions()
 215	                    .check(request, &self.tags_enabled, &mut regex_manager)
 216	            }
 217	            None => None,
 218	            // If matched an important filter, exceptions don't atter
 219	            Some(f) if f.filter_mask.is_important() => None,
 220	            Some(_) => self
 221	                .exceptions()
 222	                .check(request, &self.tags_enabled, &mut regex_manager),
 223	        };
 224	
 225	        let redirect_filters =
 226	            self.redirects()
 227	                .check_all(request, get_no_tags(), regex_manager.deref_mut());
 228	
 229	        // Extract the highest priority redirect directive.
 230	        // 1. Exceptions - can bail immediately if found
 231	        // 2. Find highest priority non-exception redirect
 232	        let redirect_resource = {
 233	            let mut exceptions = vec![];
 234	            for redirect_filter in redirect_filters.iter() {
 235	                if redirect_filter.filter_mask.is_exception()
 236	                    && let Some(redirect) = redirect_filter.modifier_option.as_ref()
 237	                {
 238	                    exceptions.push(redirect);
 239	                }
 240	            }
 241	            let mut resource_and_priority = None;
 242	            for redirect_filter in redirect_filters.iter() {
 243	                if !redirect_filter.filter_mask.is_exception()
 244	                    && let Some(redirect) = redirect_filter.modifier_option.as_ref()
 245	                    && !exceptions.contains(&redirect)
 246	                {
 247	                    // parse redirect + priority
 248	                    let (resource, priority) =
 249	                        if let Some(idx) = find_char_reverse(b':', redirect.as_bytes()) {
 250	                            let priority_str = &redirect[idx + 1..];
 251	                            let resource = &redirect[..idx];
 252	                            if let Ok(priority) = priority_str.parse::<i32>() {
 253	                                (resource, priority)
 254	                            } else {
 255	                                (&redirect[..], 0)
 256	                            }
 257	                        } else {
 258	                            (&redirect[..], 0)
 259	                        };
 260	                    if let Some((_, p1)) = resource_and_priority {
 261	                        if priority > p1 {
 262	                            resource_and_priority = Some((resource, priority));
 263	                        }
 264	                    } else {
 265	                        resource_and_priority = Some((resource, priority));
 266	                    }
 267	                }
 268	            }
 269	            resource_and_priority.map(|(r, _)| r)
 270	        };
 271	
 272	        let redirect: Option<String> = redirect_resource.and_then(|resource_name| {
 273	            resources.get_redirect_resource(resource_name).or({
 274	                // It's acceptable to pass no redirection if no matching resource is loaded.
 275	                // TODO - it may be useful to return a status flag to indicate that this occurred.
 276	                #[cfg(test)]
 277	                eprintln!("Matched rule with redirect option but did not find corresponding resource to send");
 278	                None
 279	            })
 280	        });
 281	
 282	        let important = filter.is_some()
 283	            && filter
 284	                .as_ref()
 285	                .map(|f| f.filter_mask.is_important())
 286	                .unwrap_or_else(|| false);
 287	
 288	        let rewritten_url = if important {
 289	            None
 290	        } else {
 291	            Self::apply_removeparam(&self.removeparam(), request, regex_manager.deref_mut())
 292	        };
 293	
 294	        // If something has already matched before but we don't know what, still return a match
 295	        let fallback_match = if matched_rule {
 296	            Some(FilterRuleDebugInfo::default())
 297	        } else {
 298	            None
 299	        };
 300	
 301	        BlockerResult {
 302	            filter: filter
 303	                .map(|f| f.debug_data.unwrap_or(FilterRuleDebugInfo::default()))
 304	                .or(fallback_match),
 305	            exception: exception.map(|f| f.debug_data.unwrap_or(FilterRuleDebugInfo::default())),
 306	            important,
 307	            redirect,
 308	            rewritten_url,
 309	        }
 310	    }
```
```rust
 312	    fn apply_removeparam(
 313	        removeparam_filters: &NetworkFilterList,
 314	        request: &Request,
 315	        regex_manager: &mut RegexManager,
 316	    ) -> Option<String> {
 317	        /// Represents an `&`-separated argument from a URL query parameter string
 318	        enum QParam<'a> {
 319	            /// Just a key, e.g. `...&key&...`
 320	            KeyOnly(&'a str),
 321	            /// Key-value pair separated by an equal sign, e.g. `...&key=value&...`
 322	            KeyValue(&'a str, &'a str),
 323	        }
 324	
 325	        impl std::fmt::Display for QParam<'_> {
 326	            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
 327	                match self {
 328	                    Self::KeyOnly(k) => write!(f, "{k}"),
 329	                    Self::KeyValue(k, v) => write!(f, "{k}={v}"),
 330	                }
 331	            }
 332	        }
 333	
 334	        let url = &request.original_url;
 335	        // Only check for removeparam if there's a query string in the request URL
 336	        if let Some(i) = find_char(b'?', url.as_bytes()) {
 337	            // String indexing safety: indices come from `.len()` or `find_char` on individual ASCII
 338	            // characters (1 byte each), some plus 1.
 339	            let params_start = i + 1;
 340	            let hash_index = if let Some(j) = find_char(b'#', &url.as_bytes()[params_start..]) {
 341	                params_start + j
 342	            } else {
 343	                url.len()
 344	            };
 345	            let qparams = &url[params_start..hash_index];
 346	            let mut params: Vec<(QParam, bool)> = qparams
 347	                .split('&')
 348	                .map(|pair| {
 349	                    if let Some((k, v)) = pair.split_once('=') {
 350	                        QParam::KeyValue(k, v)
 351	                    } else {
 352	                        QParam::KeyOnly(pair)
 353	                    }
 354	                })
 355	                .map(|param| (param, true))
 356	                .collect();
 357	
 358	            let filters = removeparam_filters.check_all(request, get_no_tags(), regex_manager);
 359	            let mut rewrite = false;
 360	            for removeparam_filter in filters {
 361	                if let Some(removeparam) = &removeparam_filter.modifier_option {
 362	                    params.iter_mut().for_each(|(param, include)| {
 363	                        if let QParam::KeyValue(k, v) = param
 364	                            && !v.is_empty()
 365	                            && k == removeparam
 366	                        {
 367	                            *include = false;
 368	                            rewrite = true;
 369	                        }
 370	                    });
 371	                }
 372	            }
 373	            if rewrite {
 374	                let p = itertools::join(
 375	                    params
 376	                        .into_iter()
 377	                        .filter(|(_, include)| *include)
 378	                        .map(|(param, _)| param),
 379	                    "&",
 380	                );
 381	                let new_param_str = if p.is_empty() {
 382	                    String::from("")
 383	                } else {
 384	                    format!("?{p}")
 385	                };
 386	                Some(format!(
 387	                    "{}{}{}",
 388	                    &url[0..i],
 389	                    new_param_str,
 390	                    &url[hash_index..]
 391	                ))
 392	            } else {
 393	                None
 394	            }
 395	        } else {
 396	            None
 397	        }
 398	    }
 399	
 400	    /// Given a "main_frame" or "subdocument" request, check if some content security policies
 401	    /// should be injected in the page.
 402	    pub fn get_csp_directives(&self, request: &Request) -> Option<String> {
 403	        use crate::request::RequestType;
 404	
 405	        if request.request_type != RequestType::Document
 406	            && request.request_type != RequestType::Subdocument
 407	        {
 408	            return None;
 409	        }
 410	
 411	        let mut regex_manager = self.borrow_regex_manager();
 412	        let filters = self
 413	            .csp()
 414	            .check_all(request, &self.tags_enabled, &mut regex_manager);
 415	
 416	        if filters.is_empty() {
 417	            return None;
 418	        }
 419	
 420	        let mut disabled_directives: HashSet<&str> = HashSet::new();
 421	        let mut enabled_directives: HashSet<&str> = HashSet::new();
 422	
 423	        for filter in filters.iter() {
 424	            if filter.filter_mask.is_exception() {
 425	                if let Some(csp_directive) = &filter.modifier_option {
 426	                    disabled_directives.insert(csp_directive);
 427	                } else {
 428	                    // Exception filters with empty `csp` options will disable all CSP
 429	                    // injections for matching pages.
 430	                    return None;
 431	                }
 432	            } else {
 433	                if let Some(csp_directive) = &filter.modifier_option {
 434	                    enabled_directives.insert(csp_directive);
 435	                }
 436	            }
 437	        }
 438	
 439	        let mut remaining_directives = enabled_directives.difference(&disabled_directives);
 440	
 441	        let mut merged = String::from(*remaining_directives.next()?);
 442	
 443	        remaining_directives.for_each(|directive| {
 444	            merged.push(',');
 445	            merged.push_str(directive);
 446	        });
 447	
 448	        Some(merged)
 449	    }
 450	
```

### 13) Engine public decision/CSP surface
`src/engine.rs` lines 250-289:
```rust
 250	    }
 251	
 252	    /// Check if a request for a network resource from `url`, of type `request_type`, initiated by
 253	    /// `source_url`, should be blocked.
 254	    pub fn check_network_request(&self, request: &Request) -> BlockerResult {
 255	        self.blocker.check(request, &self.resources)
 256	    }
 257	
 258	    #[cfg(test)]
 259	    pub(crate) fn check_network_request_exceptions(&self, request: &Request) -> bool {
 260	        self.blocker.check_exceptions(request)
 261	    }
 262	
 263	    /// Like [Self::check_network_request], but with extra options.
 264	    ///
 265	    /// - `previously_matched_rule` can assume the existence of a blocking rule, which would skip
 266	    ///   checking for other blocking rules and immediately look for matching exceptions.
 267	    /// - `force_check_exceptions` can force the engine to _always_ look for and report matching
 268	    ///   exceptions, even if no blocking rule exists.
 269	    pub fn check_network_request_subset(
 270	        &self,
 271	        request: &Request,
 272	        previously_matched_rule: bool,
 273	        force_check_exceptions: bool,
 274	    ) -> BlockerResult {
 275	        self.blocker.check_parameterised(
 276	            request,
 277	            &self.resources,
 278	            previously_matched_rule,
 279	            force_check_exceptions,
 280	        )
 281	    }
 282	
 283	    /// Returns a string containing any additional CSP directives that should be added to this
 284	    /// request's response. Only applies to document and subdocument requests.
 285	    ///
 286	    /// If multiple policies are present from different rules, they will be joined by commas.
 287	    pub fn get_csp_directives(&self, request: &Request) -> Option<String> {
 288	        self.blocker.get_csp_directives(request)
 289	    }
```

### 14) Flatbuffer schema / size-bearing fields
`src/flatbuffers/fb_network_filter.fbs` lines 1-156:
```rust
   1	// IMPORTANT NOTE: In case of breaking changes increase ADBLOCK_RUST_DAT_VERSION
   2	// This helps to speed up browser startup process after the update.
   3	//
   4	// To build *_generated.rs run:
   5	// 1. flatc --rust --gen-object-api -o src/flatbuffers/ src/flatbuffers/fb_network_filter.fbs
   6	// 2. cargo fmt
   7	namespace fb;
   8	
   9	table NetworkFilter {
  10	  // NetworkFilterMask (network.rs).
  11	  // Default = DEFAULT_OPTIONS | IS_HOSTNAME_ANCHOR | IS_RIGHT_ANCHOR | FROM_DOCUMENT
  12	  // (the most common mask, covering ~50% of filters).
  13	  mask: uint32 = 540221439;  // 0x20331FFF
  14	
  15	  /// These arrays contain sorted (ascending) indices in the |unique_domains_hashes|
  16	  /// instead of the hashes themselves. This approach saves memory, as there
  17	  /// typically aren’t many unique hashes
  18	  opt_domains: [uint32];
  19	  opt_not_domains: [uint32];
  20	
  21	  /// Destination hostname restrictions from `$to=`.
  22	  /// Storage mirrors |opt_domains| and |opt_not_domains|.
  23	  opt_to_domains: [uint32];
  24	  opt_not_to_domains: [uint32];
  25	
  26	  // A union-like storage for pattern. Prefer |single_pattern| where
  27	  // possible for performance concerns.
  28	  single_pattern: string;
  29	  multi_patterns: [string];
  30	
  31	  modifier_option: string;
  32	  hostname: string;
  33	
  34	  tag: string;
  35	
  36	  // Debug mode only
  37	  raw_line: string;
  38	  source_index: uint32 = 4294967295; // 0xFFFFFFFF
  39	  line_number: uint32 = 4294967295;  // 0xFFFFFFFF
  40	}
  41	
  42	table NetworkFilterList {
  43	  /// Pattern / hostname / catch-all token buckets.
  44	  filter_map_index: [uint32] (required);
  45	  filter_map_values: [NetworkFilter] (required);
  46	
  47	  /// `$domain=` / `$from=` token buckets.
  48	  opt_domains_map_index: [uint32] (required);
  49	  opt_domains_map_values: [NetworkFilter] (required);
  50	
  51	  /// `$to=` token buckets.
  52	  opt_to_domains_map_index: [uint32] (required);
  53	  opt_to_domains_map_values: [NetworkFilter] (required);
  54	}
  55	
  56	/// A table to store the most host-specific cosmetic rules.
  57	/// Although, the most common kind of rule (see hostname_inject_script_*
  58	/// and hostname_hide_*) are stored separately to save memory.
  59	table HostnameSpecificRules {
  60	  /// Simple hide exception rules, e.g. `example.com#@#.ad`.
  61	  /// The content is the rule's CSS selector.
  62	  unhide: [string];
  63	
  64	  /// Rules to except a scriptlet to inject along with any arguments, e.g.
  65	  /// `example.com#@#+js(acis, Number.isNan)`.
  66	  /// The content is the contents of the `+js(...)` syntax construct.
  67	  /// In practice, these rules are extremely rare in filter lists.
  68	  uninject_script: [string];
  69	
  70	  /// Procedural filters and/or filters with a [`CosmeticFilterAction`].
  71	  /// Each is a [`ProceduralOrActionFilter`] struct serialized as JSON.
  72	  procedural_action: [string];
  73	
  74	  /// Exceptions for procedural filters and/or filters with a [`CosmeticFilterAction`].
  75	  /// Each is a [`ProceduralOrActionFilter`] struct serialized as JSON.
  76	  procedural_action_exception: [string];
  77	}
  78	
  79	table StringVector {
  80	  data: [string] (required);
  81	}
  82	
  83	/// A table to store cosmetic filter rules (including supported structures).
  84	table CosmeticFilters {
  85	  /// Rules that are just the CSS class of an element to be hidden on all sites, e.g. `##.ad`.
  86	  /// Stored as a flat_set.
  87	  simple_class_rules: [string] (required);
  88	
  89	  /// Rules that are just the CSS id of an element to be hidden on all sites, e.g. `###banner`.
  90	  /// Stored as a flat_set.
  91	  simple_id_rules: [string] (required);
  92	
  93	  /// Rules that are the CSS selector of an element to be hidden on all sites that do not fit
  94	  /// into any of the class or id buckets, e.g. `##a[href="https://malware.com"]`
  95	  /// Stored as a flat_set.
  96	  misc_generic_selectors: [string] (required);
  97	
  98	  /// Rules that are the CSS selector of an element to be hidden on all sites, starting with a
  99	  /// class, e.g. `##.ad image`.
 100	  /// Stored as a multi-map `hostname_hash` => `selector`
 101	  complex_class_rules_index: [string] (required);
 102	  complex_class_rules_values: [StringVector] (required);
 103	
 104	  /// Rules that are the CSS selector of an element to be hidden on all sites, starting with an
 105	  /// id, e.g. `###banner > .text a`.
 106	  /// Stored as a multi-map `hostname_hash` => `selector`
 107	  complex_id_rules_index: [string] (required);
 108	  complex_id_rules_values: [StringVector] (required);
 109	
 110	  /// Simple hostname-specific hide rules, e.g. `example.com##.ad`.
 111	  /// Stored as a multi-map `hostname_hash` => `selector`.
 112	  /// Doesn't belong to HostnameSpecificRules for performance reasons.
 113	  hostname_hide_index: [uint64] (required);
 114	  hostname_hide_values: [string] (required);
 115	
 116	  /// Rules with a scriptlet to inject along with any arguments, e.g.
 117	  /// `example.com##+js(acis, Number.isNan)`.
 118	  /// Stored as a multi-map `hostname_hash` => `script_plus_permission_byte`
 119	  /// The content is the contents of the `+js(...)` syntax construct plus
 120	  /// last byte stores permission to save memory.
 121	  /// Doesn't belong to HostnameSpecificRules for performance reasons.
 122	  hostname_inject_script_index: [uint64] (required);
 123	  hostname_inject_script_values: [string] (required);
 124	
 125	  /// A map to store the other host-specific cosmetic rules.
 126	  hostname_index: [uint64] (required);
 127	  hostname_values: [HostnameSpecificRules] (required);
 128	}
 129	
 130	table SourceInfo {
 131	  title: string;
 132	  homepage: string;
 133	  network_filter_count: int32;
 134	  cosmetic_filter_count: int32;
 135	  parse_error: int32;
 136	  invalid_lines: [string];
 137	}
 138	
 139	/// A root type containing a serialized Engine.
 140	table Engine {
 141	  /// Contains several NetworkFilterList matching to different kinds of lists.
 142	  /// The indexes are matching NetworkFilterListId.
 143	  /// The size must be NetworkFilterListId::Size.
 144	  network_rules: [NetworkFilterList] (required);
 145	
 146	  /// Contains hashes for opt_(not)_domains. See opt_domains for details.
 147	  unique_domains_hashes: [uint64] (required);
 148	
 149	  cosmetic_filters: CosmeticFilters (required);
 150	
 151	  debug: bool;
 152	
 153	  source_info: [SourceInfo] (required);
 154	}
 155	
 156	root_type Engine;
```

### 15) Request/request-type surface relevant to option semantics
`src/request.rs` lines 40-120:
```rust
  40	/// The type of resource requested from the URL endpoint.
  41	#[derive(Clone, PartialEq, Debug)]
  42	pub enum RequestType {
  43	    Beacon,
  44	    Csp,
  45	    Document,
  46	    Dtd,
  47	    Fetch,
  48	    Font,
  49	    Image,
  50	    Media,
  51	    Object,
  52	    Other,
  53	    Ping,
  54	    Script,
  55	    Stylesheet,
  56	    Subdocument,
  57	    Websocket,
  58	    Xlst,
  59	    Xmlhttprequest,
  60	}
  61	
  62	/// Possible failure reasons when creating a [`Request`].
  63	#[derive(Debug, Error, PartialEq)]
  64	pub enum RequestError {
  65	    #[error("hostname parsing failed")]
  66	    HostnameParseError,
  67	    #[error("source hostname parsing failed")]
  68	    SourceHostnameParseError,
  69	    #[error("invalid Unicode provided")]
  70	    UnicodeDecodingError,
  71	}
  72	
  73	fn cpt_match_type(cpt: &str) -> RequestType {
  74	    match cpt {
  75	        "beacon" => RequestType::Ping,
  76	        "csp_report" => RequestType::Csp,
  77	        "document" | "main_frame" => RequestType::Document,
  78	        "font" => RequestType::Font,
  79	        "image" | "imageset" => RequestType::Image,
  80	        "media" => RequestType::Media,
  81	        "object" | "object_subrequest" => RequestType::Object,
  82	        "ping" => RequestType::Ping,
  83	        "script" => RequestType::Script,
  84	        "stylesheet" => RequestType::Stylesheet,
  85	        "sub_frame" | "subdocument" => RequestType::Subdocument,
  86	        "websocket" => RequestType::Websocket,
  87	        "xhr" | "xmlhttprequest" => RequestType::Xmlhttprequest,
  88	        _ => RequestType::Other,
  89	    }
  90	}
  91	
  92	/// A network [`Request`], used as an interface for network blocking in the [`crate::Engine`].
  93	#[derive(Clone, Debug)]
  94	pub struct Request {
  95	    pub request_type: RequestType,
  96	    pub method: Option<RequestMethod>,
  97	
  98	    pub is_http: bool,
  99	    pub is_https: bool,
 100	    pub is_supported: bool,
 101	    pub is_third_party: bool,
 102	    pub url: String,
 103	    pub hostname: String,
 104	    pub hostname_hashes: Option<Vec<utils::Hash>>,
 105	    pub source_hostname_hashes: Option<Vec<utils::Hash>>,
 106	
 107	    pub(crate) url_lower_cased: String,
 108	    pub(crate) request_tokens: Vec<utils::Hash>,
 109	    pub(crate) original_url: String,
 110	}
 111	
 112	impl Request {
 113	    pub(crate) fn get_url(&self, case_sensitive: bool) -> &str {
 114	        if case_sensitive {
 115	            &self.url
 116	        } else {
 117	            &self.url_lower_cased
 118	        }
 119	    }
 120	
```

### 16) Regex compilation/match-all behavior
`src/regex_manager.rs` lines 69-100, 152-220:
```rust
  69	pub enum CompiledRegex {
  70	    Compiled(BytesRegex),
  71	    CompiledSet(BytesRegexSet),
  72	    MatchAll,
  73	    RegexParsingError(regex::Error),
  74	}
  75	
  76	impl CompiledRegex {
  77	    pub fn is_match(&self, pattern: &str) -> bool {
  78	        match &self {
  79	            CompiledRegex::MatchAll => true, // simple case for matching everything, e.g. for empty filter
  80	            CompiledRegex::RegexParsingError(_e) => false, // no match if regex didn't even compile
  81	            CompiledRegex::Compiled(r) => r.is_match(pattern.as_bytes()),
  82	            CompiledRegex::CompiledSet(r) => {
  83	                // let matches: Vec<_> = r.matches(pattern).into_iter().collect();
  84	                // println!("Matching {} against RegexSet: {:?}", pattern, matches);
  85	                r.is_match(pattern.as_bytes())
  86	            }
  87	        }
  88	    }
  89	}
  90	
  91	impl fmt::Display for CompiledRegex {
  92	    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
  93	        match &self {
  94	            CompiledRegex::MatchAll => write!(f, ".*"), // simple case for matching everything, e.g. for empty filter
  95	            CompiledRegex::RegexParsingError(_e) => write!(f, "ERROR"), // no match if regex didn't even compile
  96	            CompiledRegex::Compiled(r) => write!(f, "{}", r.as_str()),
  97	            CompiledRegex::CompiledSet(r) => write!(f, "{}", r.patterns().join(" | ")),
  98	        }
  99	    }
 100	}
```
```rust
 152	fn make_regexp<'a, FiltersIter>(mask: NetworkFilterMask, filters: FiltersIter) -> CompiledRegex
 153	where
 154	    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
 155	{
 156	    compile_regex(
 157	        filters,
 158	        mask.is_right_anchor(),
 159	        mask.is_left_anchor(),
 160	        mask.is_complete_regex(),
 161	    )
 162	}
 163	
 164	/// Compiles a filter pattern to a regex. This is only performed *lazily* for
 165	/// filters containing at least a * or ^ symbol. Because Regexes are expansive,
 166	/// we try to convert some patterns to plain filters.
 167	#[allow(clippy::trivial_regex)]
 168	pub(crate) fn compile_regex<'a, I>(
 169	    filters: I,
 170	    is_right_anchor: bool,
 171	    is_left_anchor: bool,
 172	    is_complete_regex: bool,
 173	) -> CompiledRegex
 174	where
 175	    I: Iterator<Item = &'a str> + ExactSizeIterator,
 176	{
 177	    // Escape special regex characters: |.$+?{}()[]\
 178	    static SPECIAL_RE: LazyLock<Regex> =
 179	        LazyLock::new(|| Regex::new(r"([\|\.\$\+\?\{\}\(\)\[\]])").unwrap());
 180	    // * can match anything
 181	    static WILDCARD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\*").unwrap());
 182	    // ^ can match any separator or the end of the pattern
 183	    static ANCHOR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\^(.)").unwrap());
 184	    // ^ can match any separator or the end of the pattern
 185	    static ANCHOR_RE_EOL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\^$").unwrap());
 186	
 187	    let mut escaped_patterns = Vec::with_capacity(filters.len());
 188	    for filter_str in filters {
 189	        // If any filter is empty, the entire set matches anything
 190	        if filter_str.is_empty() {
 191	            return CompiledRegex::MatchAll;
 192	        }
 193	        if is_complete_regex {
 194	            // unescape unrecognised escaping sequences, otherwise a normal regex
 195	            let unescaped = filter_str[1..filter_str.len() - 1]
 196	                .replace("\\/", "/")
 197	                .replace("\\:", ":");
 198	
 199	            escaped_patterns.push(unescaped);
 200	        } else {
 201	            let repl = SPECIAL_RE.replace_all(filter_str, "\\$1");
 202	            let repl = WILDCARD_RE.replace_all(&repl, ".*");
 203	            // in adblock rules, '^' is a separator.
 204	            // The separator character is anything but a letter, a digit, or one of the following: _ - . %
 205	            let repl = ANCHOR_RE.replace_all(&repl, "(?:[^\\w\\d\\._%-])$1");
 206	            let repl = ANCHOR_RE_EOL.replace_all(&repl, "(?:[^\\w\\d\\._%-]|$)");
 207	
 208	            // Should match start or end of url
 209	            let left_anchor = if is_left_anchor { "^" } else { "" };
 210	            let right_anchor = if is_right_anchor { "$" } else { "" };
 211	            let filter = format!("{left_anchor}{repl}{right_anchor}");
 212	
 213	            escaped_patterns.push(filter);
 214	        }
 215	    }
 216	
 217	    if escaped_patterns.is_empty() {
 218	        CompiledRegex::MatchAll
 219	    } else if escaped_patterns.len() == 1 {
 220	        let pattern = &escaped_patterns[0];
```

## Notes / limits
- This is source evidence for the pinned version only. No runtime benchmark was executed in this phase.
- Some behavior is inferred only where code is explicit (e.g. HashSet iteration order in CSP merge is structurally nondeterministic). Such inferences are marked in findings.
