//! Security boundary tests for hostname parsing, IDNA normalization, mixed-script protection,
//! bounded list parsing, and strict PSL Formal Algorithm resolution.

use std::io::Cursor;

use laravel_rust_domain_parser_core::{
    Domain, DomainParserError, ERROR_HYPHEN_3_4, LoadPublicSuffixListError, LoadResourceError,
    LoadTopLevelDomainListError, MAX_DNS_DOMAIN_BYTES, MAX_HOST_INPUT_BYTES, ParseLimits,
    REDACTED_INVALID_URI, ResolvedDomain, Rules, Suffix, SyntaxError, TopLevelDomains, cache_key, redact_uri,
    validate_fetch_uri,
};

#[test]
fn rejects_oversized_raw_host_and_dns_wire_length() {
    let huge = format!("{}.com", "a".repeat(MAX_HOST_INPUT_BYTES + 1));
    assert!(matches!(
        Domain::from_idna2008(Some(&huge)),
        Err(SyntaxError::InputTooLong { .. })
    ));

    // 254 ASCII bytes without trailing dot (exceeds 253 DNS max).
    let label50 = "a".repeat(50);
    let over_253 = format!("{label50}.{label50}.{label50}.{label50}.{label50}");
    assert_eq!(over_253.len(), 254);
    assert!(Domain::from_idna2008(Some(&over_253)).is_err());
    assert!(
        Rules::bundled()
            .resolve(Some(&over_253))
            .registrable_domain()
            .value()
            .is_none()
    );

    // Exactly 253 ASCII bytes is accepted (50+1 + 50+1 + 50+1 + 50+1 + 49 = 253).
    let exact_253 = format!("{label50}.{label50}.{label50}.{label50}.{}", "a".repeat(49));
    assert_eq!(exact_253.len(), MAX_DNS_DOMAIN_BYTES);
    assert!(Domain::from_idna2008(Some(&exact_253)).is_ok());

    // 254 ASCII bytes WITH trailing root dot is accepted.
    let exact_253_root = format!("{exact_253}.");
    assert!(Domain::from_idna2008(Some(&exact_253_root)).is_ok());
}

#[test]
fn rejects_invalid_punycode_on_ascii_input() {
    // Invalid ACE / Punycode labels must never pass through unvalidated.
    for bad in ["xn--a-ecp.ru", "xn--9999999999999999999.com", "xn---invalid.com"] {
        assert!(
            Domain::from_idna2008(Some(bad)).is_err(),
            "expected `{bad}` to be rejected"
        );
        let resolved = Rules::bundled().resolve(Some(bad));
        assert!(resolved.value().is_none(), "malformed `{bad}` must not resolve");
        assert!(resolved.registrable_domain().value().is_none());
    }
}

#[test]
fn rejects_mixed_script_homographs_without_broadening() {
    let rules = Rules::bundled();
    // Latin + Cyrillic 'а' (U+0430) in one label
    let cyrillic_spoof = "p\u{0430}ypal.example.com";
    assert!(matches!(
        Domain::from_idna2008(Some(cyrillic_spoof)),
        Err(SyntaxError::MixedScript { .. })
    ));
    let resolved = rules.resolve(Some(cyrillic_spoof));
    assert!(resolved.value().is_none());
    assert!(resolved.registrable_domain().value().is_none());

    // Punycode-encoded mixed-script label must ALSO be rejected!
    // "pаypal" (with Cyrillic а U+0430) in Punycode is "xn--pypal-4ve".
    let puny_spoof = "xn--pypal-4ve.com";
    assert!(matches!(
        Domain::from_idna2008(Some(puny_spoof)),
        Err(SyntaxError::MixedScript { .. })
    ));
    assert!(
        rules
            .resolve(Some(puny_spoof))
            .registrable_domain()
            .value()
            .is_none()
    );

    // Latin + Greek 'ο' (U+03BF)
    let greek_spoof = "g\u{03BF}ogle.com";
    assert!(matches!(
        Domain::from_idna2008(Some(greek_spoof)),
        Err(SyntaxError::MixedScript { .. })
    ));

    // Legitimate cross-label multi-script domains remain accepted!
    let valid = rules.resolve(Some("www.食狮.公司.cn"));
    assert_eq!(valid.registrable_domain().value(), Some("食狮.公司.cn"));
}

#[test]
fn rejects_percent_encoded_ascii_delimiters_and_sub_delims() {
    for bad in [
        "evil.com%2f.example.com",
        "a%2eb.example.com",
        "a%00b.example.com",
        "a%20b.example.com",
        "a%25b.example.com",
        "bad!host.example.com",
        "bad$host.example.com",
        "bad_host.example.com",
        "bad~host.example.com",
    ] {
        assert!(
            Domain::from_idna2008(Some(bad)).is_err(),
            "expected `{bad}` to be rejected"
        );
        assert!(
            Rules::bundled()
                .resolve(Some(bad))
                .registrable_domain()
                .value()
                .is_none(),
            "malformed `{bad}` must resolve to empty"
        );
    }
}

#[test]
fn rejects_ipv4_shorthands_and_ipv6() {
    for ip in [
        "192.0.2.1",
        "127.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "[2001:db8::1]",
        "2001:db8::1",
    ] {
        assert!(
            Domain::from_idna2008(Some(ip)).is_err(),
            "expected IP `{ip}` to be rejected as Domain"
        );
        assert!(
            Rules::bundled()
                .resolve(Some(ip))
                .registrable_domain()
                .value()
                .is_none(),
            "IP `{ip}` must not resolve to a registrable domain"
        );
    }
}

#[test]
fn psl_formal_algorithm_does_not_match_unlisted_intermediate_icann_labels() {
    // `no` and `bo.nordland.no` are in ICANN, while `nordland.no` is NOT a PSL rule.
    let rules = Rules::bundled();
    let res = rules.resolve(Some("a.b.nordland.no"));
    assert_eq!(res.suffix().value(), Some("no"));
    assert_eq!(res.registrable_domain().value(), Some("nordland.no"));
    assert!(res.suffix().is_icann());

    // `bo.nordland.no` IS an explicit ICANN rule.
    let res_bo = rules.resolve(Some("example.bo.nordland.no"));
    assert_eq!(res_bo.suffix().value(), Some("bo.nordland.no"));
    assert_eq!(
        res_bo.registrable_domain().value(),
        Some("example.bo.nordland.no")
    );
    assert!(res_bo.suffix().is_icann());
}

#[test]
fn enforces_psl_and_iana_size_and_rule_bounds() {
    let tiny = ParseLimits::new(32, 2);
    let oversized_psl = "// ===BEGIN ICANN DOMAINS===\ncom\norg\nnet\n// ===END ICANN DOMAINS===\n";
    assert!(matches!(
        Rules::from_str_with_limits(oversized_psl, tiny),
        Err(LoadPublicSuffixListError::TooLarge { .. })
    ));

    let rule_capped = ParseLimits::new(4096, 2);
    assert!(matches!(
        Rules::from_str_with_limits(oversized_psl, rule_capped),
        Err(LoadPublicSuffixListError::TooManyRules { .. })
    ));

    let reader_res = Rules::from_reader(Cursor::new(oversized_psl.as_bytes()), "memory", tiny);
    assert!(matches!(
        reader_res,
        Err(DomainParserError::LoadResource(
            LoadResourceError::ResponseTooLarge { .. }
        ))
    ));

    let iana = "# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\nCOM\nORG\nNET\n";
    assert!(matches!(
        TopLevelDomains::from_str_with_limits(iana, tiny),
        Err(LoadTopLevelDomainListError::TooLarge { .. })
    ));
    assert!(matches!(
        TopLevelDomains::from_str_with_limits(iana, rule_capped),
        Err(LoadTopLevelDomainListError::TooManyEntries { .. })
    ));
}

#[test]
fn redacts_uri_secrets_and_enforces_https_by_default() {
    assert_eq!(
        redact_uri("https://user:secret@mirror.example.com/psl.dat?token=abc#frag"),
        "https://mirror.example.com/psl.dat"
    );
    // Malformed credential-bearing inputs lacking `://` or valid host[:port] must emit placeholder.
    for bad_uri in [
        "user:secret@mirror.example.com/psl.dat?token=abc",
        "not a url at all",
        "https://:mysecret/psl.dat",
        "https://user@:mysecret/psl.dat",
        "https://mirror.example.com:notaport/psl.dat",
        "https://mirror.example.com\\Lists\\PSL.dat",
    ] {
        assert_eq!(
            redact_uri(bad_uri),
            REDACTED_INVALID_URI,
            "expected `{bad_uri}` to redact to placeholder"
        );
        assert!(
            validate_fetch_uri(bad_uri, true).is_err(),
            "expected malformed URI `{bad_uri}` to fail validation"
        );
    }
    assert!(validate_fetch_uri("https://publicsuffix.org/list/public_suffix_list.dat", false).is_ok());
    assert!(matches!(
        validate_fetch_uri("http://publicsuffix.org/list/public_suffix_list.dat", false),
        Err(LoadResourceError::DisallowedScheme { .. })
    ));
    assert!(validate_fetch_uri("http://127.0.0.1:8080/psl.dat", true).is_ok());
    assert!(matches!(
        validate_fetch_uri("file:///etc/passwd", true),
        Err(LoadResourceError::DisallowedScheme { .. })
    ));
}

#[test]
fn rejects_incomplete_truncated_and_empty_snapshots() {
    // Empty text and unrecognized text fail even under default_psl().
    assert!(matches!(
        Rules::from_str_checked(""),
        Err(LoadPublicSuffixListError::IncompleteList { .. })
    ));
    assert!(matches!(
        Rules::from_str_checked("// just a comment\nnot inside a section\n"),
        Err(LoadPublicSuffixListError::IncompleteList { .. })
    ));

    // EOF inside a section (truncated download) must fail.
    let truncated_icann = "// ===BEGIN ICANN DOMAINS===\ncom\nio\n";
    assert!(matches!(
        Rules::from_str_checked(truncated_icann),
        Err(LoadPublicSuffixListError::IncompleteList { .. })
    ));
    let truncated_private = "// ===BEGIN ICANN DOMAINS===\nio\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n";
    assert!(matches!(
        Rules::from_str_checked(truncated_private),
        Err(LoadPublicSuffixListError::IncompleteList { .. })
    ));

    // Duplicate or out-of-order sections must fail.
    let dup_icann = "// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n// ===BEGIN ICANN DOMAINS===\norg\n// ===END ICANN DOMAINS===\n";
    assert!(matches!(
        Rules::from_str_checked(dup_icann),
        Err(LoadPublicSuffixListError::IncompleteList { .. })
    ));
    let reversed_sections = "// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n// ===BEGIN ICANN DOMAINS===\nio\n// ===END ICANN DOMAINS===\n";
    assert!(matches!(
        Rules::from_str_checked(reversed_sections),
        Err(LoadPublicSuffixListError::IncompleteList { .. })
    ));

    // Strict snapshot limits require both complete ICANN and PRIVATE sections with rules.
    let icann_only = "// ===BEGIN ICANN DOMAINS===\nio\n// ===END ICANN DOMAINS===\n";
    assert!(Rules::from_str_checked(icann_only).is_ok());
    assert!(matches!(
        Rules::from_str_with_limits(icann_only, ParseLimits::strict_psl()),
        Err(LoadPublicSuffixListError::IncompleteList { .. })
    ));

    // IANA header with zero records must fail.
    let empty_iana = "# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\n";
    assert!(matches!(
        TopLevelDomains::from_str_checked(empty_iana),
        Err(LoadTopLevelDomainListError::EmptyList)
    ));

    // All-numeric / WHATWG IPv4-number IANA TLD lines must fail (RFC 3696 §2).
    let numeric_iana = "# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\n123\n";
    assert!(matches!(
        TopLevelDomains::from_str_checked(numeric_iana),
        Err(LoadTopLevelDomainListError::InvalidTopLevelDomain { .. })
    ));
}

#[test]
fn rejects_malformed_psl_wildcard_grammar() {
    for bad_rule in [
        "a.*.com", "*.*.com", "*", "!*", "!*.com", ".com", "com.", "a..com",
    ] {
        let content = format!("// ===BEGIN ICANN DOMAINS===\n{bad_rule}\n// ===END ICANN DOMAINS===\n");
        assert!(
            matches!(
                Rules::from_str_checked(&content),
                Err(LoadPublicSuffixListError::InvalidRule { .. })
            ),
            "expected malformed PSL rule `{bad_rule}` to be rejected"
        );
    }

    // Excessive label depth is rejected without unbounded allocation.
    let deep_rule = vec!["a"; 128].join(".");
    let content = format!("// ===BEGIN ICANN DOMAINS===\n{deep_rule}\n// ===END ICANN DOMAINS===\n");
    assert!(matches!(
        Rules::from_str_checked(&content),
        Err(LoadPublicSuffixListError::TooManyLabels { .. })
    ));
}

#[test]
fn rejects_reserved_hyphens_3_4_and_script_extension_mismatches() {
    // Non-ACE labels with hyphens in positions 3 and 4 fail UTS #46 validity criteria.
    for bad in ["ab--cd.example.com", "zz--test.com", "r3--invalid.org"] {
        let err = Domain::from_idna2008(Some(bad)).expect_err(&format!("expected `{bad}` rejected"));
        let info = err.idna_info().expect("expected IDNA error info");
        assert_ne!(
            info.errors() & ERROR_HYPHEN_3_4,
            0,
            "expected ERROR_HYPHEN_3_4 for `{bad}`"
        );
    }

    // Valid Punycode ACE labels remain accepted.
    assert!(Domain::from_idna2008(Some("www.xn--fa-hia.de")).is_ok());

    // Script_Extensions mismatches (Common chars with restrictive Script_Extensions) are rejected.
    assert!(matches!(
        Domain::from_idna2008(Some("а\u{30FC}.com")),
        Err(SyntaxError::MixedScript { .. })
    ));
    assert!(matches!(
        Domain::from_idna2008(Some("α\u{30FC}.com")),
        Err(SyntaxError::MixedScript { .. })
    ));
    // Arabic Tatweel (U+0640) combined with Latin is also rejected (UTS #46 BiDi / script check).
    assert!(Domain::from_idna2008(Some("a\u{0640}.com")).is_err());

    // Compatible Katakana + U+30FC remains accepted.
    assert!(Domain::from_idna2008(Some("ラーメン.jp")).is_ok());
}

#[test]
fn aligns_ipv4_exclusion_with_whatwg_and_allows_numeric_sld() {
    // Browser WHATWG IPv4 / numeric-final-label spellings are rejected as Domain names.
    for bad in [
        "0x",
        "0X",
        "0x.0x",
        "127.0x",
        "foo.0x",
        "example.123",
        "127.0.0.1.",
        "１２７.０.０.１",
    ] {
        assert!(
            Domain::from_idna2008(Some(bad)).is_err(),
            "expected WHATWG numeric/IPv4 host `{bad}` to be rejected"
        );
        assert!(
            Rules::bundled()
                .resolve(Some(bad))
                .registrable_domain()
                .value()
                .is_none(),
            "host `{bad}` must not resolve to a registrable domain"
        );
    }

    // Valid domains with an all-numeric second-level registrant label MUST resolve cleanly!
    let resolved = Rules::bundled().resolve(Some("www.163.com"));
    assert_eq!(resolved.suffix().value(), Some("com"));
    assert_eq!(resolved.second_level_domain().value(), Some("163"));
    assert_eq!(resolved.registrable_domain().value(), Some("163.com"));
    assert_eq!(resolved.sub_domain().value(), Some("www"));
    assert!(resolved.suffix().is_icann());

    let bare_numeric_sld = Rules::bundled().resolve(Some("12345.com"));
    assert_eq!(bare_numeric_sld.registrable_domain().value(), Some("12345.com"));
    assert_eq!(bare_numeric_sld.second_level_domain().value(), Some("12345"));
}

#[test]
fn cache_key_preserves_case_sensitive_components_and_versions_prefix() {
    // Scheme and host are case-insensitive (RFC 3986).
    let k1 = cache_key("pdp:", "https://mirror.example.com/Lists/PSL.dat?token=AbC");
    let k2 = cache_key("pdp:", "HTTPS://MIRROR.EXAMPLE.COM/Lists/PSL.dat?token=AbC");
    assert_eq!(k1, k2);
    assert!(k1.starts_with("pdp:v2:"));

    // Path, query, and userinfo are case-sensitive and must NOT alias.
    let diff_path = cache_key("pdp:", "https://mirror.example.com/lists/psl.dat?token=AbC");
    let diff_query = cache_key("pdp:", "https://mirror.example.com/Lists/PSL.dat?token=abc");
    let auth_upper = cache_key("pdp:", "https://user:Secret@mirror.example.com/psl.dat");
    let auth_lower = cache_key("pdp:", "https://user:secret@mirror.example.com/psl.dat");
    assert_ne!(k1, diff_path);
    assert_ne!(k1, diff_query);
    assert_ne!(auth_upper, auth_lower);

    // Backslash path separators must not be lowercased into the authority in cache_key.
    let bs_upper = cache_key("pdp:", "https://mirror.example.com\\Lists\\PSL.dat");
    let bs_lower = cache_key("pdp:", "https://mirror.example.com\\lists\\psl.dat");
    assert_ne!(bs_upper, bs_lower);

    // Inline `//` annotations after whitespace must NOT drop valid PSL rules.
    let annotated = "\
// ===BEGIN ICANN DOMAINS===
io // country TLD
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
github.io // GitHub Pages
// ===END PRIVATE DOMAINS===
";
    let rules = Rules::from_str_with_limits(annotated, ParseLimits::strict_psl()).unwrap();
    let res = rules.resolve(Some("docs.example.github.io"));
    assert_eq!(res.suffix().value(), Some("github.io"));
    assert!(res.suffix().is_private());
    assert!(
        rules
            .resolve(Some("github.io"))
            .registrable_domain()
            .value()
            .is_none()
    );
}

#[test]
fn preserves_cross_section_exception_precedence_and_verifies_resolved_suffix_tail() {
    // Exception rule in ICANN takes precedence over an ordinary PRIVATE rule per PSL Formal Algorithm.
    let custom = "\
// ===BEGIN ICANN DOMAINS===
example
*.kobe.example
!city.kobe.example
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
city.kobe.example
// ===END PRIVATE DOMAINS===
";
    let rules = Rules::from_str_checked(custom).unwrap();
    let res = rules.resolve(Some("www.city.kobe.example"));
    assert_eq!(res.suffix().value(), Some("kobe.example"));
    assert_eq!(res.registrable_domain().value(), Some("city.kobe.example"));
    assert!(res.suffix().is_icann());

    // ResolvedDomain::new rejects a caller-supplied suffix whose labels do not match the host tail.
    let dom = Domain::parse("www.example.com").unwrap();
    let wrong_suffix = Suffix::from_icann(Some("org")).unwrap();
    assert!(ResolvedDomain::new(dom, wrong_suffix).is_err());
}
