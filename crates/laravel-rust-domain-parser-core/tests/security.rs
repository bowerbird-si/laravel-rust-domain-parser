//! Security boundary tests for hostname parsing, IDNA normalization, mixed-script protection,
//! bounded list parsing, and strict PSL Formal Algorithm resolution.

use std::io::Cursor;

use laravel_rust_domain_parser_core::{
    Domain, DomainParserError, LoadPublicSuffixListError, LoadResourceError, LoadTopLevelDomainListError,
    MAX_DNS_DOMAIN_BYTES, MAX_HOST_INPUT_BYTES, ParseLimits, Rules, SyntaxError, TopLevelDomains, redact_uri,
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
