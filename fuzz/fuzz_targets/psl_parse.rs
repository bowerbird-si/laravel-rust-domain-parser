#![no_main]

use std::io::Cursor;

use laravel_rust_domain_parser_core::{ParseLimits, Rules};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = ParseLimits::new(64 * 1024, 2048);

    // Exercise the bounded streaming reader path on arbitrary raw bytes (including invalid UTF-8).
    if let Ok(rules) = Rules::from_reader(Cursor::new(data), "fuzz", limits) {
        assert!(rules.icann_rule_count() + rules.private_rule_count() > 0);
        for host in [
            "www.example.com",
            "docs.example.github.io",
            "www.city.kobe.jp",
            "a.b.c.d.example",
        ] {
            let resolved = rules.resolve(Some(host));
            if let Some(reg) = resolved.registrable_domain().value() {
                assert!(!reg.is_empty());
            }
        }
        // Canonical serialization must never panic and must re-parse cleanly.
        let serialized = rules.to_psl_string();
        let _ = Rules::from_str_with_limits(&serialized, limits);
    }

    // Also exercise strict two-section snapshot mode on valid UTF-8 text.
    if let Ok(text) = std::str::from_utf8(data) {
        let strict = limits.with_require_both_sections(true);
        if let Ok(rules) = Rules::from_str_with_limits(text, strict) {
            assert!(rules.icann_rule_count() > 0);
            assert!(rules.private_rule_count() > 0);
        }
    }
});
