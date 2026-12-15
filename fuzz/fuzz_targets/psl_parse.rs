#![no_main]

use std::io::Cursor;

use laravel_rust_domain_parser_core::{ParseLimits, Rules};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = ParseLimits::new(64 * 1024, 2048);

    // Exercise the bounded streaming reader path on arbitrary raw bytes (including invalid UTF-8).
    if let Ok(rules) = Rules::from_reader(Cursor::new(data), "fuzz", limits) {
        assert!(rules.icann_rule_count() + rules.private_rule_count() > 0);
        let probes = [
            "www.example.com",
            "docs.example.github.io",
            "www.city.kobe.jp",
            "a.b.c.d.example",
        ];
        let before: Vec<_> = probes
            .iter()
            .map(|h| {
                let r = rules.resolve(Some(h));
                (
                    r.suffix().to_ascii().value().map(str::to_owned),
                    r.registrable_domain().to_ascii().value().map(str::to_owned),
                )
            })
            .collect();

        // Canonical serialization must re-parse cleanly with room for section markers and produce
        // identical resolution results.
        let serialized = rules.to_psl_string();
        let reparse_limits = ParseLimits::new(serialized.len().saturating_add(1024), limits.max_rules);
        let reparsed = Rules::from_str_with_limits(&serialized, reparse_limits)
            .expect("canonical to_psl_string() output must re-parse");
        let after: Vec<_> = probes
            .iter()
            .map(|h| {
                let r = reparsed.resolve(Some(h));
                (
                    r.suffix().to_ascii().value().map(str::to_owned),
                    r.registrable_domain().to_ascii().value().map(str::to_owned),
                )
            })
            .collect();
        assert_eq!(before, after);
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
