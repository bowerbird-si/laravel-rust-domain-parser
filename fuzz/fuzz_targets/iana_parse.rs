#![no_main]

use std::io::Cursor;

use laravel_rust_domain_parser_core::{ParseLimits, TopLevelDomains};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = ParseLimits::new(64 * 1024, 2048);

    // Exercise the bounded streaming reader path on arbitrary raw bytes (including invalid UTF-8).
    if let Ok(tlds) = TopLevelDomains::from_reader(Cursor::new(data), "fuzz", limits) {
        assert!(!tlds.is_empty());
        let _ = tlds.resolve(Some("www.example.com"));
        if let Some(first_tld) = tlds.iter().next() {
            let probe = format!("example.{first_tld}");
            let resolved = tlds.resolve(Some(&probe));
            assert_eq!(resolved.suffix().value(), Some(first_tld));
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = TopLevelDomains::parse_with_limits(text, limits);
    }
});
