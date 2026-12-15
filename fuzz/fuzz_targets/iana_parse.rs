#![no_main]

use laravel_rust_domain_parser_core::{ParseLimits, TopLevelDomains};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let limits = ParseLimits::new(64 * 1024, 2048);
        if let Ok(tlds) = TopLevelDomains::from_str_with_limits(text, limits) {
            let _ = tlds.resolve(Some("www.example.com"));
        }
    }
});
