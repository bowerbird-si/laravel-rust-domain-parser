#![no_main]

use laravel_rust_domain_parser_core::{Domain, RegisteredName, Rules, TopLevelDomains};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Domain::from_idna2008(Some(text));
        let _ = Domain::from_idna2003(Some(text));
        let _ = RegisteredName::from_idna2008(Some(text));
        let resolved = Rules::bundled().resolve(Some(text));
        if let Some(reg) = resolved.registrable_domain().value() {
            // Invariant: registrable domain is never wider than the full domain.
            assert!(resolved.value().is_some());
            assert!(reg.len() <= resolved.as_str().len());
        }
        let _ = TopLevelDomains::bundled().resolve(Some(text));
    }
});
