#![no_main]

use laravel_rust_domain_parser_core::{
    Domain, MAX_DNS_DOMAIN_BYTES, RegisteredName, Rules, TopLevelDomains,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Domain::from_idna2008(Some(text));
        let _ = Domain::from_idna2003(Some(text));
        let _ = RegisteredName::from_idna2008(Some(text));

        let rules = Rules::bundled();
        let resolved = rules.resolve(Some(text));

        if let Some(reg) = resolved.registrable_domain().value() {
            assert!(resolved.value().is_some());
            assert!(resolved.suffix().value().is_some());

            // Invariant 1: registrable domain is a strict label-aligned suffix of the non-absolute
            // domain with exactly suffix.len() + 1 labels.
            let dom_no_root = resolved.domain().without_root_label();
            let reg_labels = resolved.registrable_domain().labels();
            let suf_labels = resolved.suffix().domain().labels();
            assert_eq!(reg_labels.len(), suf_labels.len() + 1);
            assert!(dom_no_root.len() >= reg_labels.len());
            assert_eq!(&dom_no_root.labels()[..reg_labels.len()], reg_labels);
            assert_eq!(&reg_labels[..suf_labels.len()], suf_labels);

            // Invariant 2: bare shared-hosting / ICANN suffixes must never resolve as registrable.
            let reg_ascii = resolved.registrable_domain().to_ascii();
            assert_ne!(reg_ascii.as_str(), "github.io");
            assert_ne!(reg_ascii.as_str(), "co.uk");

            // Invariant 3: ASCII (ACE) and Unicode inputs resolve identically in ASCII form.
            let ascii_host = resolved.domain().to_ascii();
            let via_ascii = rules.resolve(ascii_host.value());
            assert_eq!(
                via_ascii.suffix().to_ascii().value(),
                resolved.suffix().to_ascii().value()
            );
            assert_eq!(
                via_ascii.registrable_domain().to_ascii().value(),
                reg_ascii.value()
            );

            // Invariant 4: trailing root dot invariance (when adding '.' stays within DNS bounds).
            if !resolved.is_absolute() && ascii_host.as_str().len() <= MAX_DNS_DOMAIN_BYTES {
                let with_dot = format!("{}.", resolved.as_str());
                let resolved_dot = rules.resolve(Some(&with_dot));
                assert_eq!(
                    resolved_dot.suffix().to_ascii().value(),
                    resolved.suffix().to_ascii().value()
                );
                assert_eq!(
                    resolved_dot.registrable_domain().to_ascii().value(),
                    reg_ascii.value()
                );
            }

            let _ = reg;
        }

        let _ = TopLevelDomains::bundled().resolve(Some(text));
    }
});
