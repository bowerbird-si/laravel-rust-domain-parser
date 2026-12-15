//! Rust port of jeremykendall/php-domain-parser: public Suffix List and IANA root-zone domain parser.
//!
//! Upstream: <https://github.com/jeremykendall/php-domain-parser>
//!
//! ```
//! assert_eq!(laravel_rust_domain_parser::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_domain_parser::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
