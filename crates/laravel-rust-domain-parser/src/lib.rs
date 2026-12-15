//! Rust port of [`jeremykendall/php-domain-parser`](https://github.com/jeremykendall/php-domain-parser)
//! for [Laravel for Rust](https://github.com/laravel/rust-framework): Public Suffix List and IANA
//! root-zone domain parsing, cache-backed list refreshing, configuration, service provider, and
//! validation rule. Community package, not affiliated with Laravel.
//!
//! # Quick start
//!
//! Register [`DomainParserServiceProvider`] on your application, resolve [`DomainParser`] from the
//! container, or attach [`ValidDomain`] to validated request inputs:
//!
//! ```
//! use laravel::Application;
//! use laravel_rust_domain_parser::{DomainParserServiceProvider, ValidDomain};
//!
//! #[laravel::input]
//! #[validate(anyone)]
//! struct TenantDomain {
//!     #[validate(required, ValidDomain::new())]
//!     domain: String,
//! }
//!
//! let _builder = Application::configure().with_providers(|providers| {
//!     providers.add(DomainParserServiceProvider::new());
//! });
//! ```
//!
//! # Framework-free core
//!
//! All parsing, IDNA UTS #46 normalization, mixed-script checks, and PSL / IANA resolution live in
//! [`laravel_rust_domain_parser_core`] and are re-exported from this crate.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod cache;
mod config;
mod http;
mod manager;
mod provider;
mod rule;

pub use cache::{LaravelListCache, StorageFactory};
pub use config::{DEFAULT_MAX_IANA_BYTES, DomainParserConfig};
pub use http::LaravelHttpClient;
pub use manager::DomainParser;
pub use provider::DomainParserServiceProvider;
pub use rule::{DomainPolicy, ValidDomain};

#[cfg(feature = "bundled-lists")]
pub use laravel_rust_domain_parser_core::{BUNDLED_IANA_DATA, BUNDLED_MANIFEST_JSON, BUNDLED_PSL_DATA};
pub use laravel_rust_domain_parser_core::{
    BoxFuture, DEFAULT_CACHE_TTL, DEFAULT_FETCH_TIMEOUT, DEFAULT_MAX_PSL_BYTES, DEFAULT_MAX_PSL_RULES,
    Domain, DomainParserError, ERROR_BIDI, ERROR_CONTEXTJ, ERROR_CONTEXTO_DIGITS, ERROR_CONTEXTO_PUNCTUATION,
    ERROR_DISALLOWED, ERROR_DOMAIN_NAME_TOO_LONG, ERROR_EMPTY_LABEL, ERROR_HYPHEN_3_4,
    ERROR_INVALID_ACE_LABEL, ERROR_LABEL_HAS_DOT, ERROR_LABEL_TOO_LONG, ERROR_LEADING_COMBINING_MARK,
    ERROR_LEADING_HYPHEN, ERROR_PUNYCODE, ERROR_TRAILING_HYPHEN, FetchLimits, IdnaInfo, IdnaMode,
    IdnaOptions, LoadPublicSuffixListError, LoadResourceError, LoadTopLevelDomainListError,
    MAX_DNS_DOMAIN_BYTES, MAX_DNS_LABEL_BYTES, MAX_DNS_LABELS, MAX_HOST_INPUT_BYTES, MemoryCache,
    PUBLIC_SUFFIX_LIST_URI, ParseLimits, ParsedTopLevelDomains, REDACTED_INVALID_URI, RegisteredName,
    ResolveError, ResolvedDomain, Rules, RulesCache, RulesClient, RulesStorage, Suffix, SuffixKind,
    SyntaxError, TOP_LEVEL_DOMAIN_LIST_URI, Timestamp, TopLevelDomains, TopLevelDomainsCache,
    TopLevelDomainsClient, TopLevelDomainsStorage, cache_key, redact_uri, to_ascii, to_unicode,
    validate_fetch_uri,
};

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_domain_parser::version().is_empty());
/// ```
#[must_use]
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
