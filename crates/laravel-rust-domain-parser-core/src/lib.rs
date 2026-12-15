//! Rust port of [`jeremykendall/php-domain-parser`](https://github.com/jeremykendall/php-domain-parser):
//! framework-free Mozilla Public Suffix List (ICANN and private sections) and IANA root-zone TLD
//! domain parser. Community package, not affiliated with Laravel.
//!
//! # Quick start
//!
//! ```
//! use laravel_rust_domain_parser_core::{Rules, TopLevelDomains};
//!
//! let rules = Rules::bundled();
//! let resolved = rules.resolve(Some("docs.example.github.io"));
//! assert_eq!(resolved.suffix().value(), Some("github.io"));
//! assert_eq!(resolved.registrable_domain().value(), Some("example.github.io"));
//! assert_eq!(resolved.sub_domain().value(), Some("docs"));
//! assert!(resolved.suffix().is_private());
//!
//! let tlds = TopLevelDomains::bundled();
//! let iana = tlds.get_iana_domain(Some("www.example.com")).expect("valid IANA domain");
//! assert_eq!(iana.suffix().value(), Some("com"));
//! assert!(iana.suffix().is_iana());
//! ```
//!
//! # Licence
//!
//! The Rust code in this crate is MIT-licensed. When the default `bundled-lists` feature is
//! enabled, this crate bundles a snapshot of the Mozilla Public Suffix List subject to MPL-2.0
//! (see `LICENSES/MPL-2.0.txt` and `NOTICE`), along with the IANA Root Zone Database TLD list.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "bundled-lists")]
pub mod bundled;
pub mod domain;
pub mod error;
pub mod idna;
pub mod resolved;
pub mod rules;
mod script;
pub mod storage;
pub mod suffix;
pub mod tlds;

#[cfg(feature = "bundled-lists")]
pub use bundled::{BUNDLED_IANA_DATA, BUNDLED_MANIFEST_JSON, BUNDLED_PSL_DATA};
pub use domain::{Domain, RegisteredName};
pub use error::{
    DomainParserError, LoadPublicSuffixListError, LoadResourceError, LoadTopLevelDomainListError,
    ResolveError, SyntaxError,
};
pub use idna::{
    ERROR_BIDI, ERROR_CONTEXTJ, ERROR_CONTEXTO_DIGITS, ERROR_CONTEXTO_PUNCTUATION, ERROR_DISALLOWED,
    ERROR_DOMAIN_NAME_TOO_LONG, ERROR_EMPTY_LABEL, ERROR_HYPHEN_3_4, ERROR_INVALID_ACE_LABEL,
    ERROR_LABEL_HAS_DOT, ERROR_LABEL_TOO_LONG, ERROR_LEADING_COMBINING_MARK, ERROR_LEADING_HYPHEN,
    ERROR_PUNYCODE, ERROR_TRAILING_HYPHEN, IdnaInfo, IdnaMode, IdnaOptions, MAX_DNS_DOMAIN_BYTES,
    MAX_DNS_LABEL_BYTES, MAX_DNS_LABELS, MAX_HOST_INPUT_BYTES, to_ascii, to_unicode,
};
pub use resolved::ResolvedDomain;
pub use rules::{DEFAULT_MAX_PSL_BYTES, DEFAULT_MAX_PSL_RULES, ParseLimits, Rules};
pub use storage::{
    BoxFuture, DEFAULT_CACHE_TTL, DEFAULT_FETCH_TIMEOUT, FetchLimits, MemoryCache, PUBLIC_SUFFIX_LIST_URI,
    REDACTED_INVALID_URI, RulesCache, RulesClient, RulesStorage, TOP_LEVEL_DOMAIN_LIST_URI,
    TopLevelDomainsCache, TopLevelDomainsClient, TopLevelDomainsStorage, cache_key, redact_uri,
    validate_fetch_uri,
};
pub use suffix::{Suffix, SuffixKind};
pub use tlds::{ParsedTopLevelDomains, Timestamp, TopLevelDomains};

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_domain_parser_core::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
