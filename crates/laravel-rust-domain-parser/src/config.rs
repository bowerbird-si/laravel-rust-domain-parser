//! Configuration section for `laravel-rust-domain-parser`.

use std::fmt;
use std::time::Duration;

use laravel::config::Section;
use laravel_rust_domain_parser_core::{
    DEFAULT_MAX_PSL_BYTES, FetchLimits, PUBLIC_SUFFIX_LIST_URI, ParseLimits, TOP_LEVEL_DOMAIN_LIST_URI,
    redact_uri, validate_fetch_uri,
};

/// Default maximum byte size for IANA TLD list refreshes (512 KiB).
pub const DEFAULT_MAX_IANA_BYTES: usize = 512 * 1024;

/// Configuration for the Laravel domain parser adapter.
///
/// Each field reads from an environment variable and can be overridden via
/// `Application::configure().with_config(...)`.
///
/// ```
/// use laravel::config::Env;
/// use laravel_rust_domain_parser::{
///     DomainParserConfig, PUBLIC_SUFFIX_LIST_URI, TOP_LEVEL_DOMAIN_LIST_URI,
/// };
///
/// let config = DomainParserConfig::from_env(&Env::default());
/// assert_eq!(config.psl_url, PUBLIC_SUFFIX_LIST_URI);
/// assert_eq!(config.iana_url, TOP_LEVEL_DOMAIN_LIST_URI);
/// assert!(config.cache_enabled);
/// assert!(!config.allow_http);
/// ```
#[derive(Clone, Section)]
#[non_exhaustive]
pub struct DomainParserConfig {
    /// Remote Public Suffix List URL (`DOMAIN_PARSER_PSL_URL`).
    #[env("DOMAIN_PARSER_PSL_URL", default = PUBLIC_SUFFIX_LIST_URI.to_owned())]
    pub psl_url: String,
    /// Remote IANA Root Zone TLD list URL (`DOMAIN_PARSER_IANA_URL`).
    #[env("DOMAIN_PARSER_IANA_URL", default = TOP_LEVEL_DOMAIN_LIST_URI.to_owned())]
    pub iana_url: String,
    /// Whether fetched lists are cached in the application cache (`DOMAIN_PARSER_CACHE_ENABLED`).
    #[env("DOMAIN_PARSER_CACHE_ENABLED", default = true)]
    pub cache_enabled: bool,
    /// Cache store name (`DOMAIN_PARSER_CACHE_STORE`); uses the default store when unset.
    #[env("DOMAIN_PARSER_CACHE_STORE")]
    pub cache_store: Option<String>,
    /// Key prefix for cached list entries (`DOMAIN_PARSER_CACHE_PREFIX`).
    #[env("DOMAIN_PARSER_CACHE_PREFIX", default = "domain_parser:")]
    pub cache_prefix: String,
    /// Cache TTL in minutes (`DOMAIN_PARSER_CACHE_TTL`; 24 hours by default).
    #[env("DOMAIN_PARSER_CACHE_TTL", minutes, default = 1_440)]
    pub cache_ttl: Duration,
    /// Total HTTP timeout per list refresh in seconds (`DOMAIN_PARSER_FETCH_TIMEOUT`; 15s default).
    #[env("DOMAIN_PARSER_FETCH_TIMEOUT", seconds, default = 15)]
    pub fetch_timeout: Duration,
    /// Maximum accepted Public Suffix List byte size (`DOMAIN_PARSER_PSL_MAX_BYTES`; 4 MiB default).
    #[env("DOMAIN_PARSER_PSL_MAX_BYTES", default = DEFAULT_MAX_PSL_BYTES)]
    pub psl_max_bytes: usize,
    /// Maximum accepted IANA TLD list byte size (`DOMAIN_PARSER_IANA_MAX_BYTES`; 512 KiB default).
    #[env("DOMAIN_PARSER_IANA_MAX_BYTES", default = DEFAULT_MAX_IANA_BYTES)]
    pub iana_max_bytes: usize,
    /// Allow plaintext `http://` list URLs (`DOMAIN_PARSER_ALLOW_HTTP`; `false` by default).
    #[env("DOMAIN_PARSER_ALLOW_HTTP", default = false)]
    pub allow_http: bool,
    /// Require both complete ICANN and PRIVATE sections when loading cached or remote PSL
    /// snapshots (`DOMAIN_PARSER_REQUIRE_BOTH_SECTIONS`; `true` by default).
    #[env("DOMAIN_PARSER_REQUIRE_BOTH_SECTIONS", default = true)]
    pub require_both_sections: bool,
}

impl DomainParserConfig {
    /// Returns the [`FetchLimits`] configured for Public Suffix List downloads.
    #[must_use]
    pub fn psl_fetch_limits(&self) -> FetchLimits {
        let mut limits = FetchLimits::default_psl();
        limits.max_bytes = self.psl_max_bytes;
        limits.timeout = self.fetch_timeout;
        limits.allow_http = self.allow_http;
        limits
    }

    /// Returns the [`FetchLimits`] configured for IANA TLD list downloads.
    #[must_use]
    pub fn iana_fetch_limits(&self) -> FetchLimits {
        let mut limits = FetchLimits::default_iana();
        limits.max_bytes = self.iana_max_bytes;
        limits.timeout = self.fetch_timeout;
        limits.allow_http = self.allow_http;
        limits
    }

    /// Returns the [`ParseLimits`] configured for Public Suffix List parsing.
    #[must_use]
    pub fn psl_parse_limits(&self) -> ParseLimits {
        let mut limits = ParseLimits::strict_psl();
        limits.max_bytes = self.psl_max_bytes;
        limits.require_both_sections = self.require_both_sections;
        limits
    }

    /// Returns the [`ParseLimits`] configured for IANA TLD list parsing.
    #[must_use]
    pub fn iana_parse_limits(&self) -> ParseLimits {
        let mut limits = ParseLimits::default_iana();
        limits.max_bytes = self.iana_max_bytes;
        limits
    }

    /// Validates that URLs, limits, timeouts, and cache settings are usable.
    ///
    /// # Errors
    ///
    /// Returns a [`laravel::Error`] describing the invalid setting.
    pub fn validate(&self) -> laravel::Result<()> {
        validate_fetch_uri(&self.psl_url, self.allow_http)
            .map_err(|err| laravel::Error::msg(format!("DOMAIN_PARSER_PSL_URL is not usable: {err}")))?;
        validate_fetch_uri(&self.iana_url, self.allow_http)
            .map_err(|err| laravel::Error::msg(format!("DOMAIN_PARSER_IANA_URL is not usable: {err}")))?;
        if self.fetch_timeout.is_zero() {
            return Err(laravel::Error::msg(
                "DOMAIN_PARSER_FETCH_TIMEOUT must be longer than zero",
            ));
        }
        if self.psl_max_bytes == 0 {
            return Err(laravel::Error::msg(
                "DOMAIN_PARSER_PSL_MAX_BYTES must be greater than zero",
            ));
        }
        if self.iana_max_bytes == 0 {
            return Err(laravel::Error::msg(
                "DOMAIN_PARSER_IANA_MAX_BYTES must be greater than zero",
            ));
        }
        if self.cache_enabled && self.cache_ttl.is_zero() {
            return Err(laravel::Error::msg(
                "DOMAIN_PARSER_CACHE_TTL must be longer than zero when caching is enabled",
            ));
        }
        Ok(())
    }
}

/// Custom `Debug` redacts any userinfo or query string in configured URLs.
impl fmt::Debug for DomainParserConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainParserConfig")
            .field("psl_url", &redact_uri(&self.psl_url))
            .field("iana_url", &redact_uri(&self.iana_url))
            .field("cache_enabled", &self.cache_enabled)
            .field("cache_store", &self.cache_store)
            .field("cache_prefix", &self.cache_prefix)
            .field("cache_ttl", &self.cache_ttl)
            .field("fetch_timeout", &self.fetch_timeout)
            .field("psl_max_bytes", &self.psl_max_bytes)
            .field("iana_max_bytes", &self.iana_max_bytes)
            .field("allow_http", &self.allow_http)
            .field("require_both_sections", &self.require_both_sections)
            .finish()
    }
}
