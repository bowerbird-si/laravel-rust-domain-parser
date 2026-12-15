//! Typed error hierarchy for `laravel-rust-domain-parser-core`.
//!
//! PHP equivalents: `Pdp\CannotProcessHost`, `Pdp\SyntaxError`, `Pdp\UnableToResolveDomain`,
//! `Pdp\UnableToLoadResource`, `Pdp\UnableToLoadPublicSuffixList`, and
//! `Pdp\UnableToLoadTopLevelDomainList`.

use thiserror::Error;

use crate::domain::Domain;
use crate::idna::IdnaInfo;
use crate::suffix::SuffixKind;

/// Unified error type returned by domain parsing, resolution, and list loading operations.
///
/// PHP equivalent: `Pdp\CannotProcessHost`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DomainParserError {
    /// The hostname, label, or suffix violates DNS, IDNA, or script-safety syntax rules.
    #[error(transparent)]
    Syntax(#[from] SyntaxError),
    /// A valid domain could not be resolved against the requested suffix section.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    /// A local file or remote resource could not be loaded.
    #[error(transparent)]
    LoadResource(#[from] LoadResourceError),
    /// Public Suffix List text could not be parsed or exceeded configured limits.
    #[error(transparent)]
    LoadPublicSuffixList(#[from] LoadPublicSuffixListError),
    /// IANA Top-Level Domain list text could not be parsed or exceeded configured limits.
    #[error(transparent)]
    LoadTopLevelDomainList(#[from] LoadTopLevelDomainListError),
}

/// Syntax and validation error for domain names, labels, and suffixes.
///
/// PHP equivalent: `Pdp\SyntaxError`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SyntaxError {
    /// The host contains URI delimiters, whitespace, control bytes, or disallowed percent-escapes.
    #[error("the host `{host}` is invalid: it contains invalid characters")]
    InvalidCharacters {
        /// The rejected input.
        host: String,
    },
    /// The host is malformed (empty interior label, leading dot, invalid structure).
    #[error("the host `{host}` is malformed; verify its length and characters")]
    MalformedValue {
        /// The rejected input.
        host: String,
    },
    /// The raw host input exceeds the maximum byte length bound before decoding.
    #[error("the host input length ({len} bytes) exceeds the maximum allowed ({max} bytes)")]
    InputTooLong {
        /// Actual byte length.
        len: usize,
        /// Configured maximum byte length.
        max: usize,
    },
    /// The normalized ASCII domain name exceeds 253 bytes (254 with trailing root dot).
    #[error("the domain length ({len} bytes) exceeds the DNS maximum ({max} bytes)")]
    DomainTooLong {
        /// Actual byte length.
        len: usize,
        /// DNS maximum length.
        max: usize,
    },
    /// A single DNS label exceeds 63 ASCII bytes.
    #[error("the label `{label}` exceeds the DNS maximum of {max} bytes")]
    LabelTooLong {
        /// The oversized label.
        label: String,
        /// DNS maximum label length.
        max: usize,
    },
    /// IDNA UTS #46 conversion or validation failed.
    #[error("the host `{host}` is invalid for IDNA conversion")]
    Idna {
        /// The rejected input.
        host: String,
        /// Structured UTS #46 diagnostic details.
        info: IdnaInfo,
    },
    /// A single label mixes incompatible Unicode scripts under the per-label script-mixing policy.
    #[error("the host `{host}` contains a mixed-script label `{label}`")]
    MixedScript {
        /// The rejected input.
        host: String,
        /// The offending Unicode label.
        label: String,
    },
    /// The suffix is invalid for the requested suffix kind (for example empty or absolute).
    #[error("the suffix `{}` is invalid{}", suffix.as_deref().unwrap_or("NULL"), kind.map(|k| format!(" for `{k}`")).unwrap_or_default())]
    InvalidSuffix {
        /// The rejected suffix value.
        suffix: Option<String>,
        /// The suffix classification, when specific.
        kind: Option<SuffixKind>,
    },
    /// An IP address literal was supplied where a DNS domain name is required.
    #[error("the domain `{host}` is invalid: IP addresses are not domain names")]
    UnsupportedIpAddress {
        /// The rejected IP literal.
        host: String,
    },
    /// A label index or slice offset is out of range for the domain.
    #[error("the given key `{key}` is invalid for the domain `{}`", domain.as_deref().unwrap_or("NULL"))]
    InvalidLabelKey {
        /// The domain string, if non-empty.
        domain: Option<String>,
        /// The out-of-range key.
        key: isize,
    },
}

impl SyntaxError {
    /// Returns the IDNA error metadata when this error originated from IDNA processing.
    ///
    /// PHP equivalent: `SyntaxError::idnaInfo()`.
    #[must_use]
    pub fn idna_info(&self) -> Option<&IdnaInfo> {
        match self {
            Self::Idna { info, .. } => Some(info),
            _ => None,
        }
    }
}

/// Resolution error when a valid domain cannot be resolved under the requested policy.
///
/// PHP equivalent: `Pdp\UnableToResolveDomain`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ResolveError {
    /// The supplied second-level domain replacement does not contain exactly one label.
    #[error("the submitted second-level domain `{}` is invalid; it must contain exactly one label", domain.value().unwrap_or("NULL"))]
    InvalidSecondLevelDomain {
        /// The invalid second-level domain value.
        domain: Domain,
    },
    /// The domain name equals its own public suffix and therefore has no registrable domain.
    #[error("the public suffix and the domain name are identical `{}`", domain.as_str())]
    IdenticalSuffix {
        /// The unregistrable domain.
        domain: Domain,
    },
    /// The domain does not match a suffix in the requested section (`ICANN`, `private`, or `IANA`).
    #[error("the domain `{}` does not contain a `{expected}` TLD", domain.value().unwrap_or("NULL"))]
    MissingSuffix {
        /// The domain that failed to match.
        domain: Domain,
        /// The section required by the caller.
        expected: SuffixKind,
    },
    /// The domain has fewer than two labels (or is empty) and cannot carry a public suffix.
    #[error("the domain `{}` cannot contain a public suffix", domain.value().unwrap_or("NULL"))]
    UnresolvableDomain {
        /// The unresolvable domain.
        domain: Domain,
    },
    /// A subdomain or second-level domain cannot be attached when no registrable domain exists.
    #[error("a subdomain or SLD cannot be updated on `{}` without a registrable domain", domain.value().unwrap_or("NULL"))]
    MissingRegistrableDomain {
        /// The unresolved domain.
        domain: Domain,
    },
}

impl ResolveError {
    /// Returns the domain associated with this resolution error.
    ///
    /// PHP equivalent: `UnableToResolveDomain::domain()`.
    #[must_use]
    pub fn domain(&self) -> &Domain {
        match self {
            Self::InvalidSecondLevelDomain { domain }
            | Self::IdenticalSuffix { domain }
            | Self::MissingSuffix { domain, .. }
            | Self::UnresolvableDomain { domain }
            | Self::MissingRegistrableDomain { domain } => domain,
        }
    }
}

/// Error loading a list resource from a filesystem path or remote HTTP endpoint.
///
/// PHP equivalent: `Pdp\UnableToLoadResource`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LoadResourceError {
    /// The supplied URI or path is invalid or empty.
    #[error("`{uri}`: invalid URI or path")]
    InvalidUri {
        /// Redacted URI or path.
        uri: String,
    },
    /// A filesystem I/O error occurred while reading the resource.
    #[error("`{path}`: failed to read resource: {source}")]
    Io {
        /// Path that failed to open or read.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The remote service could not be reached or timed out.
    #[error("could not access the URI `{uri}`: {message}")]
    UnavailableService {
        /// Redacted URI.
        uri: String,
        /// Transport error description (redacted).
        message: String,
    },
    /// The remote service returned an HTTP error status code (`>= 400`).
    #[error("invalid response from URI `{uri}`: HTTP {status_code}")]
    UnexpectedStatusCode {
        /// Redacted URI.
        uri: String,
        /// HTTP status code.
        status_code: u16,
    },
    /// The resource exceeded the configured maximum byte size.
    #[error("resource `{uri}` exceeds the maximum allowed size of {max_bytes} bytes")]
    ResponseTooLarge {
        /// Redacted URI or path.
        uri: String,
        /// Maximum permitted bytes.
        max_bytes: usize,
    },
    /// The URI scheme is not permitted by the active security policy (for example `http://` when HTTPS is required).
    #[error("disallowed URI scheme for `{uri}`")]
    DisallowedScheme {
        /// Redacted URI.
        uri: String,
    },
}

/// Error parsing Mozilla Public Suffix List data.
///
/// PHP equivalent: `Pdp\UnableToLoadPublicSuffixList`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum LoadPublicSuffixListError {
    /// A rule line in the Public Suffix List is invalid.
    #[error("the rule `{line}` could not be processed because it is invalid: {source}")]
    InvalidRule {
        /// The offending rule line.
        line: String,
        /// Underlying syntax error.
        #[source]
        source: SyntaxError,
    },
    /// The Public Suffix List input exceeded the configured byte limit.
    #[error("Public Suffix List size ({bytes} bytes) exceeds maximum ({max_bytes} bytes)")]
    TooLarge {
        /// Observed byte count.
        bytes: usize,
        /// Maximum permitted bytes.
        max_bytes: usize,
    },
    /// The Public Suffix List exceeded the configured maximum number of rules.
    #[error("Public Suffix List rule count ({count}) exceeds maximum ({max_rules})")]
    TooManyRules {
        /// Observed rule count.
        count: usize,
        /// Maximum permitted rules.
        max_rules: usize,
    },
    /// A single rule contained more labels than allowed by DNS (127).
    #[error("Public Suffix List rule `{line}` exceeds maximum of {max_labels} labels")]
    TooManyLabels {
        /// The offending rule line.
        line: String,
        /// Maximum permitted labels.
        max_labels: usize,
    },
    /// The Public Suffix List is empty, truncated, or has malformed or missing section boundaries.
    #[error("Public Suffix List is incomplete or malformed: {reason}")]
    IncompleteList {
        /// Human-readable reason describing the structural defect.
        reason: String,
    },
}

/// Error parsing IANA Root Zone Top-Level Domain list data.
///
/// PHP equivalent: `Pdp\UnableToLoadTopLevelDomainList`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum LoadTopLevelDomainListError {
    /// A TLD line is not a valid single-label root-zone TLD.
    #[error("invalid top-level domain `{content}`")]
    InvalidTopLevelDomain {
        /// The offending TLD line.
        content: String,
        /// Underlying syntax error, when applicable.
        #[source]
        source: Option<SyntaxError>,
    },
    /// The `# Version ..., Last Updated ...` header line is missing or malformed.
    #[error("invalid version line: `{line}`")]
    InvalidVersionLine {
        /// The offending header line.
        line: String,
    },
    /// The list content was empty or could not be converted.
    #[error("invalid content: Top-Level Domain list conversion failed")]
    FailedConversion,
    /// An unexpected comment or malformed line appeared after the header.
    #[error("invalid line content: `{line}`")]
    InvalidLine {
        /// The offending line.
        line: String,
    },
    /// The IANA TLD list input exceeded the configured byte limit.
    #[error("Top-Level Domain list size ({bytes} bytes) exceeds maximum ({max_bytes} bytes)")]
    TooLarge {
        /// Observed byte count.
        bytes: usize,
        /// Maximum permitted bytes.
        max_bytes: usize,
    },
    /// The IANA TLD list exceeded the configured maximum number of entries.
    #[error("Top-Level Domain list entry count ({count}) exceeds maximum ({max_entries})")]
    TooManyEntries {
        /// Observed entry count.
        count: usize,
        /// Maximum permitted entries.
        max_entries: usize,
    },
    /// The IANA TLD list header was parsed, but the list contained zero TLD records.
    #[error("Top-Level Domain list contains no entries")]
    EmptyList,
}
