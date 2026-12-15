//! Cache and HTTP storage abstractions for Public Suffix List and IANA TLD list refreshing.
//!
//! PHP equivalents: `Pdp\ResourceUri` and `Pdp\Storage\*`.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::error::{DomainParserError, LoadResourceError};
use crate::rules::{DEFAULT_MAX_PSL_BYTES, Rules};
use crate::tlds::TopLevelDomains;

/// Authoritative Mozilla Public Suffix List URL.
///
/// PHP equivalent: `Pdp\ResourceUri::PUBLIC_SUFFIX_LIST_URI`.
pub const PUBLIC_SUFFIX_LIST_URI: &str = "https://publicsuffix.org/list/public_suffix_list.dat";

/// Authoritative IANA Root Zone Database Top-Level Domain list URL.
///
/// PHP equivalent: `Pdp\ResourceUri::TOP_LEVEL_DOMAIN_LIST_URI`.
pub const TOP_LEVEL_DOMAIN_LIST_URI: &str = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt";

/// Default HTTP request timeout when refreshing remote lists (15 seconds).
pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Default cache TTL when caching refreshed lists (24 hours).
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Boxed future type returned by async cache and HTTP client traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Bounds and transport policy applied to remote list fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FetchLimits {
    /// Maximum accepted response body size in bytes.
    pub max_bytes: usize,
    /// Maximum total request duration (connection + body download).
    pub timeout: Duration,
    /// Whether plaintext `http://` URLs are allowed (defaults to `false`; HTTPS only).
    pub allow_http: bool,
}

impl FetchLimits {
    /// Default fetch limits for Mozilla Public Suffix List downloads (4 MiB, 15s, HTTPS only).
    #[must_use]
    pub const fn default_psl() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_PSL_BYTES,
            timeout: DEFAULT_FETCH_TIMEOUT,
            allow_http: false,
        }
    }

    /// Default fetch limits for IANA TLD list downloads (512 KiB, 15s, HTTPS only).
    #[must_use]
    pub const fn default_iana() -> Self {
        Self {
            max_bytes: 512 * 1024,
            timeout: DEFAULT_FETCH_TIMEOUT,
            allow_http: false,
        }
    }
}

impl Default for FetchLimits {
    fn default() -> Self {
        Self::default_psl()
    }
}

/// Constant placeholder returned by [`redact_uri`] whenever the input lacks a valid
/// `scheme://authority` structure, ensuring malformed credential-bearing values are never echoed.
pub const REDACTED_INVALID_URI: &str = "<redacted-invalid-uri>";

/// Validates the `host[:port]` portion of an authority after stripping any `userinfo@` prefix.
///
/// Rejects empty hosts, credential-like text in the port position (such as `:secret`), non-numeric
/// or out-of-range ports, backslashes, and malformed IPv6 brackets.
fn is_valid_hostport(hostport: &str) -> bool {
    if hostport.is_empty() || hostport.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return false;
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let Some((ipv6, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return false;
        }
        return match after_bracket {
            "" => true,
            port_part => port_part.strip_prefix(':').is_some_and(|p| {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok()
            }),
        };
    }

    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return false;
    }
    if let Some(p) = port
        && (p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err())
    {
        return false;
    }
    true
}

/// Redacts userinfo (`user:pass@`), query strings (`?token=...`), and fragments (`#...`) from a
/// URI before placing it in errors or logs.
///
/// Malformed strings without a valid `scheme://host[:port]` authority return
/// [`REDACTED_INVALID_URI`] so raw configuration values containing credentials or tokens are never
/// echoed.
#[must_use]
pub fn redact_uri(uri: &str) -> String {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return REDACTED_INVALID_URI.to_owned();
    }
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let Some((scheme, rest)) = without_query.split_once("://") else {
        return REDACTED_INVALID_URI.to_owned();
    };
    if scheme.is_empty()
        || !scheme.as_bytes()[0].is_ascii_alphabetic()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return REDACTED_INVALID_URI.to_owned();
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if !is_valid_hostport(hostport) {
        return REDACTED_INVALID_URI.to_owned();
    }
    format!("{scheme}://{hostport}{path}")
}

/// Validates a remote fetch URI against scheme and authority syntax policy.
///
/// # Errors
///
/// Returns [`LoadResourceError::InvalidUri`] or [`LoadResourceError::DisallowedScheme`] if `uri`
/// is empty, contains whitespace/control bytes or backslashes, lacks a valid `host[:port]`
/// authority, or uses a disallowed scheme.
pub fn validate_fetch_uri(uri: &str, allow_http: bool) -> Result<(), LoadResourceError> {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(LoadResourceError::InvalidUri { uri: redact_uri(uri) });
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(LoadResourceError::InvalidUri { uri: redact_uri(uri) });
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    match scheme_lower.as_str() {
        "https" => {}
        "http" if allow_http => {}
        _ => {
            return Err(LoadResourceError::DisallowedScheme { uri: redact_uri(uri) });
        }
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if !is_valid_hostport(hostport) {
        return Err(LoadResourceError::InvalidUri { uri: redact_uri(uri) });
    }
    Ok(())
}

/// Canonicalizes only RFC 3986 case-insensitive URI components (scheme and host) while preserving
/// exact case of userinfo, path, query, and fragment so distinct case-sensitive resources never
/// alias to the same cache key.
fn canonicalize_uri_for_cache_key(uri: &str) -> String {
    let Some((scheme, rest)) = uri.split_once("://") else {
        return uri.to_owned();
    };
    let split_idx = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split_idx);
    let scheme_lower = scheme.to_ascii_lowercase();
    match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => {
            format!(
                "{scheme_lower}://{userinfo}@{}{tail}",
                hostport.to_ascii_lowercase()
            )
        }
        None => format!("{scheme_lower}://{}{tail}", authority.to_ascii_lowercase()),
    }
}

/// Computes a deterministic, collision-resistant versioned (`v2:`) cache key for `prefix` and
/// `uri` using SHA-256.
///
/// Only RFC 3986 case-insensitive components (scheme and host) are lowercased; userinfo, path,
/// query, and fragment preserve exact case so authenticated or case-sensitive endpoints cannot
/// share a cache entry.
#[must_use]
pub fn cache_key(prefix: &str, uri: &str) -> String {
    let canonical = canonicalize_uri_for_cache_key(uri);
    let mut material = String::with_capacity(3 + canonical.len());
    material.push_str("v2:");
    material.push_str(&canonical);
    let digest = sha256(material.as_bytes());
    let mut out = String::with_capacity(prefix.len() + 3 + 64);
    out.push_str(prefix);
    out.push_str("v2:");
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Minimal pure-Rust SHA-256 (FIPS 180-4) used for deterministic cache keys without extra deps.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9 + 63) & !63);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Cache backend for [`Rules`].
///
/// PHP equivalent: `Pdp\Storage\PublicSuffixListCache`.
pub trait RulesCache: Send + Sync {
    /// Fetches cached [`Rules`] for `uri`, returning `None` on miss or invalid entry.
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Option<Rules>>;

    /// Stores `rules` for `uri`, returning `true` on success.
    fn remember<'a>(&'a self, uri: &'a str, rules: &'a Rules) -> BoxFuture<'a, bool>;

    /// Removes any cached entry for `uri`, returning `true` on success.
    fn forget<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, bool>;
}

/// Remote fetcher for [`Rules`].
///
/// PHP equivalent: `Pdp\Storage\PublicSuffixListClient`.
pub trait RulesClient: Send + Sync {
    /// Downloads and parses [`Rules`] from `uri`.
    fn get<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<Rules, DomainParserError>>;
}

/// Cache backend for [`TopLevelDomains`].
///
/// PHP equivalent: `Pdp\Storage\TopLevelDomainListCache`.
pub trait TopLevelDomainsCache: Send + Sync {
    /// Fetches cached [`TopLevelDomains`] for `uri`, returning `None` on miss or invalid entry.
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Option<TopLevelDomains>>;

    /// Stores `tlds` for `uri`, returning `true` on success.
    fn remember<'a>(&'a self, uri: &'a str, tlds: &'a TopLevelDomains) -> BoxFuture<'a, bool>;

    /// Removes any cached entry for `uri`, returning `true` on success.
    fn forget<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, bool>;
}

/// Remote fetcher for [`TopLevelDomains`].
///
/// PHP equivalent: `Pdp\Storage\TopLevelDomainListClient`.
pub trait TopLevelDomainsClient: Send + Sync {
    /// Downloads and parses [`TopLevelDomains`] from `uri`.
    fn get<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<TopLevelDomains, DomainParserError>>;
}

/// Cache-first storage combining a [`RulesCache`] and a [`RulesClient`].
///
/// PHP equivalent: `Pdp\Storage\RulesStorage`.
#[derive(Debug, Clone)]
pub struct RulesStorage<C, H> {
    cache: C,
    client: H,
}

impl<C, H> RulesStorage<C, H> {
    /// Creates a new [`RulesStorage`] backed by `cache` and `client`.
    #[must_use]
    pub fn new(cache: C, client: H) -> Self {
        Self { cache, client }
    }

    /// Borrows the cache backend.
    #[must_use]
    pub fn cache(&self) -> &C {
        &self.cache
    }

    /// Borrows the HTTP client backend.
    #[must_use]
    pub fn client(&self) -> &H {
        &self.client
    }
}

impl<C: RulesCache, H: RulesClient> RulesStorage<C, H> {
    /// Returns [`Rules`] from cache if present, otherwise fetches via `client` and caches them.
    ///
    /// PHP equivalent: `RulesStorage::get($uri)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if fetching or parsing fails.
    pub async fn get(&self, uri: &str) -> Result<Rules, DomainParserError> {
        if let Some(rules) = self.cache.fetch(uri).await {
            return Ok(rules);
        }
        let rules = self.client.get(uri).await?;
        let _ = self.cache.remember(uri, &rules).await;
        Ok(rules)
    }

    /// Forces a fresh fetch from `client`, updating the cache only if fetching and parsing succeed.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if fetching or parsing fails (leaving any prior cache intact).
    pub async fn refresh(&self, uri: &str) -> Result<Rules, DomainParserError> {
        let rules = self.client.get(uri).await?;
        let _ = self.cache.remember(uri, &rules).await;
        Ok(rules)
    }

    /// Evicts the cached entry for `uri`.
    ///
    /// PHP equivalent: `RulesStorage::delete($uri)`.
    pub async fn delete(&self, uri: &str) -> bool {
        self.cache.forget(uri).await
    }
}

/// Cache-first storage combining a [`TopLevelDomainsCache`] and a [`TopLevelDomainsClient`].
///
/// PHP equivalent: `Pdp\Storage\TopLevelDomainsStorage`.
#[derive(Debug, Clone)]
pub struct TopLevelDomainsStorage<C, H> {
    cache: C,
    client: H,
}

impl<C, H> TopLevelDomainsStorage<C, H> {
    /// Creates a new [`TopLevelDomainsStorage`] backed by `cache` and `client`.
    #[must_use]
    pub fn new(cache: C, client: H) -> Self {
        Self { cache, client }
    }

    /// Borrows the cache backend.
    #[must_use]
    pub fn cache(&self) -> &C {
        &self.cache
    }

    /// Borrows the HTTP client backend.
    #[must_use]
    pub fn client(&self) -> &H {
        &self.client
    }
}

impl<C: TopLevelDomainsCache, H: TopLevelDomainsClient> TopLevelDomainsStorage<C, H> {
    /// Returns [`TopLevelDomains`] from cache if present, otherwise fetches via `client` and caches them.
    ///
    /// PHP equivalent: `TopLevelDomainsStorage::get($uri)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if fetching or parsing fails.
    pub async fn get(&self, uri: &str) -> Result<TopLevelDomains, DomainParserError> {
        if let Some(tlds) = self.cache.fetch(uri).await {
            return Ok(tlds);
        }
        let tlds = self.client.get(uri).await?;
        let _ = self.cache.remember(uri, &tlds).await;
        Ok(tlds)
    }

    /// Forces a fresh fetch from `client`, updating the cache only on success.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if fetching or parsing fails.
    pub async fn refresh(&self, uri: &str) -> Result<TopLevelDomains, DomainParserError> {
        let tlds = self.client.get(uri).await?;
        let _ = self.cache.remember(uri, &tlds).await;
        Ok(tlds)
    }

    /// Evicts the cached entry for `uri`.
    ///
    /// PHP equivalent: `TopLevelDomainsStorage::delete($uri)`.
    pub async fn delete(&self, uri: &str) -> bool {
        self.cache.forget(uri).await
    }
}

#[derive(Debug, Clone)]
struct CacheEntry<T> {
    value: T,
    expires_at: Option<Instant>,
}

/// Thread-safe in-memory TTL cache for standalone and test usage.
#[derive(Debug, Clone)]
pub struct MemoryCache<T> {
    prefix: String,
    ttl: Option<Duration>,
    entries: Arc<RwLock<HashMap<String, CacheEntry<T>>>>,
}

impl<T: Clone> MemoryCache<T> {
    /// Creates a new in-memory cache with optional key prefix and TTL (`None` = no expiry).
    #[must_use]
    pub fn new(prefix: impl Into<String>, ttl: Option<Duration>) -> Self {
        Self {
            prefix: prefix.into(),
            ttl,
            entries: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn get_inner(&self, uri: &str) -> Option<T> {
        let key = cache_key(&self.prefix, uri);
        let now = Instant::now();
        {
            let guard = self.entries.read().ok()?;
            let entry = guard.get(&key)?;
            if entry.expires_at.is_none_or(|exp| exp > now) {
                return Some(entry.value.clone());
            }
        }
        // Expired entry: evict cleanly.
        if let Ok(mut guard) = self.entries.write() {
            guard.remove(&key);
        }
        None
    }

    fn set_inner(&self, uri: &str, value: T) -> bool {
        let key = cache_key(&self.prefix, uri);
        let expires_at = self.ttl.and_then(|d| Instant::now().checked_add(d));
        if let Ok(mut guard) = self.entries.write() {
            guard.insert(key, CacheEntry { value, expires_at });
            true
        } else {
            false
        }
    }

    fn delete_inner(&self, uri: &str) -> bool {
        let key = cache_key(&self.prefix, uri);
        if let Ok(mut guard) = self.entries.write() {
            guard.remove(&key);
            true
        } else {
            false
        }
    }
}

impl<T: Clone> Default for MemoryCache<T> {
    fn default() -> Self {
        Self::new("", Some(DEFAULT_CACHE_TTL))
    }
}

impl RulesCache for MemoryCache<Rules> {
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Option<Rules>> {
        Box::pin(async move { self.get_inner(uri) })
    }

    fn remember<'a>(&'a self, uri: &'a str, rules: &'a Rules) -> BoxFuture<'a, bool> {
        let cloned = rules.clone();
        Box::pin(async move { self.set_inner(uri, cloned) })
    }

    fn forget<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move { self.delete_inner(uri) })
    }
}

impl TopLevelDomainsCache for MemoryCache<TopLevelDomains> {
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Option<TopLevelDomains>> {
        Box::pin(async move { self.get_inner(uri) })
    }

    fn remember<'a>(&'a self, uri: &'a str, tlds: &'a TopLevelDomains) -> BoxFuture<'a, bool> {
        let cloned = tlds.clone();
        Box::pin(async move { self.set_inner(uri, cloned) })
    }

    fn forget<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move { self.delete_inner(uri) })
    }
}
