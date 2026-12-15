//! Laravel cache-backed storage for Public Suffix List and IANA TLD list snapshots.
//!
//! PHP equivalents: `Pdp\Storage\PublicSuffixListPsr16Cache` and
//! `Pdp\Storage\TopLevelDomainListPsr16Cache`.

use std::time::Duration;

use laravel::cache::Repository;
use laravel::time::ExactDuration;
use laravel_rust_domain_parser_core::{
    BoxFuture, ParseLimits, Rules, RulesCache, RulesStorage, TopLevelDomains, TopLevelDomainsCache,
    TopLevelDomainsStorage, cache_key,
};

use crate::config::DomainParserConfig;
use crate::http::LaravelHttpClient;

/// Resolves the Laravel cache [`Repository`] selected by `config`.
pub(crate) fn repository(config: &DomainParserConfig) -> laravel::Result<Repository> {
    let manager = laravel::cache::manager();
    match config.cache_store.as_deref() {
        None | Some("") | Some("default") => manager.default_store(),
        Some(name) => manager.store(name),
    }
}

/// Cache backend storing canonical PSL and IANA list text in a Laravel cache store.
///
/// Oversized or corrupted cache entries are automatically evicted on read so a bad entry never
/// poisons resolution.
#[derive(Debug, Clone)]
pub struct LaravelListCache {
    store: Option<String>,
    prefix: String,
    ttl: Duration,
    psl_limits: ParseLimits,
    iana_limits: ParseLimits,
    enabled: bool,
}

impl LaravelListCache {
    /// Builds a [`LaravelListCache`] from [`DomainParserConfig`].
    #[must_use]
    pub fn from_config(config: &DomainParserConfig) -> Self {
        Self {
            store: config.cache_store.clone(),
            prefix: config.cache_prefix.clone(),
            ttl: config.cache_ttl,
            psl_limits: config.psl_parse_limits(),
            iana_limits: config.iana_parse_limits(),
            enabled: config.cache_enabled,
        }
    }

    fn repo(&self) -> Option<Repository> {
        if !self.enabled {
            return None;
        }
        let manager = laravel::cache::manager();
        match self.store.as_deref() {
            None | Some("") | Some("default") => manager.default_store().ok(),
            Some(name) => manager.store(name).ok(),
        }
    }

    fn key(&self, kind: &str, uri: &str) -> String {
        cache_key(&format!("{}{kind}:", self.prefix), uri)
    }
}

impl RulesCache for LaravelListCache {
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Option<Rules>> {
        Box::pin(async move {
            let repo = self.repo()?;
            let key = self.key("psl", uri);
            let raw = match repo.get::<String>(&key).await {
                Ok(Some(text)) => text,
                Ok(None) => return None,
                Err(_) => {
                    let _ = repo.forget(&key).await;
                    return None;
                }
            };
            if raw.len() > self.psl_limits.max_bytes {
                let _ = repo.forget(&key).await;
                return None;
            }
            match Rules::from_str_with_limits(&raw, self.psl_limits) {
                Ok(rules) => Some(rules),
                Err(_) => {
                    let _ = repo.forget(&key).await;
                    None
                }
            }
        })
    }

    fn remember<'a>(&'a self, uri: &'a str, rules: &'a Rules) -> BoxFuture<'a, bool> {
        let serialized = rules.to_psl_string();
        Box::pin(async move {
            let Some(repo) = self.repo() else {
                return false;
            };
            if serialized.len() > self.psl_limits.max_bytes {
                return false;
            }
            let key = self.key("psl", uri);
            repo.put(&key, &serialized, ExactDuration::from(self.ttl))
                .await
                .is_ok()
        })
    }

    fn forget<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Some(repo) = self.repo() else {
                return false;
            };
            let key = self.key("psl", uri);
            repo.forget(&key).await.is_ok()
        })
    }
}

impl TopLevelDomainsCache for LaravelListCache {
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Option<TopLevelDomains>> {
        Box::pin(async move {
            let repo = self.repo()?;
            let key = self.key("iana", uri);
            let raw = match repo.get::<String>(&key).await {
                Ok(Some(text)) => text,
                Ok(None) => return None,
                Err(_) => {
                    let _ = repo.forget(&key).await;
                    return None;
                }
            };
            if raw.len() > self.iana_limits.max_bytes {
                let _ = repo.forget(&key).await;
                return None;
            }
            match TopLevelDomains::from_str_with_limits(&raw, self.iana_limits) {
                Ok(tlds) => Some(tlds),
                Err(_) => {
                    let _ = repo.forget(&key).await;
                    None
                }
            }
        })
    }

    fn remember<'a>(&'a self, uri: &'a str, tlds: &'a TopLevelDomains) -> BoxFuture<'a, bool> {
        let serialized = tlds.to_iana_string();
        Box::pin(async move {
            let Some(repo) = self.repo() else {
                return false;
            };
            if serialized.len() > self.iana_limits.max_bytes {
                return false;
            }
            let key = self.key("iana", uri);
            repo.put(&key, &serialized, ExactDuration::from(self.ttl))
                .await
                .is_ok()
        })
    }

    fn forget<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Some(repo) = self.repo() else {
                return false;
            };
            let key = self.key("iana", uri);
            repo.forget(&key).await.is_ok()
        })
    }
}

/// Factory creating cache-backed [`RulesStorage`] and [`TopLevelDomainsStorage`] instances with
/// explicit cache key prefix and TTL configuration.
///
/// PHP equivalent: `Pdp\Storage\PsrStorageFactory`.
#[derive(Debug, Clone)]
pub struct StorageFactory {
    config: DomainParserConfig,
}

impl StorageFactory {
    /// Creates a [`StorageFactory`] from the given [`DomainParserConfig`].
    #[must_use]
    pub fn new(config: DomainParserConfig) -> Self {
        Self { config }
    }

    /// Creates a Public Suffix List [`RulesStorage`] with the given cache key prefix and optional TTL.
    ///
    /// When `cache_ttl` is `None`, the configured [`DomainParserConfig::cache_ttl`] is used.
    ///
    /// PHP equivalent: `PsrStorageFactory::createPublicSuffixListStorage($cachePrefix, $cacheTtl)`.
    #[must_use]
    pub fn create_public_suffix_list_storage(
        &self,
        cache_prefix: impl Into<String>,
        cache_ttl: Option<Duration>,
    ) -> RulesStorage<LaravelListCache, LaravelHttpClient> {
        let mut cfg = self.config.clone();
        cfg.cache_prefix = cache_prefix.into();
        if let Some(ttl) = cache_ttl {
            cfg.cache_ttl = ttl;
        }
        RulesStorage::new(
            LaravelListCache::from_config(&cfg),
            LaravelHttpClient::new(
                cfg.psl_fetch_limits(),
                cfg.iana_fetch_limits(),
                cfg.psl_parse_limits(),
                cfg.iana_parse_limits(),
            ),
        )
    }

    /// Creates an IANA Top-Level Domain [`TopLevelDomainsStorage`] with the given cache key prefix
    /// and optional TTL.
    ///
    /// When `cache_ttl` is `None`, the configured [`DomainParserConfig::cache_ttl`] is used.
    ///
    /// PHP equivalent: `PsrStorageFactory::createTopLevelDomainListStorage($cachePrefix, $cacheTtl)`.
    #[must_use]
    pub fn create_top_level_domain_list_storage(
        &self,
        cache_prefix: impl Into<String>,
        cache_ttl: Option<Duration>,
    ) -> TopLevelDomainsStorage<LaravelListCache, LaravelHttpClient> {
        let mut cfg = self.config.clone();
        cfg.cache_prefix = cache_prefix.into();
        if let Some(ttl) = cache_ttl {
            cfg.cache_ttl = ttl;
        }
        TopLevelDomainsStorage::new(
            LaravelListCache::from_config(&cfg),
            LaravelHttpClient::new(
                cfg.psl_fetch_limits(),
                cfg.iana_fetch_limits(),
                cfg.psl_parse_limits(),
                cfg.iana_parse_limits(),
            ),
        )
    }
}
