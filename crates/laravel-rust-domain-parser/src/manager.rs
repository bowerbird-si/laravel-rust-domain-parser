//! Application-scoped domain parser service with cache-backed PSL and IANA list refreshing.

use std::fmt;
use std::sync::{Arc, RwLock};

use laravel_rust_domain_parser_core::{
    BoxFuture, DomainParserError, ResolvedDomain, Rules, RulesCache, RulesClient, RulesStorage,
    TopLevelDomains, TopLevelDomainsCache, TopLevelDomainsClient, TopLevelDomainsStorage,
};

use crate::config::DomainParserConfig;

struct DynRulesCache(Arc<dyn RulesCache>);
impl RulesCache for DynRulesCache {
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Option<Rules>> {
        self.0.fetch(uri)
    }
    fn remember<'a>(&'a self, uri: &'a str, rules: &'a Rules) -> BoxFuture<'a, bool> {
        self.0.remember(uri, rules)
    }
    fn forget<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, bool> {
        self.0.forget(uri)
    }
}

struct DynRulesClient(Arc<dyn RulesClient>);
impl RulesClient for DynRulesClient {
    fn get<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<Rules, DomainParserError>> {
        self.0.get(uri)
    }
}

struct DynTldsCache(Arc<dyn TopLevelDomainsCache>);
impl TopLevelDomainsCache for DynTldsCache {
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Option<TopLevelDomains>> {
        self.0.fetch(uri)
    }
    fn remember<'a>(&'a self, uri: &'a str, tlds: &'a TopLevelDomains) -> BoxFuture<'a, bool> {
        self.0.remember(uri, tlds)
    }
    fn forget<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, bool> {
        self.0.forget(uri)
    }
}

struct DynTldsClient(Arc<dyn TopLevelDomainsClient>);
impl TopLevelDomainsClient for DynTldsClient {
    fn get<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<TopLevelDomains, DomainParserError>> {
        self.0.get(uri)
    }
}

/// Application singleton managing active [`Rules`] and [`TopLevelDomains`] snapshots alongside
/// cache-backed remote refreshers.
///
/// Resolution methods read the active in-memory snapshots without blocking on network or cache I/O.
/// Calling [`DomainParser::load_rules`] or [`DomainParser::refresh_rules`] validates fetched lists
/// completely before caching or swapping the active snapshot, so a failed or malformed refresh
/// never disrupts ongoing domain resolution. Publication is serialized per list across a
/// `DomainParser` instance and its clones (independent `DomainParser` instances sharing a cache
/// backend hold separate locks).
#[derive(Clone)]
pub struct DomainParser {
    config: DomainParserConfig,
    rules: Arc<RwLock<Arc<Rules>>>,
    tlds: Arc<RwLock<Arc<TopLevelDomains>>>,
    rules_storage: Arc<RulesStorage<DynRulesCache, DynRulesClient>>,
    tlds_storage: Arc<TopLevelDomainsStorage<DynTldsCache, DynTldsClient>>,
    rules_refresh_lock: Arc<tokio::sync::Mutex<()>>,
    tlds_refresh_lock: Arc<tokio::sync::Mutex<()>>,
}

impl fmt::Debug for DomainParser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainParser")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl DomainParser {
    /// Creates a new [`DomainParser`] with initial snapshots and cache/client backends.
    #[must_use]
    pub fn new(
        config: DomainParserConfig,
        initial_rules: Rules,
        initial_tlds: TopLevelDomains,
        rules_cache: Arc<dyn RulesCache>,
        rules_client: Arc<dyn RulesClient>,
        tlds_cache: Arc<dyn TopLevelDomainsCache>,
        tlds_client: Arc<dyn TopLevelDomainsClient>,
    ) -> Self {
        Self {
            config,
            rules: Arc::new(RwLock::new(Arc::new(initial_rules))),
            tlds: Arc::new(RwLock::new(Arc::new(initial_tlds))),
            rules_storage: Arc::new(RulesStorage::new(
                DynRulesCache(rules_cache),
                DynRulesClient(rules_client),
            )),
            tlds_storage: Arc::new(TopLevelDomainsStorage::new(
                DynTldsCache(tlds_cache),
                DynTldsClient(tlds_client),
            )),
            rules_refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            tlds_refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Returns the configuration associated with this parser instance.
    #[must_use]
    pub fn config(&self) -> &DomainParserConfig {
        &self.config
    }

    /// Returns a handle to the currently active [`Rules`] snapshot.
    #[must_use]
    pub fn rules(&self) -> Arc<Rules> {
        self.rules
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|poisoned| Arc::clone(&poisoned.into_inner()))
    }

    /// Returns a handle to the currently active [`TopLevelDomains`] snapshot.
    #[must_use]
    pub fn tlds(&self) -> Arc<TopLevelDomains> {
        self.tlds
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|poisoned| Arc::clone(&poisoned.into_inner()))
    }

    /// Best-effort cookie-domain resolution against the active Public Suffix List.
    ///
    /// PHP equivalent: `Rules::resolve($host)`.
    #[must_use]
    pub fn resolve(&self, host: Option<&str>) -> ResolvedDomain {
        self.rules().resolve(host)
    }

    /// Strict cookie-domain resolution against the active Public Suffix List.
    ///
    /// PHP equivalent: `Rules::getCookieDomain($host)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if `host` is invalid or unregistrable.
    pub fn get_cookie_domain(&self, host: Option<&str>) -> Result<ResolvedDomain, DomainParserError> {
        self.rules().get_cookie_domain(host)
    }

    /// Strict ICANN resolution against the active Public Suffix List.
    ///
    /// PHP equivalent: `Rules::getICANNDomain($host)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if `host` is invalid or has no ICANN public suffix.
    pub fn get_icann_domain(&self, host: Option<&str>) -> Result<ResolvedDomain, DomainParserError> {
        self.rules().get_icann_domain(host)
    }

    /// Strict private-section resolution against the active Public Suffix List.
    ///
    /// PHP equivalent: `Rules::getPrivateDomain($host)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if `host` is invalid or has no private public suffix.
    pub fn get_private_domain(&self, host: Option<&str>) -> Result<ResolvedDomain, DomainParserError> {
        self.rules().get_private_domain(host)
    }

    /// Best-effort IANA resolution against the active IANA Root Zone TLD list.
    ///
    /// PHP equivalent: `TopLevelDomains::resolve($host)`.
    #[must_use]
    pub fn resolve_iana(&self, host: Option<&str>) -> ResolvedDomain {
        self.tlds().resolve(host)
    }

    /// Strict IANA resolution against the active IANA Root Zone TLD list.
    ///
    /// PHP equivalent: `TopLevelDomains::getIANADomain($host)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if `host` is invalid or its TLD is not in the IANA root zone.
    pub fn get_iana_domain(&self, host: Option<&str>) -> Result<ResolvedDomain, DomainParserError> {
        self.tlds().get_iana_domain(host)
    }

    /// Loads Public Suffix List rules from the cache-backed storage (fetching on cache miss) and
    /// swaps them into the active snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if fetching or parsing fails; the previous snapshot remains
    /// active.
    pub async fn load_rules(&self) -> Result<Arc<Rules>, DomainParserError> {
        let _guard = self.rules_refresh_lock.lock().await;
        let fetched = self.rules_storage.get(&self.config.psl_url).await?;
        let arc = Arc::new(fetched);
        if let Ok(mut guard) = self.rules.write() {
            *guard = Arc::clone(&arc);
        }
        Ok(arc)
    }

    /// Forces a remote refresh of the Public Suffix List, updating the cache and active snapshot
    /// only after parsing succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if fetching or parsing fails; the cache and active snapshot
    /// remain unchanged.
    pub async fn refresh_rules(&self) -> Result<Arc<Rules>, DomainParserError> {
        let _guard = self.rules_refresh_lock.lock().await;
        let fetched = self.rules_storage.refresh(&self.config.psl_url).await?;
        let arc = Arc::new(fetched);
        if let Ok(mut guard) = self.rules.write() {
            *guard = Arc::clone(&arc);
        }
        Ok(arc)
    }

    /// Evicts the cached Public Suffix List entry for the configured URL.
    pub async fn forget_rules(&self) -> bool {
        let _guard = self.rules_refresh_lock.lock().await;
        self.rules_storage.delete(&self.config.psl_url).await
    }

    /// Loads the IANA Root Zone TLD list from cache-backed storage (fetching on cache miss) and
    /// swaps it into the active snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if fetching or parsing fails.
    pub async fn load_tlds(&self) -> Result<Arc<TopLevelDomains>, DomainParserError> {
        let _guard = self.tlds_refresh_lock.lock().await;
        let fetched = self.tlds_storage.get(&self.config.iana_url).await?;
        let arc = Arc::new(fetched);
        if let Ok(mut guard) = self.tlds.write() {
            *guard = Arc::clone(&arc);
        }
        Ok(arc)
    }

    /// Forces a remote refresh of the IANA TLD list, updating the cache and active snapshot only
    /// after parsing succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if fetching or parsing fails.
    pub async fn refresh_tlds(&self) -> Result<Arc<TopLevelDomains>, DomainParserError> {
        let _guard = self.tlds_refresh_lock.lock().await;
        let fetched = self.tlds_storage.refresh(&self.config.iana_url).await?;
        let arc = Arc::new(fetched);
        if let Ok(mut guard) = self.tlds.write() {
            *guard = Arc::clone(&arc);
        }
        Ok(arc)
    }

    /// Evicts the cached IANA TLD list entry for the configured URL.
    pub async fn forget_tlds(&self) -> bool {
        let _guard = self.tlds_refresh_lock.lock().await;
        self.tlds_storage.delete(&self.config.iana_url).await
    }
}
