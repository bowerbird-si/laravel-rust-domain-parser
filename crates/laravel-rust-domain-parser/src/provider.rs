//! Service provider registering `DomainParserConfig` and the `DomainParser` singleton.

use std::fmt;
use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel_rust_domain_parser_core::{
    Rules, RulesCache, RulesClient, TopLevelDomains, TopLevelDomainsCache, TopLevelDomainsClient,
};

use crate::cache::{self, LaravelListCache};
use crate::config::DomainParserConfig;
use crate::http::LaravelHttpClient;
use crate::manager::DomainParser;

/// Registers [`DomainParserConfig`] and the [`DomainParser`] singleton in a Laravel for Rust
/// application.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_domain_parser::DomainParserServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(DomainParserServiceProvider::new());
/// });
/// ```
#[derive(Clone, Default)]
pub struct DomainParserServiceProvider {
    rules: Option<Rules>,
    tlds: Option<TopLevelDomains>,
    rules_client: Option<Arc<dyn RulesClient>>,
    tlds_client: Option<Arc<dyn TopLevelDomainsClient>>,
    rules_cache: Option<Arc<dyn RulesCache>>,
    tlds_cache: Option<Arc<dyn TopLevelDomainsCache>>,
}

impl fmt::Debug for DomainParserServiceProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainParserServiceProvider")
            .field("custom_rules", &self.rules.is_some())
            .field("custom_tlds", &self.tlds.is_some())
            .field("custom_rules_client", &self.rules_client.is_some())
            .field("custom_tlds_client", &self.tlds_client.is_some())
            .finish()
    }
}

impl DomainParserServiceProvider {
    /// Creates a provider initialized with the bundled PSL and IANA snapshots, Laravel cache
    /// storage, and the bounded Laravel HTTP client.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts the parser with a custom [`Rules`] snapshot instead of the bundled PSL.
    #[must_use]
    pub fn rules(mut self, rules: Rules) -> Self {
        self.rules = Some(rules);
        self
    }

    /// Starts the parser with a custom [`TopLevelDomains`] snapshot instead of the bundled IANA list.
    #[must_use]
    pub fn tlds(mut self, tlds: TopLevelDomains) -> Self {
        self.tlds = Some(tlds);
        self
    }

    /// Overrides the HTTP client used to fetch Public Suffix List updates.
    #[must_use]
    pub fn rules_client(mut self, client: impl RulesClient + 'static) -> Self {
        self.rules_client = Some(Arc::new(client));
        self
    }

    /// Overrides the HTTP client used to fetch IANA TLD list updates.
    #[must_use]
    pub fn tlds_client(mut self, client: impl TopLevelDomainsClient + 'static) -> Self {
        self.tlds_client = Some(Arc::new(client));
        self
    }

    /// Overrides the cache backend used for Public Suffix List updates.
    #[must_use]
    pub fn rules_cache(mut self, cache: impl RulesCache + 'static) -> Self {
        self.rules_cache = Some(Arc::new(cache));
        self
    }

    /// Overrides the cache backend used for IANA TLD list updates.
    #[must_use]
    pub fn tlds_cache(mut self, cache: impl TopLevelDomainsCache + 'static) -> Self {
        self.tlds_cache = Some(Arc::new(cache));
        self
    }
}

impl ServiceProvider for DomainParserServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let initial_rules = self.rules.clone();
        let initial_tlds = self.tlds.clone();
        let rules_client = self.rules_client.clone();
        let tlds_client = self.tlds_client.clone();
        let rules_cache = self.rules_cache.clone();
        let tlds_cache = self.tlds_cache.clone();

        app.singleton(move |container: Container| {
            let initial_rules = initial_rules.clone();
            let initial_tlds = initial_tlds.clone();
            let rules_client = rules_client.clone();
            let tlds_client = tlds_client.clone();
            let rules_cache = rules_cache.clone();
            let tlds_cache = tlds_cache.clone();

            async move {
                let section = container.config().section::<DomainParserConfig>().clone();
                let rules = match initial_rules {
                    Some(r) => r,
                    None => default_initial_rules()?,
                };
                let tlds = match initial_tlds {
                    Some(t) => t,
                    None => default_initial_tlds()?,
                };
                let default_cache = Arc::new(LaravelListCache::from_config(&section));
                let default_http = Arc::new(LaravelHttpClient::new(
                    section.psl_fetch_limits(),
                    section.iana_fetch_limits(),
                    section.psl_parse_limits(),
                    section.iana_parse_limits(),
                ));

                let r_cache: Arc<dyn RulesCache> = rules_cache.unwrap_or_else(|| default_cache.clone());
                let t_cache: Arc<dyn TopLevelDomainsCache> =
                    tlds_cache.unwrap_or_else(|| default_cache.clone());
                let r_client: Arc<dyn RulesClient> = rules_client.unwrap_or_else(|| default_http.clone());
                let t_client: Arc<dyn TopLevelDomainsClient> =
                    tlds_client.unwrap_or_else(|| default_http.clone());

                Ok::<_, laravel::Error>(DomainParser::new(
                    section, rules, tlds, r_cache, r_client, t_cache, t_client,
                ))
            }
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let section = app.config().section::<DomainParserConfig>();
        section.validate()?;
        if section.cache_enabled {
            cache::repository(section).map_err(|err| {
                laravel::Error::msg(format!(
                    "DOMAIN_PARSER_CACHE_STORE names a store the application does not have: {err}"
                ))
            })?;
        }
        Ok(())
    }
}

#[cfg(feature = "bundled-lists")]
fn default_initial_rules() -> laravel::Result<Rules> {
    Ok(Rules::bundled().clone())
}

#[cfg(not(feature = "bundled-lists"))]
fn default_initial_rules() -> laravel::Result<Rules> {
    Rules::from_str_checked("").map_err(|err| laravel::Error::msg(err.to_string()))
}

#[cfg(feature = "bundled-lists")]
fn default_initial_tlds() -> laravel::Result<TopLevelDomains> {
    Ok(TopLevelDomains::bundled().clone())
}

#[cfg(not(feature = "bundled-lists"))]
fn default_initial_tlds() -> laravel::Result<TopLevelDomains> {
    TopLevelDomains::from_str_checked("# Version 0, Last Updated Thu Jan 01 00:00:00 1970 UTC\n")
        .map_err(|err| laravel::Error::msg(err.to_string()))
}
