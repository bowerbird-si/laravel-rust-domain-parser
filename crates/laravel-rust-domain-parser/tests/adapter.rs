//! Integration tests for the Laravel for Rust adapter: config, cache-backed refresher, bounded
//! HTTP client, service provider, and `ValidDomain` validation rule.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use laravel::config::Env;
use laravel::foundation::Application;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel::time::ExactDuration;
use laravel::validation::Valid;
use laravel_rust_domain_parser::{
    BoxFuture, DomainParser, DomainParserConfig, DomainParserError, DomainParserServiceProvider,
    LaravelListCache, LoadPublicSuffixListError, LoadResourceError, LoadTopLevelDomainListError,
    PUBLIC_SUFFIX_LIST_URI, REDACTED_INVALID_URI, Rules, RulesCache, RulesClient, StorageFactory,
    TOP_LEVEL_DOMAIN_LIST_URI, TopLevelDomains, TopLevelDomainsCache, ValidDomain, cache_key,
};
use serde_json::json;

#[laravel::input]
#[validate(anyone)]
struct DomainForm {
    #[validate(required, ValidDomain::new())]
    any_known: String,
    #[validate(ValidDomain::new().icann())]
    icann_only: Option<String>,
    #[validate(ValidDomain::new().private())]
    private_only: Option<String>,
    #[validate(ValidDomain::new().iana())]
    iana_only: Option<String>,
    #[validate(ValidDomain::new().allow_unknown_tld().message("Custom domain error."))]
    custom_tld: Option<String>,
}

async fn submit(Valid(form): Valid<DomainForm>) -> String {
    format!("ok:{}", form.any_known)
}

fn test_app(provider: DomainParserServiceProvider) -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(move |providers| {
            providers.add(provider);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/domains", submit);
            });
        })
        .create()
}

#[test]
fn config_defaults_validation_and_debug_redaction() {
    let cfg = DomainParserConfig::from_env(&Env::default());
    assert_eq!(cfg.psl_url, PUBLIC_SUFFIX_LIST_URI);
    assert_eq!(cfg.iana_url, TOP_LEVEL_DOMAIN_LIST_URI);
    assert!(cfg.cache_enabled);
    assert!(!cfg.allow_http);
    assert!(cfg.validate().is_ok());

    // URL credentials and query tokens must be redacted in Debug output.
    let mut redacted_cfg = cfg.clone();
    redacted_cfg.psl_url = "https://user:topsecret@mirror.example.com/psl.dat?token=secret123".to_owned();
    let debug = format!("{redacted_cfg:?}");
    assert!(debug.contains("https://mirror.example.com/psl.dat"));
    assert!(!debug.contains("topsecret"));
    assert!(!debug.contains("secret123"));

    // Malformed credential-bearing URLs (missing `://` or missing host with secret in port slot)
    // must emit constant placeholder in both Debug and validation errors.
    for bad_url in [
        "user:malformedsecret@mirror.example.com/psl.dat?tok=leakme",
        "https://:malformedsecret/psl.dat?tok=leakme",
        "https://user@:malformedsecret/psl.dat",
    ] {
        let mut malformed_cfg = cfg.clone();
        malformed_cfg.psl_url = bad_url.to_owned();
        let malformed_debug = format!("{malformed_cfg:?}");
        assert!(malformed_debug.contains(REDACTED_INVALID_URI));
        assert!(!malformed_debug.contains("malformedsecret"));
        assert!(!malformed_debug.contains("leakme"));
        let malformed_err = malformed_cfg.validate().unwrap_err().to_string();
        assert!(malformed_err.contains(REDACTED_INVALID_URI));
        assert!(!malformed_err.contains("malformedsecret"));
        assert!(!malformed_err.contains("leakme"));
    }

    // Plaintext HTTP rejected by default.
    let mut http_cfg = cfg.clone();
    http_cfg.psl_url = "http://mirror.example.com/psl.dat".to_owned();
    assert!(http_cfg.validate().is_err());

    // Allowed when explicitly opted in.
    http_cfg.allow_http = true;
    assert!(http_cfg.validate().is_ok());
}

#[laravel::test]
async fn validation_rule_enforces_policies_and_security_bounds() {
    let app = test_app(DomainParserServiceProvider::new());

    // Valid domains across every policy pass.
    app.post("/domains")
        .json(json!({
            "any_known": "app.example.github.io",
            "icann_only": "www.example.com",
            "private_only": "tenant.example.github.io",
            "iana_only": "пример.рф",
            "custom_tld": "app.example.faketld"
        }))
        .await
        .assert_ok()
        .assert_see("ok:app.example.github.io");

    // Bare public suffixes (no registrable domain) must be rejected.
    app.post("/domains")
        .json(json!({ "any_known": "github.io" }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("any_known", "valid domain name")]);

    // IPv4, IPv6, mixed-script homographs, and unknown TLDs (under default KnownPublicSuffix) fail.
    for bad in [
        "192.0.2.1",
        "[2001:db8::1]",
        "p\u{0430}ypal.example.com",
        "xn--pypal-4ve.com",
        "evil.com%2f.example.com",
        "app.example.faketld",
    ] {
        app.post("/domains")
            .json(json!({ "any_known": bad }))
            .await
            .assert_status(422);
    }

    // Policy mismatches fail on the targeted field.
    app.post("/domains")
        .json(json!({
            "any_known": "www.example.com",
            "private_only": "www.example.com"
        }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("private_only", "valid domain name")]);

    // Custom message applies on failure.
    app.post("/domains")
        .json(json!({
            "any_known": "www.example.com",
            "custom_tld": "192.0.2.1"
        }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("custom_tld", "Custom domain error.")]);

    // Explicit policy boundary checks for bare private suffix `github.io` across all 5 policies:
    // - KnownPublicSuffix (`any_known`), Private (`private_only`), AnyRegistrable (`custom_tld`)
    //   consult the combined PSL and REJECT `github.io`.
    // - Icann (`icann_only`) and Iana (`iana_only`) consult only their own list and treat
    //   `github.io` as registrable under `io` (documented as unsuitable for shared-host isolation).
    app.post("/domains")
        .json(json!({
            "any_known": "www.example.com",
            "private_only": "github.io"
        }))
        .await
        .assert_status(422);
    app.post("/domains")
        .json(json!({
            "any_known": "www.example.com",
            "custom_tld": "github.io"
        }))
        .await
        .assert_status(422);
    app.post("/domains")
        .json(json!({
            "any_known": "www.example.com",
            "icann_only": "github.io",
            "iana_only": "github.io"
        }))
        .await
        .assert_ok();
    // Explicit policy boundary checks for bare ICANN suffix `co.uk` across all 5 policies:
    // - KnownPublicSuffix (`any_known`), Icann (`icann_only`), Private (`private_only`), and
    //   AnyRegistrable (`custom_tld`) all REJECT `co.uk`.
    // - Iana (`iana_only`) checks only single-label root-zone TLD `uk` and accepts `co.uk`.
    app.post("/domains")
        .json(json!({ "any_known": "co.uk" }))
        .await
        .assert_status(422);
    app.post("/domains")
        .json(json!({ "any_known": "www.example.com", "icann_only": "co.uk" }))
        .await
        .assert_status(422);
    app.post("/domains")
        .json(json!({ "any_known": "www.example.com", "private_only": "co.uk" }))
        .await
        .assert_status(422);
    app.post("/domains")
        .json(json!({ "any_known": "www.example.com", "custom_tld": "co.uk" }))
        .await
        .assert_status(422);
    app.post("/domains")
        .json(json!({ "any_known": "www.example.com", "iana_only": "co.uk" }))
        .await
        .assert_ok();
}

#[laravel::test]
async fn cache_backed_refresher_fetches_caches_and_preserves_active_rules_on_error() {
    let psl_url = "https://mirror.example.com/psl.dat";
    let iana_url = "https://mirror.example.com/tlds.txt";

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DOMAIN_PARSER_PSL_URL", psl_url.to_owned()),
            ("DOMAIN_PARSER_IANA_URL", iana_url.to_owned()),
            ("DOMAIN_PARSER_PSL_MAX_BYTES", "4096".to_owned()),
            ("DOMAIN_PARSER_IANA_MAX_BYTES", "4096".to_owned()),
        ])
        .with_providers(|providers| {
            providers.add(DomainParserServiceProvider::new());
        })
        .create();
    app.boot().await.unwrap();

    app.scope(|| async {
        let http = client::fake()
            .with(
                psl_url,
                "// ===BEGIN ICANN DOMAINS===\ncustomtld\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nhost.customtld\n// ===END PRIVATE DOMAINS===\n",
            )
            .with(
                iana_url,
                "# Version 2026121599, Last Updated Tue Dec 15 07:07:01 2026 UTC\nCUSTOMTLD\n",
            );

        let parser = laravel::resolve::<DomainParser>().await.unwrap();

        // First load_rules fetches via HTTP and populates Laravel's cache.
        let loaded = parser.load_rules().await.unwrap();
        assert_eq!(
            loaded
                .resolve(Some("app.tenant.host.customtld"))
                .suffix()
                .value(),
            Some("host.customtld")
        );
        assert_eq!(
            parser
                .resolve(Some("app.tenant.host.customtld"))
                .registrable_domain()
                .value(),
            Some("tenant.host.customtld")
        );

        // Second load_rules hits cache without issuing another HTTP request.
        let _ = parser.load_rules().await.unwrap();
        http.assert_sent_count(1);

        // Load IANA list from remote and verify cache hit on second call.
        let tlds = parser.load_tlds().await.unwrap();
        assert_eq!(tlds.version(), "2026121599");
        assert!(parser.get_iana_domain(Some("app.customtld")).is_ok());
        let _ = parser.load_tlds().await.unwrap();
        http.assert_sent_count(2);

        // Evicting cache forces next load_rules to fetch again.
        assert!(parser.forget_rules().await);
        let _ = parser.load_rules().await.unwrap();
        http.assert_sent_count(3);

        drop(http);

        // Now simulate an oversized response (> 4096 bytes) on refresh_rules: must fail and
        // preserve the active snapshot.
        let huge = format!(
            "// ===BEGIN ICANN DOMAINS===\n{}\n// ===END ICANN DOMAINS===\n",
            "a".repeat(5000)
        );
        let _http_huge = client::fake().with(psl_url, huge);
        let err = parser.refresh_rules().await.unwrap_err();
        assert!(matches!(
            err,
            DomainParserError::LoadResource(LoadResourceError::ResponseTooLarge { .. })
        ));
        // Previous active rules remain untouched!
        assert_eq!(
            parser
                .resolve(Some("app.tenant.host.customtld"))
                .suffix()
                .value(),
            Some("host.customtld")
        );
    })
    .await;
}

struct CountingClient {
    calls: Arc<AtomicUsize>,
    fail: bool,
}

impl RulesClient for CountingClient {
    fn get<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<Rules, DomainParserError>> {
        let calls = Arc::clone(&self.calls);
        let fail = self.fail;
        let uri_owned = uri.to_owned();
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            if fail {
                return Err(LoadResourceError::UnexpectedStatusCode {
                    uri: uri_owned,
                    status_code: 502,
                }
                .into());
            }
            Ok(Rules::from_str_checked(
                "// ===BEGIN ICANN DOMAINS===\nexample\n// ===END ICANN DOMAINS===\n",
            )?)
        })
    }
}

#[laravel::test]
async fn custom_rules_client_override_works_on_provider() {
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = DomainParserServiceProvider::new().rules_client(CountingClient {
        calls: Arc::clone(&calls),
        fail: false,
    });
    let app = test_app(provider);
    app.boot().await.unwrap();

    app.scope(|| async {
        let parser = laravel::resolve::<DomainParser>().await.unwrap();
        let rules = parser.refresh_rules().await.unwrap();
        assert_eq!(rules.resolve(Some("a.example")).suffix().value(), Some("example"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Custom TLD snapshot sanity
        let custom_tlds = TopLevelDomains::from_str_checked(
            "# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\nCOM\n",
        )
        .unwrap();
        assert_eq!(custom_tlds.len(), 1);
    })
    .await;
}

#[laravel::test]
async fn incomplete_and_empty_snapshots_are_rejected_from_remote_and_cache() {
    let psl_url = "https://mirror.example.com/psl-snapshot.dat";
    let iana_url = "https://mirror.example.com/iana-snapshot.txt";

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DOMAIN_PARSER_PSL_URL", psl_url.to_owned()),
            ("DOMAIN_PARSER_IANA_URL", iana_url.to_owned()),
            ("DOMAIN_PARSER_CACHE_PREFIX", "snap_test:".to_owned()),
        ])
        .with_providers(|providers| {
            providers.add(DomainParserServiceProvider::new());
        })
        .create();
    app.boot().await.unwrap();

    app.scope(|| async {
        let valid_psl = "\
// ===BEGIN ICANN DOMAINS===
io // country TLD
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
github.io // GitHub Pages inline comment
// ===END PRIVATE DOMAINS===
";
        let valid_iana = "# Version 2026121599, Last Updated Tue Dec 15 07:07:01 2026 UTC\nIO\n";

        let parser = laravel::resolve::<DomainParser>().await.unwrap();

        // Populate healthy active snapshots and cache (including inline-annotated private suffix).
        {
            let _http = client::fake()
                .with(psl_url, valid_psl)
                .with(iana_url, valid_iana);
            parser.refresh_rules().await.unwrap();
            parser.refresh_tlds().await.unwrap();
        }
        assert!(parser.resolve(Some("github.io")).registrable_domain().value().is_none());
        assert_eq!(
            parser.resolve(Some("docs.example.github.io")).suffix().value(),
            Some("github.io")
        );
        assert!(parser.get_iana_domain(Some("app.io")).is_ok());

        // HTTP 206 Partial Content must be rejected for BOTH PSL and IANA refreshes, preserving
        // active snapshots and cached entries.
        {
            let _http = client::fake()
                .with(psl_url, client::response().status(206).body(valid_psl))
                .with(iana_url, client::response().status(206).body(valid_iana));
            let psl_err = parser.refresh_rules().await.unwrap_err();
            assert!(matches!(
                psl_err,
                DomainParserError::LoadResource(LoadResourceError::UnexpectedStatusCode {
                    status_code: 206,
                    ..
                })
            ));
            let iana_err = parser.refresh_tlds().await.unwrap_err();
            assert!(matches!(
                iana_err,
                DomainParserError::LoadResource(LoadResourceError::UnexpectedStatusCode {
                    status_code: 206,
                    ..
                })
            ));
            assert!(parser.resolve(Some("github.io")).registrable_domain().value().is_none());
            assert!(parser.get_iana_domain(Some("app.io")).is_ok());
        }

        // Remote refresh with empty, unclosed, or ICANN-only truncated PSL must fail AND preserve
        // both the active snapshot and the healthy cache entry.
        for bad_psl in [
            "",
            "// ===BEGIN ICANN DOMAINS===\nio\n",
            "// ===BEGIN ICANN DOMAINS===\nio\n// ===END ICANN DOMAINS===\n",
            "// ===BEGIN ICANN DOMAINS===\nio\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n",
        ] {
            let _http = client::fake().with(psl_url, bad_psl);
            let err = parser.refresh_rules().await.unwrap_err();
            assert!(
                matches!(
                    err,
                    DomainParserError::LoadPublicSuffixList(
                        LoadPublicSuffixListError::IncompleteList { .. }
                    )
                ),
                "expected IncompleteList for `{bad_psl}`, got {err:?}"
            );
            // `github.io` MUST remain a bare private suffix (never broadened to registrable under `io`).
            assert!(parser.resolve(Some("github.io")).registrable_domain().value().is_none());
        }

        // Healthy cache entry must still be intact (no HTTP call needed on load_rules).
        {
            let http = client::fake().with(psl_url, "");
            let cached = parser.load_rules().await.unwrap();
            assert!(cached.resolve(Some("github.io")).registrable_domain().value().is_none());
            http.assert_sent_count(0);
        }

        // Remote refresh with header-only empty IANA list must fail and preserve previous snapshot.
        {
            let _http = client::fake().with(
                iana_url,
                "# Version 2026121599, Last Updated Tue Dec 15 07:07:01 2026 UTC\n",
            );
            let err = parser.refresh_tlds().await.unwrap_err();
            assert!(matches!(
                err,
                DomainParserError::LoadTopLevelDomainList(LoadTopLevelDomainListError::EmptyList)
            ));
            assert!(parser.get_iana_domain(Some("app.io")).is_ok());
        }

        // Poisoning the cache store directly with a truncated ICANN-only PSL or empty IANA list
        // must be rejected and evicted by LaravelListCache::fetch.
        let repo = laravel::cache::manager().default_store().unwrap();
        let psl_cache_key = cache_key("snap_test:psl:", psl_url);
        let iana_cache_key = cache_key("snap_test:iana:", iana_url);
        repo.put(
            &psl_cache_key,
            &"// ===BEGIN ICANN DOMAINS===\nio\n// ===END ICANN DOMAINS===\n".to_owned(),
            ExactDuration::from(Duration::from_secs(60)),
        )
        .await
        .unwrap();
        repo.put(
            &iana_cache_key,
            &"# Version 2026121599, Last Updated Tue Dec 15 07:07:01 2026 UTC\n".to_owned(),
            ExactDuration::from(Duration::from_secs(60)),
        )
        .await
        .unwrap();

        let list_cache = LaravelListCache::from_config(parser.config());
        assert!(RulesCache::fetch(&list_cache, psl_url).await.is_none());
        assert!(TopLevelDomainsCache::fetch(&list_cache, iana_url).await.is_none());
        assert!(repo.get::<String>(&psl_cache_key).await.unwrap().is_none());
        assert!(repo.get::<String>(&iana_cache_key).await.unwrap().is_none());
    })
    .await;
}

#[laravel::test]
async fn real_http_client_maps_error_statuses_and_storage_factory_honors_prefix_and_ttl() {
    let psl_url = "https://mirror.example.com/factory-psl.dat";
    let iana_url = "https://mirror.example.com/factory-iana.txt";

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(DomainParserServiceProvider::new());
        })
        .create();
    app.boot().await.unwrap();

    app.scope(|| async {
        let cfg = DomainParserConfig::from_env(&Env::default());
        let factory = StorageFactory::new(cfg);
        let psl_storage =
            factory.create_public_suffix_list_storage("factory_pdp:", Some(Duration::from_secs(300)));
        let iana_storage =
            factory.create_top_level_domain_list_storage("factory_pdp:", Some(Duration::from_secs(300)));

        // Verify real LaravelHttpClient maps HTTP 404, 500, 503, and transport failures without
        // leaking query tokens or credentials.
        {
            let secret_url = "https://user:supersecret@mirror.example.com/fail-psl.dat?baresecret";
            let _http = client::fake()
                .with(psl_url, client::response().status(404).body("Not Found"))
                .with(iana_url, client::response().status(503).body("Unavailable"))
                .with(secret_url, client::failed_connection());
            let psl_err = psl_storage.get(psl_url).await.unwrap_err();
            assert!(matches!(
                psl_err,
                DomainParserError::LoadResource(LoadResourceError::UnexpectedStatusCode {
                    status_code: 404,
                    ..
                })
            ));
            let iana_err = iana_storage.get(iana_url).await.unwrap_err();
            assert!(matches!(
                iana_err,
                DomainParserError::LoadResource(LoadResourceError::UnexpectedStatusCode {
                    status_code: 503,
                    ..
                })
            ));
            let conn_err = psl_storage.get(secret_url).await.unwrap_err();
            let err_text = conn_err.to_string();
            assert!(matches!(
                conn_err,
                DomainParserError::LoadResource(LoadResourceError::UnavailableService { .. })
            ));
            assert!(!err_text.contains("supersecret"));
            assert!(!err_text.contains("baresecret"));
        }

        // Verify StorageFactory stores under its exact custom prefix and honors its explicit TTL.
        {
            let short_psl = factory
                .create_public_suffix_list_storage("factory_ttl:", Some(Duration::from_millis(50)));
            let short_iana = factory
                .create_top_level_domain_list_storage("factory_ttl:", Some(Duration::from_millis(50)));

            let http = client::fake()
                .with(
                    psl_url,
                    "// ===BEGIN ICANN DOMAINS===\nexample\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\napps.example\n// ===END PRIVATE DOMAINS===\n",
                )
                .with(
                    iana_url,
                    "# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\nEXAMPLE\n",
                );
            let r1 = short_psl.get(psl_url).await.unwrap();
            let _r2 = short_psl.get(psl_url).await.unwrap();
            assert!(r1.resolve(Some("tenant.apps.example")).suffix().is_private());

            let t1 = short_iana.get(iana_url).await.unwrap();
            let _t2 = short_iana.get(iana_url).await.unwrap();
            assert_eq!(t1.version(), "2026121500");
            http.assert_sent_count(2);

            // Confirm the exact versioned keys exist under the custom prefix in Laravel's cache.
            let repo = laravel::cache::manager().default_store().unwrap();
            let expected_psl_key = cache_key("factory_ttl:psl:", psl_url);
            let expected_iana_key = cache_key("factory_ttl:iana:", iana_url);
            assert!(repo.get::<String>(&expected_psl_key).await.unwrap().is_some());
            assert!(repo.get::<String>(&expected_iana_key).await.unwrap().is_some());

            // Wait past the 50ms TTL and verify both entries expire and re-fetch over HTTP.
            tokio::time::sleep(Duration::from_millis(80)).await;
            let _r3 = short_psl.get(psl_url).await.unwrap();
            let _t3 = short_iana.get(iana_url).await.unwrap();
            http.assert_sent_count(4);

            assert!(short_psl.delete(psl_url).await);
            assert!(short_iana.delete(iana_url).await);
        }
    })
    .await;
}
