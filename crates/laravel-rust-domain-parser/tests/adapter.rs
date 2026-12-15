//! Integration tests for the Laravel for Rust adapter: config, cache-backed refresher, bounded
//! HTTP client, service provider, and `ValidDomain` validation rule.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use laravel::config::Env;
use laravel::foundation::Application;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel::validation::Valid;
use laravel_rust_domain_parser::{
    BoxFuture, DomainParser, DomainParserConfig, DomainParserError, DomainParserServiceProvider,
    LoadResourceError, PUBLIC_SUFFIX_LIST_URI, Rules, RulesClient, TOP_LEVEL_DOMAIN_LIST_URI,
    TopLevelDomains, ValidDomain,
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
