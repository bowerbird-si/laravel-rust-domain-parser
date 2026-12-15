# Cookbook

End-to-end recipes for cookie scoping, tenant hostname validation, cache-backed list refreshes in tests, and bounded local list loading.

## Scope session cookies to a registrable domain

**Goal:** derive a safe cookie domain from a request host so shared-hosting suffixes never become cookie scopes.

**Setup:** use `laravel-rust-domain-parser-core` (or `laravel-rust-domain-parser`) with default `bundled-lists`.

```rust
use laravel_rust_domain_parser::{DomainParserError, Rules};

fn cookie_domain_for(host: &str) -> Result<String, DomainParserError> {
    let resolved = Rules::bundled().get_cookie_domain(Some(host))?;
    Ok(resolved.registrable_domain().to_ascii().as_str().to_owned())
}

fn main() -> Result<(), DomainParserError> {
    assert_eq!(cookie_domain_for("app.example.com")?, "example.com");
    assert_eq!(cookie_domain_for("docs.example.github.io")?, "example.github.io");
    assert!(cookie_domain_for("github.io").is_err());
    assert!(cookie_domain_for("192.0.2.1").is_err());
    Ok(())
}
```

**How it works and pitfalls:** `get_cookie_domain` consults both ICANN and PRIVATE sections and fails when the host equals a public suffix (such as `github.io` or `co.uk`), is a single label, or is an IP address. Calling `.to_ascii()` guarantees a lowercase ASCII Punycode string suitable for `Set-Cookie` headers.

## Validate tenant hostnames across combined and private policies

**Goal:** accept custom tenant domains on a Laravel for Rust endpoint while rejecting bare ICANN and shared-hosting private suffixes (such as `co.uk` and `github.io`), IP addresses, and mixed-script homographs.

**Setup:** register `DomainParserServiceProvider::new()` on your application.

```rust
use laravel::validation::Valid;
use laravel_rust_domain_parser::ValidDomain;

#[laravel::input]
#[validate(anyone)]
pub struct UpdateTenantDomains {
    #[validate(required, ValidDomain::new())]
    pub primary_domain: String,
    #[validate(ValidDomain::new().private().message("Enter a supported hosted domain."))]
    pub preview_domain: Option<String>,
}

pub async fn update(Valid(form): Valid<UpdateTenantDomains>) -> String {
    format!("Saved {}", form.primary_domain)
}
```

**How it works and pitfalls:** `ValidDomain::new()` uses `DomainPolicy::KnownPublicSuffix`, consulting both the ICANN and PRIVATE sections so bare suffixes like `co.uk` and `github.io` are rejected while registrable domains like `example.com` and `tenant.github.io` are accepted. `preview_domain` is optional and restricts input to the PRIVATE section. Do not use `.icann()` or `.iana()` for shared-host tenant or cookie isolation: those policies consult only their selected list and treat `github.io` as registrable under `io`. Combining `ValidDomain` with `required` prevents empty strings from bypassing validation.

## Refresh cached lists and test with `client::fake()`

**Goal:** load updated Public Suffix List and IANA TLD snapshots into Laravel's cache and verify cache hits and error resilience in tests without touching the network.

**Setup:** register `DomainParserServiceProvider::new()` in your test application.

```rust
use laravel::foundation::Application;
use laravel::http::client;
use laravel_rust_domain_parser::{DomainParser, DomainParserServiceProvider};

async fn refresh_with_fake(app: &Application) -> laravel::Result<()> {
    let psl_url = "https://mirror.example.com/psl.dat";
    app.scope(|| async {
        let http = client::fake().with(
            psl_url,
            "// ===BEGIN ICANN DOMAINS===\ncustomtld\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nhost.customtld\n// ===END PRIVATE DOMAINS===\n",
        );

        let parser = laravel::resolve::<DomainParser>().await?;
        let rules = parser.load_rules().await.map_err(|e| laravel::Error::msg(e.to_string()))?;
        assert_eq!(rules.resolve(Some("app.customtld")).suffix().value(), Some("customtld"));

        // Second call serves from cache without sending another HTTP request.
        let _ = parser.load_rules().await.map_err(|e| laravel::Error::msg(e.to_string()))?;
        http.assert_sent_count(1);
        Ok::<_, laravel::Error>(())
    })
    .await
}
```

**How it works and pitfalls:** `LaravelHttpClient` uses `laravel::http::client`, so `client::fake()` intercepts requests cleanly. Keep the returned `HttpFake` guard alive until assertions finish.

## Load a local Public Suffix List with custom bounds

**Goal:** parse an operator-managed PSL file from disk without bundling or network access, enforcing tight size and rule ceilings.

**Setup:** disable `bundled-lists` if you want a minimal binary (`default-features = false`).

```rust
use std::path::Path;
use laravel_rust_domain_parser::{DomainParserError, ParseLimits, Rules};

fn load_operator_psl(path: &Path) -> Result<Rules, DomainParserError> {
    let limits = ParseLimits::new(1024 * 1024, 50_000);
    Rules::from_path_with_limits(path, limits)
}
```

**How it works and pitfalls:** `Rules::from_path_with_limits` reads at most `max_bytes + 1` bytes from disk before rejecting an oversized file with `LoadResourceError::ResponseTooLarge`, preventing an unexpected file from exhausting memory.
