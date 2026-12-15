# Getting started

Install `laravel-rust-domain-parser`, resolve a domain against the bundled Public Suffix List and IANA TLD list, and register `DomainParserServiceProvider` in your application.

## Prerequisites

- Rust 1.99 or newer (edition 2024)
- A Laravel for Rust 0.3 application (for the adapter crate; `laravel-rust-domain-parser-core` has no framework dependency)

## Install

Add the adapter crate to your `Cargo.toml`:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-domain-parser laravel-rust-domain-parser
```

If you only need the framework-free parser without Laravel for Rust, add the core crate instead:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-domain-parser laravel-rust-domain-parser-core
```

Both crates bundle verified snapshots of the Mozilla Public Suffix List (MPL-2.0) and the IANA Root Zone TLD list under the default `bundled-lists` feature.

## Resolve a domain directly

Use `Rules::bundled()` for Public Suffix List resolution (ICANN and private sections) and `TopLevelDomains::bundled()` for IANA root-zone TLD checks:

```rust
use laravel_rust_domain_parser::{DomainParserError, Rules, TopLevelDomains};

fn main() -> Result<(), DomainParserError> {
    let rules = Rules::bundled();
    let resolved = rules.resolve(Some("docs.example.github.io"));
    assert_eq!(resolved.suffix().value(), Some("github.io"));
    assert_eq!(resolved.registrable_domain().value(), Some("example.github.io"));
    assert_eq!(resolved.sub_domain().value(), Some("docs"));
    assert!(resolved.suffix().is_private());

    let tlds = TopLevelDomains::bundled();
    let iana = tlds.get_iana_domain(Some("www.example.com"))?;
    assert_eq!(iana.suffix().value(), Some("com"));
    assert!(iana.suffix().is_iana());
    Ok(())
}
```

## Register the service provider

Register `DomainParserServiceProvider` on your `Application` to load `DOMAIN_PARSER_*` environment settings into `DomainParserConfig`, register the `DomainParser` singleton, and enable the `ValidDomain` validation rule:

```rust
use laravel::Application;
use laravel::validation::Valid;
use laravel_rust_domain_parser::{DomainParserServiceProvider, ValidDomain};

#[laravel::input]
#[validate(anyone)]
struct TenantHostname {
    #[validate(required, ValidDomain::new().icann())]
    hostname: String,
}

async fn store(Valid(form): Valid<TenantHostname>) -> String {
    format!("Accepted tenant hostname: {}", form.hostname)
}

let _builder = Application::configure()
    .with_providers(|providers| {
        providers.add(DomainParserServiceProvider::new());
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.post("/tenants", store);
        });
    });
```

## Next steps

- Learn how ICANN, private, and IANA resolution and IDNA conversion work in [Resolving domains](resolving-domains.md).
- Configure cache-backed list refreshing and `ValidDomain` policies in [Configuration and validation](configuration.md).
- Follow complete recipes in the [Cookbook](cookbook.md).
