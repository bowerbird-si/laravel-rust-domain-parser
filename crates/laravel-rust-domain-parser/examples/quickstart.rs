//! Quick start example compiled in CI and mirrored in `README.md`.

use laravel::Application;
use laravel_rust_domain_parser::{
    DomainParserError, DomainParserServiceProvider, Rules, TopLevelDomains, ValidDomain,
};

#[laravel::input]
#[validate(anyone)]
#[allow(dead_code)]
struct TenantHostname {
    #[validate(required, ValidDomain::new().icann())]
    hostname: String,
}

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

    let _builder = Application::configure().with_providers(|providers| {
        providers.add(DomainParserServiceProvider::new());
    });

    Ok(())
}
