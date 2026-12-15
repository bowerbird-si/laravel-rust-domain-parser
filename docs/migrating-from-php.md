# Migrating from PHP

Map `jeremykendall/php-domain-parser` v6.5.0 classes, methods, storage adapters, and exceptions to `laravel-rust-domain-parser`, and review every deliberate difference.

## Before and after

PHP:

```php
use Pdp\Rules;
use Pdp\TopLevelDomains;

$rules = Rules::fromPath('/path/to/public_suffix_list.dat');
$result = $rules->resolve('docs.example.github.io');
$suffix = $result->suffix()->toString();            // "github.io"
$registrable = $result->registrableDomain()->value(); // "example.github.io"
$isPrivate = $result->suffix()->isPrivate();         // true

$tlds = TopLevelDomains::fromPath('/path/to/tlds-alpha-by-domain.txt');
$iana = $tlds->getIANADomain('www.example.com');
```

Rust:

```rust
use laravel_rust_domain_parser::{DomainParserError, Rules, TopLevelDomains};

fn main() -> Result<(), DomainParserError> {
    let rules = Rules::from_path("/path/to/public_suffix_list.dat")?;
    let result = rules.resolve(Some("docs.example.github.io"));
    let suffix = result.suffix().as_str();            // "github.io"
    let registrable = result.registrable_domain().value(); // Some("example.github.io")
    let is_private = result.suffix().is_private();     // true

    let tlds = TopLevelDomains::from_path("/path/to/tlds-alpha-by-domain.txt")?;
    let iana = tlds.get_iana_domain(Some("www.example.com"))?;
    assert!(iana.suffix().is_iana());
    Ok(())
}
```

## API mapping

| PHP (`Pdp\*`) | Rust (`laravel_rust_domain_parser`) |
| --- | --- |
| `Domain::fromIDNA2008($domain)` | `Domain::from_idna2008(Option<&str>)` |
| `Domain::fromIDNA2003($domain)` | `Domain::from_idna2003(Option<&str>)` |
| `RegisteredName::fromIDNA2008($domain)` | `RegisteredName::from_idna2008(Option<&str>)` |
| `Idna::toAscii($domain, $opts)` | `to_ascii(&str, IdnaOptions)` |
| `Idna::toUnicode($domain, $opts)` | `to_unicode(&str, IdnaOptions)` |
| `Suffix::fromICANN` / `fromPrivate` / `fromIANA` / `fromUnknown` | `Suffix::from_icann` / `from_private` / `from_iana` / `from_unknown` |
| `ResolvedDomain::fromICANN` / `fromPrivate` / `fromIANA` / `fromUnknown` | `ResolvedDomain::from_icann` / `from_private` / `from_iana` / `from_unknown` |
| `Rules::fromString` / `Rules::fromPath` | `Rules::from_str_checked` / `Rules::from_path` / `Rules::bundled()` |
| `Rules::resolve` / `getCookieDomain` / `getICANNDomain` / `getPrivateDomain` | `Rules::resolve` / `get_cookie_domain` / `get_icann_domain` / `get_private_domain` |
| `TopLevelDomains::fromString` / `fromPath` | `TopLevelDomains::from_str_checked` / `from_path` / `TopLevelDomains::bundled()` |
| `TopLevelDomains::resolve` / `getIANADomain` | `TopLevelDomains::resolve` / `get_iana_domain` |
| `ResourceUri::PUBLIC_SUFFIX_LIST_URI` / `TOP_LEVEL_DOMAIN_LIST_URI` | `PUBLIC_SUFFIX_LIST_URI` / `TOP_LEVEL_DOMAIN_LIST_URI` |
| `Storage\RulesStorage` / `Storage\TopLevelDomainsStorage` | `RulesStorage` / `TopLevelDomainsStorage` / `DomainParser` |
| `CannotProcessHost` | `DomainParserError` |
| `SyntaxError` | `SyntaxError` |
| `UnableToResolveDomain` | `ResolveError` |
| `UnableToLoadResource` | `LoadResourceError` |
| `UnableToLoadPublicSuffixList` | `LoadPublicSuffixListError` |
| `UnableToLoadTopLevelDomainList` | `LoadTopLevelDomainListError` |

## Deliberate differences from PHP

Every intentional difference is recorded as `diverged` in [`parity.toml`](../parity.toml):

1. **Strict DNS, IDNA, and script validation (`domain.strict_validation`):** this package enforces DNS wire limits (253 ASCII bytes without root dot, 63 bytes per label, 127 labels), validates Punycode ACE labels on ASCII inputs, rejects percent-encoded ASCII bytes and non-STD3 punctuation, and rejects single-label cross-script homographs under the UTS #39 Highly Restrictive profile.
2. **Mozilla PSL Formal Algorithm in both sections (`rules.icann_formal_algorithm`):** both ICANN and private sections match only explicit rules, wildcards, and exceptions; unlisted intermediate labels are not treated as ICANN suffixes.
3. **Bounded list loading and safe HTTP defaults (`rules.bounded_loading`):** list loaders enforce default byte and entry caps (`4 MiB` / `200,000` rules for PSL; `512 KiB` / `50,000` entries for IANA), require `https://` by default, disable HTTP redirects, and redact URI credentials and query strings in errors.
4. **Rust value semantics instead of `__set_state()` (`php.set_state`):** PHP's `var_export` / `__set_state` hook is replaced by `Clone`, `PartialEq`, `Eq`, and optional `serde` serialization.

## Migration traps

- **Nullability:** PHP accepts `string|null` directly; Rust uses `Option<&str>` so empty/null domains stay explicit.
- **Bundled lists:** `Rules::bundled()` and `TopLevelDomains::bundled()` are available out of the box when the default `bundled-lists` feature is enabled; disable it with `default-features = false` if you load lists exclusively from files or remote storage.
- **Async storage:** `RulesStorage` and `TopLevelDomainsStorage` are async in Rust so cache and HTTP refreshes integrate cleanly with Tokio and Laravel for Rust.
