# Resolving domains

Resolve hostnames into suffix, second-level domain, registrable domain, and subdomain parts using the Public Suffix List or the IANA Root Zone Database, with strict IDNA UTS #46 handling.

## Public Suffix List resolution

`Rules` loads the ICANN and PRIVATE sections of the Mozilla Public Suffix List and provides four resolution methods:

| Method | Behaviour |
| --- | --- |
| `Rules::resolve(host)` | Best-effort cookie-domain resolution; returns an empty or suffix-less `ResolvedDomain` on invalid or unregistrable inputs without returning `Err`. |
| `Rules::get_cookie_domain(host)` | Strict cookie-domain resolution (prefers PRIVATE when deeper than ICANN, else ICANN, else unknown 1-label TLD); returns `Err` on invalid or bare-suffix inputs. |
| `Rules::get_icann_domain(host)` | Resolves strictly against the ICANN section; returns `ResolveError::MissingSuffix` if no ICANN rule matches. |
| `Rules::get_private_domain(host)` | Resolves strictly against the PRIVATE section; returns `ResolveError::MissingSuffix` if no private rule matches. |

For `myblog.blogspot.com`:

- `get_cookie_domain` returns suffix `blogspot.com` (`is_private() == true`) and registrable domain `myblog.blogspot.com`.
- `get_icann_domain` returns suffix `com` (`is_icann() == true`) and registrable domain `blogspot.com`.
- `get_private_domain` returns suffix `blogspot.com` (`is_private() == true`) and registrable domain `myblog.blogspot.com`.

## IANA Root Zone resolution

`TopLevelDomains` parses the authoritative `tlds-alpha-by-domain.txt` file, exposes `version()`, `last_updated()`, `len()`, `contains()`, and `iter()`, and resolves hosts strictly against the single-label IANA root zone:

- `TopLevelDomains::resolve(host)` returns an `IANA` suffix when the TLD is listed, or an unknown empty suffix otherwise.
- `TopLevelDomains::get_iana_domain(host)` returns `Err(DomainParserError::Resolve(ResolveError::MissingSuffix { .. }))` for unlisted TLDs and `ResolveError::UnresolvableDomain` for single-label hosts such as `localhost`.

## Value objects and IDNA UTS #46

- `Domain` parses DNS hostnames under `IdnaMode::Idna2008` (non-transitional UTS #46) or `IdnaMode::Idna2003` (transitional UTS #46, mapping `ß` to `ss`) and rejects IPv4 and IPv6 literals.
- `RegisteredName` shares the same label API (`labels()`, `label(key)`, `keys()`, `prepend()`, `append()`, `with_label()`, `without_label()`, `slice()`, `with_root_label()`, `without_root_label()`, `to_ascii()`, `to_unicode()`, `when()`) while permitting dotted-quad IPv4 literals.
- Labels are indexed right-to-left (TLD at index `0`, negative indices count from the leftmost label), matching `jeremykendall/php-domain-parser`.
- `Suffix` classifies suffixes as `SuffixKind::Icann`, `SuffixKind::Private`, `SuffixKind::Iana`, or `SuffixKind::Unknown`, with predicates `is_known()`, `is_public_suffix()`, `is_icann()`, `is_private()`, and `is_iana()`.
- `ResolvedDomain` exposes `domain()`, `suffix()`, `registrable_domain()`, `second_level_domain()`, `sub_domain()`, plus immutable updates `with_suffix()`, `with_sub_domain()`, and `with_second_level_domain()`.

## Matching errors

All fallible operations return typed `#[non_exhaustive]` errors unified under `DomainParserError`:

- `DomainParserError::Syntax(SyntaxError)` for invalid characters, length limits, IDNA errors (`idna_info()`), mixed-script labels, IP literals, or out-of-range label keys.
- `DomainParserError::Resolve(ResolveError)` for bare suffixes (`IdenticalSuffix`), single-label hosts (`UnresolvableDomain`), section mismatches (`MissingSuffix`), or missing registrable domains (`MissingRegistrableDomain`).
- `DomainParserError::LoadResource(LoadResourceError)` for I/O failures, disallowed URI schemes, HTTP error statuses, timeouts, or oversized responses.
- `DomainParserError::LoadPublicSuffixList(LoadPublicSuffixListError)` and `DomainParserError::LoadTopLevelDomainList(LoadTopLevelDomainListError)` for malformed list content or exceeded parse limits.
