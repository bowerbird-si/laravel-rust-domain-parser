# Configuration and validation

Configure environment variables for remote Public Suffix List and IANA TLD refreshes, control cache and HTTP limits, and apply `ValidDomain` policies to request inputs.

## Environment variables

`DomainParserServiceProvider` discovers `DomainParserConfig` automatically and validates every setting during application boot.

| Environment variable | Field | Default | Description |
| --- | --- | --- | --- |
| `DOMAIN_PARSER_PSL_URL` | `psl_url` | `https://publicsuffix.org/list/public_suffix_list.dat` | Remote Public Suffix List URL |
| `DOMAIN_PARSER_IANA_URL` | `iana_url` | `https://data.iana.org/TLD/tlds-alpha-by-domain.txt` | Remote IANA TLD list URL |
| `DOMAIN_PARSER_CACHE_ENABLED` | `cache_enabled` | `true` | Cache fetched lists in the application cache |
| `DOMAIN_PARSER_CACHE_STORE` | `cache_store` | default store | Named Laravel cache store to use |
| `DOMAIN_PARSER_CACHE_PREFIX` | `cache_prefix` | `domain_parser:` | Prefix prepended to hashed cache keys |
| `DOMAIN_PARSER_CACHE_TTL` | `cache_ttl` | `1440` (minutes) | Cache lifetime for fetched lists (24 hours) |
| `DOMAIN_PARSER_FETCH_TIMEOUT` | `fetch_timeout` | `15` (seconds) | Total timeout per remote list fetch |
| `DOMAIN_PARSER_PSL_MAX_BYTES` | `psl_max_bytes` | `4194304` (4 MiB) | Maximum accepted PSL byte size |
| `DOMAIN_PARSER_IANA_MAX_BYTES` | `iana_max_bytes` | `524288` (512 KiB) | Maximum accepted IANA list byte size |
| `DOMAIN_PARSER_ALLOW_HTTP` | `allow_http` | `false` | Permit plaintext `http://` list URLs |
| `DOMAIN_PARSER_REQUIRE_BOTH_SECTIONS` | `require_both_sections` | `true` | Require both complete ICANN and PRIVATE sections on cached and remote PSL snapshots |

Invalid URLs, zero timeouts, zero byte caps, or unknown cache store names fail application boot immediately rather than failing at request time.

## Cache-backed refresher

Resolve `DomainParser` from the container to access the active in-memory snapshots or refresh them through Laravel's cache and HTTP client:

- `parser.load_rules().await` checks the cache first, fetches via HTTP on a miss, parses and validates the list, caches it, and atomically swaps the active in-memory snapshot.
- `parser.refresh_rules().await` bypasses the cache, fetches a fresh list over HTTP, and updates the cache and active snapshot only if download and parsing succeed.
- `parser.forget_rules().await` removes the cached PSL entry.
- `parser.load_tlds().await`, `parser.refresh_tlds().await`, and `parser.forget_tlds().await` provide the same flow for the IANA Root Zone Database.

If a remote refresh fails (timeout, HTTP 4xx/5xx, oversized body, or malformed text), the error is returned and the previously active snapshot stays in service.

## `ValidDomain` validation rule

Attach `ValidDomain` to string fields in `#[laravel::input]` structs. The rule is non-implicit (missing, empty, or `null` optional fields pass unless paired with `required`).

| Builder call | Policy | Consulted list and bare-suffix handling |
| --- | --- | --- |
| `ValidDomain::new()` | `DomainPolicy::KnownPublicSuffix` | Combined PSL (ICANN + PRIVATE); accepts registrable domains with a known suffix and rejects bare ICANN (`co.uk`) and private (`github.io`) suffixes. **Use this default for cookie and tenant boundaries.** |
| `ValidDomain::new().icann()` | `DomainPolicy::Icann` | ICANN section only; rejects bare ICANN suffixes (`co.uk`) but ignores PRIVATE rules, so `github.io` is treated as registrable under `io`. Do not use for shared-host tenant or cookie isolation. |
| `ValidDomain::new().private()` | `DomainPolicy::Private` | PRIVATE section only; accepts registrable domains under a private suffix (`app.github.io`) and rejects bare private suffixes (`github.io`) and ICANN-only domains. |
| `ValidDomain::new().iana()` | `DomainPolicy::Iana` | IANA Root Zone TLD list only (single-label TLDs); ignores multi-label ICANN (`co.uk`) and private (`github.io`) suffixes. Do not use for cookie or tenant isolation. |
| `ValidDomain::new().allow_unknown_tld()` | `DomainPolicy::AnyRegistrable` | Combined PSL (ICANN + PRIVATE) with implicit `*` for unlisted TLDs; rejects bare ICANN (`co.uk`) and private (`github.io`) suffixes while accepting multi-label unlisted-TLD domains (`app.internal`). |
| `.message("...")` | Any | Overrides the default failure message (`ValidDomain::MESSAGE`) |

All policies reject IP addresses (including WHATWG URL IPv4 shorthands and numeric-final-label hosts), oversized inputs, invalid Punycode, reserved hyphens at positions 3–4, and mixed-script labels.
