# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.4.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.3
Update both dependencies if you use the Laravel adapter.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-domain-parser = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-domain-parser = "0.4"
```

If you use only `laravel-rust-domain-parser-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands and requirement lines in the README and the guides name the current versions.

### Migration from 0.2

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-domain-parser = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-domain-parser = "0.3"
```

If you use only `laravel-rust-domain-parser-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-domain-parser = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-domain-parser = "0.2"
```

If you use only `laravel-rust-domain-parser-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.0] - 2026-12-15

### Added

- Framework-free core crate `laravel-rust-domain-parser-core`:
  - `Domain`, `RegisteredName`, `Suffix`, and `ResolvedDomain` value objects with right-to-left
    label indexing, label mutation (`prepend`, `append`, `with_label`, `without_label`, `slice`,
    `clear`, `with_root_label`, `without_root_label`, `when`), IDNA ASCII/Unicode conversion, and
    optional `serde` serialization.
  - Strict UTS #46 IDNA conversion (`to_ascii`, `to_unicode`, `IdnaOptions`, `IdnaInfo`) with
    STD3 ASCII rules, hyphen 3–4 checks, BiDi, joiner checks, DNS wire-length bounds, WHATWG URL
    Standard IPv4/numeric-final-label exclusion, and a per-label script-mixing policy using
    Unicode `Script` and `Script_Extensions`.
  - Clean-room Mozilla Public Suffix List parser and O(depth) trie resolver (`Rules`) supporting
    `resolve`, `get_cookie_domain`, `get_icann_domain`, `get_private_domain`, bounded loading
    (`ParseLimits`), and strict snapshot completeness checks (ICANN + PRIVATE sections).
  - IANA Root Zone Database Top-Level Domain parser and resolver (`TopLevelDomains`,
    `ParsedTopLevelDomains`, `Timestamp`) preserving input order and enforcing non-empty lists.
  - Async cache-first storage abstractions (`RulesStorage`, `TopLevelDomainsStorage`, `MemoryCache`),
    versioned case-preserving cache keys (`cache_key`), and URI validation/redaction helpers.
  - Bundled Mozilla Public Suffix List (MPL-2.0) and IANA Root Zone TLD snapshots under the
    default `bundled-lists` feature, synced with checksums via `scripts/sync-lists.sh`.
- Laravel for Rust 0.3 adapter crate `laravel-rust-domain-parser`:
  - `DomainParserConfig` (`DOMAIN_PARSER_*` environment variables with boot-time validation and
    redacted `Debug` output).
  - `LaravelListCache`, `LaravelHttpClient` (HTTPS-only by default, redirects disabled, bounded
    timeouts and streaming byte caps, origin-only tracing redaction), and `StorageFactory`.
  - `DomainParser` application singleton with serialized, atomic cache-backed list refreshes.
  - `ValidDomain` validation rule (`DomainPolicy::KnownPublicSuffix`, `Icann`, `Private`, `Iana`,
    `AnyRegistrable`) and `DomainParserServiceProvider`.
- Verification suites: 166 PHP-generated conformance fixtures (`jeremykendall/php-domain-parser`
  v6.5.0), 78 official Mozilla PSL test vectors (`tests.txt`), security boundary tests, adapter
  integration tests, and three libFuzzer targets (`domain_parse`, `psl_parse`, `iana_parse`).
