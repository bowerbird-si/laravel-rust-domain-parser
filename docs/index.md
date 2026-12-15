# laravel-rust-domain-parser

Rust port of [`jeremykendall/php-domain-parser`](https://github.com/jeremykendall/php-domain-parser): Public Suffix List and IANA root-zone domain parser for Laravel for Rust.

It resolves hostnames into suffix, second-level domain, registrable domain, and subdomain components against the Mozilla Public Suffix List (ICANN and private sections) and the IANA Root Zone Database, normalizes IDNA UTS #46 strictly, and ships a framework-free core crate (`laravel-rust-domain-parser-core`) alongside a Laravel for Rust adapter with configuration, a cache-backed refresher, and the `ValidDomain` validation rule.

| If you want to… | Read |
| --- | --- |
| Install the package and resolve or validate your first domain | [Getting started](getting-started.md) |
| Understand ICANN, private, and IANA resolution, IDNA, and value objects | [Resolving domains](resolving-domains.md) |
| Configure cache-backed refreshes, HTTP limits, and `ValidDomain` policies | [Configuration and validation](configuration.md) |
| Follow end-to-end recipes for cookie scoping, tenant validation, and testing | [Cookbook](cookbook.md) |
| Map `jeremykendall/php-domain-parser` classes and methods to Rust | [Migrating from PHP](migrating-from-php.md) |
| Diagnose syntax, resolution, fetch, or startup errors | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, IDNA and script limits, and fetch protections | [Security](security.md) |

See the [README](../README.md#differences-from-php) for the summary of deliberate differences from the PHP package.

Community package, not affiliated with Laravel.
