# Security

Trust boundaries, hostname normalization invariants, bounded list loading, and application responsibilities when using `laravel-rust-domain-parser` for cookie scoping or tenant isolation.

## What this package enforces

- **Strict DNS length bounds:** raw inputs are capped at `MAX_HOST_INPUT_BYTES` (1024 bytes) before decoding; normalized ASCII hostnames are bounded to 253 bytes (254 with trailing root dot), 63 bytes per label, and 127 labels.
- **Strict IDNA UTS #46 on ASCII and Unicode inputs:** UTS #46 validation (`UseStd3AsciiRules`, `CheckHyphens`, `CheckBidi`, `CheckJoiners`, `VerifyDnsLength`) runs on both ASCII and Unicode hostnames so malformed `xn--` Punycode labels and non-STD3 punctuation cannot pass through unvalidated.
- **Per-label mixed-script rejection (UTS #39 Highly Restrictive):** labels that mix incompatible scripts (such as Latin + Cyrillic or Latin + Greek) are rejected in both Unicode and Punycode forms.
- **Delimiter and percent-encoding isolation:** URI delimiters, whitespace, control characters, and percent-encoded ASCII bytes (`%00`..`%7F`, such as `%2e`, `%2f`, `%00`) are rejected.
- **IP address exclusion:** `Domain` and `Rules` reject dotted-quad IPv4 addresses, numeric IPv4 shorthands (`127.1`, `2130706433`, `0x7f000001`), and IPv6 literals.
- **Fail-closed resolution on malformed hosts:** `Rules::resolve` returns an empty unresolved `ResolvedDomain` (`value() == None`, `registrable_domain().value() == None`) for invalid inputs rather than resolving to a broader suffix.
- **Bounded list parsing and HTTP refreshes:** list parsers use iterative trie insertion with byte, rule-count, and label-depth caps. `LaravelHttpClient` requires `https://` by default, disables HTTP redirects (`Policy::none()`), enforces a total timeout, streams responses with a hard byte limit, and redacts userinfo and query strings from all errors and debug output.
- **Atomic snapshot updates:** `DomainParser::refresh_rules` and `refresh_tlds` fully parse and validate fetched text before updating the cache or swapping active in-memory snapshots.

## What your application must still do

- **Keep lists fresh:** bundled PSL and IANA snapshots reflect the commit and date recorded in `crates/laravel-rust-domain-parser-core/data/manifest.json`. Schedule periodic `refresh_rules()` and `refresh_tlds()` calls if your tenant or cookie boundaries depend on recent PSL additions.
- **Handle same-script lookalikes in UI:** per-label mixed-script checks block cross-script homographs but cannot detect visual lookalikes within a single script (such as `rn` vs `m`). Apply display policies or explicit allowlists where users inspect domain names.
- **Verify DNS or ownership separately:** a known public suffix or IANA TLD proves syntax and list membership only; it does not prove that a domain exists in DNS or belongs to a tenant.

See the full [threat model](../design/threat-model.md) and our [security policy](../SECURITY.md) for reporting vulnerabilities.
