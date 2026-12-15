# Security

Trust boundaries, hostname normalization invariants, bounded list loading, and application responsibilities when using `laravel-rust-domain-parser` for cookie scoping or tenant isolation.

## What this package enforces

- **Strict DNS length bounds:** raw inputs are capped at `MAX_HOST_INPUT_BYTES` (1024 bytes) before decoding; normalized ASCII hostnames are bounded to 253 bytes (254 with trailing root dot), 63 bytes per label, and 127 labels.
- **Strict IDNA UTS #46 on ASCII and Unicode inputs:** UTS #46 validation (`UseStd3AsciiRules`, `CheckHyphens` including positions 3–4, `CheckBidi`, `CheckJoiners`, `VerifyDnsLength`) runs on both ASCII and Unicode hostnames so malformed `xn--` Punycode labels, reserved hyphens, and non-STD3 punctuation cannot pass through unvalidated.
- **Per-label script-mixing policy (inspired by UTS #39):** each label is checked using Unicode `Script` and `Script_Extensions` (UAX #24), accepting single-script labels and standard Latin + Japanese/Chinese/Korean combinations while rejecting cross-script homographs (such as Latin + Cyrillic, Latin + Greek, or incompatible `Script_Extensions`) in both Unicode and Punycode forms. This check does not implement the full UTS #39 Identifier Profile (`Identifier_Status`) or confusable skeleton algorithm.
- **Delimiter and percent-encoding isolation:** URI delimiters, whitespace, control characters, and percent-encoded ASCII bytes (`%00`..`%7F`, such as `%2e`, `%2f`, `%00`) are rejected.
- **WHATWG-aligned IPv4 and IPv6 exclusion:** `Domain` and `Rules` reject dotted-quad IPv4 addresses, WHATWG URL Standard §3.5 IPv4/numeric-final-label spellings (`127.1`, `2130706433`, `0x7f000001`, `0x`, `0x.0x`, `127.0x`, `foo.0x`, `example.123`), and IPv6 literals, while allowing valid domains with numeric registrant labels such as `www.163.com`.
- **Fail-closed resolution on malformed hosts:** `Rules::resolve` returns an empty unresolved `ResolvedDomain` (`value() == None`, `registrable_domain().value() == None`) for invalid inputs rather than resolving to a broader suffix.
- **Bounded list parsing, complete snapshots, and safe HTTP refreshes:** list parsers enforce the PSL single-leftmost-wildcard grammar with O(depth) trie matching, byte/rule/depth caps, complete ordered PSL sections (requiring both ICANN and PRIVATE sections on cached and remote snapshots by default), and non-empty IANA lists. Cache keys use a versioned (`v2:`) SHA-256 scheme that lowercases only scheme and host while preserving case-sensitive paths, queries, and credentials. `LaravelHttpClient` requires `https://` by default, disables HTTP redirects (`Policy::none()`), enables origin-only request tracing redaction (`.redact_url()`), enforces a total timeout and streaming byte limit, and emits `<redacted-invalid-uri>` for malformed URIs.
- **Serialized atomic snapshot updates:** `DomainParser::load_*` and `refresh_*` serialize publication per list and fully parse and validate fetched text before updating the cache or swapping active in-memory snapshots.

## What your application must still do

- **Use the combined PSL for tenant and cookie isolation:** always use `Rules::get_cookie_domain` (or `ValidDomain::new()` / `DomainPolicy::KnownPublicSuffix`) when establishing cookie or shared-host tenant boundaries. ICANN-only (`get_icann_domain`, `.icann()`) and IANA-only (`get_iana_domain`, `.iana()`) policies intentionally ignore PRIVATE rules and treat shared hosts like `github.io` as registrable under `io`.
- **Re-resolve after mutating a `ResolvedDomain`:** value-object helpers such as `with_second_level_domain`, `with_sub_domain`, and `with_suffix` preserve the existing `Suffix` without re-running PSL lookup; re-resolve mutated hostnames through `Rules` before making security decisions.
- **Keep lists fresh:** bundled PSL and IANA snapshots reflect the commit and date recorded in `crates/laravel-rust-domain-parser-core/data/manifest.json`. Schedule periodic `refresh_rules()` and `refresh_tlds()` calls if your tenant or cookie boundaries depend on recent PSL additions.
- **Restrict remote list URLs and cache writers:** configure mirror URLs only from trusted application settings (HTTPS endpoints on private networks are still reachable unless blocked at the network layer) and protect shared cache backends with appropriate access controls and value-size limits.
- **Handle same-script lookalikes in UI:** per-label mixed-script checks block cross-script homographs but cannot detect visual lookalikes within a single script (such as `rn` vs `m`). Apply display policies or explicit allowlists where users inspect domain names.
- **Verify DNS or ownership separately:** a known public suffix or IANA TLD proves syntax and list membership only; it does not prove that a domain exists in DNS or belongs to a tenant.

See the full [threat model](../design/threat-model.md) and our [security policy](../SECURITY.md) for reporting vulnerabilities.
