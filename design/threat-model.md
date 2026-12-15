# Threat model

`laravel-rust-domain-parser` parses untrusted hostnames, Public Suffix List (PSL) files, and IANA
root-zone TLD lists. Applications rely on its output for cookie scoping, same-site checks,
allowlists/denylists, and multi-tenant isolation.

## Assets

1. **Tenant and cookie isolation boundary:** a registrable domain (eTLD+1) must never resolve to a
   broader scope than the actual effective TLD allows (for example, resolving a shared hosting
   suffix like `github.io` or `co.uk` as a registrable domain, or mis-splitting a malformed host).
2. **Process availability (CPU and memory):** untrusted hostnames and remotely fetched rule lists
   must not trigger unbounded allocations, stack overflow, or algorithmic denial of service.
3. **Rule integrity:** cached or refreshed PSL and IANA lists must not be poisoned by redirects,
   downgraded transports, oversized payloads, or malformed responses.
4. **Credential confidentiality:** URLs configured with query parameters or userinfo (for example,
   authenticated mirror URLs) must never leak secrets into logs or error messages.

## Trust boundaries

- **Untrusted hostname input:** arbitrary strings from HTTP `Host` headers, `Origin`/`Referer`,
  email addresses, redirect targets, or form inputs passed to `Domain`, `RegisteredName`, `Rules`,
  `TopLevelDomains`, or the Laravel validation rule.
- **Remote and local rule lists:** PSL and IANA TLD text loaded via `from_str`, `from_path`,
  `from_reader`, cache entries, or HTTP refreshes.
- **Application cache:** shared cache backends (Redis, file, memory) whose stored entries might be
  corrupted, stale, or oversized.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| **Over-broad cookie or tenant scope on malformed hosts** | Strict UTS #46 IDNA validation (`UseStd3AsciiRules`, `CheckHyphens` including positions 3–4, `CheckBidi`, `CheckJoiners`, `VerifyDnsLength`) runs on both ASCII and Unicode inputs. Malformed inputs return `SyntaxError` on strict APIs and an empty/unresolved `ResolvedDomain` (`value() == None`, `registrable_domain() == None`, `suffix().is_known() == false`) on `resolve()`. |
| **Confusable / mixed-script spoofing** | Per-label script-mixing policy inspired by UTS #39 using Unicode `Script` and `Script_Extensions` (UAX #24) rejects labels that mix incompatible scripts or incompatible `Script_Extensions` (such as Latin + Cyrillic, Latin + Greek, or Cyrillic + U+30FC) while allowing legitimate single-script labels and standard CJK + Latin combinations (Japanese, Chinese, Korean). It does not implement the full UTS #39 Identifier Profile (`Identifier_Status`) or confusable skeleton algorithm. |
| **Host-parsing differentials via percent-encoding or delimiters** | Inputs containing URI delimiters (`:`, `/`, `?`, `#`, `[`, `]`, `@`, whitespace), control characters, NUL bytes, or percent-encoded ASCII characters (such as `%2e`, `%2f`, `%00`) are rejected. |
| **IP address confusion** | `Domain` rejects dotted-quad IPv4 literals, WHATWG URL Standard §3.5 IPv4/numeric-final-label spellings (`127.1`, `2130706433`, `0x7f000001`, `0x`, `0x.0x`, `127.0x`, `foo.0x`, `example.123`), and IPv6 bracketed/unbracketed forms so IP addresses never produce registrable domains. |
| **Algorithmic DoS on hostname parsing** | Raw input length is bounded before percent-decoding or IDNA conversion (`MAX_HOST_INPUT_BYTES = 1024`), ASCII wire length is bounded to 253 bytes (254 with trailing root dot), labels are bounded to 63 bytes and 127 labels. |
| **Memory/CPU DoS via oversized or adversarial rule lists** | Parsers enforce byte size limits (`DEFAULT_MAX_PSL_BYTES = 4 MiB`, `DEFAULT_MAX_TLD_BYTES = 512 KiB`), rule count limits (`DEFAULT_MAX_RULES = 200_000`), streaming per-rule label depth limits (`127`), and the PSL single-leftmost-wildcard grammar so trie matching runs in O(depth) with zero backtracking or recursion. |
| **SSRF, redirect hijacking, slow-loris, or secret leaks during HTTP refresh** | `LaravelHttpClient` requires `https://` by default, requires exact HTTP `200 OK` (rejecting `206 Partial Content`), disables HTTP redirects (`Policy::none()`), enables origin-only tracing redaction (`.redact_url()`), enforces bounded request timeout (`DEFAULT_FETCH_TIMEOUT = 15s`), rejects `Content-Length` exceeding `max_bytes`, streams chunks with a hard byte cap, rejects backslashes and malformed authorities in fetch URLs, builds transport errors from safe structured fields, and emits `<redacted-invalid-uri>` for malformed URIs or authorities. |
| **Poisoning active rules with a truncated, empty, or out-of-order refresh** | Fetched and cached payloads are fully parsed and validated before caching or swapping into active state: empty lists, unclosed sections, out-of-order/duplicate markers, header-only IANA lists, and (by default via `ParseLimits::strict_psl()`) PSL snapshots missing either ICANN or PRIVATE rules are rejected while retaining the previous valid cache and active snapshot. Publication is serialized per list across a `DomainParser` instance and its clones (independent `DomainParser` instances sharing a cache backend hold separate locks). |
| **Cache key aliasing or corrupted cache entry** | Cache keys use a versioned (`v2:`) SHA-256 key that lowercases only RFC 3986 scheme and host while preserving exact case of userinfo, path, and query (treating `/` and `\` as authority delimiters and rejecting `\` in fetch URLs). Invalid, incomplete, or oversized cached payloads are evicted (`forget`) and transparently re-fetched or fallen back to the bundled snapshot. |

## Residual risks and application responsibilities

- **Stale bundled list:** the bundled PSL and IANA snapshots reflect the date recorded in
  `crates/laravel-rust-domain-parser-core/data/manifest.json`. Applications that rely on newly
  added private suffixes should schedule periodic refreshes via the cache-backed refresher.
- **Same-script confusables:** per-label mixed-script rejection blocks cross-script homographs
  (such as Cyrillic `а` in a Latin label) but cannot prevent whole-script or same-script visual
  lookalikes (such as `rn` vs `m`, or all-Cyrillic domains). Applications displaying domains to
  users should follow browser Punycode display conventions or use an explicit allowlist.
- **Public suffix != DNS existence:** a known ICANN/private suffix or valid IANA TLD proves syntax
  and list membership only; it does not verify that a domain is registered or resolves in DNS.

## Fuzzing

Fuzz targets in `fuzz/` exercise all untrusted parsers with committed seed corpora:

- `domain_parse`: exercises `Domain::from_idna2008`, `Domain::from_idna2003`,
  `RegisteredName::from_idna2008`, `Rules::resolve`, and `TopLevelDomains::resolve` on arbitrary bytes,
  verifying label-aligned registrable suffixes, bare private/ICANN suffix non-broadening, ACE/Unicode
  equivalence, and trailing-dot invariance.
- `psl_parse`: exercises `Rules::from_reader` (including invalid UTF-8), `Rules::from_str_with_limits`
  under both standard and `require_both_sections = true` modes, resolution, and `to_psl_string()` round-trips.
- `iana_parse`: exercises `TopLevelDomains::from_reader` (including invalid UTF-8),
  `TopLevelDomains::parse_with_limits`, non-empty invariants, and resolution of parsed TLDs.

Latest recorded campaign (`cargo +nightly fuzz run`, 2026-12-15):

| Target | Executions | Coverage | Corpus | Crashes / Timeouts / OOMs |
| --- | --- | --- | --- | --- |
| `domain_parse` | 222,598 (15s) | 2,794 | 846 | 0 / 0 / 0 |
| `psl_parse` | 936,149 (19s) | 2,312 | 599 | 0 / 0 / 0 |
| `iana_parse` | 1,293,407 (19s) | 2,847 | 931 | 0 / 0 / 0 |
