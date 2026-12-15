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
| **Over-broad cookie or tenant scope on malformed hosts** | Strict UTS #46 IDNA validation (`UseStd3AsciiRules`, `CheckHyphens`, `CheckBidi`, `CheckJoiners`, `VerifyDnsLength`) runs on both ASCII and Unicode inputs. Malformed inputs return `SyntaxError` on strict APIs and an empty/unresolved `ResolvedDomain` (`value() == None`, `registrable_domain() == None`, `suffix().is_known() == false`) on `resolve()`. |
| **Confusable / mixed-script spoofing** | Per-label Unicode script checking (UTS #39 Highly Restrictive profile) rejects labels that mix incompatible scripts (such as Latin + Cyrillic or Latin + Greek) while allowing legitimate single-script labels and standard CJK + Latin combinations (Japanese, Chinese, Korean). |
| **Host-parsing differentials via percent-encoding or delimiters** | Inputs containing URI delimiters (`:`, `/`, `?`, `#`, `[`, `]`, `@`, whitespace), control characters, NUL bytes, or percent-encoded ASCII characters (such as `%2e`, `%2f`, `%00`) are rejected. |
| **IP address confusion** | `Domain` rejects IPv4 literals (both dotted-quad and all-numeric final labels) and IPv6 bracketed/unbracketed forms so IP addresses never produce registrable domains. |
| **Algorithmic DoS on hostname parsing** | Raw input length is bounded before percent-decoding or IDNA conversion (`MAX_HOST_INPUT_BYTES = 1024`), ASCII wire length is bounded to 253 bytes (254 with trailing root dot), labels are bounded to 63 bytes and 127 labels. |
| **Memory/CPU DoS via oversized or adversarial rule lists** | Parsers enforce byte size limits (`DEFAULT_MAX_PSL_BYTES = 4 MiB`, `DEFAULT_MAX_TLD_BYTES = 512 KiB`), rule count limits (`DEFAULT_MAX_RULES = 200_000`), and per-rule label depth limits (`127`), using iterative trie insertion (no recursion over untrusted depth). |
| **SSRF, redirect hijacking, or slow-loris during HTTP list refresh** | The Laravel HTTP client requires `https://` by default, disables HTTP redirects (`Policy::none()`), enforces bounded request timeout (`DEFAULT_FETCH_TIMEOUT = 15s`), rejects `Content-Length` exceeding `max_bytes`, and streams chunks with a hard byte cap. Query strings and userinfo are redacted from all error messages. |
| **Poisoning active rules with a broken refresh** | Fetched payloads are fully parsed and validated before being stored in cache or swapped into active state; empty or malformed lists are rejected while retaining the previous valid snapshot. |
| **Corrupted cache entry** | Invalid or oversized cached payloads are evicted (`forget`) and transparently re-fetched or fallen back to the bundled snapshot. |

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
  `RegisteredName::from_idna2008`, `Rules::resolve`, and `TopLevelDomains::resolve` on arbitrary bytes.
- `psl_parse`: exercises `Rules::from_str_with_limits` on arbitrary PSL text.
- `iana_parse`: exercises `TopLevelDomains::from_str_with_limits` on arbitrary IANA text.
