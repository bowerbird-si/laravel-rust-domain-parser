# Troubleshooting

Diagnose common hostname syntax errors, resolution failures, list refresh errors, and application boot issues.

## `SyntaxError::MixedScript` on an internationalized domain

**Symptom:** `Domain::from_idna2008` returns `SyntaxError::MixedScript`, or `Rules::resolve` returns an empty domain for an IDN hostname.

**Cause:** a single DNS label mixes incompatible Unicode scripts (such as Latin and Cyrillic or Latin and Greek). Cross-label script differences such as `www.食狮.公司.cn` are allowed, as are standard CJK + Latin labels.

**Fix:** inspect the offending label reported in `SyntaxError::MixedScript { label, .. }` and reject the hostname if it is a lookalike spoof, or ensure the label uses one valid script.

## `SyntaxError::DomainTooLong` or `SyntaxError::InputTooLong`

**Symptom:** parsing fails on a long hostname string.

**Cause:** raw input exceeded `MAX_HOST_INPUT_BYTES` (1024 bytes), or the normalized ASCII domain exceeded `MAX_DNS_DOMAIN_BYTES` (253 bytes excluding a trailing dot) or `MAX_DNS_LABEL_BYTES` (63 bytes per label).

**Fix:** extract only the host component from a URL before passing it to `Domain` or `Rules`, and reject inputs that exceed DNS limits.

## `ResolveError::IdenticalSuffix` on `get_cookie_domain` or `ValidDomain`

**Symptom:** inputs like `co.uk`, `github.io`, or `com` fail `get_cookie_domain`, `get_icann_domain`, or `ValidDomain`, and `Rules::resolve` returns `registrable_domain().value() == None`.

**Cause:** the input equals a public suffix itself and has no second-level domain label to form a registrable domain.

**Fix:** this is expected for cookie scoping and tenant hostnames. Require at least one label to the left of the public suffix (for example `example.co.uk` or `tenant.github.io`).

## `ResolveError::MissingSuffix` on `get_private_domain` or `get_icann_domain`

**Symptom:** `get_private_domain("www.example.com")` or `get_icann_domain("app.example.faketld")` returns `ResolveError::MissingSuffix`.

**Cause:** `get_private_domain` accepts only domains matching the PRIVATE section of the PSL, and `get_icann_domain` accepts only domains matching the ICANN section.

**Fix:** use `get_cookie_domain` or `resolve` when you want both ICANN and private suffixes, or use `ValidDomain::new()` (`DomainPolicy::KnownPublicSuffix`) in request validation.

## `LoadResourceError::DisallowedScheme` at boot or during refresh

**Symptom:** application boot fails with `DOMAIN_PARSER_PSL_URL is not usable: disallowed URI scheme`, or `refresh_rules()` returns `DisallowedScheme`.

**Cause:** the configured URL uses `http://` or another non-HTTPS scheme while `DOMAIN_PARSER_ALLOW_HTTP` is `false`.

**Fix:** serve your mirror over `https://`. For local testing against an HTTP mock server, explicitly set `DOMAIN_PARSER_ALLOW_HTTP=true`.

## `LoadResourceError::ResponseTooLarge` during refresh

**Symptom:** `load_rules()` or `refresh_rules()` fails with `ResponseTooLarge`.

**Cause:** the remote server returned a `Content-Length` header or streamed response body larger than `DOMAIN_PARSER_PSL_MAX_BYTES` (default 4 MiB) or `DOMAIN_PARSER_IANA_MAX_BYTES` (default 512 KiB).

**Fix:** verify the URL points directly to the plain-text list rather than an HTML page or archive. If your custom list legitimately exceeds the default cap, raise `DOMAIN_PARSER_PSL_MAX_BYTES` or `DOMAIN_PARSER_IANA_MAX_BYTES`.

## Application boot fails with unknown cache store

**Symptom:** boot fails with `DOMAIN_PARSER_CACHE_STORE names a store the application does not have`.

**Cause:** `DOMAIN_PARSER_CACHE_STORE` does not match any cache store configured in your Laravel for Rust application.

**Fix:** set `DOMAIN_PARSER_CACHE_STORE` to a defined store name, leave it unset to use the default store, or set `DOMAIN_PARSER_CACHE_ENABLED=false`.
