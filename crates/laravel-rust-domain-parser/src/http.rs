//! Bounded HTTP client fetching Public Suffix List and IANA TLD lists through Laravel's HTTP client.
//!
//! PHP equivalents: `Pdp\Storage\PublicSuffixListPsr18Client` and
//! `Pdp\Storage\TopLevelDomainListPsr18Client`.

use futures_util::StreamExt;
use laravel::http::client::{self, reqwest::redirect::Policy};
use laravel_rust_domain_parser_core::{
    BoxFuture, DomainParserError, FetchLimits, LoadResourceError, ParseLimits, Rules, RulesClient,
    TopLevelDomains, TopLevelDomainsClient, redact_uri, validate_fetch_uri,
};

/// Fetches remote PSL and IANA lists through `laravel::http::client` with strict security bounds:
///
/// - Enforces HTTPS unless [`FetchLimits::allow_http`] is explicitly enabled.
/// - Disables HTTP redirects (`Policy::none()`).
/// - Bounds total request duration with `tokio::time::timeout`.
/// - Rejects `Content-Length` above `max_bytes` and stops streaming as soon as `max_bytes` is exceeded.
/// - Redacts userinfo and query strings from all error messages.
#[derive(Debug, Clone, Copy)]
pub struct LaravelHttpClient {
    psl_fetch: FetchLimits,
    iana_fetch: FetchLimits,
    psl_parse: ParseLimits,
    iana_parse: ParseLimits,
}

impl LaravelHttpClient {
    /// Creates an HTTP client with explicit PSL and IANA fetch and parse limits.
    #[must_use]
    pub const fn new(
        psl_fetch: FetchLimits,
        iana_fetch: FetchLimits,
        psl_parse: ParseLimits,
        iana_parse: ParseLimits,
    ) -> Self {
        Self {
            psl_fetch,
            iana_fetch,
            psl_parse,
            iana_parse,
        }
    }
}

impl Default for LaravelHttpClient {
    fn default() -> Self {
        Self::new(
            FetchLimits::default_psl(),
            FetchLimits::default_iana(),
            ParseLimits::default_psl(),
            ParseLimits::default_iana(),
        )
    }
}

async fn download_bounded(uri: &str, limits: FetchLimits) -> Result<String, LoadResourceError> {
    validate_fetch_uri(uri, limits.allow_http)?;
    let shown = redact_uri(uri);

    let fut = async {
        let request = client::get(uri)
            .timeout(limits.timeout)
            .configure_transport(|transport| transport.redirect(Policy::none()));
        let response = request
            .stream()
            .await
            .map_err(|err| transport_err(uri, &shown, err))?;

        let status = response.status().as_u16();
        if status >= 400 || !response.successful() {
            return Err(LoadResourceError::UnexpectedStatusCode {
                uri: shown.clone(),
                status_code: status,
            });
        }

        if response
            .header("content-length")
            .and_then(|val| val.trim().parse::<usize>().ok())
            .is_some_and(|len| len > limits.max_bytes)
        {
            return Err(LoadResourceError::ResponseTooLarge {
                uri: shown.clone(),
                max_bytes: limits.max_bytes,
            });
        }

        let mut body = Vec::new();
        let mut chunks = response.chunks();
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk.map_err(|err| transport_err(uri, &shown, err))?;
            if body.len().saturating_add(chunk.len()) > limits.max_bytes {
                return Err(LoadResourceError::ResponseTooLarge {
                    uri: shown.clone(),
                    max_bytes: limits.max_bytes,
                });
            }
            body.extend_from_slice(&chunk);
        }

        String::from_utf8(body).map_err(|_| LoadResourceError::InvalidUri { uri: shown.clone() })
    };

    match tokio::time::timeout(limits.timeout, fut).await {
        Ok(res) => res,
        Err(_) => Err(LoadResourceError::UnavailableService {
            uri: shown,
            message: format!("request timed out after {:?}", limits.timeout),
        }),
    }
}

fn transport_err(raw_uri: &str, shown: &str, err: impl std::fmt::Display) -> LoadResourceError {
    LoadResourceError::UnavailableService {
        uri: shown.to_owned(),
        message: err.to_string().replace(raw_uri, shown),
    }
}

impl RulesClient for LaravelHttpClient {
    fn get<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<Rules, DomainParserError>> {
        let fetch_limits = self.psl_fetch;
        let parse_limits = self.psl_parse;
        Box::pin(async move {
            let body = download_bounded(uri, fetch_limits).await?;
            Ok(Rules::from_str_with_limits(&body, parse_limits)?)
        })
    }
}

impl TopLevelDomainsClient for LaravelHttpClient {
    fn get<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<TopLevelDomains, DomainParserError>> {
        let fetch_limits = self.iana_fetch;
        let parse_limits = self.iana_parse;
        Box::pin(async move {
            let body = download_bounded(uri, fetch_limits).await?;
            Ok(TopLevelDomains::from_str_with_limits(&body, parse_limits)?)
        })
    }
}
