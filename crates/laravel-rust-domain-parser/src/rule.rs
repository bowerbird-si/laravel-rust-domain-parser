//! Laravel for Rust validation rule for domain names backed by the Public Suffix List and IANA
//! Root Zone Database.

use laravel::validation::{Field, Rule, RuleError, ValidationRule};
use laravel_rust_domain_parser_core::MAX_HOST_INPUT_BYTES;

use crate::manager::DomainParser;

/// Policy selecting which suffix list [`ValidDomain`] consults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum DomainPolicy {
    /// Requires a syntactically valid registrable domain whose suffix is known in the combined
    /// Public Suffix List (both ICANN and PRIVATE sections).
    ///
    /// Rejects bare ICANN suffixes (such as `co.uk`) and bare private suffixes (such as
    /// `github.io`). Use this default policy for cookie scoping and shared-host tenant boundaries.
    #[default]
    KnownPublicSuffix,
    /// Requires a registrable domain with a known ICANN public suffix (`Rules::get_icann_domain`).
    ///
    /// Consults ONLY the ICANN section: ignores PRIVATE rules, so shared-hosting suffixes such as
    /// `github.io` are treated as registrable under `io`. Do not use this policy to establish
    /// shared-host cookie or tenant isolation boundaries.
    Icann,
    /// Requires a registrable domain with a known private public suffix (`Rules::get_private_domain`).
    ///
    /// Rejects bare private suffixes (such as `github.io`) and rejects ICANN-only domains.
    Private,
    /// Requires a registrable domain whose TLD is in the IANA Root Zone Database
    /// (`TopLevelDomains::get_iana_domain`).
    ///
    /// Consults ONLY single-label root-zone TLDs: ignores multi-label ICANN suffixes (`co.uk`)
    /// and PRIVATE suffixes (`github.io`). Do not use this policy for cookie or tenant isolation.
    Iana,
    /// Requires a syntactically valid registrable domain under the combined PSL, even if its TLD
    /// is unlisted (`Rules::get_cookie_domain`).
    ///
    /// Rejects bare ICANN and private suffixes (such as `co.uk` and `github.io`) while allowing
    /// multi-label domains under unlisted TLDs (such as `app.internal`).
    AnyRegistrable,
}

/// Laravel for Rust validation rule verifying that a field contains a valid, registrable domain
/// name according to strict IDNA UTS #46, per-label script-mixing validation, and the selected
/// [`DomainPolicy`].
///
/// ```
/// use laravel::prelude::*;
/// use laravel_rust_domain_parser::ValidDomain;
///
/// #[laravel::input]
/// #[validate(anyone)]
/// struct TenantForm {
///     #[validate(required, ValidDomain::new())]
///     hostname: String,
/// }
/// ```
///
/// The rule is non-implicit: missing, `null`, or empty optional fields pass unless combined with
/// `required`. Non-string values, oversized inputs, IP addresses, and mixed-script labels fail
/// validation under every policy. Bare suffix rejection depends on the selected [`DomainPolicy`]:
/// use the default [`DomainPolicy::KnownPublicSuffix`] (combined ICANN + PRIVATE) to reject both
/// ICANN and shared-hosting private suffixes such as `co.uk` and `github.io`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ValidDomain {
    policy: DomainPolicy,
    message: Option<&'static str>,
}

impl ValidDomain {
    /// Default validation failure message.
    pub const MESSAGE: &'static str = "The :attribute field must be a valid domain name.";

    /// Creates a rule requiring a valid registrable domain with a known PSL suffix (ICANN or
    /// private).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            policy: DomainPolicy::KnownPublicSuffix,
            message: None,
        }
    }

    /// Requires a known ICANN public suffix (`Rules::get_icann_domain`).
    #[must_use]
    pub const fn icann(mut self) -> Self {
        self.policy = DomainPolicy::Icann;
        self
    }

    /// Requires a known private public suffix (`Rules::get_private_domain`).
    #[must_use]
    pub const fn private(mut self) -> Self {
        self.policy = DomainPolicy::Private;
        self
    }

    /// Requires a known public suffix in either the ICANN or PRIVATE section.
    #[must_use]
    pub const fn known_public_suffix(mut self) -> Self {
        self.policy = DomainPolicy::KnownPublicSuffix;
        self
    }

    /// Requires a valid TLD present in the IANA Root Zone Database (`TopLevelDomains::get_iana_domain`).
    #[must_use]
    pub const fn iana(mut self) -> Self {
        self.policy = DomainPolicy::Iana;
        self
    }

    /// Allows any syntactically valid registrable domain, including unlisted TLDs.
    #[must_use]
    pub const fn allow_unknown_tld(mut self) -> Self {
        self.policy = DomainPolicy::AnyRegistrable;
        self
    }

    /// Replaces the validation failure message.
    #[must_use]
    pub const fn message(mut self, message: &'static str) -> Self {
        self.message = Some(message);
        self
    }

    /// Returns the configured [`DomainPolicy`].
    #[must_use]
    pub const fn policy(&self) -> DomainPolicy {
        self.policy
    }
}

impl From<ValidDomain> for Rule {
    fn from(rule: ValidDomain) -> Self {
        Rule::custom(rule)
    }
}

impl ValidationRule for ValidDomain {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let Some(input) = field.value else {
            return Ok(());
        };
        if input.is_null() {
            return Ok(());
        }
        let Some(text) = input.as_str() else {
            return Err(field.reject(self.message.unwrap_or(Self::MESSAGE)));
        };
        if text.is_empty() {
            return Ok(());
        }
        if text.len() > MAX_HOST_INPUT_BYTES {
            return Err(field.reject(self.message.unwrap_or(Self::MESSAGE)));
        }

        let parser = laravel::resolve::<DomainParser>().await?;
        let valid = match self.policy {
            DomainPolicy::KnownPublicSuffix => parser
                .get_cookie_domain(Some(text))
                .is_ok_and(|resolved| resolved.suffix().is_known()),
            DomainPolicy::Icann => parser.get_icann_domain(Some(text)).is_ok(),
            DomainPolicy::Private => parser.get_private_domain(Some(text)).is_ok(),
            DomainPolicy::Iana => parser.get_iana_domain(Some(text)).is_ok(),
            DomainPolicy::AnyRegistrable => parser.get_cookie_domain(Some(text)).is_ok(),
        };

        if valid {
            Ok(())
        } else {
            Err(field.reject(self.message.unwrap_or(Self::MESSAGE)))
        }
    }
}
