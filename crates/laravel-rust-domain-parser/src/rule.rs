//! Laravel for Rust validation rule for domain names backed by the Public Suffix List and IANA
//! Root Zone Database.

use laravel::validation::{Field, Rule, RuleError, ValidationRule};
use laravel_rust_domain_parser_core::MAX_HOST_INPUT_BYTES;

use crate::manager::DomainParser;

/// Policy selecting which suffix section [`ValidDomain`] requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum DomainPolicy {
    /// Requires a syntactically valid registrable domain whose suffix is known in the PSL (ICANN
    /// or PRIVATE section).
    #[default]
    KnownPublicSuffix,
    /// Requires a registrable domain with a known ICANN public suffix.
    Icann,
    /// Requires a registrable domain with a known private public suffix.
    Private,
    /// Requires a registrable domain whose TLD is in the IANA Root Zone Database.
    Iana,
    /// Requires a syntactically valid registrable domain even if its TLD is unlisted.
    AnyRegistrable,
}

/// Laravel for Rust validation rule verifying that a field contains a valid, registrable domain
/// name according to strict IDNA UTS #46, UTS #39 mixed-script safety, and the Public Suffix List
/// or IANA Root Zone Database.
///
/// ```
/// use laravel::prelude::*;
/// use laravel_rust_domain_parser::ValidDomain;
///
/// #[laravel::input]
/// #[validate(anyone)]
/// struct TenantForm {
///     #[validate(required, ValidDomain::new().icann())]
///     hostname: String,
/// }
/// ```
///
/// The rule is non-implicit: missing or `null` optional fields pass unless combined with
/// `required`. Non-string values, oversized inputs, IP addresses, bare public suffixes (such as
/// `co.uk` or `github.io`), and mixed-script labels fail validation.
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
