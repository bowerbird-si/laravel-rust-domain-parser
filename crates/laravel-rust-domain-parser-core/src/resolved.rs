//! Resolved domain name value object decomposing a host into suffix, SLD, registrable domain,
//! and subdomain components.
//!
//! PHP equivalents: `Pdp\ResolvedDomain` and `Pdp\ResolvedDomainName`.

use std::fmt;

use crate::domain::{Domain, RegisteredName};
use crate::error::{DomainParserError, ResolveError, SyntaxError};
use crate::suffix::{Suffix, SuffixKind};

/// A domain resolved against a Public Suffix List or IANA Top-Level Domain list.
///
/// PHP equivalent: `Pdp\ResolvedDomain`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedDomain {
    domain: Domain,
    suffix: Suffix,
    registrable_domain: Domain,
    second_level_domain: Domain,
    sub_domain: RegisteredName,
}

impl ResolvedDomain {
    /// Builds a [`ResolvedDomain`] from a [`Domain`] and a [`Suffix`], verifying invariants.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if the suffix cannot be attached to `domain` (for example
    /// single-label domain or domain identical to its suffix).
    pub fn new(domain: Domain, suffix: Suffix) -> Result<Self, DomainParserError> {
        let Some(suffix_value) = suffix.value() else {
            let empty_dom = domain.clear();
            let empty_rn = empty_dom.as_registered_name().clone();
            return Ok(Self {
                domain,
                suffix,
                registrable_domain: empty_dom.clone(),
                second_level_domain: empty_dom,
                sub_domain: empty_rn,
            });
        };

        if domain.len() < 2 {
            return Err(ResolveError::UnresolvableDomain { domain }.into());
        }

        if domain.value() == Some(suffix_value) {
            return Err(ResolveError::IdenticalSuffix { domain }.into());
        }

        // Also guard against absolute domain equal to suffix + root dot (e.g. `co.uk.`).
        let offset = usize::from(domain.is_absolute());
        let suffix_len = suffix.len();
        if domain.len() <= offset + suffix_len {
            return Err(ResolveError::IdenticalSuffix { domain }.into());
        }

        // Verify the supplied suffix actually matches the domain's trailing labels.
        let domain_ascii = domain.without_root_label().to_ascii();
        let suffix_ascii = suffix.to_ascii();
        if domain_ascii.labels().get(..suffix_len) != Some(suffix_ascii.domain().labels()) {
            return Err(ResolveError::MissingSuffix {
                domain,
                expected: suffix.kind(),
            }
            .into());
        }

        let registrable_domain = domain.slice(offset as isize, Some(suffix_len + 1))?;
        let sld_rn = domain
            .as_registered_name()
            .slice((suffix_len + offset) as isize, Some(1))?;
        let second_level_domain = Domain::from_validated_label(sld_rn);
        let sub_domain = domain
            .as_registered_name()
            .slice((suffix_len + 1 + offset) as isize, None)?;

        Ok(Self {
            domain,
            suffix,
            registrable_domain,
            second_level_domain,
            sub_domain,
        })
    }

    /// Creates a [`ResolvedDomain`] with an ICANN suffix of `suffix_length` labels.
    ///
    /// PHP equivalent: `ResolvedDomain::fromICANN($domain, $suffixLength)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if `domain` or the sliced suffix is invalid or unresolvable.
    pub fn from_icann(domain: Domain, suffix_length: usize) -> Result<Self, DomainParserError> {
        let sliced = domain
            .without_root_label()
            .as_registered_name()
            .slice(0, Some(suffix_length))?;
        let suffix = Suffix::from_registered_name(sliced, SuffixKind::Icann)?;
        Self::new(domain, suffix)
    }

    /// Creates a [`ResolvedDomain`] with a private suffix of `suffix_length` labels.
    ///
    /// PHP equivalent: `ResolvedDomain::fromPrivate($domain, $suffixLength)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if `domain` or the sliced suffix is invalid or unresolvable.
    pub fn from_private(domain: Domain, suffix_length: usize) -> Result<Self, DomainParserError> {
        let sliced = domain
            .without_root_label()
            .as_registered_name()
            .slice(0, Some(suffix_length))?;
        let suffix = Suffix::from_registered_name(sliced, SuffixKind::Private)?;
        Self::new(domain, suffix)
    }

    /// Creates a [`ResolvedDomain`] with a single-label IANA TLD suffix.
    ///
    /// PHP equivalent: `ResolvedDomain::fromIANA($domain)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if `domain` cannot carry a 1-label IANA TLD suffix.
    pub fn from_iana(domain: Domain) -> Result<Self, DomainParserError> {
        let tld_label = domain.without_root_label().label(0).map(str::to_owned);
        let rn = RegisteredName::parse_with_mode(domain.mode(), tld_label.as_deref())?;
        let suffix = Suffix::from_registered_name(rn, SuffixKind::Iana)?;
        Self::new(domain, suffix)
    }

    /// Creates a [`ResolvedDomain`] with an unknown suffix of `suffix_length` labels (`0` = none).
    ///
    /// PHP equivalent: `ResolvedDomain::fromUnknown($domain, $suffixLength = 0)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if `suffix_length > 0` and the domain is unresolvable.
    pub fn from_unknown(domain: Domain, suffix_length: usize) -> Result<Self, DomainParserError> {
        let sliced = if suffix_length == 0 {
            RegisteredName::empty(domain.mode())
        } else {
            domain
                .without_root_label()
                .as_registered_name()
                .slice(0, Some(suffix_length))?
        };
        let suffix = Suffix::from_registered_name(sliced, SuffixKind::Unknown)?;
        Self::new(domain, suffix)
    }

    /// Returns an empty, unresolved [`ResolvedDomain`].
    #[must_use]
    pub fn empty() -> Self {
        let empty = Domain::empty();
        let empty_rn = empty.as_registered_name().clone();
        Self {
            suffix: Suffix::from_registered_name(empty_rn.clone(), SuffixKind::Unknown)
                .unwrap_or_else(|_| unreachable!("empty unknown suffix is always valid")),
            registrable_domain: empty.clone(),
            second_level_domain: empty.clone(),
            sub_domain: empty_rn,
            domain: empty,
        }
    }

    /// Returns the full domain component.
    ///
    /// PHP equivalent: `ResolvedDomain::domain()`.
    #[must_use]
    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    /// Returns the effective top-level domain (suffix) component.
    ///
    /// PHP equivalent: `ResolvedDomain::suffix()`.
    #[must_use]
    pub fn suffix(&self) -> &Suffix {
        &self.suffix
    }

    /// Returns the registrable domain (`eTLD + 1`), or an empty domain when unregistrable.
    ///
    /// PHP equivalent: `ResolvedDomain::registrableDomain()`.
    #[must_use]
    pub fn registrable_domain(&self) -> &Domain {
        &self.registrable_domain
    }

    /// Returns the second-level domain label (the label immediately left of the suffix).
    ///
    /// PHP equivalent: `ResolvedDomain::secondLevelDomain()`.
    #[must_use]
    pub fn second_level_domain(&self) -> &Domain {
        &self.second_level_domain
    }

    /// Returns the subdomain component (labels left of the registrable domain).
    ///
    /// PHP equivalent: `ResolvedDomain::subDomain()`.
    #[must_use]
    pub fn sub_domain(&self) -> &RegisteredName {
        &self.sub_domain
    }

    /// Returns the domain value, or `None` when unresolved/empty.
    ///
    /// PHP equivalent: `ResolvedDomain::value()`.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        self.domain.value()
    }

    /// Returns the domain string (`""` when empty).
    ///
    /// PHP equivalent: `ResolvedDomain::toString()`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.domain.as_str()
    }

    /// Returns the number of labels in the full domain.
    ///
    /// PHP equivalent: `ResolvedDomain::count()`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.domain.len()
    }

    /// Returns `true` when the domain has no labels.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domain.is_empty()
    }

    /// Returns `true` when the domain ends with a trailing root dot (`.`).
    ///
    /// PHP equivalent: `ResolvedDomain::isAbsolute()`.
    #[must_use]
    pub fn is_absolute(&self) -> bool {
        self.domain.is_absolute()
    }

    /// Converts all components to ASCII (Punycode).
    ///
    /// PHP equivalent: `ResolvedDomain::toAscii()`.
    #[must_use]
    pub fn to_ascii(&self) -> Self {
        Self::new(self.domain.to_ascii(), self.suffix.to_ascii()).unwrap_or_else(|_| self.clone())
    }

    /// Converts all components to Unicode.
    ///
    /// PHP equivalent: `ResolvedDomain::toUnicode()`.
    #[must_use]
    pub fn to_unicode(&self) -> Self {
        Self::new(self.domain.to_unicode(), self.suffix.to_unicode()).unwrap_or_else(|_| self.clone())
    }

    /// Returns a copy with a trailing root dot (`.`).
    ///
    /// PHP equivalent: `ResolvedDomain::withRootLabel()`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if adding the root dot violates DNS length limits.
    pub fn with_root_label(&self) -> Result<Self, DomainParserError> {
        Self::new(self.domain.with_root_label()?, self.suffix.clone())
    }

    /// Returns a copy without a trailing root dot (`.`).
    ///
    /// PHP equivalent: `ResolvedDomain::withoutRootLabel()`.
    #[must_use]
    pub fn without_root_label(&self) -> Self {
        Self::new(self.domain.without_root_label(), self.suffix.clone()).unwrap_or_else(|_| self.clone())
    }

    /// Replaces the suffix component with `suffix`.
    ///
    /// Note: this is a pure value-object mutation and does not re-evaluate Public Suffix List
    /// rules; re-resolve mutated hostnames through [`Rules`](crate::Rules) before using them for
    /// cookie or tenant isolation.
    ///
    /// PHP equivalent: `ResolvedDomain::withSuffix($suffix)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if the resulting domain or suffix combination is invalid.
    pub fn with_suffix(&self, suffix: Suffix) -> Result<Self, DomainParserError> {
        let base = self
            .domain
            .without_root_label()
            .slice(self.suffix.len() as isize, None)?
            .append(suffix.value())?;
        let domain = if self.domain.is_absolute() {
            base.with_root_label()?
        } else {
            base
        };
        let normalized_suffix = suffix.normalize(&self.domain)?;
        Self::new(domain, normalized_suffix)
    }

    /// Replaces or clears the subdomain component.
    ///
    /// PHP equivalent: `ResolvedDomain::withSubDomain($subDomain)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if this domain has no registrable domain or `sub_domain` is invalid.
    pub fn with_sub_domain(&self, sub_domain: Option<&str>) -> Result<Self, DomainParserError> {
        if self.suffix.value().is_none() {
            return Err(ResolveError::MissingRegistrableDomain {
                domain: self.domain.clone(),
            }
            .into());
        }

        let mut sub = RegisteredName::from_idna2008(sub_domain)?;
        if sub.is_absolute() {
            sub = sub.without_root_label();
            if sub.value().is_none() {
                return Err(SyntaxError::MalformedValue {
                    host: sub
                        .with_root_label()
                        .map(|d| d.as_str().to_owned())
                        .unwrap_or_default(),
                }
                .into());
            }
        }

        if self.sub_domain.value() == sub.value() {
            return Ok(self.clone());
        }

        let new_domain = self.registrable_domain.prepend(sub.value())?;
        let new_domain = if self.domain.is_absolute() {
            new_domain.with_root_label()?
        } else {
            new_domain
        };
        Self::new(new_domain, self.suffix.clone())
    }

    /// Replaces the second-level domain label.
    ///
    /// Note: this is a pure value-object mutation and keeps the existing suffix without
    /// re-evaluating Public Suffix List rules; re-resolve mutated hostnames through
    /// [`Rules`](crate::Rules) before using them for cookie or tenant isolation.
    ///
    /// PHP equivalent: `ResolvedDomain::withSecondLevelDomain($label)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if this domain has no registrable domain or `label` is not a
    /// single valid label.
    pub fn with_second_level_domain(&self, label: Option<&str>) -> Result<Self, DomainParserError> {
        if self.suffix.value().is_none() {
            return Err(ResolveError::MissingRegistrableDomain {
                domain: self.domain.clone(),
            }
            .into());
        }

        let mut parsed = RegisteredName::from_idna2008(label)?;
        if parsed.is_absolute() {
            if parsed.len() != 2 {
                let dom = Domain::from_registered_name(parsed).unwrap_or_else(|_| Domain::empty());
                return Err(ResolveError::InvalidSecondLevelDomain { domain: dom }.into());
            }
            parsed = parsed.without_root_label();
        }

        if parsed.len() != 1 {
            let dom = Domain::from_registered_name(parsed).unwrap_or_else(|_| Domain::empty());
            return Err(ResolveError::InvalidSecondLevelDomain { domain: dom }.into());
        }

        let new_registrable = self
            .registrable_domain
            .without_label(&[-1])?
            .prepend(parsed.value())?;

        if new_registrable.value() == self.registrable_domain.value() {
            return Ok(self.clone());
        }

        let new_domain = new_registrable.prepend(self.sub_domain.value())?;
        let new_domain = if self.domain.is_absolute() {
            new_domain.with_root_label()?
        } else {
            new_domain
        };
        Self::new(new_domain, self.suffix.clone())
    }

    /// Conditionally transforms `self`.
    ///
    /// PHP equivalent: `ResolvedDomain::when($condition, $onSuccess, ?$onFail)`.
    #[must_use]
    pub fn when<F, G>(&self, condition: bool, on_success: F, on_fail: Option<G>) -> Self
    where
        F: FnOnce(&Self) -> Option<Self>,
        G: FnOnce(&Self) -> Option<Self>,
    {
        if condition {
            on_success(self).unwrap_or_else(|| self.clone())
        } else if let Some(fail) = on_fail {
            fail(self).unwrap_or_else(|| self.clone())
        } else {
            self.clone()
        }
    }
}

impl fmt::Display for ResolvedDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ResolvedDomain {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.domain.serialize(serializer)
    }
}
