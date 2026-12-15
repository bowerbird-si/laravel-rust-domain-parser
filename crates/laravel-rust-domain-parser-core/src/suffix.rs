//! Effective top-level domain (suffix) value object.
//!
//! PHP equivalents: `Pdp\Suffix` and `Pdp\EffectiveTopLevelDomain`.

use std::fmt;

use crate::domain::{Domain, RegisteredName};
use crate::error::SyntaxError;

/// Classification of an effective top-level domain (public suffix or IANA root-zone TLD).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SuffixKind {
    /// Matched a rule in the Public Suffix List ICANN section.
    Icann,
    /// Matched a rule in the Public Suffix List PRIVATE section.
    Private,
    /// Matched an entry in the IANA Root Zone Database TLD list.
    Iana,
    /// Did not match a known section (implicit `*` suffix or unresolved).
    Unknown,
}

impl fmt::Display for SuffixKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Icann => f.write_str("ICANN"),
            Self::Private => f.write_str("private"),
            Self::Iana => f.write_str("IANA"),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

/// An effective top-level domain (public suffix) paired with its [`SuffixKind`].
///
/// PHP equivalent: `Pdp\Suffix`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Suffix {
    domain: RegisteredName,
    kind: SuffixKind,
}

impl Suffix {
    /// Creates an ICANN public suffix.
    ///
    /// PHP equivalent: `Suffix::fromICANN($domain)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if `domain` is `None`, empty, absolute, or syntactically invalid.
    pub fn from_icann(domain: Option<&str>) -> Result<Self, SyntaxError> {
        let rn = RegisteredName::from_idna2008(domain)?;
        Self::from_registered_name(rn, SuffixKind::Icann)
    }

    /// Creates a private public suffix.
    ///
    /// PHP equivalent: `Suffix::fromPrivate($domain)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if `domain` is `None`, empty, absolute, or syntactically invalid.
    pub fn from_private(domain: Option<&str>) -> Result<Self, SyntaxError> {
        let rn = RegisteredName::from_idna2008(domain)?;
        Self::from_registered_name(rn, SuffixKind::Private)
    }

    /// Creates an IANA root-zone TLD suffix (must contain exactly one label).
    ///
    /// PHP equivalent: `Suffix::fromIANA($domain)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if `domain` does not contain exactly one non-empty label.
    pub fn from_iana(domain: Option<&str>) -> Result<Self, SyntaxError> {
        let rn = RegisteredName::from_idna2008(domain)?;
        Self::from_registered_name(rn, SuffixKind::Iana)
    }

    /// Creates an unknown suffix (may be `None` for an unresolved domain).
    ///
    /// PHP equivalent: `Suffix::fromUnknown($domain)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if `domain` is absolute or syntactically invalid.
    pub fn from_unknown(domain: Option<&str>) -> Result<Self, SyntaxError> {
        let rn = RegisteredName::from_idna2008(domain)?;
        Self::from_registered_name(rn, SuffixKind::Unknown)
    }

    /// Constructs a [`Suffix`] from an already-parsed [`RegisteredName`] and [`SuffixKind`].
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError::InvalidSuffix`] if the name violates the constraints of `kind`.
    pub fn from_registered_name(domain: RegisteredName, kind: SuffixKind) -> Result<Self, SyntaxError> {
        if domain.is_absolute() {
            return Err(SyntaxError::InvalidSuffix {
                suffix: domain.value().map(str::to_owned),
                kind: None,
            });
        }
        match kind {
            SuffixKind::Icann | SuffixKind::Private if domain.is_empty() => {
                return Err(SyntaxError::InvalidSuffix {
                    suffix: domain.value().map(str::to_owned),
                    kind: Some(kind),
                });
            }
            SuffixKind::Iana if domain.len() != 1 => {
                return Err(SyntaxError::InvalidSuffix {
                    suffix: domain.value().map(str::to_owned),
                    kind: Some(kind),
                });
            }
            _ => {}
        }
        Ok(Self { domain, kind })
    }

    /// Returns the classification of this suffix.
    #[must_use]
    pub fn kind(&self) -> SuffixKind {
        self.kind
    }

    /// Returns `true` if this suffix is known (`ICANN`, `Private`, or `IANA`).
    ///
    /// PHP equivalent: `Suffix::isKnown()`.
    #[must_use]
    pub fn is_known(&self) -> bool {
        self.kind != SuffixKind::Unknown
    }

    /// Returns `true` if this suffix came from the Public Suffix List (`ICANN` or `Private`).
    ///
    /// PHP equivalent: `Suffix::isPublicSuffix()`.
    #[must_use]
    pub fn is_public_suffix(&self) -> bool {
        matches!(self.kind, SuffixKind::Icann | SuffixKind::Private)
    }

    /// Returns `true` if this suffix is in the PSL ICANN section.
    ///
    /// PHP equivalent: `Suffix::isICANN()`.
    #[must_use]
    pub fn is_icann(&self) -> bool {
        self.kind == SuffixKind::Icann
    }

    /// Returns `true` if this suffix is in the PSL PRIVATE section.
    ///
    /// PHP equivalent: `Suffix::isPrivate()`.
    #[must_use]
    pub fn is_private(&self) -> bool {
        self.kind == SuffixKind::Private
    }

    /// Returns `true` if this suffix came from the IANA Root Zone Database.
    ///
    /// PHP equivalent: `Suffix::isIANA()`.
    #[must_use]
    pub fn is_iana(&self) -> bool {
        self.kind == SuffixKind::Iana
    }

    /// Returns the underlying [`RegisteredName`].
    ///
    /// PHP equivalent: `Suffix::domain()`.
    #[must_use]
    pub fn domain(&self) -> &RegisteredName {
        &self.domain
    }

    /// Returns the suffix string value, or `None` when empty.
    ///
    /// PHP equivalent: `Suffix::value()`.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        self.domain.value()
    }

    /// Returns the suffix string (`""` when empty).
    ///
    /// PHP equivalent: `Suffix::toString()`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.domain.as_str()
    }

    /// Returns the number of labels in this suffix.
    ///
    /// PHP equivalent: `Suffix::count()`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.domain.len()
    }

    /// Returns `true` if the suffix has no labels.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domain.is_empty()
    }

    /// Returns `true` if the suffix ends with a root label.
    ///
    /// PHP equivalent: `Suffix::isAbsolute()`.
    #[must_use]
    pub fn is_absolute(&self) -> bool {
        self.domain.is_absolute()
    }

    /// Returns a copy with a trailing root label.
    ///
    /// PHP equivalent: `Suffix::withRootLabel()`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if adding the root label violates DNS length limits.
    pub fn with_root_label(&self) -> Result<Self, SyntaxError> {
        Ok(Self {
            domain: self.domain.with_root_label()?,
            kind: self.kind,
        })
    }

    /// Returns a copy without a trailing root label.
    ///
    /// PHP equivalent: `Suffix::withoutRootLabel()`.
    #[must_use]
    pub fn without_root_label(&self) -> Self {
        Self {
            domain: self.domain.without_root_label(),
            kind: self.kind,
        }
    }

    /// Converts this suffix to ASCII (Punycode).
    ///
    /// PHP equivalent: `Suffix::toAscii()`.
    #[must_use]
    pub fn to_ascii(&self) -> Self {
        Self {
            domain: self.domain.to_ascii(),
            kind: self.kind,
        }
    }

    /// Converts this suffix to Unicode.
    ///
    /// PHP equivalent: `Suffix::toUnicode()`.
    #[must_use]
    pub fn to_unicode(&self) -> Self {
        Self {
            domain: self.domain.to_unicode(),
            kind: self.kind,
        }
    }

    /// Normalizes this suffix to match the ASCII/Unicode form and IDNA mode of `domain`.
    ///
    /// PHP equivalent: `Suffix::normalize($domain)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if normalization fails.
    pub fn normalize(&self, domain: &Domain) -> Result<Self, SyntaxError> {
        let unicode_val = self.domain.to_unicode();
        let mut new_domain = domain.as_registered_name().clear().append(unicode_val.value())?;
        if domain.is_ascii() {
            new_domain = new_domain.to_ascii();
        }
        Ok(Self {
            domain: new_domain,
            kind: self.kind,
        })
    }

    /// Conditionally transforms `self`.
    ///
    /// PHP equivalent: `Suffix::when($condition, $onSuccess, ?$onFail)`.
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

impl fmt::Display for Suffix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Suffix {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.domain.serialize(serializer)
    }
}
