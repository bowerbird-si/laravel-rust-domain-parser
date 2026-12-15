//! IDNA UTS #46 conversion and validation.
//!
//! PHP equivalents: `Pdp\Idna` and `Pdp\IdnaInfo`.

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

use crate::error::SyntaxError;
use crate::script::is_label_script_safe;

/// Maximum raw host input byte length accepted before percent-decoding or IDNA processing.
pub const MAX_HOST_INPUT_BYTES: usize = 1024;
/// Maximum normalized ASCII domain name length in bytes (excluding optional trailing root dot).
pub const MAX_DNS_DOMAIN_BYTES: usize = 253;
/// Maximum normalized ASCII DNS label length in bytes.
pub const MAX_DNS_LABEL_BYTES: usize = 63;
/// Maximum number of DNS labels in a domain name.
pub const MAX_DNS_LABELS: usize = 127;

/// IDNA processing profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum IdnaMode {
    /// Non-transitional UTS #46 with STD3 ASCII rules, BiDi, and CONTEXTJ checks.
    ///
    /// PHP equivalent: `Domain::fromIDNA2008`.
    #[default]
    Idna2008,
    /// Transitional UTS #46 compatible with IDNA2003 deviation mappings (such as `ß` -> `ss`).
    ///
    /// PHP equivalent: `Domain::fromIDNA2003`.
    Idna2003,
}

/// Bitflag options for UTS #46 IDNA conversion.
///
/// PHP equivalent: `Pdp\Idna::IDNA_*` constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdnaOptions(u32);

impl IdnaOptions {
    /// Default (transitional) IDNA options (`0`).
    pub const DEFAULT: Self = Self(0);
    /// Allow unassigned code points (`1`).
    pub const ALLOW_UNASSIGNED: Self = Self(1);
    /// Enforce STD3 ASCII hostname rules (`2`).
    pub const USE_STD3_RULES: Self = Self(2);
    /// Check RFC 5893 BiDi rules (`4`).
    pub const CHECK_BIDI: Self = Self(4);
    /// Check RFC 5892 CONTEXTJ joiner rules (`8`).
    pub const CHECK_CONTEXTJ: Self = Self(8);
    /// Non-transitional processing for `to_ascii` (`0x10`).
    pub const NONTRANSITIONAL_TO_ASCII: Self = Self(0x10);
    /// Non-transitional processing for `to_unicode` (`0x20`).
    pub const NONTRANSITIONAL_TO_UNICODE: Self = Self(0x20);
    /// Check RFC 5892 CONTEXTO rules (`0x40`).
    pub const CHECK_CONTEXTO: Self = Self(0x40);

    /// Default options for IDNA2008 `to_ascii` conversion.
    pub const IDNA2008_ASCII: Self = Self(
        Self::NONTRANSITIONAL_TO_ASCII.0
            | Self::CHECK_BIDI.0
            | Self::USE_STD3_RULES.0
            | Self::CHECK_CONTEXTJ.0,
    );

    /// Default options for IDNA2008 `to_unicode` conversion.
    pub const IDNA2008_UNICODE: Self = Self(
        Self::NONTRANSITIONAL_TO_UNICODE.0
            | Self::CHECK_BIDI.0
            | Self::USE_STD3_RULES.0
            | Self::CHECK_CONTEXTJ.0,
    );

    /// Default options for IDNA2003 `to_ascii` conversion.
    pub const IDNA2003_ASCII: Self = Self::DEFAULT;

    /// Default options for IDNA2003 `to_unicode` conversion.
    pub const IDNA2003_UNICODE: Self = Self::DEFAULT;

    /// Constructs `IdnaOptions` from raw bitflags.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the raw bitflags.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Combines two option sets with bitwise OR.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if all bits in `other` are set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the ASCII options for the given [`IdnaMode`].
    #[must_use]
    pub const fn ascii_for(mode: IdnaMode) -> Self {
        match mode {
            IdnaMode::Idna2008 => Self::IDNA2008_ASCII,
            IdnaMode::Idna2003 => Self::IDNA2003_ASCII,
        }
    }

    /// Returns the Unicode options for the given [`IdnaMode`].
    #[must_use]
    pub const fn unicode_for(mode: IdnaMode) -> Self {
        match mode {
            IdnaMode::Idna2008 => Self::IDNA2008_UNICODE,
            IdnaMode::Idna2003 => Self::IDNA2003_UNICODE,
        }
    }
}

/// A non-final domain name label (or the whole domain name) is empty.
pub const ERROR_EMPTY_LABEL: u32 = 1;
/// A domain name label is longer than 63 bytes.
pub const ERROR_LABEL_TOO_LONG: u32 = 2;
/// A domain name is longer than 255 bytes in wire form (253 ASCII bytes without trailing dot).
pub const ERROR_DOMAIN_NAME_TOO_LONG: u32 = 4;
/// A label starts with a hyphen-minus (`-`).
pub const ERROR_LEADING_HYPHEN: u32 = 8;
/// A label ends with a hyphen-minus (`-`).
pub const ERROR_TRAILING_HYPHEN: u32 = 0x10;
/// A label contains hyphen-minus (`-`) in the third and fourth positions.
pub const ERROR_HYPHEN_3_4: u32 = 0x20;
/// A label starts with a combining mark.
pub const ERROR_LEADING_COMBINING_MARK: u32 = 0x40;
/// A label or domain name contains disallowed characters.
pub const ERROR_DISALLOWED: u32 = 0x80;
/// A label starts with `xn--` but does not contain valid Punycode.
pub const ERROR_PUNYCODE: u32 = 0x100;
/// A label contains a dot/full stop.
pub const ERROR_LABEL_HAS_DOT: u32 = 0x200;
/// An ACE label does not contain a valid label string.
pub const ERROR_INVALID_ACE_LABEL: u32 = 0x400;
/// A label does not meet IDNA BiDi requirements.
pub const ERROR_BIDI: u32 = 0x800;
/// A label does not meet IDNA CONTEXTJ requirements.
pub const ERROR_CONTEXTJ: u32 = 0x1000;
/// A label does not meet IDNA CONTEXTO punctuation requirements.
pub const ERROR_CONTEXTO_PUNCTUATION: u32 = 0x2000;
/// A label does not meet IDNA CONTEXTO digits requirements.
pub const ERROR_CONTEXTO_DIGITS: u32 = 0x4000;

const ERROR_DESCRIPTIONS: &[(u32, &str)] = &[
    (
        ERROR_EMPTY_LABEL,
        "a non-final domain name label (or the whole domain name) is empty",
    ),
    (
        ERROR_LABEL_TOO_LONG,
        "a domain name label is longer than 63 bytes",
    ),
    (
        ERROR_DOMAIN_NAME_TOO_LONG,
        "a domain name is longer than 255 bytes in its storage form",
    ),
    (ERROR_LEADING_HYPHEN, "a label starts with a hyphen-minus (\"-\")"),
    (ERROR_TRAILING_HYPHEN, "a label ends with a hyphen-minus (\"-\")"),
    (
        ERROR_HYPHEN_3_4,
        "a label contains hyphen-minus (\"-\") in the third and fourth positions",
    ),
    (
        ERROR_LEADING_COMBINING_MARK,
        "a label starts with a combining mark",
    ),
    (
        ERROR_DISALLOWED,
        "a label or domain name contains disallowed characters",
    ),
    (
        ERROR_PUNYCODE,
        "a label starts with \"xn--\" but does not contain valid Punycode",
    ),
    (ERROR_LABEL_HAS_DOT, "a label contains a dot=full stop"),
    (
        ERROR_INVALID_ACE_LABEL,
        "An ACE label does not contain a valid label string",
    ),
    (
        ERROR_BIDI,
        "a label does not meet the IDNA BiDi requirements (for right-to-left characters)",
    ),
    (
        ERROR_CONTEXTJ,
        "a label does not meet the IDNA CONTEXTJ requirements",
    ),
    (
        ERROR_CONTEXTO_DIGITS,
        "a label does not meet the IDNA CONTEXTO requirements for digits",
    ),
    (
        ERROR_CONTEXTO_PUNCTUATION,
        "a label does not meet the IDNA CONTEXTO requirements for punctuation characters",
    ),
];

/// Structured result of an IDNA UTS #46 conversion.
///
/// PHP equivalent: `Pdp\IdnaInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdnaInfo {
    result: String,
    is_transitional_different: bool,
    errors: u32,
}

impl IdnaInfo {
    /// Creates a new [`IdnaInfo`] value.
    #[must_use]
    pub fn new(result: String, is_transitional_different: bool, errors: u32) -> Self {
        Self {
            result,
            is_transitional_different,
            errors,
        }
    }

    /// Returns the converted domain string.
    ///
    /// PHP equivalent: `IdnaInfo::result()`.
    #[must_use]
    pub fn result(&self) -> &str {
        &self.result
    }

    /// Returns `true` if transitional (IDNA2003) and non-transitional (IDNA2008) processing
    /// produce different results for this input.
    ///
    /// PHP equivalent: `IdnaInfo::isTransitionalDifferent()`.
    #[must_use]
    pub fn is_transitional_different(&self) -> bool {
        self.is_transitional_different
    }

    /// Returns the bitmask of IDNA error flags (`0` when valid).
    ///
    /// PHP equivalent: `IdnaInfo::errors()`.
    #[must_use]
    pub fn errors(&self) -> u32 {
        self.errors
    }

    /// Returns the description for a single error flag if it is set on this result.
    ///
    /// PHP equivalent: `IdnaInfo::error($error)`.
    #[must_use]
    pub fn error(&self, flag: u32) -> Option<&'static str> {
        if self.errors & flag == 0 {
            return None;
        }
        ERROR_DESCRIPTIONS
            .iter()
            .find(|(code, _)| *code == flag)
            .map(|(_, desc)| *desc)
    }

    /// Returns all `(flag, description)` entries set on this result.
    ///
    /// PHP equivalent: `IdnaInfo::errorList()`.
    #[must_use]
    pub fn error_list(&self) -> Vec<(u32, &'static str)> {
        ERROR_DESCRIPTIONS
            .iter()
            .copied()
            .filter(|(code, _)| self.errors & *code != 0)
            .collect()
    }
}

/// Decodes percent-encoded UTF-8 non-ASCII sequences (such as `b%C3%A9b%C3%A9.be` -> `bébé.be`),
/// while rejecting malformed `%` sequences and percent-encoded ASCII bytes (`0x00..=0x7F`) so
/// encoded delimiters or dots (such as `%2e`, `%2f`, `%00`) cannot bypass host validation.
pub(crate) fn decode_percent_utf8(input: &str) -> Result<String, SyntaxError> {
    if !input.as_bytes().contains(&b'%') {
        return Ok(input.to_owned());
    }

    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SyntaxError::InvalidCharacters {
                    host: input.to_owned(),
                });
            }
            let Some(hi) = hex_val(bytes[i + 1]) else {
                return Err(SyntaxError::InvalidCharacters {
                    host: input.to_owned(),
                });
            };
            let Some(lo) = hex_val(bytes[i + 2]) else {
                return Err(SyntaxError::InvalidCharacters {
                    host: input.to_owned(),
                });
            };
            let decoded = (hi << 4) | lo;
            // Reject percent-encoded ASCII characters (delimiters, dots, NUL, whitespace, etc.).
            if decoded < 0x80 {
                return Err(SyntaxError::InvalidCharacters {
                    host: input.to_owned(),
                });
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    String::from_utf8(out).map_err(|_| SyntaxError::InvalidCharacters {
        host: input.to_owned(),
    })
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Returns `true` if `s` contains any URI delimiter, whitespace, or ASCII control byte.
pub(crate) fn has_forbidden_host_chars(s: &str) -> bool {
    s.bytes().any(|b| {
        b <= 0x20 || b == 0x7f || matches!(b, b':' | b'/' | b'?' | b'#' | b'[' | b']' | b'@' | b'\\')
    })
}

fn contains_deviation_char(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '\u{00DF}' | '\u{1E9E}' | '\u{03C2}' | '\u{200C}' | '\u{200D}'))
}

fn apply_transitional_mapping(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{00DF}' | '\u{1E9E}' => out.push_str("ss"),
            '\u{03C2}' => out.push('\u{03C3}'),
            '\u{200C}' | '\u{200D}' => {}
            other => out.push(other),
        }
    }
    out
}

/// Classifies specific UTS #46 error bitmasks for diagnostic parity with ICU `IdnaInfo`.
fn diagnose_idna_errors(decoded: &str) -> u32 {
    let mut flags = 0u32;
    let trimmed = decoded.strip_suffix('.').unwrap_or(decoded);
    if trimmed.is_empty() && !decoded.is_empty() {
        flags |= ERROR_EMPTY_LABEL;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    for label in &labels {
        if label.is_empty() {
            flags |= ERROR_EMPTY_LABEL;
            continue;
        }
        if label.starts_with('-') {
            flags |= ERROR_LEADING_HYPHEN;
        }
        if label.ends_with('-') {
            flags |= ERROR_TRAILING_HYPHEN;
        }
        let lower = label.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        if bytes.len() >= 4 && bytes[2] == b'-' && bytes[3] == b'-' && !lower.starts_with("xn--") {
            flags |= ERROR_HYPHEN_3_4;
        }
        if lower.starts_with("xn--") {
            let (u, res) =
                Uts46::new().to_unicode(lower.as_bytes(), AsciiDenyList::STD3, Hyphens::CheckFirstLast);
            if res.is_err() || u.contains('\u{FFFD}') {
                flags |= ERROR_PUNYCODE;
            }
        }
        if label.is_ascii() && label.len() > MAX_DNS_LABEL_BYTES {
            flags |= ERROR_LABEL_TOO_LONG;
        }
        // Heuristic BiDi check: mixing RTL (Hebrew/Arabic) and LTR Latin characters in a label.
        let has_rtl = label.chars().any(|c| {
            matches!(
                c as u32,
                0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF
            )
        });
        let has_ltr = label.chars().any(|c| c.is_ascii_alphabetic());
        if has_rtl && has_ltr {
            flags |= ERROR_BIDI;
        }
    }
    if trimmed.is_ascii() && trimmed.len() > MAX_DNS_DOMAIN_BYTES {
        flags |= ERROR_DOMAIN_NAME_TOO_LONG;
    }
    if flags == 0 {
        flags = ERROR_DISALLOWED;
    }
    flags
}

/// Converts a domain name to its UTS #46 ASCII (Punycode) form with strict validation.
///
/// PHP equivalent: `Pdp\Idna::toAscii($domain, $options)`.
///
/// # Errors
///
/// Returns [`SyntaxError`] if the input exceeds length limits, contains invalid characters or
/// percent-encoded ASCII bytes, fails UTS #46 validation, or contains a mixed-script label.
pub fn to_ascii(domain: &str, options: IdnaOptions) -> Result<IdnaInfo, SyntaxError> {
    if domain.len() > MAX_HOST_INPUT_BYTES {
        return Err(SyntaxError::InputTooLong {
            len: domain.len(),
            max: MAX_HOST_INPUT_BYTES,
        });
    }

    if domain.is_empty() {
        return Ok(IdnaInfo::new(String::new(), false, 0));
    }

    let decoded = decode_percent_utf8(domain)?;
    if has_forbidden_host_chars(&decoded) {
        return Err(SyntaxError::InvalidCharacters {
            host: domain.to_owned(),
        });
    }

    let transitional_diff = contains_deviation_char(&decoded);
    let nontransitional = options.contains(IdnaOptions::NONTRANSITIONAL_TO_ASCII);
    let prepared = if nontransitional {
        decoded.clone()
    } else {
        apply_transitional_mapping(&decoded)
    };

    // Always enforce STD3 ASCII rules for DNS hostname safety (never allow punctuation/sub-delims).
    let deny = AsciiDenyList::STD3;
    let hyphens = Hyphens::CheckFirstLast;
    let uts46 = Uts46::new();

    let ascii = match uts46.to_ascii(prepared.as_bytes(), deny, hyphens, DnsLength::VerifyAllowRootDot) {
        Ok(cow) => cow.into_owned(),
        Err(_) => {
            let flags = diagnose_idna_errors(&prepared);
            let info = IdnaInfo::new(String::new(), transitional_diff, flags);
            return Err(SyntaxError::Idna {
                host: domain.to_owned(),
                info,
            });
        }
    };

    // Enforce strict DNS label count and total byte length.
    let without_root = ascii.strip_suffix('.').unwrap_or(&ascii);
    if without_root.len() > MAX_DNS_DOMAIN_BYTES {
        return Err(SyntaxError::DomainTooLong {
            len: without_root.len(),
            max: MAX_DNS_DOMAIN_BYTES,
        });
    }
    let label_count = without_root.split('.').count();
    if label_count > MAX_DNS_LABELS {
        return Err(SyntaxError::MalformedValue {
            host: domain.to_owned(),
        });
    }
    for label in without_root.split('.') {
        if label.is_empty() {
            return Err(SyntaxError::MalformedValue {
                host: domain.to_owned(),
            });
        }
        if label.len() > MAX_DNS_LABEL_BYTES {
            return Err(SyntaxError::LabelTooLong {
                label: label.to_owned(),
                max: MAX_DNS_LABEL_BYTES,
            });
        }
    }

    // Also validate Unicode form (round-trip) and per-label UTS #39 script safety so invalid
    // `xn--` Punycode labels and mixed-script homographs are rejected even on ASCII-only inputs.
    let (unicode_cow, unicode_res) = uts46.to_unicode(ascii.as_bytes(), deny, hyphens);
    if unicode_res.is_err() || unicode_cow.contains('\u{FFFD}') {
        let flags = diagnose_idna_errors(&ascii);
        let info = IdnaInfo::new(String::new(), transitional_diff, flags);
        return Err(SyntaxError::Idna {
            host: domain.to_owned(),
            info,
        });
    }
    let unicode_without_root = unicode_cow.strip_suffix('.').unwrap_or(&unicode_cow);
    for label in unicode_without_root.split('.') {
        if !is_label_script_safe(label) {
            return Err(SyntaxError::MixedScript {
                host: domain.to_owned(),
                label: label.to_owned(),
            });
        }
    }

    Ok(IdnaInfo::new(ascii, transitional_diff, 0))
}

/// Converts a domain name to its UTS #46 Unicode form with strict validation.
///
/// PHP equivalent: `Pdp\Idna::toUnicode($domain, $options)`.
///
/// # Errors
///
/// Returns [`SyntaxError`] if the input fails length, IDNA UTS #46, or mixed-script validation.
pub fn to_unicode(domain: &str, options: IdnaOptions) -> Result<IdnaInfo, SyntaxError> {
    if domain.len() > MAX_HOST_INPUT_BYTES {
        return Err(SyntaxError::InputTooLong {
            len: domain.len(),
            max: MAX_HOST_INPUT_BYTES,
        });
    }

    if domain.is_empty() {
        return Ok(IdnaInfo::new(String::new(), false, 0));
    }

    // First validate via to_ascii with matching transitional policy so every length, Punycode,
    // STD3, BiDi, hyphen, and script invariant is enforced consistently.
    let ascii_opts = if options.contains(IdnaOptions::NONTRANSITIONAL_TO_UNICODE)
        || options.contains(IdnaOptions::NONTRANSITIONAL_TO_ASCII)
    {
        IdnaOptions::IDNA2008_ASCII
    } else {
        IdnaOptions::IDNA2003_ASCII
    };
    let ascii_info = to_ascii(domain, ascii_opts)?;
    let ascii = ascii_info.result();

    let (unicode_cow, unicode_res) =
        Uts46::new().to_unicode(ascii.as_bytes(), AsciiDenyList::STD3, Hyphens::CheckFirstLast);
    if unicode_res.is_err() || unicode_cow.contains('\u{FFFD}') {
        let flags = diagnose_idna_errors(ascii);
        let info = IdnaInfo::new(String::new(), ascii_info.is_transitional_different(), flags);
        return Err(SyntaxError::Idna {
            host: domain.to_owned(),
            info,
        });
    }

    // Note: for pure Punycode inputs (e.g. `www.xn--fa-hia.de`), PHP reports
    // `isTransitionalDifferent = false` on `toUnicode` (ICU reports transitional difference only
    // when deviation characters exist in the input).
    let input_diff = contains_deviation_char(domain);
    Ok(IdnaInfo::new(unicode_cow.into_owned(), input_diff, 0))
}
