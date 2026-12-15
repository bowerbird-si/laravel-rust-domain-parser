//! Domain and RegisteredName value objects.
//!
//! PHP equivalents: `Pdp\Domain`, `Pdp\RegisteredName`, `Pdp\DomainName`, and `Pdp\Host`.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use crate::error::SyntaxError;
use crate::idna::{self, IdnaMode, IdnaOptions, MAX_HOST_INPUT_BYTES};

/// Checks whether `host` is a dotted-quad IPv4 address (`a.b.c.d`).
fn parse_dotted_ipv4(host: &str) -> Option<String> {
    host.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string())
}

/// Checks whether `host` ends in a WHATWG URL Standard §3.5 IPv4 number label (all ASCII digits,
/// or `0x`/`0X` followed by zero or more ASCII hex digits, ignoring a single trailing root dot).
///
/// Per the WHATWG URL host parser, any hostname whose final non-empty label is a decimal or
/// `0x`-prefixed IPv4 number is routed to the IPv4 parser (either interpreting shorthands such as
/// `127.1`, `2130706433`, `0x`, `0x.0x`, `127.0x`, `0x7f000001`, and `0177.0.0.1` as IPv4
/// addresses, or failing host parsing as in `foo.0x` and `example.123`). None of these are valid
/// DNS domain names for cookie or tenant scoping.
fn ends_in_whatwg_ipv4_number(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() {
        return false;
    }
    let last = trimmed.rsplit('.').next().unwrap_or("");
    if last.is_empty() {
        return false;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// A parsed DNS registered name (host), which may be empty (`None`), the root label (`""`), a
/// dotted-quad IPv4 literal, or a validated ASCII/Unicode hostname.
///
/// Labels are stored in right-to-left (TLD-first) order to match `jeremykendall/php-domain-parser`.
///
/// PHP equivalent: `Pdp\RegisteredName`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RegisteredName {
    mode: IdnaMode,
    value: Option<String>,
    labels: Vec<String>,
}

impl RegisteredName {
    /// Parses a registered name using IDNA2008 (non-transitional UTS #46) rules.
    ///
    /// PHP equivalent: `RegisteredName::fromIDNA2008($domain)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if the input violates DNS length, IDNA UTS #46, or script rules.
    pub fn from_idna2008(domain: Option<&str>) -> Result<Self, SyntaxError> {
        Self::parse_with_mode(IdnaMode::Idna2008, domain)
    }

    /// Parses a registered name using IDNA2003 (transitional UTS #46) rules.
    ///
    /// PHP equivalent: `RegisteredName::fromIDNA2003($domain)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if the input violates DNS length, IDNA UTS #46, or script rules.
    pub fn from_idna2003(domain: Option<&str>) -> Result<Self, SyntaxError> {
        Self::parse_with_mode(IdnaMode::Idna2003, domain)
    }

    /// Returns an empty (`None`) registered name with the given [`IdnaMode`].
    #[must_use]
    pub fn empty(mode: IdnaMode) -> Self {
        Self {
            mode,
            value: None,
            labels: Vec::new(),
        }
    }

    pub(crate) fn parse_with_mode(mode: IdnaMode, domain: Option<&str>) -> Result<Self, SyntaxError> {
        let Some(raw) = domain else {
            return Ok(Self::empty(mode));
        };

        if raw.len() > MAX_HOST_INPUT_BYTES {
            return Err(SyntaxError::InputTooLong {
                len: raw.len(),
                max: MAX_HOST_INPUT_BYTES,
            });
        }

        if raw.is_empty() {
            return Ok(Self {
                mode,
                value: Some(String::new()),
                labels: vec![String::new()],
            });
        }

        if let Some(ipv4) = parse_dotted_ipv4(raw) {
            let labels = ipv4.split('.').rev().map(str::to_owned).collect();
            return Ok(Self {
                mode,
                value: Some(ipv4),
                labels,
            });
        }

        let decoded = idna::decode_percent_utf8(raw)?;
        if idna::has_forbidden_host_chars(&decoded) {
            return Err(SyntaxError::InvalidCharacters { host: raw.to_owned() });
        }

        // Validate strictly through UTS #46 regardless of whether the input is ASCII or Unicode.
        let ascii = idna::to_ascii(&decoded, IdnaOptions::ascii_for(mode))?;

        // Match PHP representation: ASCII inputs stay lower-cased ASCII (preserving Punycode
        // labels like `xn--85x722f` until `to_unicode()` is called), while non-ASCII inputs are
        // normalized via `to_unicode(to_ascii(decoded))`.
        let normalized = if decoded.is_ascii() {
            ascii.result().to_owned()
        } else {
            idna::to_unicode(ascii.result(), IdnaOptions::unicode_for(mode))?
                .result()
                .to_owned()
        };

        let labels = normalized.split('.').rev().map(str::to_owned).collect();
        Ok(Self {
            mode,
            value: Some(normalized),
            labels,
        })
    }

    /// Returns the IDNA mode associated with this instance.
    #[must_use]
    pub fn mode(&self) -> IdnaMode {
        self.mode
    }

    /// Returns the underlying value, or `None` when empty/null.
    ///
    /// PHP equivalent: `RegisteredName::value()`.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }

    /// Returns the string representation (`""` when empty/null).
    ///
    /// PHP equivalent: `RegisteredName::toString()`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.value.as_deref().unwrap_or("")
    }

    /// Returns the number of labels.
    ///
    /// PHP equivalent: `RegisteredName::count()`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.labels.len()
    }

    /// Returns `true` if there are no labels (`value() == None`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.labels.is_empty()
    }

    /// Returns `true` if the value contains only ASCII characters (or is `None`).
    ///
    /// PHP equivalent: `RegisteredName::isAscii()`.
    #[must_use]
    pub fn is_ascii(&self) -> bool {
        self.value.as_deref().is_none_or(str::is_ascii)
    }

    /// Returns `true` if the domain ends with the root label (`.`).
    ///
    /// PHP equivalent: `RegisteredName::isAbsolute()`.
    #[must_use]
    pub fn is_absolute(&self) -> bool {
        self.label(0) == Some("")
    }

    /// Returns all labels in right-to-left (TLD-first) order.
    ///
    /// PHP equivalent: `RegisteredName::labels()`.
    #[must_use]
    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// Iterates over labels in right-to-left (TLD-first) order.
    ///
    /// PHP equivalent: `RegisteredName::getIterator()`.
    pub fn iter(&self) -> std::slice::Iter<'_, String> {
        self.labels.iter()
    }

    /// Returns the label at `key` (supports negative indexing from the end).
    ///
    /// PHP equivalent: `RegisteredName::label($key)`.
    #[must_use]
    pub fn label(&self, key: isize) -> Option<&str> {
        let len = self.labels.len();
        let idx = if key < 0 {
            let abs = key.unsigned_abs();
            len.checked_sub(abs)?
        } else {
            usize::try_from(key).ok()?
        };
        self.labels.get(idx).map(String::as_str)
    }

    /// Returns all label offsets, or the offsets whose label equals `filter`.
    ///
    /// PHP equivalent: `RegisteredName::keys(?$label)`.
    #[must_use]
    pub fn keys(&self, filter: Option<&str>) -> Vec<usize> {
        match filter {
            None => (0..self.labels.len()).collect(),
            Some(target) => self
                .labels
                .iter()
                .enumerate()
                .filter_map(|(i, l)| (l == target).then_some(i))
                .collect(),
        }
    }

    /// Converts this name to its ASCII (Punycode) representation.
    ///
    /// PHP equivalent: `RegisteredName::toAscii()`.
    #[must_use]
    pub fn to_ascii(&self) -> Self {
        let Some(val) = self.value.as_deref() else {
            return self.clone();
        };
        if val.is_empty() || parse_dotted_ipv4(val).is_some() {
            return self.clone();
        }
        match idna::to_ascii(val, IdnaOptions::ascii_for(self.mode)) {
            Ok(info) => {
                let ascii = info.result().to_owned();
                if ascii == val {
                    self.clone()
                } else {
                    let labels = ascii.split('.').rev().map(str::to_owned).collect();
                    Self {
                        mode: self.mode,
                        value: Some(ascii),
                        labels,
                    }
                }
            }
            Err(_) => self.clone(),
        }
    }

    /// Converts this name to its Unicode representation.
    ///
    /// PHP equivalent: `RegisteredName::toUnicode()`.
    #[must_use]
    pub fn to_unicode(&self) -> Self {
        let Some(val) = self.value.as_deref() else {
            return self.clone();
        };
        if val.is_empty() || parse_dotted_ipv4(val).is_some() || !val.contains("xn--") {
            return self.clone();
        }
        match idna::to_unicode(val, IdnaOptions::unicode_for(self.mode)) {
            Ok(info) => {
                let uni = info.result().to_owned();
                if uni == val {
                    self.clone()
                } else {
                    let labels = uni.split('.').rev().map(str::to_owned).collect();
                    Self {
                        mode: self.mode,
                        value: Some(uni),
                        labels,
                    }
                }
            }
            Err(_) => self.clone(),
        }
    }

    fn normalize_part(&self, part: Option<&str>) -> Result<Option<String>, SyntaxError> {
        let Some(s) = part else {
            return Ok(None);
        };
        if self.value.is_none() || s.is_empty() || parse_dotted_ipv4(s).is_some() {
            return Ok(Some(s.to_owned()));
        }
        if self.is_ascii() {
            Ok(Some(
                idna::to_ascii(s, IdnaOptions::ascii_for(self.mode))?
                    .result()
                    .to_owned(),
            ))
        } else {
            Ok(Some(
                idna::to_unicode(s, IdnaOptions::unicode_for(self.mode))?
                    .result()
                    .to_owned(),
            ))
        }
    }

    /// Prepends `label` to the leftmost side of this name.
    ///
    /// PHP equivalent: `RegisteredName::prepend($label)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if the resulting name is invalid.
    pub fn prepend(&self, label: Option<&str>) -> Result<Self, SyntaxError> {
        let key = isize::try_from(self.labels.len()).map_err(|_| SyntaxError::MalformedValue {
            host: self.as_str().to_owned(),
        })?;
        self.with_label(key, label)
    }

    /// Appends `label` to the rightmost (TLD) side of this name.
    ///
    /// PHP equivalent: `RegisteredName::append($label)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if the resulting name is invalid.
    pub fn append(&self, label: Option<&str>) -> Result<Self, SyntaxError> {
        let len = isize::try_from(self.labels.len()).map_err(|_| SyntaxError::MalformedValue {
            host: self.as_str().to_owned(),
        })?;
        self.with_label(-len - 1, label)
    }

    /// Replaces or inserts `label` at `key` (supports negative offsets and boundary insertion).
    ///
    /// PHP equivalent: `RegisteredName::withLabel($key, $label)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if `key` is out of range or the resulting name is invalid.
    pub fn with_label(&self, key: isize, label: Option<&str>) -> Result<Self, SyntaxError> {
        let nb = isize::try_from(self.labels.len()).map_err(|_| SyntaxError::InvalidLabelKey {
            domain: self.value.clone(),
            key,
        })?;
        if key < -nb - 1 || key > nb {
            return Err(SyntaxError::InvalidLabelKey {
                domain: self.value.clone(),
                key,
            });
        }
        let adj = if key < 0 { nb + key } else { key };
        let normalized = self.normalize_part(label)?;

        // Match PHP's `($this->labels[$key] ?? null) === $label` no-op check.
        let existing = usize::try_from(adj)
            .ok()
            .and_then(|u| self.labels.get(u))
            .map(String::as_str);
        if existing == normalized.as_deref() {
            return Ok(self.clone());
        }

        // Rebuild ordered map by signed integer key (-1 inserts before index 0, `nb` inserts at end).
        let mut entries: Vec<(isize, String)> = self
            .labels
            .iter()
            .enumerate()
            .map(|(i, l)| (i as isize, l.clone()))
            .collect();

        if let Some(pos) = entries.iter().position(|(k, _)| *k == adj) {
            if let Some(new_val) = normalized {
                entries[pos].1 = new_val;
            } else {
                entries.remove(pos);
            }
        } else if let Some(new_val) = normalized {
            entries.push((adj, new_val));
        }
        entries.sort_by_key(|(k, _)| *k);

        if entries.is_empty() {
            return Ok(Self::empty(self.mode));
        }

        let joined: String = entries
            .iter()
            .rev()
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
            .join(".");
        Self::parse_with_mode(self.mode, Some(&joined))
    }

    /// Removes labels at the specified offsets.
    ///
    /// PHP equivalent: `RegisteredName::withoutLabel(...$keys)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if any offset is out of range or the resulting name is invalid.
    pub fn without_label(&self, keys: &[isize]) -> Result<Self, SyntaxError> {
        if keys.is_empty() {
            return Ok(self.clone());
        }
        let nb = isize::try_from(self.labels.len()).map_err(|_| SyntaxError::MalformedValue {
            host: self.as_str().to_owned(),
        })?;
        let mut to_remove = Vec::with_capacity(keys.len());
        for &offset in keys {
            if offset < -nb || offset > nb - 1 {
                return Err(SyntaxError::InvalidLabelKey {
                    domain: self.value.clone(),
                    key: offset,
                });
            }
            let resolved = if offset < 0 { offset + nb } else { offset };
            let idx = usize::try_from(resolved).map_err(|_| SyntaxError::InvalidLabelKey {
                domain: self.value.clone(),
                key: offset,
            })?;
            to_remove.push(idx);
        }

        let remaining: Vec<&str> = self
            .labels
            .iter()
            .enumerate()
            .filter_map(|(i, l)| (!to_remove.contains(&i)).then_some(l.as_str()))
            .collect();

        if remaining.is_empty() {
            return Ok(Self::empty(self.mode));
        }

        let joined: String = remaining.into_iter().rev().collect::<Vec<_>>().join(".");
        Self::parse_with_mode(self.mode, Some(&joined))
    }

    /// Returns a sub-slice of labels using PHP `array_slice` semantics.
    ///
    /// PHP equivalent: `RegisteredName::slice($offset, ?$length)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if `offset` is out of range or the resulting name is invalid.
    pub fn slice(&self, offset: isize, length: Option<usize>) -> Result<Self, SyntaxError> {
        let nb = isize::try_from(self.labels.len()).map_err(|_| SyntaxError::InvalidLabelKey {
            domain: self.value.clone(),
            key: offset,
        })?;
        if offset < -nb || offset > nb {
            return Err(SyntaxError::InvalidLabelKey {
                domain: self.value.clone(),
                key: offset,
            });
        }
        let start = if offset < 0 {
            usize::try_from(nb + offset).unwrap_or(0)
        } else {
            usize::try_from(offset).unwrap_or(self.labels.len())
        };
        let end = match length {
            None => self.labels.len(),
            Some(len) => start.saturating_add(len).min(self.labels.len()),
        };

        let sliced = &self.labels[start..end];
        if sliced.len() == self.labels.len() && start == 0 {
            return Ok(self.clone());
        }
        if sliced.is_empty() {
            return Ok(Self::empty(self.mode));
        }
        let joined: String = sliced
            .iter()
            .rev()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(".");
        Self::parse_with_mode(self.mode, Some(&joined))
    }

    /// Returns an empty (`None`) instance keeping the same [`IdnaMode`].
    ///
    /// PHP equivalent: `RegisteredName::clear()`.
    #[must_use]
    pub fn clear(&self) -> Self {
        Self::empty(self.mode)
    }

    /// Ensures the name ends with the root label (`.`).
    ///
    /// PHP equivalent: `RegisteredName::withRootLabel()`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if adding the root label violates DNS length limits.
    pub fn with_root_label(&self) -> Result<Self, SyntaxError> {
        if self.is_absolute() {
            return Ok(self.clone());
        }
        self.append(Some(""))
    }

    /// Removes the trailing root label (`.`) if present.
    ///
    /// PHP equivalent: `RegisteredName::withoutRootLabel()`.
    #[must_use]
    pub fn without_root_label(&self) -> Self {
        if !self.is_absolute() {
            return self.clone();
        }
        self.slice(1, None).unwrap_or_else(|_| self.clone())
    }

    /// Conditionally transforms `self` with `on_success` or `on_fail`.
    ///
    /// PHP equivalent: `RegisteredName::when($condition, $onSuccess, ?$onFail)`.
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

impl fmt::Display for RegisteredName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RegisteredName {
    type Err = SyntaxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_idna2008(Some(s))
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for RegisteredName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.value.serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for RegisteredName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        Self::from_idna2008(raw.as_deref()).map_err(serde::de::Error::custom)
    }
}

/// A validated DNS domain name (rejects IPv4 and IPv6 address literals).
///
/// PHP equivalent: `Pdp\Domain`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Domain {
    inner: RegisteredName,
}

impl Domain {
    /// Parses a domain name using IDNA2008 (non-transitional UTS #46) rules.
    ///
    /// PHP equivalent: `Domain::fromIDNA2008($domain)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if the input is an IP address or violates DNS/IDNA/script rules.
    pub fn from_idna2008(domain: Option<&str>) -> Result<Self, SyntaxError> {
        Self::from_registered_name(RegisteredName::from_idna2008(domain)?)
    }

    /// Parses a domain name using IDNA2003 (transitional UTS #46) rules.
    ///
    /// PHP equivalent: `Domain::fromIDNA2003($domain)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if the input is an IP address or violates DNS/IDNA/script rules.
    pub fn from_idna2003(domain: Option<&str>) -> Result<Self, SyntaxError> {
        Self::from_registered_name(RegisteredName::from_idna2003(domain)?)
    }

    /// Convenience parser equivalent to [`Domain::from_idna2008(Some(input))`](Self::from_idna2008).
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if `input` is not a valid domain name.
    pub fn parse(input: &str) -> Result<Self, SyntaxError> {
        Self::from_idna2008(Some(input))
    }

    /// Returns an empty (`None`) domain with IDNA2008 mode.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            inner: RegisteredName::empty(IdnaMode::Idna2008),
        }
    }

    /// Wraps a [`RegisteredName`], rejecting IPv4 address literals and hosts ending in a WHATWG
    /// URL Standard IPv4 number label.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError::UnsupportedIpAddress`] when `registered` is an IPv4 address or
    /// browser-parsed IPv4/numeric-final-label host.
    pub fn from_registered_name(registered: RegisteredName) -> Result<Self, SyntaxError> {
        if let Some(val) = registered.value()
            && !val.is_empty()
        {
            let ascii = registered.to_ascii();
            let check = ascii.value().unwrap_or(val);
            if parse_dotted_ipv4(check).is_some() || ends_in_whatwg_ipv4_number(check) {
                return Err(SyntaxError::UnsupportedIpAddress { host: val.to_owned() });
            }
        }
        Ok(Self { inner: registered })
    }

    /// Wraps a single already-validated DNS label extracted from a multi-label [`Domain`] (for
    /// example an all-numeric registrant label such as `163` in `www.163.com`) without re-running
    /// standalone host IPv4 checks.
    pub(crate) fn from_validated_label(inner: RegisteredName) -> Self {
        Self { inner }
    }

    /// Borrows the underlying [`RegisteredName`].
    #[must_use]
    pub fn as_registered_name(&self) -> &RegisteredName {
        &self.inner
    }

    /// Returns the IDNA mode associated with this domain.
    #[must_use]
    pub fn mode(&self) -> IdnaMode {
        self.inner.mode()
    }

    /// Returns the domain value, or `None` when empty/null.
    ///
    /// PHP equivalent: `Domain::value()`.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        self.inner.value()
    }

    /// Returns the string representation (`""` when empty/null).
    ///
    /// PHP equivalent: `Domain::toString()`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// Returns the number of labels.
    ///
    /// PHP equivalent: `Domain::count()`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when there are no labels.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Returns `true` when the domain value is ASCII-only (or `None`).
    ///
    /// PHP equivalent: `Domain::isAscii()`.
    #[must_use]
    pub fn is_ascii(&self) -> bool {
        self.inner.is_ascii()
    }

    /// Returns `true` when the domain ends with the root label (`.`).
    ///
    /// PHP equivalent: `Domain::isAbsolute()`.
    #[must_use]
    pub fn is_absolute(&self) -> bool {
        self.inner.is_absolute()
    }

    /// Returns all labels in right-to-left (TLD-first) order.
    ///
    /// PHP equivalent: `Domain::labels()`.
    #[must_use]
    pub fn labels(&self) -> &[String] {
        self.inner.labels()
    }

    /// Iterates over labels in right-to-left (TLD-first) order.
    pub fn iter(&self) -> std::slice::Iter<'_, String> {
        self.inner.iter()
    }

    /// Returns the label at `key` (supports negative indexing).
    ///
    /// PHP equivalent: `Domain::label($key)`.
    #[must_use]
    pub fn label(&self, key: isize) -> Option<&str> {
        self.inner.label(key)
    }

    /// Returns all offsets, or offsets matching `filter`.
    ///
    /// PHP equivalent: `Domain::keys(?$label)`.
    #[must_use]
    pub fn keys(&self, filter: Option<&str>) -> Vec<usize> {
        self.inner.keys(filter)
    }

    /// Converts this domain to ASCII (Punycode).
    ///
    /// PHP equivalent: `Domain::toAscii()`.
    #[must_use]
    pub fn to_ascii(&self) -> Self {
        Self {
            inner: self.inner.to_ascii(),
        }
    }

    /// Converts this domain to Unicode.
    ///
    /// PHP equivalent: `Domain::toUnicode()`.
    #[must_use]
    pub fn to_unicode(&self) -> Self {
        Self {
            inner: self.inner.to_unicode(),
        }
    }

    /// Prepends `label` to the leftmost side.
    ///
    /// PHP equivalent: `Domain::prepend($label)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if the resulting domain is invalid or an IPv4 address.
    pub fn prepend(&self, label: Option<&str>) -> Result<Self, SyntaxError> {
        Self::from_registered_name(self.inner.prepend(label)?)
    }

    /// Appends `label` to the rightmost (TLD) side.
    ///
    /// PHP equivalent: `Domain::append($label)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if the resulting domain is invalid or an IPv4 address.
    pub fn append(&self, label: Option<&str>) -> Result<Self, SyntaxError> {
        Self::from_registered_name(self.inner.append(label)?)
    }

    /// Replaces or inserts `label` at `key`.
    ///
    /// PHP equivalent: `Domain::withLabel($key, $label)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if `key` is out of range or the result is invalid.
    pub fn with_label(&self, key: isize, label: Option<&str>) -> Result<Self, SyntaxError> {
        Self::from_registered_name(self.inner.with_label(key, label)?)
    }

    /// Removes labels at `keys`.
    ///
    /// PHP equivalent: `Domain::withoutLabel(...$keys)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if any key is out of range or the result is invalid.
    pub fn without_label(&self, keys: &[isize]) -> Result<Self, SyntaxError> {
        Self::from_registered_name(self.inner.without_label(keys)?)
    }

    /// Slices labels by `offset` and optional `length`.
    ///
    /// PHP equivalent: `Domain::slice($offset, ?$length)`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if `offset` is out of range or the result is invalid.
    pub fn slice(&self, offset: isize, length: Option<usize>) -> Result<Self, SyntaxError> {
        Self::from_registered_name(self.inner.slice(offset, length)?)
    }

    /// Returns an empty (`None`) domain keeping the same [`IdnaMode`].
    ///
    /// PHP equivalent: `Domain::clear()`.
    #[must_use]
    pub fn clear(&self) -> Self {
        Self {
            inner: self.inner.clear(),
        }
    }

    /// Ensures the domain ends with the root label (`.`).
    ///
    /// PHP equivalent: `Domain::withRootLabel()`.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] if adding the root label exceeds DNS length limits.
    pub fn with_root_label(&self) -> Result<Self, SyntaxError> {
        Self::from_registered_name(self.inner.with_root_label()?)
    }

    /// Removes the trailing root label (`.`) if present.
    ///
    /// PHP equivalent: `Domain::withoutRootLabel()`.
    #[must_use]
    pub fn without_root_label(&self) -> Self {
        Self {
            inner: self.inner.without_root_label(),
        }
    }

    /// Conditionally transforms `self`.
    ///
    /// PHP equivalent: `Domain::when($condition, $onSuccess, ?$onFail)`.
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

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Domain {
    type Err = SyntaxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_idna2008(Some(s))
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Domain {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Domain {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        Self::from_idna2008(raw.as_deref()).map_err(serde::de::Error::custom)
    }
}
