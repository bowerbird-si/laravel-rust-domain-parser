//! IANA Root Zone Database Top-Level Domain list parser and resolver.
//!
//! PHP equivalents: `Pdp\TopLevelDomains` and `Pdp\TopLevelDomainList`.

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::str::FromStr;

use crate::domain::Domain;
use crate::error::{DomainParserError, LoadResourceError, LoadTopLevelDomainListError, ResolveError};
use crate::resolved::ResolvedDomain;
use crate::rules::ParseLimits;
use crate::suffix::{Suffix, SuffixKind};

/// UTC timestamp parsed from the IANA Root Zone Database header line
/// (`# Version <version>, Last Updated <Dow Mon DD HH:MM:SS YYYY UTC>`).
///
/// PHP equivalent: `DateTimeImmutable` returned by `TopLevelDomains::lastUpdated()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
}

impl Timestamp {
    /// Creates a validated UTC timestamp.
    #[must_use]
    pub const fn new(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Self {
        Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        }
    }

    /// Returns the four-digit UTC year.
    #[must_use]
    pub const fn year(&self) -> u16 {
        self.year
    }

    /// Returns the UTC month (`1..=12`).
    #[must_use]
    pub const fn month(&self) -> u8 {
        self.month
    }

    /// Returns the UTC day of month (`1..=31`).
    #[must_use]
    pub const fn day(&self) -> u8 {
        self.day
    }

    /// Returns the UTC hour (`0..=23`).
    #[must_use]
    pub const fn hour(&self) -> u8 {
        self.hour
    }

    /// Returns the UTC minute (`0..=59`).
    #[must_use]
    pub const fn minute(&self) -> u8 {
        self.minute
    }

    /// Returns the UTC second (`0..=59`).
    #[must_use]
    pub const fn second(&self) -> u8 {
        self.second
    }

    /// Formats this timestamp as RFC 3339 (`YYYY-MM-DDTHH:MM:SS+00:00`), matching PHP `DATE_ATOM`.
    #[must_use]
    pub fn to_rfc3339(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    fn parse_iana_date(input: &str) -> Option<Self> {
        // Expected format: "Tue Dec 15 07:07:01 2026 UTC"
        let parts: Vec<&str> = input.split_whitespace().collect();
        if parts.len() != 6 {
            return None;
        }
        let dow = parts[0];
        if !matches!(dow, "Sun" | "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat") {
            return None;
        }
        let month = match parts[1] {
            "Jan" => 1,
            "Feb" => 2,
            "Mar" => 3,
            "Apr" => 4,
            "May" => 5,
            "Jun" => 6,
            "Jul" => 7,
            "Aug" => 8,
            "Sep" => 9,
            "Oct" => 10,
            "Nov" => 11,
            "Dec" => 12,
            _ => return None,
        };
        let day: u8 = parts[2].parse().ok()?;
        let time_parts: Vec<&str> = parts[3].split(':').collect();
        if time_parts.len() != 3 {
            return None;
        }
        let hour: u8 = time_parts[0].parse().ok()?;
        let minute: u8 = time_parts[1].parse().ok()?;
        let second: u8 = time_parts[2].parse().ok()?;
        let year: u16 = parts[4].parse().ok()?;
        if parts[5] != "UTC" && parts[5] != "GMT" {
            return None;
        }
        let max_day = days_in_month(year, month);
        if day == 0 || day > max_day || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        Some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

/// Parsed metadata and ordered TLD entries returned by [`TopLevelDomains::parse`].
///
/// PHP equivalent: the array returned by `TopLevelDomains::parse($content)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTopLevelDomains {
    version: String,
    last_updated: Timestamp,
    records: Vec<String>,
}

impl ParsedTopLevelDomains {
    /// Returns the IANA list version string (for example `"2026121500"`).
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns the UTC timestamp from the IANA list header.
    #[must_use]
    pub fn last_updated(&self) -> Timestamp {
        self.last_updated
    }

    /// Returns all parsed ASCII TLDs in input order.
    #[must_use]
    pub fn records(&self) -> &[String] {
        &self.records
    }
}

/// Parsed IANA Root Zone Database Top-Level Domain list.
///
/// PHP equivalent: `Pdp\TopLevelDomains`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopLevelDomains {
    records: Vec<String>,
    lookup: HashSet<String>,
    version: String,
    last_updated: Timestamp,
}

impl TopLevelDomains {
    /// Creates an empty [`TopLevelDomains`] placeholder with no entries.
    ///
    /// Intended for explicit uninitialized fallback states (such as when the `bundled-lists`
    /// feature is disabled) before a list is loaded from disk or network.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            records: Vec::new(),
            lookup: HashSet::new(),
            version: "0".to_owned(),
            last_updated: Timestamp::new(1970, 1, 1, 0, 0, 0),
        }
    }

    /// Parses IANA TLD list text into structured metadata and ordered TLD records with
    /// [`ParseLimits::default_iana`].
    ///
    /// PHP equivalent: `TopLevelDomains::parse($content)`.
    ///
    /// # Errors
    ///
    /// Returns [`LoadTopLevelDomainListError`] if the header, lines, or TLDs are invalid, if the
    /// list contains zero entries, or if size/entry limits are exceeded.
    pub fn parse(content: &str) -> Result<ParsedTopLevelDomains, LoadTopLevelDomainListError> {
        Self::parse_with_limits(content, ParseLimits::default_iana())
    }

    /// Parses IANA TLD list text into structured metadata and ordered TLD records with explicit
    /// [`ParseLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`LoadTopLevelDomainListError`] if validation, non-empty checks, or limits fail.
    pub fn parse_with_limits(
        content: &str,
        limits: ParseLimits,
    ) -> Result<ParsedTopLevelDomains, LoadTopLevelDomainListError> {
        if content.len() > limits.max_bytes {
            return Err(LoadTopLevelDomainListError::TooLarge {
                bytes: content.len(),
                max_bytes: limits.max_bytes,
            });
        }

        let mut header: Option<(String, Timestamp)> = None;
        let mut records = Vec::new();
        let mut seen = HashSet::new();

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if header.is_none() {
                header = Some(parse_header(line)?);
                continue;
            }
            if line.contains('#') {
                return Err(LoadTopLevelDomainListError::InvalidLine {
                    line: line.to_owned(),
                });
            }

            let suffix = Suffix::from_iana(Some(line)).map_err(|source| {
                LoadTopLevelDomainListError::InvalidTopLevelDomain {
                    content: line.to_owned(),
                    source: Some(source),
                }
            })?;
            // Reject all-numeric or WHATWG IPv4-number TLDs (RFC 3696 §2) that can never match a
            // valid DNS Domain.
            Domain::from_registered_name(suffix.domain().clone()).map_err(|source| {
                LoadTopLevelDomainListError::InvalidTopLevelDomain {
                    content: line.to_owned(),
                    source: Some(source),
                }
            })?;
            let ascii = suffix.to_ascii().as_str().to_owned();
            if ascii.is_empty() {
                return Err(LoadTopLevelDomainListError::InvalidTopLevelDomain {
                    content: line.to_owned(),
                    source: None,
                });
            }
            if seen.insert(ascii.clone()) {
                records.push(ascii);
                if records.len() > limits.max_rules {
                    return Err(LoadTopLevelDomainListError::TooManyEntries {
                        count: records.len(),
                        max_entries: limits.max_rules,
                    });
                }
            }
        }

        let Some((version, last_updated)) = header else {
            return Err(LoadTopLevelDomainListError::FailedConversion);
        };

        if records.is_empty() {
            return Err(LoadTopLevelDomainListError::EmptyList);
        }

        Ok(ParsedTopLevelDomains {
            version,
            last_updated,
            records,
        })
    }

    /// Parses IANA TLD list text with [`ParseLimits::default_iana`].
    ///
    /// PHP equivalent: `TopLevelDomains::fromString($content)`.
    ///
    /// # Errors
    ///
    /// Returns [`LoadTopLevelDomainListError`] if the header, lines, or TLDs are invalid, if the
    /// list contains zero entries, or if size/entry limits are exceeded.
    pub fn from_str_checked(content: &str) -> Result<Self, LoadTopLevelDomainListError> {
        Self::from_str_with_limits(content, ParseLimits::default_iana())
    }

    /// Parses IANA TLD list text with explicit [`ParseLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`LoadTopLevelDomainListError`] if validation or limits fail.
    pub fn from_str_with_limits(
        content: &str,
        limits: ParseLimits,
    ) -> Result<Self, LoadTopLevelDomainListError> {
        let parsed = Self::parse_with_limits(content, limits)?;
        let lookup = parsed.records.iter().cloned().collect();
        Ok(Self {
            records: parsed.records,
            lookup,
            version: parsed.version,
            last_updated: parsed.last_updated,
        })
    }

    /// Loads an IANA TLD list from a local filesystem path with [`ParseLimits::default_iana`].
    ///
    /// PHP equivalent: `TopLevelDomains::fromPath($path)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if reading or parsing fails.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, DomainParserError> {
        Self::from_path_with_limits(path, ParseLimits::default_iana())
    }

    /// Loads an IANA TLD list from a local filesystem path with explicit [`ParseLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if reading or parsing fails.
    pub fn from_path_with_limits(
        path: impl AsRef<Path>,
        limits: ParseLimits,
    ) -> Result<Self, DomainParserError> {
        let path_ref = path.as_ref();
        let display = path_ref.display().to_string();
        let file = File::open(path_ref).map_err(|source| LoadResourceError::Io {
            path: display.clone(),
            source,
        })?;
        Self::from_reader(file, &display, limits)
    }

    /// Loads an IANA TLD list from any [`Read`] stream bounded by `limits.max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] on I/O failure, size overflow, invalid UTF-8, or parse error.
    pub fn from_reader(
        reader: impl Read,
        source_label: &str,
        limits: ParseLimits,
    ) -> Result<Self, DomainParserError> {
        let cap = limits.max_bytes.saturating_add(1);
        let mut buf = Vec::new();
        reader
            .take(cap as u64)
            .read_to_end(&mut buf)
            .map_err(|source| LoadResourceError::Io {
                path: source_label.to_owned(),
                source,
            })?;
        if buf.len() > limits.max_bytes {
            return Err(LoadResourceError::ResponseTooLarge {
                uri: source_label.to_owned(),
                max_bytes: limits.max_bytes,
            }
            .into());
        }
        let text = String::from_utf8(buf).map_err(|_| LoadResourceError::InvalidUri {
            uri: source_label.to_owned(),
        })?;
        Ok(Self::from_str_with_limits(&text, limits)?)
    }

    /// Returns the IANA list version string (for example `"2026121500"`).
    ///
    /// PHP equivalent: `TopLevelDomains::version()`.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns the UTC timestamp from the IANA list header.
    ///
    /// PHP equivalent: `TopLevelDomains::lastUpdated()`.
    #[must_use]
    pub fn last_updated(&self) -> Timestamp {
        self.last_updated
    }

    /// Returns the number of TLDs in this list.
    ///
    /// PHP equivalent: `TopLevelDomains::count()`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if the list contains no TLDs.
    ///
    /// PHP equivalent: `TopLevelDomains::isEmpty()`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns `true` if `tld` (ASCII or Unicode, case-insensitive) is in the IANA root zone.
    #[must_use]
    pub fn contains(&self, tld: &str) -> bool {
        let Ok(suffix) = Suffix::from_iana(Some(tld)) else {
            return false;
        };
        self.lookup.contains(suffix.to_ascii().as_str())
    }

    /// Iterates over all ASCII TLDs in input order.
    ///
    /// PHP equivalent: `TopLevelDomains::getIterator()`.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.records.iter().map(String::as_str)
    }

    /// Serializes this list back into canonical IANA Root Zone TLD text suitable for caching and
    /// re-parsing with [`TopLevelDomains::from_str_checked`].
    #[must_use]
    pub fn to_iana_string(&self) -> String {
        use std::fmt::Write;
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let month_name = MONTHS
            .get(usize::from(self.last_updated.month().saturating_sub(1)))
            .copied()
            .unwrap_or("Jan");
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# Version {}, Last Updated Sun {} {:02} {:02}:{:02}:{:02} {:04} UTC",
            self.version,
            month_name,
            self.last_updated.day(),
            self.last_updated.hour(),
            self.last_updated.minute(),
            self.last_updated.second(),
            self.last_updated.year()
        );
        for tld in &self.records {
            out.push_str(&tld.to_ascii_uppercase());
            out.push('\n');
        }
        out
    }

    /// Best-effort IANA resolution without throwing errors.
    ///
    /// PHP equivalent: `TopLevelDomains::resolve($host)`.
    #[must_use]
    pub fn resolve(&self, host: Option<&str>) -> ResolvedDomain {
        let domain = match Domain::from_idna2008(host) {
            Ok(d) => d,
            Err(_) => return ResolvedDomain::empty(),
        };
        if domain.label(0).is_none() {
            return ResolvedDomain::from_unknown(domain, 0).unwrap_or_else(|_| ResolvedDomain::empty());
        }
        if self.contains_domain_tld(&domain) {
            match ResolvedDomain::from_iana(domain) {
                Ok(resolved) => resolved,
                Err(DomainParserError::Resolve(err)) => ResolvedDomain::from_unknown(err.domain().clone(), 0)
                    .unwrap_or_else(|_| ResolvedDomain::empty()),
                Err(_) => ResolvedDomain::empty(),
            }
        } else {
            ResolvedDomain::from_unknown(domain, 0).unwrap_or_else(|_| ResolvedDomain::empty())
        }
    }

    /// Resolves a host strictly against the IANA Root Zone Database TLD list.
    ///
    /// PHP equivalent: `TopLevelDomains::getIANADomain($host)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError::Syntax`] on invalid syntax or [`ResolveError`] if the TLD is
    /// not in the IANA root zone or the domain is single-label.
    pub fn get_iana_domain(&self, host: Option<&str>) -> Result<ResolvedDomain, DomainParserError> {
        let domain = Domain::from_idna2008(host)?;
        self.get_iana_domain_from_domain(domain)
    }

    /// Resolves an already-parsed [`Domain`] strictly against the IANA TLD list.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if the TLD is unknown or the domain has fewer than 2 labels.
    pub fn get_iana_domain_from_domain(&self, domain: Domain) -> Result<ResolvedDomain, DomainParserError> {
        if domain.label(0).is_none() {
            return Err(ResolveError::UnresolvableDomain { domain }.into());
        }
        if !self.contains_domain_tld(&domain) {
            return Err(ResolveError::MissingSuffix {
                domain,
                expected: SuffixKind::Iana,
            }
            .into());
        }
        ResolvedDomain::from_iana(domain)
    }

    fn contains_domain_tld(&self, domain: &Domain) -> bool {
        domain
            .without_root_label()
            .to_ascii()
            .label(0)
            .is_some_and(|tld| self.lookup.contains(tld))
    }
}

fn parse_header(line: &str) -> Result<(String, Timestamp), LoadTopLevelDomainListError> {
    let Some(rest) = line.strip_prefix("# Version ") else {
        return Err(LoadTopLevelDomainListError::InvalidVersionLine {
            line: line.to_owned(),
        });
    };
    let Some((ver, date_str)) = rest.split_once(", Last Updated ") else {
        return Err(LoadTopLevelDomainListError::InvalidVersionLine {
            line: line.to_owned(),
        });
    };
    if ver.is_empty() || !ver.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LoadTopLevelDomainListError::InvalidVersionLine {
            line: line.to_owned(),
        });
    }
    let Some(ts) = Timestamp::parse_iana_date(date_str) else {
        return Err(LoadTopLevelDomainListError::InvalidVersionLine {
            line: line.to_owned(),
        });
    };
    Ok((ver.to_owned(), ts))
}

impl FromStr for TopLevelDomains {
    type Err = LoadTopLevelDomainListError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str_checked(s)
    }
}
