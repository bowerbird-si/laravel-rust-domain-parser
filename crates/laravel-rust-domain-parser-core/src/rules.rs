//! Mozilla Public Suffix List parser and domain resolver.
//!
//! Implemented directly from the Public Suffix List Formal Algorithm
//! (<https://publicsuffix.org/list/>) using an iterative label trie with bounded input sizes,
//! rule counts, and label depth.
//!
//! PHP equivalents: `Pdp\Rules` and `Pdp\PublicSuffixList`.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::str::FromStr;

use crate::domain::Domain;
use crate::error::{DomainParserError, LoadPublicSuffixListError, LoadResourceError, ResolveError};
use crate::idna::{self, IdnaOptions, MAX_DNS_LABELS};
use crate::resolved::ResolvedDomain;
use crate::suffix::SuffixKind;

/// Default maximum byte size accepted when parsing a Public Suffix List (4 MiB).
pub const DEFAULT_MAX_PSL_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum number of rules accepted when parsing a Public Suffix List.
pub const DEFAULT_MAX_PSL_RULES: usize = 200_000;

/// Resource limits applied when loading and parsing a Public Suffix List or IANA TLD list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParseLimits {
    /// Maximum input size in bytes.
    pub max_bytes: usize,
    /// Maximum number of rules or entries.
    pub max_rules: usize,
    /// Maximum labels per rule (capped at DNS max 127).
    pub max_labels_per_rule: usize,
}

impl ParseLimits {
    /// Default limits for Mozilla Public Suffix List parsing (4 MiB, 200,000 rules, 127 labels).
    #[must_use]
    pub const fn default_psl() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_PSL_BYTES,
            max_rules: DEFAULT_MAX_PSL_RULES,
            max_labels_per_rule: MAX_DNS_LABELS,
        }
    }

    /// Default limits for IANA Top-Level Domain list parsing (512 KiB, 50,000 entries, 1 label).
    #[must_use]
    pub const fn default_iana() -> Self {
        Self {
            max_bytes: 512 * 1024,
            max_rules: 50_000,
            max_labels_per_rule: 1,
        }
    }

    /// Creates custom limits with the given byte and rule caps.
    #[must_use]
    pub const fn new(max_bytes: usize, max_rules: usize) -> Self {
        Self {
            max_bytes,
            max_rules,
            max_labels_per_rule: MAX_DNS_LABELS,
        }
    }
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self::default_psl()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct TrieNode {
    is_rule: bool,
    is_exception: bool,
    children: HashMap<Box<str>, TrieNode>,
    wildcard: Option<Box<TrieNode>>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct RuleTrie {
    root: TrieNode,
    rule_count: usize,
}

impl RuleTrie {
    fn insert(&mut self, reversed_labels: &[String], is_exception: bool) {
        let mut node = &mut self.root;
        for label in reversed_labels {
            if label == "*" {
                node = node.wildcard.get_or_insert_with(|| Box::new(TrieNode::default()));
            } else {
                node = node.children.entry(label.as_str().into()).or_default();
            }
        }
        if is_exception {
            node.is_exception = true;
        } else {
            node.is_rule = true;
        }
        self.rule_count += 1;
    }

    /// Matches reversed ASCII labels (TLD-first) according to the Mozilla PSL Formal Algorithm.
    ///
    /// Returns `Some(suffix_label_count)` if a rule or exception matches, or `None` if no rule
    /// matches in this section.
    fn match_labels(&self, reversed_labels: &[String]) -> Option<usize> {
        let mut best_exception: Option<usize> = None;
        let mut best_rule: Option<usize> = None;

        // Iterative frontier traversal: (node, depth_consumed)
        let mut stack: Vec<(&TrieNode, usize)> = vec![(&self.root, 0)];
        while let Some((node, depth)) = stack.pop() {
            if depth > 0 {
                if node.is_exception {
                    best_exception = Some(best_exception.map_or(depth, |cur| cur.max(depth)));
                }
                if node.is_rule {
                    best_rule = Some(best_rule.map_or(depth, |cur| cur.max(depth)));
                }
            }

            let Some(next_label) = reversed_labels.get(depth) else {
                continue;
            };

            if let Some(wc) = node.wildcard.as_deref() {
                stack.push((wc, depth + 1));
            }
            if let Some(child) = node.children.get(next_label.as_str()) {
                stack.push((child, depth + 1));
            }
        }

        if let Some(exc_depth) = best_exception {
            return Some(exc_depth.saturating_sub(1));
        }
        best_rule
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PslSection {
    None,
    Icann,
    Private,
}

fn parse_section_marker(line: &str) -> Option<PslSection> {
    let rest = line.strip_prefix("// ===")?;
    if rest.starts_with("BEGIN ICANN DOMAINS===") {
        Some(PslSection::Icann)
    } else if rest.starts_with("END ICANN DOMAINS===") {
        Some(PslSection::None)
    } else if rest.starts_with("BEGIN PRIVATE DOMAINS===") {
        Some(PslSection::Private)
    } else if rest.starts_with("END PRIVATE DOMAINS===") {
        Some(PslSection::None)
    } else {
        None
    }
}

/// Canonicalizes a single PSL rule into reversed ASCII labels (TLD-first) and whether it is an
/// exception rule (`!`).
fn parse_rule_line(line: &str, max_labels: usize) -> Result<(Vec<String>, bool), LoadPublicSuffixListError> {
    let trimmed = line.trim();
    let (is_exception, raw_rule) = match trimmed.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };

    let parts: Vec<&str> = raw_rule.split('.').collect();
    if parts.is_empty() || parts.len() > max_labels {
        return Err(LoadPublicSuffixListError::TooManyLabels {
            line: trimmed.to_owned(),
            max_labels,
        });
    }

    let mut reversed = Vec::with_capacity(parts.len());
    for part in parts.into_iter().rev() {
        if part.is_empty() {
            return Err(LoadPublicSuffixListError::InvalidRule {
                line: trimmed.to_owned(),
                source: crate::error::SyntaxError::MalformedValue {
                    host: trimmed.to_owned(),
                },
            });
        }
        if part == "*" {
            reversed.push("*".to_owned());
        } else {
            let ascii = idna::to_ascii(part, IdnaOptions::IDNA2008_ASCII).map_err(|source| {
                LoadPublicSuffixListError::InvalidRule {
                    line: trimmed.to_owned(),
                    source,
                }
            })?;
            reversed.push(ascii.result().to_owned());
        }
    }

    Ok((reversed, is_exception))
}

/// Parsed Mozilla Public Suffix List supporting ICANN, private, and cookie-domain resolution.
///
/// PHP equivalent: `Pdp\Rules`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    icann: RuleTrie,
    private: RuleTrie,
}

impl Rules {
    /// Parses Public Suffix List text with [`ParseLimits::default_psl`].
    ///
    /// PHP equivalent: `Rules::fromString($content)`.
    ///
    /// # Errors
    ///
    /// Returns [`LoadPublicSuffixListError`] if the input exceeds size/rule limits or contains an
    /// invalid rule.
    pub fn from_str_checked(content: &str) -> Result<Self, LoadPublicSuffixListError> {
        Self::from_str_with_limits(content, ParseLimits::default_psl())
    }

    /// Parses Public Suffix List text with explicit [`ParseLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`LoadPublicSuffixListError`] if the input exceeds limits or contains an invalid rule.
    pub fn from_str_with_limits(
        content: &str,
        limits: ParseLimits,
    ) -> Result<Self, LoadPublicSuffixListError> {
        if content.len() > limits.max_bytes {
            return Err(LoadPublicSuffixListError::TooLarge {
                bytes: content.len(),
                max_bytes: limits.max_bytes,
            });
        }

        let mut icann = RuleTrie::default();
        let mut private = RuleTrie::default();
        let mut section = PslSection::None;
        let mut total_rules = 0usize;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(next_section) = parse_section_marker(line) {
                section = next_section;
                continue;
            }
            if line.contains("//") || section == PslSection::None {
                continue;
            }

            total_rules += 1;
            if total_rules > limits.max_rules {
                return Err(LoadPublicSuffixListError::TooManyRules {
                    count: total_rules,
                    max_rules: limits.max_rules,
                });
            }

            let (labels, is_exception) = parse_rule_line(line, limits.max_labels_per_rule)?;
            match section {
                PslSection::Icann => icann.insert(&labels, is_exception),
                PslSection::Private => private.insert(&labels, is_exception),
                PslSection::None => {}
            }
        }

        Ok(Self { icann, private })
    }

    /// Loads a Public Suffix List from a local filesystem path with [`ParseLimits::default_psl`].
    ///
    /// PHP equivalent: `Rules::fromPath($path)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if the file cannot be read, exceeds size limits, or contains
    /// invalid rules.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, DomainParserError> {
        Self::from_path_with_limits(path, ParseLimits::default_psl())
    }

    /// Loads a Public Suffix List from a local filesystem path with explicit [`ParseLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if the file cannot be read, exceeds limits, or fails parsing.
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

    /// Loads a Public Suffix List from any [`Read`] stream without buffering beyond `limits.max_bytes`.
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

    /// Returns the number of rules loaded in the ICANN section.
    #[must_use]
    pub fn icann_rule_count(&self) -> usize {
        self.icann.rule_count
    }

    /// Returns the number of rules loaded in the PRIVATE section.
    #[must_use]
    pub fn private_rule_count(&self) -> usize {
        self.private.rule_count
    }

    /// Serializes these rules back into canonical Public Suffix List text (ASCII/Punycode form)
    /// suitable for persisting to a cache or file and re-parsing with [`Rules::from_str_checked`].
    #[must_use]
    pub fn to_psl_string(&self) -> String {
        let mut out = String::new();
        out.push_str("// ===BEGIN ICANN DOMAINS===\n");
        let mut icann_lines = Vec::with_capacity(self.icann.rule_count);
        collect_trie_rules(&self.icann.root, &mut Vec::new(), &mut icann_lines);
        icann_lines.sort();
        for line in icann_lines {
            out.push_str(&line);
            out.push('\n');
        }
        out.push_str("// ===END ICANN DOMAINS===\n");
        out.push_str("// ===BEGIN PRIVATE DOMAINS===\n");
        let mut private_lines = Vec::with_capacity(self.private.rule_count);
        collect_trie_rules(&self.private.root, &mut Vec::new(), &mut private_lines);
        private_lines.sort();
        for line in private_lines {
            out.push_str(&line);
            out.push('\n');
        }
        out.push_str("// ===END PRIVATE DOMAINS===\n");
        out
    }

    /// Resolves a host against both ICANN and PRIVATE sections without returning errors.
    ///
    /// On syntax errors (including IP addresses, oversized inputs, malformed Punycode, or
    /// mixed-script labels), returns an empty unresolved [`ResolvedDomain`] (`value() == None`).
    /// On unresolvable domains (such as a bare TLD or public suffix), returns the domain with an
    /// empty suffix and empty registrable domain.
    ///
    /// PHP equivalent: `Rules::resolve($host)`.
    #[must_use]
    pub fn resolve(&self, host: Option<&str>) -> ResolvedDomain {
        match self.get_cookie_domain(host) {
            Ok(resolved) => resolved,
            Err(DomainParserError::Resolve(err)) => ResolvedDomain::from_unknown(err.domain().clone(), 0)
                .unwrap_or_else(|_| ResolvedDomain::empty()),
            Err(_) => ResolvedDomain::empty(),
        }
    }

    /// Resolves a pre-parsed [`Domain`] against both ICANN and PRIVATE sections without throwing.
    #[must_use]
    pub fn resolve_domain(&self, domain: &Domain) -> ResolvedDomain {
        match self.get_cookie_domain_from_domain(domain.clone()) {
            Ok(resolved) => resolved,
            Err(DomainParserError::Resolve(err)) => ResolvedDomain::from_unknown(err.domain().clone(), 0)
                .unwrap_or_else(|_| ResolvedDomain::empty()),
            Err(_) => ResolvedDomain::empty(),
        }
    }

    /// Resolves a host for cookie scoping (PRIVATE if matched deeper than ICANN, else ICANN, else
    /// unknown 1-label TLD).
    ///
    /// PHP equivalent: `Rules::getCookieDomain($host)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError::Syntax`] if `host` is invalid or [`DomainParserError::Resolve`]
    /// if `host` is unregistrable (single label or equal to its public suffix).
    pub fn get_cookie_domain(&self, host: Option<&str>) -> Result<ResolvedDomain, DomainParserError> {
        let domain = Domain::from_idna2008(host)?;
        self.get_cookie_domain_from_domain(domain)
    }

    /// Resolves an already-parsed [`Domain`] for cookie scoping.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if the domain has no registrable part.
    pub fn get_cookie_domain_from_domain(&self, domain: Domain) -> Result<ResolvedDomain, DomainParserError> {
        let (suffix_len, kind) = self.resolve_suffix(&domain, SuffixKind::Unknown);
        match kind {
            SuffixKind::Icann => ResolvedDomain::from_icann(domain, suffix_len),
            SuffixKind::Private => ResolvedDomain::from_private(domain, suffix_len),
            SuffixKind::Unknown | SuffixKind::Iana => ResolvedDomain::from_unknown(domain, suffix_len),
        }
    }

    /// Resolves a host strictly against the ICANN section of the Public Suffix List.
    ///
    /// PHP equivalent: `Rules::getICANNDomain($host)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError::Syntax`] on invalid syntax or
    /// [`ResolveError::MissingSuffix`] if no ICANN rule matches.
    pub fn get_icann_domain(&self, host: Option<&str>) -> Result<ResolvedDomain, DomainParserError> {
        let domain = Domain::from_idna2008(host)?;
        self.get_icann_domain_from_domain(domain)
    }

    /// Resolves an already-parsed [`Domain`] strictly against the ICANN section.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if no ICANN rule matches or the domain is unregistrable.
    pub fn get_icann_domain_from_domain(&self, domain: Domain) -> Result<ResolvedDomain, DomainParserError> {
        let (suffix_len, kind) = self.resolve_suffix(&domain, SuffixKind::Icann);
        if kind != SuffixKind::Icann {
            return Err(ResolveError::MissingSuffix {
                domain,
                expected: SuffixKind::Icann,
            }
            .into());
        }
        ResolvedDomain::from_icann(domain, suffix_len)
    }

    /// Resolves a host strictly against the PRIVATE section of the Public Suffix List.
    ///
    /// PHP equivalent: `Rules::getPrivateDomain($host)`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError::Syntax`] on invalid syntax or
    /// [`ResolveError::MissingSuffix`] if no private rule matches.
    pub fn get_private_domain(&self, host: Option<&str>) -> Result<ResolvedDomain, DomainParserError> {
        let domain = Domain::from_idna2008(host)?;
        self.get_private_domain_from_domain(domain)
    }

    /// Resolves an already-parsed [`Domain`] strictly against the PRIVATE section.
    ///
    /// # Errors
    ///
    /// Returns [`DomainParserError`] if no private rule matches or the domain is unregistrable.
    pub fn get_private_domain_from_domain(
        &self,
        domain: Domain,
    ) -> Result<ResolvedDomain, DomainParserError> {
        let (suffix_len, kind) = self.resolve_suffix(&domain, SuffixKind::Private);
        if kind != SuffixKind::Private {
            return Err(ResolveError::MissingSuffix {
                domain,
                expected: SuffixKind::Private,
            }
            .into());
        }
        ResolvedDomain::from_private(domain, suffix_len)
    }

    fn resolve_suffix(&self, domain: &Domain, requested: SuffixKind) -> (usize, SuffixKind) {
        let normalized = domain.without_root_label().to_ascii();
        let labels = normalized.labels();
        if labels.is_empty() {
            return (1, SuffixKind::Unknown);
        }

        let icann_len = self.icann.match_labels(labels);
        if requested == SuffixKind::Icann {
            return match icann_len {
                Some(len) if len > 0 => (len, SuffixKind::Icann),
                _ => (1, SuffixKind::Unknown),
            };
        }

        let private_len = self.private.match_labels(labels);
        match (icann_len, private_len) {
            (Some(ilen), Some(plen)) if plen > ilen => (plen, SuffixKind::Private),
            (Some(ilen), _) if ilen > 0 => (ilen, SuffixKind::Icann),
            (_, Some(plen)) if plen > 0 => (plen, SuffixKind::Private),
            _ => (1, SuffixKind::Unknown),
        }
    }
}

impl FromStr for Rules {
    type Err = LoadPublicSuffixListError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str_checked(s)
    }
}

fn collect_trie_rules<'a>(root: &'a TrieNode, path: &mut Vec<&'a str>, out: &mut Vec<String>) {
    // Iterative DFS traversal so serialization never recurses over untrusted depth.
    enum Frame<'a> {
        Enter(&'a TrieNode, Option<&'a str>),
        Exit,
    }
    let mut stack = vec![Frame::Enter(root, None)];
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Exit => {
                path.pop();
            }
            Frame::Enter(node, label) => {
                if let Some(l) = label {
                    path.push(l);
                    stack.push(Frame::Exit);
                }
                if !path.is_empty() {
                    let rule: String = path.iter().rev().copied().collect::<Vec<_>>().join(".");
                    if node.is_rule {
                        out.push(rule.clone());
                    }
                    if node.is_exception {
                        out.push(format!("!{rule}"));
                    }
                }
                if let Some(wc) = node.wildcard.as_deref() {
                    stack.push(Frame::Enter(wc, Some("*")));
                }
                for (child_label, child) in &node.children {
                    stack.push(Frame::Enter(child, Some(child_label.as_ref())));
                }
            }
        }
    }
}
