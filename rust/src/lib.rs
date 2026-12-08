//! Detect whether code runs on a Big Tech machine: inside one of the companies (an employee's
//! workstation, a machine on its network) or, opt-in, on its public cloud as a customer.
//!
//! ```
//! let where_ = bigtechdetector::detect(); // passive: no network, no writes
//! if let Some(company) = where_.company {
//!     println!("{company}"); // e.g. "google": this is Google's own machine or network
//! }
//! ```
//!
//! With options:
//!
//! ```
//! use bigtechdetector::{detect_with, Options};
//! let where_ = detect_with(&Options { public_cloud: true, ..Default::default() });
//! println!("{} (public cloud: {})", where_, where_.is_public_cloud);
//! ```
//!
//! Every rule cites the public sources it is based on: see [`RULES`] and `docs/rules.md`. The
//! exact semantics, shared by every language implementation, are in `docs/spec.md`.
//!
//! Cargo feature `active` (on by default) adds network probes ([`Options::active`]). Without
//! it the crate has no dependencies and contains no networking code at all.
#![deny(unsafe_code)] // except the two libc calls in sys.rs
#![warn(missing_docs)]

use std::fmt;
#[cfg(feature = "active")]
use std::time::Duration;

#[cfg(feature = "active")]
mod active;
mod engine;
mod environment;
mod parse;
#[allow(missing_docs)]
mod rules;
mod sys;

#[cfg(feature = "active")]
pub use active::{dns_resolver, http_transport, Resolver, Response, Transport};
pub use environment::{Environment, FakeEnvironment, SystemEnvironment};
pub use rules::{COMPANIES, RULES, SCHEMA_VERSION};

/// The library version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What a match means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Running on the company's infrastructure as a customer (VM, serverless, hosted CI).
    Cloud,
    /// The company's own machine, or a machine on its internal network.
    Corporate,
}

impl Kind {
    /// `"cloud"` or `"corporate"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Cloud => "cloud",
            Kind::Corporate => "corporate",
        }
    }
}

/// How much a signal can be trusted (`docs/spec.md` §6). Ordered: `Low < Medium < High`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Confidence {
    /// User-controlled; off by default.
    Low,
    /// Set by the platform, but reproducible off it (emulators, self-hosted, VPN).
    #[default]
    Medium,
    /// Set by the platform itself and not known to occur elsewhere.
    High,
}

impl Confidence {
    /// `"low"`, `"medium"` or `"high"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

impl std::str::FromStr for Confidence {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "low" => Ok(Confidence::Low),
            "medium" => Ok(Confidence::Medium),
            "high" => Ok(Confidence::High),
            _ => Err(format!("confidence must be high, medium or low, not {s:?}")),
        }
    }
}

/// Whether probes were sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// No probe was sent: no network traffic at all.
    Passive,
    /// At least one probe was sent.
    Active,
}

impl Mode {
    /// `"passive"` or `"active"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Passive => "passive",
            Mode::Active => "active",
        }
    }
}

/// A company the rules know about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Company {
    /// Stable id, e.g. `"google"`.
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Home page.
    pub homepage: &'static str,
}

/// How a condition compares a source's values with its patterns (`docs/spec.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    /// The source has a non-empty value.
    Present,
    /// Equal.
    Equals,
    /// Starts with.
    Prefix,
    /// Ends with.
    Suffix,
    /// Contains.
    Contains,
    /// Equal to the pattern or a subdomain of it, ASCII case-insensitively.
    Domain,
}

impl MatchKind {
    /// The name used in rules and evidence.
    pub fn as_str(self) -> &'static str {
        match self {
            MatchKind::Present => "present",
            MatchKind::Equals => "equals",
            MatchKind::Prefix => "prefix",
            MatchKind::Suffix => "suffix",
            MatchKind::Contains => "contains",
            MatchKind::Domain => "domain",
        }
    }
}

/// One passive check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Condition {
    /// e.g. `env:AWS_LAMBDA_FUNCTION_NAME`, `file:/sys/class/dmi/id/sys_vendor`, `hostname`.
    pub source: &'static str,
    /// The comparison.
    pub matcher: MatchKind,
    /// Patterns; any may match.
    pub values: &'static [&'static str],
    /// Compare ASCII case-insensitively.
    pub case_insensitive: bool,
}

/// A response header an HTTP probe expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Header name (case-insensitive).
    pub name: &'static str,
    /// Exact value, after trimming whitespace.
    pub value: &'static str,
}

/// An active HTTP(S) GET and the response it expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpProbe {
    /// Always `"GET"`: probes never change state.
    pub method: &'static str,
    /// The URL.
    pub url: &'static str,
    /// Request headers.
    pub headers: &'static [(&'static str, &'static str)],
    /// Required status; `None` (HTTPS only): any response over a verified TLS connection.
    pub expect_status: Option<u16>,
    /// Required response header.
    pub expect_header: Option<Header>,
    /// The trimmed body starts with this.
    pub expect_body_prefix: Option<&'static str>,
    /// The body contains this.
    pub expect_body_contains: Option<&'static str>,
}

/// An active DNS probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsProbe {
    /// Names that exist only in the company's internal DNS; any may resolve.
    pub names: &'static [&'static str],
    /// A name in the same zone that must not resolve (catches resolvers that answer everything).
    pub control: &'static str,
}

/// An active probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// HTTP(S) GET.
    Http(HttpProbe),
    /// DNS lookups.
    Dns(DnsProbe),
}

/// One detection rule (`docs/spec.md` §2): passive rules have `when`, active rules a `probe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// Stable id, e.g. `amazon.lambda`.
    pub id: &'static str,
    /// Company id.
    pub company: &'static str,
    /// What a match means.
    pub kind: Kind,
    /// e.g. `aws`.
    pub platform: Option<&'static str>,
    /// e.g. `lambda`.
    pub service: Option<&'static str>,
    /// How much the signal can be trusted.
    pub confidence: Confidence,
    /// One sentence on what the rule checks and why.
    pub summary: &'static str,
    /// Public sources explaining the signal.
    pub references: &'static [&'static str],
    /// Passive conditions; all must hold. Empty for active rules.
    pub when: &'static [Condition],
    /// The probe of an active rule.
    pub probe: Option<Probe>,
}

/// One rule that fired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// The rule's id.
    pub rule_id: &'static str,
    /// Company id.
    pub company: &'static str,
    /// Cloud customer or the company's own machine.
    pub kind: Kind,
    /// e.g. `aws`.
    pub platform: Option<&'static str>,
    /// e.g. `lambda`.
    pub service: Option<&'static str>,
    /// The rule's confidence.
    pub confidence: Confidence,
    /// Built from the rule's own patterns, never from raw values read from the machine.
    pub evidence: String,
    /// The rule's sources.
    pub references: &'static [&'static str],
}

impl Match {
    /// The display name of the match's company.
    pub fn company_name(&self) -> &'static str {
        COMPANIES.iter().find(|c| c.id == self.company).map_or(self.company, |c| c.name)
    }
}

/// The result of [`detect`] and [`detect_with`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// The Big Tech company whose machine this is. A corporate match (the company's own
    /// machine or network) outranks a public-cloud match.
    pub company: Option<&'static str>,
    /// Running on a Big Tech public cloud as a customer. Always false unless
    /// [`Options::public_cloud`] is set.
    pub is_public_cloud: bool,
    /// Whether probes were sent.
    pub mode: Mode,
    /// Every rule that matched, in rule order.
    pub matches: Vec<Match>,
}

impl Detection {
    /// Whether any rule matched.
    pub fn is_big_tech(&self) -> bool {
        !self.matches.is_empty()
    }
}

impl fmt::Display for Detection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.company {
            None => f.write_str("not big tech"),
            Some(c) if self.is_public_cloud => write!(f, "{c} (public cloud)"),
            Some(c) => f.write_str(c),
        }
    }
}

/// Options for [`detect_with`]. `Options::default()` is passive, own machines only, medium
/// confidence.
#[derive(Clone)]
pub struct Options<'a> {
    /// Also count running on a Big Tech public cloud as a customer (AWS, Google Cloud, Azure,
    /// ...). By default only the companies' own machines and networks count.
    pub public_cloud: bool,
    /// Also send network probes: DNS lookups of company-internal names and HTTPS requests to
    /// company endpoints and, with `public_cloud`, plain HTTP to link-local cloud metadata
    /// services. A high-confidence passive match skips the probes of its kind, which could not
    /// change the result.
    #[cfg(feature = "active")]
    pub active: bool,
    /// Rules below this are not evaluated at all.
    pub min_confidence: Confidence,
    /// Per-request timeout of active probes; the whole active phase takes at most about twice this.
    #[cfg(feature = "active")]
    pub timeout: Duration,
    /// Where signals are read from; `None` is the real machine. Use a [`FakeEnvironment`] in tests.
    pub environment: Option<&'a dyn Environment>,
    /// Overrides the HTTP client of active probes (tests).
    #[cfg(feature = "active")]
    pub transport: Option<Transport>,
    /// Overrides the DNS resolver of active probes (tests).
    #[cfg(feature = "active")]
    pub resolver: Option<Resolver>,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Options {
            public_cloud: false,
            #[cfg(feature = "active")]
            active: false,
            min_confidence: Confidence::Medium,
            #[cfg(feature = "active")]
            timeout: Duration::from_secs(1),
            environment: None,
            #[cfg(feature = "active")]
            transport: None,
            #[cfg(feature = "active")]
            resolver: None,
        }
    }
}

impl fmt::Debug for Options<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("Options");
        d.field("public_cloud", &self.public_cloud);
        #[cfg(feature = "active")]
        d.field("active", &self.active).field("timeout", &self.timeout);
        d.field("min_confidence", &self.min_confidence).finish_non_exhaustive()
    }
}

/// Passive detection with the default options: no network traffic, nothing written.
pub fn detect() -> Detection {
    detect_with(&Options::default())
}

/// Detection with the given options. Never fails: unreadable sources and failed probes are
/// simply non-matches.
pub fn detect_with(options: &Options<'_>) -> Detection {
    engine::evaluate(options)
}
