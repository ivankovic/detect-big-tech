//! Rule evaluation (docs/spec.md §3-6).

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use crate::environment::{Environment, SystemEnvironment};
use crate::parse::{
    email_domain, norm_domain, parse_git_user_email, parse_krb5_default_realm, parse_resolv_conf, trim_file,
};
use crate::{Confidence, Detection, Kind, Match, MatchKind, Mode, Options, Rule, RULES};

/// Compares one value with one pattern; the pattern is already lowered when `ci`.
pub(crate) fn matches(kind: MatchKind, ci: bool, value: &str, pattern: &str) -> bool {
    let lowered;
    let v = if ci {
        lowered = value.to_ascii_lowercase();
        lowered.as_str()
    } else {
        value
    };
    match kind {
        MatchKind::Present => !value.is_empty(),
        MatchKind::Equals => v == pattern,
        MatchKind::Prefix => v.starts_with(pattern),
        MatchKind::Suffix => v.ends_with(pattern),
        MatchKind::Contains => v.contains(pattern),
        MatchKind::Domain => {
            v == pattern
                || (v.len() > pattern.len()
                    && v.ends_with(pattern)
                    && v.as_bytes()[v.len() - pattern.len() - 1] == b'.')
        }
    }
}

/// Patterns lowered once, for case-insensitive conditions.
fn lowered_patterns() -> &'static Vec<Vec<Vec<String>>> {
    static LOWERED: OnceLock<Vec<Vec<Vec<String>>>> = OnceLock::new();
    LOWERED.get_or_init(|| {
        RULES
            .iter()
            .map(|r| {
                r.when
                    .iter()
                    .map(|c| {
                        let ci = c.case_insensitive || c.matcher == MatchKind::Domain;
                        c.values.iter().map(|v| if ci { v.to_ascii_lowercase() } else { v.to_string() }).collect()
                    })
                    .collect()
            })
            .collect()
    })
}

/// Reads each source at most once per detection.
struct Sources<'e> {
    env: &'e dyn Environment,
    cache: HashMap<&'static str, Vec<String>>,
}

impl Sources<'_> {
    fn home(&self) -> Option<String> {
        self.env
            .getenv("HOME")
            .filter(|h| !h.is_empty())
            .or_else(|| self.env.getenv("USERPROFILE").filter(|h| !h.is_empty()))
    }

    fn path(&self, p: &str) -> Option<String> {
        match p.strip_prefix('~') {
            Some(rest) if rest.starts_with('/') => Some(self.home()?.trim_end_matches(['/', '\\']).to_string() + rest),
            _ => Some(p.to_string()),
        }
    }

    fn read(&self, p: &str) -> Option<String> {
        self.env.read_file(&self.path(p)?)
    }

    fn find_executable(&self, name: &str) -> bool {
        let path = self.env.getenv("PATH").unwrap_or_default();
        let suffixes = self.env.executable_suffixes();
        path.split(self.env.path_separator()).any(|d| {
            let b = d.as_bytes();
            let absolute = d.starts_with('/') || (b.len() > 2 && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\'));
            if !absolute {
                return false; // empty or relative entries depend on the current directory: never look there
            }
            let base = format!("{}/{}", d.trim_end_matches(['/', '\\']), name);
            suffixes.iter().any(|ext| self.env.is_executable(&format!("{base}{ext}")))
        })
    }

    fn get(&mut self, source: &'static str) -> &[String] {
        if !self.cache.contains_key(source) {
            let vals = self.load(source);
            self.cache.insert(source, vals);
        }
        &self.cache[source]
    }

    fn load(&self, source: &str) -> Vec<String> {
        let some = |v: Option<String>| v.filter(|s| !s.is_empty()).into_iter().collect::<Vec<_>>();
        if let Some(name) = source.strip_prefix("env:") {
            self.env.getenv(name).into_iter().collect()
        } else if let Some(p) = source.strip_prefix("file:") {
            self.read(p).map(|v| trim_file(&v).to_string()).into_iter().collect()
        } else if let Some(p) = source.strip_prefix("path_exists:") {
            let exists = self.path(p).is_some_and(|p| self.env.exists(&p));
            if exists {
                vec!["exists".into()]
            } else {
                vec![]
            }
        } else if let Some(name) = source.strip_prefix("executable:") {
            if self.find_executable(name) {
                vec!["found".into()]
            } else {
                vec![]
            }
        } else {
            match source {
                "hostname" => some(self.env.hostname().map(|h| norm_domain(&h))),
                "dns_search" => self.read("/etc/resolv.conf").map(|t| parse_resolv_conf(&t)).unwrap_or_default(),
                "krb5_realm" => some(self.read("/etc/krb5.conf").and_then(|t| parse_krb5_default_realm(&t))),
                "git_email_domain" => {
                    let first = match self.env.getenv("XDG_CONFIG_HOME").filter(|x| !x.is_empty()) {
                        Some(xdg) => format!("{}/git/config", xdg.trim_end_matches('/')),
                        None => "~/.config/git/config".into(),
                    };
                    let mut email = None;
                    for p in [first.as_str(), "~/.gitconfig"] {
                        let found = self.read(p).filter(|t| !t.is_empty()).and_then(|t| parse_git_user_email(&t));
                        if let Some(e) = found.filter(|e| !e.is_empty()) {
                            email = Some(e); // a later file overrides an earlier one, as in git
                        }
                    }
                    some(email.and_then(|e| email_domain(&e)))
                }
                _ => unreachable!("unknown source {source}: rejected by tools/gen.py"),
            }
        }
    }
}

fn to_match(rule: &'static Rule, evidence: String) -> Match {
    Match {
        rule_id: rule.id,
        company: rule.company,
        kind: rule.kind,
        platform: rule.platform,
        service: rule.service,
        confidence: rule.confidence,
        evidence,
        references: rule.references,
    }
}

fn passive_match(index: usize, rule: &'static Rule, sources: &mut Sources<'_>) -> Option<Match> {
    let mut parts = Vec::with_capacity(rule.when.len());
    for (ci_index, cond) in rule.when.iter().enumerate() {
        let values = sources.get(cond.source);
        let evidence = if cond.matcher == MatchKind::Present {
            values.iter().any(|v| !v.is_empty()).then(|| format!("{} present", cond.source))
        } else {
            let ci = cond.case_insensitive || cond.matcher == MatchKind::Domain;
            let patterns = &lowered_patterns()[index][ci_index];
            values.iter().find_map(|v| {
                patterns
                    .iter()
                    .zip(cond.values)
                    .find(|(p, _)| matches(cond.matcher, ci, v, p))
                    .map(|(_, shown)| format!("{} {} '{}'", cond.source, cond.matcher.as_str(), shown))
            })
        };
        parts.push(evidence?);
    }
    Some(to_match(rule, parts.join(" AND ")))
}

pub(crate) fn evaluate(options: &Options<'_>) -> Detection {
    let system = SystemEnvironment;
    let env: &dyn Environment = options.environment.unwrap_or(&system);
    let mut sources = Sources { env, cache: HashMap::new() };

    // Rules the filters exclude are not evaluated at all (docs/spec.md §6).
    let eligible: Vec<(usize, &'static Rule)> = RULES
        .iter()
        .enumerate()
        .filter(|(_, r)| r.confidence >= options.min_confidence && (options.public_cloud || r.kind != Kind::Cloud))
        .collect();

    // Passive rules first: cheap, local, and they decide which probes are still needed.
    let mut passive: HashMap<&'static str, Match> = HashMap::new();
    let mut settled: HashSet<Kind> = HashSet::new();
    for &(i, rule) in &eligible {
        if rule.probe.is_none() {
            if let Some(m) = passive_match(i, rule, &mut sources) {
                if m.confidence == Confidence::High {
                    settled.insert(m.kind); // probes of this kind could not change the result
                }
                passive.insert(rule.id, m);
            }
        }
    }

    #[allow(unused_mut)]
    let mut evidence: HashMap<&'static str, String> = HashMap::new();
    #[allow(unused_mut)]
    let mut mode = Mode::Passive;
    #[cfg(feature = "active")]
    if options.active {
        let probes: Vec<&'static Rule> =
            eligible.iter().map(|&(_, r)| r).filter(|r| r.probe.is_some() && !settled.contains(&r.kind)).collect();
        if !probes.is_empty() {
            evidence = crate::active::run_probes(&probes, options);
            mode = Mode::Active;
        }
    }
    let _ = &settled;

    let mut matches = Vec::new();
    for &(_, rule) in &eligible {
        // rule order
        if let Some(m) = passive.remove(rule.id) {
            matches.push(m);
        } else if let Some(ev) = evidence.remove(rule.id) {
            matches.push(to_match(rule, ev));
        }
    }
    let company = best_company(&matches);
    let is_public_cloud = matches.iter().any(|m| m.kind == Kind::Cloud);
    Detection { company, is_public_cloud, mode, matches }
}

/// The first corporate match of the highest confidence, else the first such cloud match.
fn best_company(matches: &[Match]) -> Option<&'static str> {
    [Kind::Corporate, Kind::Cloud].iter().find_map(|&kind| {
        let mut best: Option<&Match> = None;
        for m in matches.iter().filter(|m| m.kind == kind) {
            if best.map_or(true, |b| m.confidence > b.confidence) {
                best = Some(m);
            }
        }
        best.map(|m| m.company)
    })
}
