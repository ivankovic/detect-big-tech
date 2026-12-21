// `..Default::default()` fills the probe fields, which exist only with the `active` feature.
#![allow(clippy::needless_update)]

use bigtechdetector::{detect, detect_with, Confidence, FakeEnvironment, Kind, Mode, Options, COMPANIES, RULES};

fn microsoft_codespace() -> FakeEnvironment {
    FakeEnvironment::new()
        .with_env("CODESPACES", "true")
        .with_file("/etc/krb5.conf", "[libdefaults]\ndefault_realm = CORP.MICROSOFT.COM\n")
}

#[test]
fn simplest_usage() {
    let where_ = detect();
    let _ = where_.to_string();
    assert_eq!(where_.mode, Mode::Passive);
}

#[test]
fn result_shape() {
    let env = microsoft_codespace();
    let r = detect_with(&Options { environment: Some(&env), public_cloud: true, ..Default::default() });
    assert!(r.is_big_tech() && r.is_public_cloud);
    assert_eq!(r.company, Some("microsoft"));
    assert_eq!(r.to_string(), "microsoft (public cloud)");
    assert!(r.matches[0].company_name().starts_with("Microsoft"));
    assert!(r.matches[0].references[0].starts_with("https://"));
    let m = &r.matches[0];
    assert_eq!((m.kind, m.platform, m.confidence), (Kind::Cloud, Some("github"), Confidence::High));
    assert!(!m.evidence.is_empty() && !m.rule_id.is_empty());
    assert_eq!(r.matches[1].kind, Kind::Corporate);
    assert_eq!(r.mode, Mode::Passive);
}

#[test]
fn public_cloud_defaults_to_false() {
    let env = microsoft_codespace();
    let r = detect_with(&Options { environment: Some(&env), ..Default::default() });
    assert_eq!((r.company, r.is_public_cloud, r.to_string().as_str()), (Some("microsoft"), false, "microsoft"));
    assert!(r.matches.iter().all(|m| m.kind == Kind::Corporate));
    let env = FakeEnvironment::new().with_env("CODESPACES", "true");
    assert!(!detect_with(&Options { environment: Some(&env), ..Default::default() }).is_big_tech());
}

#[test]
fn not_big_tech() {
    let env = FakeEnvironment::new();
    let r = detect_with(&Options { environment: Some(&env), ..Default::default() });
    assert_eq!(r.to_string(), "not big tech");
    assert!(!r.is_big_tech() && r.company.is_none() && !r.is_public_cloud && r.matches.is_empty());
}

#[test]
fn evidence_never_contains_raw_values() {
    let env = FakeEnvironment::new()
        .with_env("HOME", "/home/u")
        .with_env("AWS_LAMBDA_FUNCTION_NAME", "secret-function-name")
        .with_file("/home/u/.gitconfig", "[user]\nemail = secret.person@google.com\n")
        .with_hostname("secret-box.corp.google.com");
    let r = detect_with(&Options {
        environment: Some(&env),
        public_cloud: true,
        min_confidence: Confidence::Low,
        ..Default::default()
    });
    let all = format!("{r:?}");
    assert!(r.matches.len() >= 3, "{all}");
    assert!(!all.contains("secret") && !all.contains("/home/u"), "{all}");
}

#[test]
fn only_documented_files_are_read_and_git_config_not_at_default_confidence() {
    let env = FakeEnvironment::new().with_env("HOME", "/home/u");
    detect_with(&Options { environment: Some(&env), public_cloud: true, ..Default::default() });
    let mut allowed = vec!["/etc/resolv.conf".to_string(), "/etc/krb5.conf".to_string()];
    for r in RULES {
        for c in r.when {
            if let Some(p) = c.source.strip_prefix("file:") {
                allowed.push(p.to_string());
            }
        }
    }
    for p in env.reads() {
        assert!(allowed.contains(&p), "read undocumented path {p}");
        assert!(!p.contains("git"), "read {p} at default confidence");
    }
}

#[test]
fn rules_and_companies() {
    assert!(RULES.len() > 100 && COMPANIES.len() >= 20);
    for r in RULES {
        assert!(COMPANIES.iter().any(|c| c.id == r.company), "{}", r.id);
        assert!(!r.references.is_empty(), "{}", r.id);
        assert_eq!(r.when.is_empty(), r.probe.is_some(), "{}", r.id);
        if let Some(bigtechdetector::Probe::Http(h)) = r.probe {
            assert_eq!(h.method, "GET", "{}", r.id);
        }
    }
}

#[test]
fn passive_is_fast() {
    let env = FakeEnvironment::new().with_env("PATH", "/usr/bin:/bin");
    let opts = Options { environment: Some(&env), public_cloud: true, ..Default::default() };
    let start = std::time::Instant::now();
    for _ in 0..1000 {
        detect_with(&opts);
    }
    let per = start.elapsed() / 1000;
    assert!(per < std::time::Duration::from_millis(1), "passive detection takes {per:?}");
}
