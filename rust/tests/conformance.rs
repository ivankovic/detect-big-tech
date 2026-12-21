//! The shared conformance suite (docs/spec.md §8): every language runs these same cases.
// `..Default::default()` fills the probe fields, which exist only with the `active` feature.
#![allow(clippy::needless_update)]

mod common;

use std::path::{Path, PathBuf};
#[cfg(feature = "active")]
use std::sync::{Arc, Mutex};

use bigtechdetector::{detect_with, Confidence, Mode, Options};
use common::fake_env;
#[cfg(feature = "active")]
use common::with_fakes;
use serde_json::Value;

fn fixture_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            fixture_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
}

fn cases() -> Vec<Value> {
    let mut files = Vec::new();
    fixture_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec/fixtures"), &mut files);
    files.sort();
    files
        .iter()
        .flat_map(|f| {
            let doc: Value = serde_json::from_str(&std::fs::read_to_string(f).unwrap()).unwrap();
            doc["cases"].as_array().unwrap().clone()
        })
        .collect()
}

#[test]
fn conformance() {
    let cases = cases();
    assert!(cases.len() > 300, "only {} cases", cases.len());
    let mut failures = Vec::new();
    let mut ran = 0;
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let opts = &case["options"];
        let active = opts["active"].as_bool().unwrap_or(false);
        if active && !cfg!(feature = "active") {
            continue; // probes are compiled out
        }
        let public_cloud = opts["public_cloud"].as_bool().unwrap_or(false);
        let env = fake_env(case);
        #[allow(unused_mut)]
        let mut options = Options {
            public_cloud,
            min_confidence: opts["min_confidence"].as_str().unwrap_or("medium").parse::<Confidence>().unwrap(),
            environment: Some(&env),
            ..Default::default()
        };
        #[cfg(feature = "active")]
        let calls: Arc<Mutex<Vec<String>>> = Arc::default();
        #[cfg(feature = "active")]
        {
            options.active = active;
            options = with_fakes(options, case, calls.clone());
        }

        let got = detect_with(&options);
        ran += 1;
        let exp = &case["expect"];
        let mode = exp["mode"].as_str().unwrap_or(if active { "active" } else { "passive" });
        let mut errors = Vec::new();
        #[cfg(feature = "active")]
        {
            let calls = calls.lock().unwrap();
            if mode == "passive" && !calls.is_empty() {
                errors.push(format!("no probe may be sent unless mode is active: {calls:?}"));
            }
            if !public_cloud && calls.iter().any(|c| c.contains("169.254.169.254") || c.contains("100.100.100.200")) {
                errors.push(format!("cloud probes need public_cloud: {calls:?}"));
            }
        }
        let ids: Vec<&str> = got.matches.iter().map(|m| m.rule_id).collect();
        let want_ids: Vec<&str> = exp["rule_ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        if ids != want_ids {
            errors.push(format!("rule ids {ids:?}, want {want_ids:?}"));
        }
        if got.company != exp["company"].as_str() {
            errors.push(format!("company {:?}, want {}", got.company, exp["company"]));
        }
        if got.is_public_cloud != exp["is_public_cloud"].as_bool().unwrap() {
            errors.push(format!("is_public_cloud {}", got.is_public_cloud));
        }
        if got.is_big_tech() != !exp["company"].is_null() {
            errors.push("is_big_tech".into());
        }
        for (id, ev) in exp["evidence"].as_object().cloned().unwrap_or_default() {
            let m = got.matches.iter().find(|m| m.rule_id == id);
            if m.map(|m| m.evidence.as_str()) != ev.as_str() {
                errors.push(format!("evidence[{id}] {:?}, want {ev}", m.map(|m| &m.evidence)));
            }
        }
        let want_mode = if mode == "active" { Mode::Active } else { Mode::Passive };
        if got.mode != want_mode {
            errors.push(format!("mode {:?}, want {mode}", got.mode));
        }
        if !errors.is_empty() {
            failures.push(format!("{name}: {}", errors.join("; ")));
        }
    }
    assert!(failures.is_empty(), "{} of {ran} cases failed:\n{}", failures.len(), failures.join("\n"));
    eprintln!("{ran} conformance cases passed");
}
