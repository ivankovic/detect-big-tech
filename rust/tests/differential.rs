//! Evaluates the cases tools/differential.py generated and writes the results for comparison
//! with the other languages. Does nothing unless BTD_DIFF_IN is set.
#![cfg(feature = "active")]

mod common;

use std::sync::Arc;

use bigtechdetector::{detect_with, Confidence, Options};
use serde_json::{json, Value};

#[test]
fn differential_harness() {
    let (Ok(input), Ok(output)) = (std::env::var("BTD_DIFF_IN"), std::env::var("BTD_DIFF_OUT")) else { return };
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(input).unwrap()).unwrap();
    let mut out = Vec::new();
    for case in doc["cases"].as_array().unwrap() {
        let o = &case["options"];
        let env = common::fake_env(case);
        let options = Options {
            public_cloud: o["public_cloud"].as_bool().unwrap(),
            active: o["active"].as_bool().unwrap(),
            min_confidence: o["min_confidence"].as_str().unwrap().parse::<Confidence>().unwrap(),
            environment: Some(&env),
            ..Default::default()
        };
        let options = common::with_fakes(options, case, Arc::default());
        // The comparison form tools/differential.py builds for every language.
        let d = detect_with(&options);
        let matches: Vec<Value> = d
            .matches
            .iter()
            .map(|m| {
                json!({"rule_id": m.rule_id, "company": m.company, "kind": m.kind.as_str(), "platform": m.platform,
                       "service": m.service, "confidence": m.confidence.as_str(), "evidence": m.evidence,
                       "references": m.references})
            })
            .collect();
        out.push(json!({"is_big_tech": d.is_big_tech(), "company": d.company, "is_public_cloud": d.is_public_cloud,
                        "mode": d.mode.as_str(), "matches": matches}));
    }
    std::fs::write(output, Value::Array(out).to_string()).unwrap();
}
