//! Fakes shared by the conformance and differential tests (docs/spec.md §8).
#![allow(dead_code)]

use std::collections::HashMap;
#[cfg(feature = "active")]
use std::sync::{Arc, Mutex};

use bigtechdetector::FakeEnvironment;
#[cfg(feature = "active")]
use bigtechdetector::Options;
use serde_json::Value;

pub fn strings(v: &Value) -> HashMap<String, String> {
    v.as_object()
        .map_or_else(HashMap::new, |o| o.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect())
}

/// Options with fake HTTP and DNS answering exactly a case's `http` and `dns` entries. Every
/// call is recorded in `calls`.
#[cfg(feature = "active")]
pub fn with_fakes<'a>(mut options: Options<'a>, case: &Value, calls: Arc<Mutex<Vec<String>>>) -> Options<'a> {
    let entries = case["http"].as_array().cloned().unwrap_or_default();
    let table = case["dns"].as_object().cloned().unwrap_or_default();
    let c = calls.clone();
    options.transport = Some(Arc::new(move |method: &str, url: &str, _: &[(&str, &str)], _| {
        c.lock().unwrap().push(format!("{method} {url}"));
        let e = entries.iter().find(|e| e["method"] == method && e["url"] == url)?;
        Some(bigtechdetector::Response {
            status: e["status"].as_u64().unwrap() as u16,
            headers: strings(&e["headers"]).into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect(),
            body: e["body"].as_str().unwrap_or("").to_string(),
        })
    }));
    options.resolver = Some(Arc::new(move |name: &str, _| {
        calls.lock().unwrap().push(format!("DNS {name}"));
        let addrs: Vec<String> = table.get(name)?.as_array()?.iter().map(|a| a.as_str().unwrap().to_string()).collect();
        Some(addrs).filter(|a| !a.is_empty())
    }));
    options
}

/// The case's fake environment.
pub fn fake_env(case: &Value) -> FakeEnvironment {
    let mut env = FakeEnvironment::new();
    env.env = strings(&case["env"]);
    env.files = strings(&case["files"]);
    env.hostname = case["hostname"].as_str().map(String::from);
    env
}
