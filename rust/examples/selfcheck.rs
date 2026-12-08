//! Runs detection on this machine and prints the result in a fixed text form.
//!
//! `cargo run --example selfcheck -- [--public-cloud] [--active] [--min-confidence LEVEL]`
//!
//! Not part of the library (examples are not packaged). Every language has the same small
//! program; tools/strace_check.py traces them, and CI compares their output on real machines.
//! Exit status: 0 if Big Tech, else 1.

use std::process::ExitCode;

use bigtechdetector::{detect_with, Options};

fn main() -> ExitCode {
    let mut options = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--public-cloud" => options.public_cloud = true,
            #[cfg(feature = "active")]
            "--active" => options.active = true,
            "--min-confidence" => match args.next().map(|v| v.parse()) {
                Some(Ok(c)) => options.min_confidence = c,
                _ => {
                    eprintln!("--min-confidence needs high, medium or low");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("unknown argument {other}");
                return ExitCode::from(2);
            }
        }
    }
    let r = detect_with(&options);
    println!("company: {}", r.company.unwrap_or("none"));
    println!("public_cloud: {}", r.is_public_cloud);
    println!("mode: {}", r.mode.as_str());
    for m in &r.matches {
        println!("match: {} {} {} {}", m.rule_id, m.kind.as_str(), m.confidence.as_str(), m.evidence);
    }
    if r.is_big_tech() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
