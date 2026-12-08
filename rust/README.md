# bigtechdetector (Rust)

Detect whether code runs on a Big Tech machine: inside Google, Microsoft, Amazon, Meta, Apple
and many others, or (opt-in) on their public clouds as a customer. Every rule cites its public
sources. See the [project README](https://github.com/OWNER/detect-big-tech) for the why and how.

```rust
// Passive: reads a few files and environment variables. No network traffic, writes nothing.
let where_ = bigtechdetector::detect();
if let Some(company) = where_.company {
    println!("{company}"); // e.g. "google": this is Google's own machine or network
}

// Also count public-cloud customers, and send network probes (DNS, HTTP GET).
use bigtechdetector::{detect_with, Options};
let where_ = detect_with(&Options { public_cloud: true, active: true, ..Default::default() });
println!("{where_} {}", where_.is_public_cloud);
```

Test your own code paths with a fake environment:

```rust
use bigtechdetector::{detect_with, FakeEnvironment, Options};
let lambda = FakeEnvironment::new().with_env("AWS_LAMBDA_FUNCTION_NAME", "my-fn");
let where_ = detect_with(&Options { environment: Some(&lambda), public_cloud: true, ..Default::default() });
assert_eq!(where_.company, Some("amazon"));
```

* Passive detection has no dependencies. Cargo feature `active` (on by default) adds the
  probes, using rustls with the system trust store for HTTPS; `default-features = false`
  removes all networking code.
* MSRV: Rust 1.71.

MIT licensed.
