# Using the library

The library is available for Python, Go, and Rust. All three use the same rules and the same
semantics ([docs/spec.md](spec.md)), and they return identical results. C++, Java and
TypeScript/JavaScript are planned ([docs/PLAN.md](PLAN.md)).

None of the packages are published yet. Until they are, install from a checkout of this
repository, as shown for each language.

* [Concepts](#concepts)
* [Python](#python)
* [Go](#go)
* [Rust](#rust)

## Concepts

Every language has the same options and the same result fields.

| Option | Default | Meaning |
|---|---|---|
| public cloud | off | Also count running on a Big Tech public cloud **as a customer** (AWS, Google Cloud, Azure, GitHub Actions, ...). When it is off, only the companies' own machines and networks count. |
| active | off | Also send network probes: DNS lookups of company-internal names and HTTPS GETs to company endpoints, plus, with public cloud on, plain-HTTP GETs to the link-local cloud metadata services. A high-confidence passive match skips the probes of its kind (corporate or cloud), since they could not change the result. When it is off, nothing touches the network and nothing is written. |
| minimum confidence | `medium` | `high`, `medium` or `low`. Rules below it are not evaluated at all. `low` adds the domain of your global git e-mail. |
| timeout | 1 second | Per-request timeout of the probes. The whole active phase takes at most about twice this. |
| environment | the real machine | Where signals are read from. Pass a fake one to test your own code. |

| Result | Meaning |
|---|---|
| company | The company whose machine this is (e.g. `google`), or none. Being inside a company outranks being its cloud customer. |
| is public cloud | Running on a Big Tech public cloud as a customer. Always false unless public cloud is on. |
| is big tech | Any rule matched. |
| mode | `active` if at least one probe was actually sent, else `passive`. |
| matches | Every rule that matched, in rule order: rule id, company, kind (`corporate` or `cloud`), platform, service, confidence, evidence and the references (URLs) that justify the rule. |

Evidence is built from the rule's own patterns, never from values read from the machine, so
a result never contains your host name, e-mail address or similar.

## Python

Python 3.9 or later, no dependencies.

```sh
pip install ./python          # from a checkout; later: pip install bigtechdetector
```

```python
import bigtechdetector

where = bigtechdetector.detect()                  # passive, own machines only
if where:                                         # truthy when any rule matched
    print(where.company)                          # e.g. 'google'

where = bigtechdetector.detect(
    public_cloud=True,         # also count cloud customers
    active=True,               # also send probes
    min_confidence="high",     # "high", "medium" (default) or "low"
    timeout=0.5,               # seconds per probe request
)
where.company                  # 'amazon', or None
where.is_public_cloud          # True
where.is_big_tech              # True
where.mode                     # 'active' or 'passive'
str(where)                     # 'amazon (public cloud)', 'google' or 'not big tech'

for m in where.matches:
    print(m.rule_id, m.kind, m.platform, m.service, m.confidence, m.evidence)
    print(m.company_name, m.references)
```

Test how your code behaves on a given platform with a fake environment:

```python
from bigtechdetector import FakeEnvironment, detect

aws_lambda = FakeEnvironment(
    env={"AWS_LAMBDA_FUNCTION_NAME": "my-fn"},       # environment variables
    files={"/etc/resolv.conf": "search ec2.internal\n"},  # path -> contents
    hostname="ip-10-0-0-1.ec2.internal",
)
where = detect(environment=aws_lambda, public_cloud=True)
assert where.company == "amazon" and where.is_public_cloud
```

Probes can be faked too: `transport(method, url, headers, timeout)` returns a
`bigtechdetector.Response(status, headers, body)` or `None`, and `resolver(name, timeout)`
returns a list of addresses or `None`.

```python
detect(active=True, environment=FakeEnvironment(),
       transport=lambda method, url, headers, timeout: None,
       resolver=lambda name, timeout: ["10.0.0.1"] if name == "kcprr.ant.dev" else None)
```

The rule table is available as `bigtechdetector.RULES` and the companies as
`bigtechdetector.COMPANIES`.

## Go

Go 1.21 or later, standard library only. The module path still contains a placeholder
(`OWNER`) until the repository's GitHub owner is decided.

```sh
go get github.com/OWNER/detect-big-tech/go
```

```go
import (
	"fmt"
	"time"

	bigtechdetector "github.com/OWNER/detect-big-tech/go"
)

where := bigtechdetector.Detect() // passive, own machines only; never fails
if where.IsBigTech {
	fmt.Println(where.Company) // e.g. "google"
}

where, err := bigtechdetector.DetectWith(bigtechdetector.Options{
	PublicCloud:   true,                   // also count cloud customers
	Active:        true,                   // also send probes
	MinConfidence: bigtechdetector.High,   // High, Medium (default when empty) or Low
	Timeout:       500 * time.Millisecond, // per probe request; default 1s
})
if err != nil { // only for an invalid MinConfidence
	panic(err)
}
where.Company       // "amazon", or "" if none
where.IsPublicCloud // true
where.IsBigTech     // true
where.Mode          // "active" or "passive"
where.String()      // "amazon (public cloud)", "google" or "not big tech"

for _, m := range where.Matches {
	fmt.Println(m.RuleID, m.Kind, m.Platform, m.Service, m.Confidence, m.Evidence)
	fmt.Println(m.CompanyName(), m.References)
}
```

Test how your code behaves on a given platform with a fake environment:

```go
lambda := &bigtechdetector.FakeEnvironment{
	Env:   map[string]string{"AWS_LAMBDA_FUNCTION_NAME": "my-fn"},
	Files: map[string]string{"/etc/resolv.conf": "search ec2.internal\n"},
	Host:  "ip-10-0-0-1.ec2.internal",
}
where, _ := bigtechdetector.DetectWith(bigtechdetector.Options{Environment: lambda, PublicCloud: true})
// where.Company == "amazon", where.IsPublicCloud == true
```

Probes can be faked through `Options.Transport` (a
`func(method, url string, headers map[string]string, timeout time.Duration) *Response`, `nil`
meaning failure) and `Options.Resolver` (a `func(name string, timeout time.Duration) []string`).
The defaults are exported as `HTTPTransport` and `DNSResolver`. The rule table is available
from `Rules()` and the companies from `Companies()`.

## Rust

Rust 1.71 or later.

```toml
[dependencies]
bigtechdetector = { path = "rust" }   # from a checkout; later: bigtechdetector = "0.1"
```

Cargo feature `active` (on by default) adds the probes, with rustls and the system trust
store for HTTPS. With `default-features = false` the crate has no dependencies and contains
no networking code, and the `active`, `timeout`, `transport` and `resolver` options do not
exist.

```rust
use std::time::Duration;
use bigtechdetector::{detect, detect_with, Confidence, Options};

let where_ = detect(); // passive, own machines only; never fails
if let Some(company) = where_.company {
    println!("{company}"); // e.g. "google"
}

let where_ = detect_with(&Options {
    public_cloud: true,                    // also count cloud customers
    active: true,                          // also send probes
    min_confidence: Confidence::High,      // High, Medium (default) or Low
    timeout: Duration::from_millis(500),   // per probe request; default 1s
    ..Default::default()
});
where_.company;          // Some("amazon"), or None
where_.is_public_cloud;  // true
where_.is_big_tech();    // true
where_.mode;             // Mode::Active or Mode::Passive
where_.to_string();      // "amazon (public cloud)", "google" or "not big tech"

for m in &where_.matches {
    println!("{} {} {:?} {:?} {} {}", m.rule_id, m.kind.as_str(), m.platform, m.service,
             m.confidence.as_str(), m.evidence);
    println!("{} {:?}", m.company_name(), m.references);
}
```

(`where` is a keyword in Rust, hence `where_`.)

Test how your code behaves on a given platform with a fake environment:

```rust
use bigtechdetector::{detect_with, FakeEnvironment, Options};

let lambda = FakeEnvironment::new()
    .with_env("AWS_LAMBDA_FUNCTION_NAME", "my-fn")
    .with_file("/etc/resolv.conf", "search ec2.internal\n")
    .with_hostname("ip-10-0-0-1.ec2.internal");
let where_ = detect_with(&Options { environment: Some(&lambda), public_cloud: true, ..Default::default() });
assert_eq!(where_.company, Some("amazon"));
assert!(where_.is_public_cloud);
```

Probes can be faked through `Options::transport` (an
`Arc<dyn Fn(&str, &str, &[(&str, &str)], Duration) -> Option<Response>>`) and
`Options::resolver` (an `Arc<dyn Fn(&str, Duration) -> Option<Vec<String>>>`). The defaults
are exported as `http_transport` and `dns_resolver`. The rule table is `RULES` and the
companies are `COMPANIES`.
