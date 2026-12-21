# Multi-language plan

Status: **Python, Go and Rust done** (passive + active), all three passing the same 482
conformance cases and shared parser vectors, cross-checked by a differential fuzzer and a
syscall-level guarantee check. C++, Java and TypeScript/JavaScript follow the plan below.

## 1. Architecture: one spec, many small engines

```
spec/rules.toml ──tools/gen.py──► spec/rules.generated.json ──per-language codegen──► embedded rule table
      │                                   │
      │                                   └──► spec/fixtures/generated/synthetic.json  (per-rule cases)
      └── docs/spec.md (semantics)        spec/fixtures/scenarios.json                 (hand-written cases)
```

* **Rules are data, never code.** Every detection step lives once, in `spec/rules.toml`, with
  its citations. Adding a signal never touches a language implementation.
* **Engines are tiny and (passively) dependency-free.** Each language implements the same ~400 lines:
  sources (§3 of the spec), matchers (§4), evidence (§5), result (§6), probes (§7).
* **Rules are compiled in, not loaded.** Codegen turns `rules.generated.json` into a constant
  table in each language, so detection does no parsing at runtime and needs no data files.
  `tools/gen.py --check` (and each language's equivalent) fails CI when anything is stale.
* **One conformance suite.** Every implementation runs every case in `spec/fixtures/**.json`
  against a fake environment and fake HTTP transport. Behaviour is identical by construction.

### Codegen

`tools/gen.py` has one renderer per language (the generator stays a single stdlib-only
script, so no language needs another's toolchain). Generated code is already formatted
(gofmt-clean; `rustfmt_skip` for Rust), so formatters never fight the generator:

| Language | Generated file |
|---|---|
| Python | `python/src/bigtechdetector/_rules.py` ✅ |
| Rust | `rust/src/rules.rs` (`pub static RULES: &[Rule]`, all `&'static str`) ✅ |
| Go | `go/rules_gen.go` (`var rules = []Rule{...}`) ✅ |
| C++ | `cpp/src/rules.inc` (`constexpr` arrays of `std::string_view`) |
| Java | `java/src/main/java/.../Rules.java` (`static final Rule[]`) |
| TS/JS | `js/src/rules.ts` (`export const RULES = [...] as const`) |

## 2. Public API per language

The pseudocode `import bigtechdetector; where = bigtechdetector.detect()` maps to:

| Language | Default (passive, own machines only) | With public cloud / active probes | Package |
|---|---|---|---|
| Python ✅ | `bigtechdetector.detect()` | `detect(public_cloud=True, active=True)` | PyPI `bigtechdetector`, ≥3.9 |
| Rust ✅ | `bigtechdetector::detect()` | `detect_with(&Options { public_cloud: true, active: true, ..Default::default() })`; probes behind cargo feature `active` (default) | crates.io `bigtechdetector`, MSRV 1.71 |
| Go ✅ | `bigtechdetector.Detect()` | `bigtechdetector.DetectWith(bigtechdetector.Options{PublicCloud: true, Active: true})` | `github.com/OWNER/detect-big-tech/go`, Go ≥1.21 |
| C++ | `bigtechdetector::detect()` | `bigtechdetector::detect({.public_cloud = true, .active = true})` | CMake target `bigtechdetector::bigtechdetector`; vcpkg + Conan; C++17 |
| Java | `BigTechDetector.detect()` | `BigTechDetector.detect(Options.builder().publicCloud(true).active(true).build())` | Maven `io.github.OWNER:bigtechdetector`, Java ≥11, JPMS module |
| TS / JS | `detect()` (synchronous) | `detect({ publicCloud: true })`; `await detectActive({ publicCloud: true })` (returns a `Promise`) | npm `bigtechdetector`, Node ≥18 / Deno / Bun; ESM + CJS + `.d.ts` |

`public_cloud` defaults to false everywhere. Every result exposes the same fields with
idiomatic names: `company`, `isPublicCloud`, `isBigTech`, `matches` (each with `ruleId`,
`company`, `kind`, `platform`, `service`, `confidence`, `evidence`, `references`) and `mode`.
The project is a library only: no command-line tools and no serialization format; callers
encode results however their telemetry needs. Every language also exports its `FakeEnvironment` equivalent so
users can unit-test their own code paths ("what does my app do on AWS?").

### Language notes

* **Rust** ✅: passive detection is `std` only. Files via `std::fs::File` + `take(65536)`;
  `gethostname`/`access` (Unix) and `GetComputerNameExW` (Windows) are raw `extern` calls in
  `sys.rs`, the only `unsafe` code (`#![deny(unsafe_code)]` elsewhere). Active probes use
  `TcpStream::connect_timeout` and a hand-written HTTP/1.1 GET client; HTTPS (the corporate
  probes) needs TLS, which `std` lacks, so the `active` feature adds rustls with the system
  trust store (`rustls-native-certs`, `ring` provider). `default-features = false` gives zero
  dependencies and no networking code. Probes run on detached threads under the deadline.
* **Go** ✅: stdlib only. Active probes use an `http.Client` whose `Transport.Proxy` is `nil`
  (Go's default honours `HTTP_PROXY`, which must never happen), `DisableKeepAlives`,
  `DisableCompression`, no User-Agent and no redirects. Goroutines and a deadline timer.
* **C++**: no dependencies. POSIX `open`/`read`; Win32 `CreateFileW`. Active probes use
  non-blocking sockets + `poll`/`WSAPoll` for the timeout and `std::thread` for concurrency.
  Also ship a C ABI (`btd_detect(const btd_options *, btd_result *)`, plain structs) so C, Swift, Zig, Ruby FFI etc.
  can use it.
* **Java**: `java.net.http.HttpClient` with `ProxySelector.of(null)`/`NO_PROXY` semantics,
  `connectTimeout`, `sendAsync` for concurrency. No reflection; works with GraalVM
  native-image. `module bigtechdetector { exports io.github.OWNER.bigtechdetector; }`.
* **TypeScript/JavaScript** — technically possible, with one limit:
  * **Node.js, Deno, Bun: full support.** `fs.readFileSync`, `os.hostname()`, `process.env`;
    active probes via `node:http` with `agent: false` (no proxy). One TypeScript source,
    compiled to ESM + CJS, so plain JavaScript users get the same package.
  * **Browsers: no meaningful detection is possible**, and the library will not pretend.
    A page cannot read environment variables, files or the host name, and cannot reach
    link-local metadata services (mixed content, CORS, Private Network Access). The browser
    build exports the same API, always returns a non-matching result with
    `mode: "unsupported"`, and documents why. (Guessing from IP geolocation or user-agent
    would violate the "no network in passive mode" promise and is out of scope.)

## 3. Platform coverage beyond Linux

The current sources are strongest on Linux (DMI in sysfs, resolv.conf, krb5.conf). Env-var
rules (serverless, CI, PaaS) already work on every OS. Planned source types, each needing
cited rules before it ships:

| Source | OS | Use | Notes |
|---|---|---|---|
| `registry:HKLM\HARDWARE\DESCRIPTION\System\BIOS\SystemManufacturer` / `SystemProductName` | Windows | DMI equivalents (GCE, EC2, Azure Windows VMs) | Read-only registry API, no WMI/subprocess |
| `registry:HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\SearchList`, `Domain` | Windows | DNS search suffixes (cloud and corporate) | |
| `env:USERDNSDOMAIN` | Windows | AD domain of the logged-in user (corporate) | Needs a Microsoft citation |
| `sysctl:hw.model` / IOKit platform UUID | macOS | Apple Virtualization / cloud Mac hosts (EC2 Mac) | `sysctl` syscall, no `ioreg` subprocess |
| `/Library/Preferences/com.apple.mdm…`, configuration profiles | macOS | Corporate-managed Macs | Needs research; may be too invasive |

## 4. Rule research

**Done (2026-12-07): corporate signals from the companies' own code.** GitHub code search over
the companies' organisations, Google's depot_tools on googlesource and its Gerrit code reviews,
and Apple's open-source Libc. Results, with commit-pinned citations, are in `spec/rules.toml`:
Google (`gcert`, the depot_tools `/should-upload` corp gate, `googler(s).com`), Microsoft
(`USERDNSDOMAIN` list, AD DNS), Meta (`/etc/fbwhoami`, interngraph), Amazon (`mwinit`, Midway
cookie), Apple (`AppleInternalVariant.plist`), Oracle (internal proxy DNS), NVIDIA (internal
GitLab DNS), Anthropic (tailnet DNS, `ant.dev`), OpenAI (`openai.org`), X (`twttr.net`).
Checked and rejected: `midway-auth.amazon.com` (public, answers everyone); Meta's
`interngraph.internmc.facebook.com` (public, answers 401 to everyone).

**Backlog.** Each item needs a public, citable source before it becomes a rule, pinned to a
commit when it is code:

* **Corporate, still open**: IBM, Palantir, SpaceX, Tesla, Samsung, ByteDance, Tencent,
  Salesforce, Alibaba and Huawei have only the generic domain signals. Meta's Windows marker
  `C:\etc\fbwhoami` (seen in Sapling) needs a Windows path source. Google's
  `is_google_host()` uses a reverse DNS lookup, which this library avoids in passive mode;
  an active variant is possible.

* **Google**: Colab, Kaggle, Cloud Shell, Cloud Workstations, Vertex AI Workbench, Cloud
  Build, GKE (`KUBERNETES_SERVICE_HOST` + GCE DMI already covers nodes).
* **Amazon**: SageMaker, App Runner, Elastic Beanstalk, CloudShell, EC2 Mac, Bottlerocket.
* **Microsoft**: Azure Functions (distinguish from `func start` locally), Azure Cloud Shell,
  Azure ML, AKS, Windows Azure VMs (registry), Microsoft corporate AD domains.
* **IBM**: VPC instance metadata service (it needs a PUT token request, which active mode
  never sends, so only passive signals qualify), Power Virtual Server.
* **Oracle**: OCI Functions, Container Instances.
* **Apple, Meta, OpenAI, Anthropic, Palantir, SpaceX, Tesla, X**: these have no public cloud,
  so only corporate signals apply. Research whether their hosted code-execution sandboxes
  (e.g. ChatGPT / Claude code execution, Foundry) expose documented, stable markers.
* **Peers**: Tencent Cloud, Baidu AI Cloud, ByteDance Volcano Engine, NVIDIA DGX Cloud,
  Salesforce Hyperforce.

Rejected on purpose (documented so nobody re-adds them): `AWS_REGION`, `GOOGLE_CLOUD_PROJECT`,
`AZURE_*` credentials (set on developer laptops); `sys_vendor = Microsoft Corporation`
(local Hyper-V); `Oracle Corporation` vendor (VirtualBox); `metadata.google.internal` DNS
lookups (DNS leaves the machine, so it is a network signal); reverse DNS of the public IP.

## 5. Testing strategy ("extremely well tested")

| Layer | What | Where |
|---|---|---|
| Spec validation | Schema, enums, unique ids, every rule cited with https URLs, cloud probes only to IP-literal link-local hosts, corporate probes only HTTPS or DNS-with-control, code citations pinned to commits, cloud vs. corporate domains disjoint | `tools/gen.py`, `python/tests/test_spec.py` |
| Shared conformance | 45 hand-written realistic machines and false-positive traps + 437 generated per-rule cases (positive, near miss per condition, missing condition, below confidence floor, public-cloud rule silent without `public_cloud`; active: refused or TLS failure / wrong status / wrong body / not probed in passive mode; DNS: any listed name / NXDOMAIN / resolver hijack caught by the control name) | `spec/fixtures/`; run by **every** language |
| Coverage gate | Every rule must fire in ≥1 case and have ≥1 negative case | `test_spec.py` (port to each language) |
| Parser units | resolv.conf, krb5.conf, git config edge cases; domain-boundary matcher; ASCII-only case folding and ASCII-only whitespace | shared vectors in `spec/parsers.json`, run by every language ✅ |
| Passive guarantees | On the real CI machine: no socket/DNS calls, no file writes, no subprocesses, only the documented files; networking modules not even loaded | Python: monkeypatch sandbox ✅. Every language: `tools/strace_check.py` runs each language's small selfcheck program (not shipped; it calls `detect()`) under `strace -ff` and fails on any network system call, any open for writing, any create/remove/rename, or any `execve` after start ✅ (it flags active mode and a shell writing a file, so it is known to bite). Fake-environment tests check only documented paths are read ✅ |
| Active probe client | Real HTTP against a local server: headers, GET-only probes, timeouts, refused ports, body cap, proxy env vars ignored, probes concurrent; HTTPS uses a verifying TLS context and rejects a non-TLS peer; real DNS for `localhost` and `.invalid`; a hung resolver cannot exceed the deadline | per language |
| Fuzzing | Random hostile files, hostnames, env and HTTP responses never raise | Python seeded fuzz ✅; `cargo fuzz`, `go test -fuzz`, Jazzer (Java), libFuzzer (C++) on the parsers |
| Cross-language differential | `tools/differential.py`: random environments built from the rules' patterns and mangled (case, Unicode lookalikes and spaces, NUL, trailing dots, noise lines), random options and fake HTTP/DNS answers; every language's full result must be identical (50,000 cases in CI) ✅. On every CI runner the Python, Go and Rust selfcheck programs must also print the same result ✅ | CI |
| Real platforms | GitHub-hosted runners are Azure VMs, so every CI run is a live Azure + GitHub Actions detection test. Optional scheduled jobs on GCP / AWS / OCI free tiers via OIDC verify passive and active rules on real metadata services. | `.github/workflows/` |
| Mutation testing | `mutmut` / `cargo-mutants` / PIT monthly; surviving mutants become test cases | scheduled |
| Performance budgets | Passive `detect()` < 50 µs (Rust, Go, C++, Java warm) and < 200 µs (Python, Node) on a warm cache. Python measures ~65 µs and Go ~22 µs on a real Linux machine. Benchmarks: criterion, `go test -bench`, JMH, Google Benchmark, tinybench | per language, CI fails on budget breach |
| Citations | Weekly link check; a failing URL opens an issue and the rule is re-verified, not just re-linked | `tools/check_links.py`, `links.yml` |

## 6. Milestones

1. **M0, foundation** ✅: spec, semantics, generator, conformance fixtures, Python reference,
   CI, link checking.
2. **M1, Go and Rust** ✅: both ports, the strace harness, the shared parser vectors and the
   cross-language differential fuzzer. Open: publishing (needs the GitHub owner), fuzzing the
   Go and Rust parsers natively.
3. **M2, TypeScript/JavaScript and Java**: npm (ESM + CJS + browser stub) and Maven Central.
4. **M3, C++ and the C ABI**: CMake, vcpkg and Conan recipes; Windows/macOS/Linux matrix.
5. **M4, Windows and macOS sources** (§3) across all languages, with new fixture fields
   (`registry`, `sysctl`) added to the spec first.
6. **M5, 1.0**: rule backlog (§4) worked through, real-cloud scheduled tests, API frozen.

## 7. Versioning and releases

* One version number for all languages, released together from a tag.
* Rule additions/removals and confidence changes: **minor**. Rule ids are public API: rules are
  deprecated, never renamed. `schema_version` changes (new semantics): **major**.
* Each package embeds the rule set version and exposes it (`SCHEMA_VERSION`, `__version__`).

## 8. Open decisions

* **GitHub owner / org**: placeholders `OWNER` in the Go module path, Maven group and URLs.
* **Git e-mail signal**: it is off by default (`low`) and reports only the domain, but it reads
  a personal file. Keep it, or drop it entirely?
* **Company grouping**: SpaceX, Tesla and X are separate ids today. Should there be a group id
  for the user's "SpaceX/Tesla/Twitter/X" category as well?
