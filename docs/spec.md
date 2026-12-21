# Detection specification (schema version 1)

This document is the contract every language implementation follows. Rules live in
[`spec/rules.toml`](../spec/rules.toml). `tools/gen.py` validates them, expands them
into [`spec/rules.generated.json`](../spec/rules.generated.json) (the flat form all
code generators consume), and derives the shared conformance fixtures. If an
implementation and this document disagree, the implementation is wrong.

## 1. Guarantees

**Passive mode** (the default):

* Sends **no network traffic of any kind**, DNS lookups included. Host names come from
  `gethostname(2)` (a syscall) and never from `getfqdn`/reverse lookups.
* **Writes nothing**: no files, no caches, no temp files, no logs. Files are opened
  read-only, only from the fixed list of paths in §3, and at most 64 KiB is read
  from each. `path_exists` and `executable` sources only read file metadata (`stat`).
* Spawns **no subprocesses** and needs **no privileges**. An unreadable source is
  simply absent; it never raises.
* Reports **no raw values**. Evidence strings are built from the rule's own pattern
  (§5), so personal data (an e-mail address, an app name) never leaves the library.

**Active mode** adds the `mode = "active"` rules, and **does leave the machine**, but only
when a probe could still change the result: passive rules are evaluated first, and a
`high`-confidence passive match of a kind (`corporate` or `cloud`, after the filters in §6)
means no probe of that kind is sent.

* **Cloud probes** (`kind = "cloud"`, only with `public_cloud`): plain HTTP to
  **IP-literal, non-routable metadata addresses** (`169.254.169.254`, `100.100.100.200`).
  No DNS query is made for them.
* **Corporate probes** (`kind = "corporate"`): HTTPS requests to a company's own endpoint,
  with the certificate chain and host name verified against the system trust store, and
  DNS lookups of names that exist only in a company's internal DNS. The system resolver
  is used, so these queries reach whatever DNS server the machine is configured with.

Implementations **must not** use system or environment proxies (a proxy would see, and
for link-local addresses wrongly forward, the probes), must apply a per-request timeout
(default 1 s), must run probes concurrently and bound the whole active phase to about
twice the timeout, and read at most 64 KiB of each response body. Requests carry no
credentials, cookies or identifying data beyond what TCP/TLS/DNS inherently reveal.

## 2. Rules

| Field | Meaning |
|---|---|
| `id` | Stable, unique, `company.part[.part…]`, lowercase. Public API: never renamed. |
| `company` | A key of `[companies]`. |
| `kind` | `cloud`: running on the company's infrastructure **as a customer** (VM, serverless, hosted CI). `corporate`: the machine belongs to the company or sits on its internal network (**employee / internal**). |
| `platform`, `service` | Optional labels, e.g. `aws` / `lambda`. |
| `confidence` | `high` · `medium` · `low`. See §6. |
| `mode` | `active` if at least one probe was actually sent, else `passive` (also when `active` was requested but high-confidence passive matches settled every eligible kind, or no probe rule was eligible). |
| `when` | Passive rules: a non-empty list of conditions, **all** of which must match. |
| `http` / `dns` | Active rules: exactly one HTTP probe or DNS probe (§7). Cloud rules may only use HTTP to the link-local addresses above; corporate rules use HTTPS or DNS. |
| `references` | ≥1 `https://` URL explaining why the signal means what the rule says. |

`[[corporate]]` entries are expanded by the generator into one rule per
`[corporate_signals.*]` entry, with id `<company>.corporate.<signal>`, a `domain`
match over the entry's `domains`, and references = signal references + company
references. Implementations only ever see the expanded, flat rule list.

## 3. Sources

A condition reads one *source*, which yields zero or more string values. Text is parsed
line by line, splitting on `\n` only, and *whitespace* always means ASCII whitespace (space,
`\t`, `\n`, `\r`, `\v`, `\f`), never Unicode spaces or line separators, so every language
agrees. The shared vectors in [`spec/parsers.json`](../spec/parsers.json) pin the parsers and
matchers down, and every implementation runs them.

| Source | Values |
|---|---|
| `env:NAME` | The environment variable, if set. |
| `file:PATH` | File contents (≤64 KiB, UTF-8 with replacement), with leading/trailing ASCII whitespace and NUL removed. A leading `~/` expands to the home directory: `HOME`, else `USERPROFILE`; if neither is set the source is absent. |
| `path_exists:PATH` | One value if the path exists (any type; `stat` succeeds), else absent. Same `~/` expansion as `file:`. Only `present` may be used with it. |
| `executable:NAME` | One value if an executable regular file `DIR/NAME` exists for some **absolute** directory `DIR` in `PATH` (split on `:`, or `;` on Windows, where each `PATHEXT` suffix is also tried). Empty and relative `PATH` entries are skipped, so the current directory never matters. Only `present` may be used with it. |
| `hostname` | `gethostname()`, ASCII-lowercased, trailing `.` removed. |
| `dns_search` | Every token after `search` or `domain` keywords in `/etc/resolv.conf` (lines whose first non-blank character is `#` or `;` are comments), ASCII-lowercased, trailing `.` removed. All such lines count, not only the last one. |
| `krb5_realm` | Value of the first non-empty `default_realm` inside the `[libdefaults]` section of `/etc/krb5.conf`, trimmed (the first definition wins, as in MIT krb5). Section names and keys are matched case-sensitively. Lines starting with `#` or `;` are comments. |
| `git_email_domain` | The text after the last `@` of `user.email`, ASCII-lowercased, read from the global git config files: first `$XDG_CONFIG_HOME/git/config` (or `~/.config/git/config` when `XDG_CONFIG_HOME` is unset), then `~/.gitconfig`; a later value overrides an earlier one, as in git. Section and key names are case-insensitive; surrounding double quotes are removed; `#`/`;` start comments on their own line. `include` directives are not followed. |

Implementations read each source **at most once** per `detect()` call and only when a
rule that passes the confidence filter (§6) needs it, so e.g. git config is never even
opened under the default threshold.

## 4. Matchers

A condition matches if **any** value of its source matches **any** of its `values`.

| `match` | True when |
|---|---|
| `present` | The source has a non-empty value. (`values` is not used.) |
| `equals` / `prefix` / `suffix` / `contains` | Ordinary string comparison. With `case_insensitive = true` both sides are ASCII-lowercased first (never Unicode case folding, which differs between languages). |
| `domain` | Both sides ASCII-lowercased; value equals the pattern or ends with `"." + pattern`. `corp.x.com` matches `x.com`; `box.com` and `x.com.evil.net` do not. |

## 5. Evidence

Each condition renders as `<source> present` or `<source> <match> '<pattern>'`, where
`<pattern>` is the first pattern that matched. Conditions are joined with ` AND `.
Example: `env:GITHUB_ACTIONS equals 'true' AND env:RUNNER_ENVIRONMENT equals 'github-hosted'`.
Active rules render as `<METHOD> <url> -> <status>` (HTTP) or `DNS <name> resolves`
(the first listed name that resolved). Evidence strings are part of the
conformance suite and must match exactly.

## 6. Confidence and the result

`detect()` takes two filters, and rules they exclude are not evaluated at all:

* `public_cloud` (default **false**): unless true, `kind = "cloud"` rules are skipped, so
  by default only the companies' own machines and networks count, and running on AWS,
  Google Cloud, Azure, etc. as a customer does not. With `active` but without
  `public_cloud`, only the corporate probes run.
* `min_confidence` (default `medium`).

Passive rules are evaluated first. Then, if `active` is set, every eligible active rule runs
concurrently **except** those whose `kind` is already *settled*: a kind is settled when an
eligible passive rule of that kind matched with `high` confidence. A settled `corporate` kind
fixes `company`; a settled `cloud` kind fixes `is_public_cloud`. Probes of a settled kind could
not change the result. Medium and low matches settle nothing. Matches are reported in rule-file order. The result exposes:

| Field | Value |
|---|---|
| `company` | The `company` of the first `corporate` match with the highest confidence; if there is none, that of the first `cloud` match with the highest confidence; else null. Being inside a company outranks being its cloud customer. |
| `is_public_cloud` | True if any `cloud` match exists (always false unless `public_cloud` is true). |
| `is_big_tech` | `matches` is non-empty (equivalently, `company` is not null). Language truthiness (`bool(result)`) follows it where idiomatic. |
| `matches` | All matches, in rule order. Each carries the rule's id, company, kind, platform, service, confidence, references and its evidence. |
| `mode` | `active` if at least one probe was actually sent, else `passive` (also when `active` was requested but high-confidence passive matches settled every eligible kind, or no probe rule was eligible). |

`high` means the signal is set by the platform itself and is not known to occur
elsewhere. `medium` means it is set by the platform but can be reproduced off it
(emulators, self-hosted equivalents, VPN). `low` means it is user-controlled; it is
off by default.

## 7. Active probes

```
[rules.http]
method = "GET", url, headers?  the request (GET only: probes never change state)
expect_status?                 required response status; if absent (HTTPS only), any
                               HTTP response over a verified TLS connection matches
expect_header?   {name,value}  response header (name case-insensitive, value exact)
expect_body_prefix?            body (UTF-8, leading/trailing ASCII whitespace trimmed) starts with
expect_body_contains?          body contains
```

```
[rules.dns]
names                          names that exist only in the company's internal DNS
control                        a name in the same zone that must NOT resolve
```

An HTTP rule matches only if every present expectation holds. A DNS rule matches if any of `names` resolves and
`control` does not: some ISPs and captive portals answer every query, and the control
name turns that into a non-match instead of a false positive. Timeouts, refused
connections, TLS failures, malformed responses and exceptions inside probes are
non-matches, never errors.

## 8. Conformance fixtures

`spec/fixtures/*.json` and `spec/fixtures/generated/*.json` hold cases of the form:

```json
{
  "name": "…",
  "env": {"NAME": "value"},
  "files": {"/etc/resolv.conf": "search corp.google.com\n"},
  "hostname": "host.example",
  "options": {"public_cloud": false, "active": false, "min_confidence": "medium"},
  "http": [{"method": "GET", "url": "…", "status": 200,
            "headers": {"Metadata-Flavor": "Google"}, "body": ""}],
  "dns": {"kcprr.ant.dev": ["10.20.30.40"]},
  "expect": {"company": null, "is_public_cloud": false,
             "rule_ids": [], "evidence": {"rule.id": "…"}, "mode": "passive"}
}
```

The fake environment exposes exactly `env`, `files` (keys are absolute paths after `~`
expansion with `HOME`; a key that exists counts for `path_exists`, and as an executable
file for `executable`; `PATH` is split on `:`) and `hostname` (absent if null). The fake
HTTP transport answers requests whose method and URL equal an `http` entry and treats
every other request as a refused connection or failed TLS handshake. The fake resolver
resolves exactly the names in `dns`. In passive cases neither may be called at all. Every
implementation runs every case in its test suite, and `expect` keys that are present
must match exactly (`evidence` is checked only for the rule ids it lists). `mode` defaults
to `active` when `options.active` is set and `passive` otherwise; whenever the expected
mode is `passive`, the fake transport and resolver must not have been called.
