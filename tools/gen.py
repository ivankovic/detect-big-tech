#!/usr/bin/env python3
"""Validate spec/rules.toml and generate everything derived from it.

    python3 tools/gen.py           # write generated files
    python3 tools/gen.py --check   # fail if any generated file is stale

Outputs:
    spec/rules.generated.json                 flat, expanded rules (input to every language's codegen)
    spec/fixtures/generated/synthetic.json    per-rule positive / negative conformance cases
    python/src/bigtechdetector/_rules.py      Python rule table
    docs/rules.md                             human-readable rule catalogue with citations

Requires Python 3.11+ (tomllib). Uses only the standard library.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "spec" / "rules.toml"

KINDS = ("cloud", "corporate")
CONFIDENCES = ("high", "medium", "low")
MODES = ("passive", "active")
MATCHES = ("present", "equals", "prefix", "suffix", "contains", "domain")
NAMED_SOURCES = ("hostname", "dns_search", "krb5_realm", "git_email_domain")
ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+$")
COMPANY_RE = re.compile(r"^[a-z][a-z0-9-]*$")
ENV_RE = re.compile(r"^env:[A-Za-z_][A-Za-z0-9_]*$")
FILE_RE = re.compile(r"^(file|path_exists):(/|~/)[^\s]+$")
EXECUTABLE_RE = re.compile(r"^executable:[A-Za-z0-9._+-]+$")
PRESENCE_ONLY = ("path_exists:", "executable:")
HOSTNAME_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$")
# Cloud probes may only target IP-literal, non-routable metadata addresses: no DNS, no internet.
PROBE_HOSTS = ("169.254.169.254", "100.100.100.200")
PROBE_URL_RE = re.compile(r"^http://(%s)(/[^\s]*)$" % "|".join(re.escape(h) for h in PROBE_HOSTS))
# Corporate probes go to the company's own endpoints, and only over verified TLS.
CORP_URL_RE = re.compile(r"^https://((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})(/[^\s]*)$")
RULE_KEYS = {"id", "company", "kind", "platform", "service", "confidence", "mode",
             "summary", "when", "http", "dns", "references"}
DNS_KEYS = {"names", "control"}
COND_KEYS = {"source", "match", "values", "case_insensitive"}
HTTP_KEYS = {"method", "url", "headers", "expect_status", "expect_header",
             "expect_body_prefix", "expect_body_contains"}


class SpecError(Exception):
    pass


def fail(where: str, msg: str) -> None:
    raise SpecError(f"{where}: {msg}")


# --------------------------------------------------------------------------- validation

def check_keys(where: str, obj: dict, allowed: set, required: set) -> None:
    extra = set(obj) - allowed
    if extra:
        fail(where, f"unknown keys {sorted(extra)}")
    missing = required - set(obj)
    if missing:
        fail(where, f"missing keys {sorted(missing)}")


def check_refs(where: str, refs: Any) -> None:
    if not isinstance(refs, list) or not refs:
        fail(where, "needs at least one reference URL")
    for r in refs:
        if not isinstance(r, str) or not r.startswith("https://") or any(c.isspace() for c in r):
            fail(where, f"reference must be an https:// URL: {r!r}")
    if len(set(refs)) != len(refs):
        fail(where, "duplicate references")


def check_condition(where: str, c: dict) -> None:
    check_keys(where, c, COND_KEYS, {"source", "match"})
    src, match = c["source"], c["match"]
    if not (src in NAMED_SOURCES or ENV_RE.match(src) or FILE_RE.match(src) or EXECUTABLE_RE.match(src)):
        fail(where, f"bad source {src!r}")
    if match not in MATCHES:
        fail(where, f"bad match {match!r}")
    if src.startswith(PRESENCE_ONLY) and match != "present":
        fail(where, f"{src.split(':')[0]} sources only support 'present'")
    if match == "present":
        if "values" in c:
            fail(where, "'present' takes no values")
        if "case_insensitive" in c:
            fail(where, "'present' takes no case_insensitive")
        return
    vals = c.get("values")
    if not isinstance(vals, list) or not vals or not all(isinstance(v, str) and v for v in vals):
        fail(where, "values must be a non-empty list of non-empty strings")
    if match == "domain":
        if "case_insensitive" in c:
            fail(where, "'domain' is always case-insensitive")
        for v in vals:
            if not DOMAIN_RE.match(v):
                fail(where, f"bad domain {v!r} (lowercase, no leading/trailing dot)")
    elif not isinstance(c.get("case_insensitive", False), bool):
        fail(where, "case_insensitive must be a boolean")


def check_headers(where: str, h: Any) -> None:
    if not isinstance(h, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in h.items()):
        fail(where, "headers must be a table of strings")


def check_http(where: str, h: dict, kind: str) -> None:
    check_keys(where, h, HTTP_KEYS, {"method", "url"})
    if h["method"] != "GET":
        fail(where, "method must be GET: active probes may only read, never change state")
    url_re = PROBE_URL_RE if kind == "cloud" else CORP_URL_RE
    if not url_re.match(h["url"]):
        fail(where, (f"cloud probe url must be http:// to one of {PROBE_HOSTS}" if kind == "cloud"
                     else "corporate probe url must be https:// to a DNS name") + f": {h['url']!r}")
    check_headers(where, h.get("headers", {}))
    if "expect_status" in h and not isinstance(h["expect_status"], int):
        fail(where, "expect_status must be an integer")
    if "expect_header" in h:
        eh = h["expect_header"]
        check_keys(where + ".expect_header", eh, {"name", "value"}, {"name", "value"})
    if kind == "cloud":
        # Plain HTTP to a metadata address proves little by itself: require real content.
        if "expect_status" not in h:
            fail(where, "cloud probes need expect_status")
        if not any(k in h for k in ("expect_header", "expect_body_prefix", "expect_body_contains")):
            fail(where, "a cloud probe needs an expect_header or expect_body_* besides the status")


def check_dns(where: str, d: dict) -> None:
    check_keys(where, d, DNS_KEYS, DNS_KEYS)
    names, control = d["names"], d["control"]
    if not isinstance(names, list) or not names:
        fail(where, "names must be a non-empty list")
    for n in names + [control]:
        if not isinstance(n, str) or not HOSTNAME_RE.match(n):
            fail(where, f"bad DNS name {n!r}")
    if control in names:
        fail(where, "control must differ from names")


def check_rule(r: dict, companies: dict) -> None:
    where = f"rule {r.get('id', '?')}"
    check_keys(where, r, RULE_KEYS, {"id", "company", "kind", "confidence", "mode", "summary", "references"})
    if not ID_RE.match(r["id"]):
        fail(where, "id must look like company.part[.part]")
    if r["company"] not in companies:
        fail(where, f"unknown company {r['company']!r}")
    if not r["id"].startswith(r["company"] + "."):
        fail(where, "id must start with the company id")
    for key, allowed in (("kind", KINDS), ("confidence", CONFIDENCES), ("mode", MODES)):
        if r[key] not in allowed:
            fail(where, f"{key} must be one of {allowed}")
    if r["kind"] == "cloud" and not r.get("platform"):
        fail(where, "cloud rules need a platform")
    check_refs(where, r["references"])
    if r["mode"] == "passive":
        if "http" in r or "dns" in r or not r.get("when"):
            fail(where, "passive rules need 'when' and no 'http'/'dns'")
        for i, c in enumerate(r["when"]):
            check_condition(f"{where}.when[{i}]", c)
    else:
        if "when" in r or ("http" in r) == ("dns" in r):
            fail(where, "active rules need exactly one of 'http' or 'dns', and no 'when'")
        if "dns" in r:
            if r["kind"] == "cloud":
                fail(where, "cloud rules may not use DNS probes (they must not leave the machine)")
            check_dns(f"{where}.dns", r["dns"])
        else:
            check_http(f"{where}.http", r["http"], r["kind"])


def load() -> tuple[dict, list[dict]]:
    with SPEC.open("rb") as f:
        doc = tomllib.load(f)
    if doc.get("schema_version") != 1:
        fail("spec", "schema_version must be 1")
    extra = set(doc) - {"schema_version", "companies", "rules", "corporate_signals", "corporate"}
    if extra:
        fail("spec", f"unknown top-level keys {sorted(extra)}")
    companies = doc["companies"]
    for cid, c in companies.items():
        if not COMPANY_RE.match(cid):
            fail(f"company {cid}", "bad id")
        check_keys(f"company {cid}", c, {"name", "homepage"}, {"name", "homepage"})
        check_refs(f"company {cid}", [c["homepage"]])

    rules: list[dict] = [dict(r) for r in doc.get("rules", [])]

    signals = doc.get("corporate_signals", {})
    for sid, s in signals.items():
        keys = {"source", "confidence", "summary", "references"}
        check_keys(f"signal {sid}", s, keys, keys)
        check_condition(f"signal {sid}", {"source": s["source"], "match": "present"})
        if s["confidence"] not in CONFIDENCES:
            fail(f"signal {sid}", f"confidence must be one of {CONFIDENCES}")
    seen_corp = set()
    for entry in doc.get("corporate", []):
        cid = entry.get("company")
        where = f"corporate {cid}"
        check_keys(where, entry, {"company", "domains", "references"}, {"company", "domains", "references"})
        if cid in seen_corp:
            fail(where, "duplicate entry")
        seen_corp.add(cid)
        for sid, s in signals.items():
            rules.append({
                "id": f"{cid}.corporate.{sid}",
                "company": cid,
                "kind": "corporate",
                "confidence": s["confidence"],
                "mode": "passive",
                "summary": s["summary"].replace("{company}", companies.get(cid, {}).get("name", cid)),
                "when": [{"source": s["source"], "match": "domain", "values": list(entry["domains"])}],
                "references": list(s["references"]) + list(entry["references"]),
            })

    ids = set()
    for r in rules:
        check_rule(r, companies)
        if r["id"] in ids:
            fail(f"rule {r['id']}", "duplicate id")
        ids.add(r["id"])

    # Normalize: fill optional fields so every generator sees the same shape.
    flat = []
    for r in rules:
        out = {
            "id": r["id"], "company": r["company"], "kind": r["kind"],
            "platform": r.get("platform"), "service": r.get("service"),
            "confidence": r["confidence"], "mode": r["mode"], "summary": r["summary"],
            "references": r["references"],
        }
        if r["mode"] == "passive":
            out["when"] = [{
                "source": c["source"], "match": c["match"],
                "values": list(c.get("values", [])),
                "case_insensitive": bool(c.get("case_insensitive", False)),
            } for c in r["when"]]
        elif "dns" in r:
            out["http"] = None
            out["dns"] = {"names": list(r["dns"]["names"]), "control": r["dns"]["control"]}
        else:
            h = r["http"]
            out["dns"] = None
            out["http"] = {
                "method": h["method"], "url": h["url"], "headers": dict(h.get("headers", {})),
                "expect_status": h.get("expect_status"),
                "expect_header": h.get("expect_header"),
                "expect_body_prefix": h.get("expect_body_prefix"),
                "expect_body_contains": h.get("expect_body_contains"),
            }
        flat.append(out)
    return companies, flat


# --------------------------------------------------------------------------- synthetic fixtures

HOME = "/home/user"


def _expect_for(rule: dict) -> dict:
    return {"company": rule["company"], "is_public_cloud": rule["kind"] == "cloud", "rule_ids": [rule["id"]]}


NOTHING = {"company": None, "is_public_cloud": False, "rule_ids": []}


def _render(c: dict, pattern: str | None) -> str:
    return f"{c['source']} present" if c["match"] == "present" else f"{c['source']} {c['match']} '{pattern}'"


def _satisfy(c: dict, case: dict, variant: str = "pos") -> None:
    """Mutate `case` so condition `c` holds (variant 'pos') or nearly holds but must fail ('miss')."""
    src, match = c["source"], c["match"]
    v = c["values"][0] if c["values"] else None
    if match == "present":
        value = "synthetic-value" if variant == "pos" else ""
    elif match == "domain":
        value = ("sub." + v.upper()) if variant == "pos" else ("not" + v)
    else:
        if variant == "pos":
            shown = v.upper() if c["case_insensitive"] and v.upper() != v else v
            value = {"equals": shown, "prefix": shown + "-tail", "suffix": "head-" + shown,
                     "contains": "head-" + shown + "-tail"}[match]
        else:
            value = {"equals": v + "x", "prefix": "x" + v, "suffix": v + "x", "contains": v[:-1]}[match]
            if c["case_insensitive"] is False and v.upper() != v and match == "equals":
                value = v.upper()  # case must matter
    if src.startswith("path_exists:"):
        path = src[len("path_exists:"):]
        if path.startswith("~/"):
            path = HOME + path[1:]
        case["files"][path if variant == "pos" else path + ".old"] = ""  # existence, not content, matters
    elif src.startswith("executable:"):
        name = src[len("executable:"):]
        case["env"]["PATH"] = "/opt/tools/bin:/usr/local/bin"
        case["files"][("/usr/local/bin/" if variant == "pos" else "/opt/elsewhere/") + name] = ""
    elif src.startswith("env:"):
        case["env"][src[4:]] = value
    elif src.startswith("file:"):
        path = src[5:]
        if path.startswith("~/"):
            path = HOME + path[1:]
        case["files"][path] = "  " + value + "\n\x00" if variant == "pos" else value + "\n"
    elif src == "hostname":
        case["hostname"] = ("Host." + value) if variant == "pos" else ("host." + value)
    elif src == "dns_search":
        case["files"]["/etc/resolv.conf"] = (
            "# generated\nnameserver 10.0.0.1\n" + ("search " if variant == "pos" else "domain ") + value + ". other.example\n")
    elif src == "krb5_realm":
        case["files"]["/etc/krb5.conf"] = "[libdefaults]\n    default_realm = " + value.upper() + "\n"
    elif src == "git_email_domain":
        case["files"][HOME + "/.gitconfig"] = "[user]\n\tname = Someone\n\temail = someone@" + value + "\n"
    else:
        raise AssertionError(src)


def _new_case(name: str, active: bool = False) -> dict:
    return {"name": name, "env": {"HOME": HOME}, "files": {}, "hostname": None,
            "options": {"public_cloud": True, "active": active, "min_confidence": "low"}, "http": [], "dns": {}}


def _http_ok(h: dict) -> list[dict]:
    out = []
    headers, body = {}, ""
    if h["expect_header"]:
        headers[h["expect_header"]["name"].lower()] = h["expect_header"]["value"]
    if h["expect_body_prefix"]:
        body = h["expect_body_prefix"] + "0123456789abcdef\n"
    if h["expect_body_contains"]:
        body += '{"other":1,' + h["expect_body_contains"] + ':"x"}'
    status = h["expect_status"] if h["expect_status"] is not None else 401  # any status must do
    out.append({"method": h["method"], "url": h["url"], "status": status, "headers": headers, "body": body})
    return out


def _variant(base: dict, name: str, expect: dict | None = None) -> dict:
    case = json.loads(json.dumps(base))
    case["name"] = name
    case["expect"] = dict(NOTHING) if expect is None else expect
    return case


def _synthesize_active(r: dict) -> list[dict]:
    rid, out = r["id"], []
    pos = _new_case(f"{rid}: positive", active=True)
    if r["dns"]:
        d = r["dns"]
        pos["dns"] = {d["names"][0]: ["10.20.30.40"]}
        pos["expect"] = {**_expect_for(r), "evidence": {rid: f"DNS {d['names'][0]} resolves"}}
        out.append(pos)
        if len(d["names"]) > 1:
            last = _variant(pos, f"{rid}: any listed name suffices",
                            {**_expect_for(r), "evidence": {rid: f"DNS {d['names'][-1]} resolves"}})
            last["dns"] = {d["names"][-1]: ["fd00::1"]}
            out.append(last)
        hijack = _variant(pos, f"{rid}: resolver answers for nonexistent names (control resolves)")
        hijack["dns"][d["control"]] = ["198.51.100.7"]
        out.append(hijack)
        nx = _variant(pos, f"{rid}: names do not resolve")
        nx["dns"] = {}
        out.append(nx)
    else:
        h = r["http"]
        pos["http"] = _http_ok(h)
        status = pos["http"][-1]["status"]
        pos["expect"] = {**_expect_for(r), "evidence": {rid: f"{h['method']} {h['url']} -> {status}"}}
        out.append(pos)
        refused = _new_case(f"{rid}: connection refused or TLS verification failed", active=True)
        refused["expect"] = dict(NOTHING)
        out.append(refused)
        if h["expect_status"] is not None:
            bad = _variant(pos, f"{rid}: wrong status")
            bad["http"][-1]["status"] = 404 if h["expect_status"] != 404 else 200
            out.append(bad)
        if h["expect_header"] or h["expect_body_prefix"] or h["expect_body_contains"]:
            bad = _variant(pos, f"{rid}: wrong response")
            bad["http"][-1]["headers"] = {}
            bad["http"][-1]["body"] = "<html>captive portal</html>"
            out.append(bad)

    out.append(_variant(pos, f"{rid}: not probed in passive mode"))
    out[-1]["options"]["active"] = False
    no_cloud = _variant(pos, f"{rid}: public_cloud=False",
                        None if r["kind"] == "cloud" else pos["expect"])
    no_cloud["options"]["public_cloud"] = False
    no_cloud["name"] += " skips it" if r["kind"] == "cloud" else " still probes corporate networks"
    out.append(no_cloud)
    return out


def synthesize(rules: list[dict]) -> list[dict]:
    cases = []
    for r in rules:
        rid = r["id"]
        if r["mode"] == "passive":
            pos = _new_case(f"{rid}: positive")
            for c in r["when"]:
                _satisfy(c, pos)
            pos["expect"] = _expect_for(r)
            pos["expect"]["evidence"] = {rid: " AND ".join(
                _render(c, c["values"][0] if c["values"] else None) for c in r["when"])}
            cases.append(pos)

            if r["kind"] == "cloud":
                off = json.loads(json.dumps(pos))
                off["name"] = f"{rid}: not reported without public_cloud"
                off["options"]["public_cloud"] = False
                off["expect"] = dict(NOTHING)
                cases.append(off)

            under = dict(json.loads(json.dumps(pos)))
            under["name"] = f"{rid}: below min_confidence"
            order = {"low": 0, "medium": 1, "high": 2}
            if order[r["confidence"]] < 2:
                under["options"]["min_confidence"] = {0: "medium", 1: "high"}[order[r["confidence"]]]
                under["expect"] = dict(NOTHING)
                cases.append(under)

            for i, c in enumerate(r["when"]):
                miss = _new_case(f"{rid}: near miss on {c['source']}")
                for j, other in enumerate(r["when"]):
                    _satisfy(other, miss, "miss" if i == j else "pos")
                miss["expect"] = dict(NOTHING)
                cases.append(miss)
                if len(r["when"]) > 1:
                    drop = _new_case(f"{rid}: missing {c['source']}")
                    for j, other in enumerate(r["when"]):
                        if i != j:
                            _satisfy(other, drop)
                    drop["expect"] = dict(NOTHING)
                    cases.append(drop)
        else:
            cases.extend(_synthesize_active(r))
    return cases


# --------------------------------------------------------------------------- renderers

def render_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def render_python(companies: dict, rules: list[dict]) -> str:
    comp = {k: {"name": v["name"], "homepage": v["homepage"]} for k, v in companies.items()}
    return (
        "# Generated by tools/gen.py from spec/rules.toml. DO NOT EDIT.\n"
        "# fmt: off\n"
        f"SCHEMA_VERSION = 1\n\n"
        f"COMPANIES = {comp!r}\n\n"
        f"RULES = {tuple(rules)!r}\n"
    )


def _go_str(v: str | None) -> str:
    # A JSON string literal is a valid Go interpreted string literal (\uXXXX escapes included).
    return json.dumps(v or "", ensure_ascii=False)


def _go_strs(vs: list[str]) -> str:
    return "[]string{" + ", ".join(_go_str(v) for v in vs) + "}"


def render_go(companies: dict, rules: list[dict]) -> str:
    out = [
        "// Code generated by tools/gen.py from spec/rules.toml. DO NOT EDIT.",
        "",
        "package bigtechdetector",
        "",
        "// SchemaVersion is the version of docs/spec.md the rule table follows.",
        "const SchemaVersion = 1",
        "",
        "// Written so that the output is already gofmt-clean: no key-value lines to align.",
        "var companyList = []companyEntry{",
    ]
    for k, v in companies.items():
        out.append(f"\t{{{_go_str(k)}, Company{{Name: {_go_str(v['name'])}, Homepage: {_go_str(v['homepage'])}}}}},")
    out += ["}", "", "var rules = []Rule{"]
    for r in rules:
        out.append("\t{")
        out.append(f"\t\tID: {_go_str(r['id'])}, Company: {_go_str(r['company'])}, Kind: {_go_str(r['kind'])},")
        out.append(f"\t\tPlatform: {_go_str(r['platform'])}, Service: {_go_str(r['service'])},")
        out.append(f"\t\tConfidence: {_go_str(r['confidence'])}, Mode: {_go_str(r['mode'])},")
        out.append(f"\t\tSummary: {_go_str(r['summary'])}, References: {_go_strs(r['references'])},")
        if r["mode"] == "passive":
            out.append("\t\tWhen: []Condition{")
            for c in r["when"]:
                out.append(f"\t\t\t{{Source: {_go_str(c['source'])}, Match: {_go_str(c['match'])}, "
                           f"Values: {_go_strs(c.get('values', []))}, CaseInsensitive: {str(c['case_insensitive']).lower()}}},")
            out.append("\t\t},")
        elif r["http"]:
            h = r["http"]
            hdrs = ", ".join(f"{_go_str(k)}: {_go_str(v)}" for k, v in h["headers"].items())
            out.append(f"\t\tHTTP: &HTTPProbe{{Method: {_go_str(h['method'])}, URL: {_go_str(h['url'])}, "
                       f"Headers: map[string]string{{{hdrs}}},")
            out.append(f"\t\t\tExpectStatus: {h['expect_status'] or 0}, "
                       f"ExpectBodyPrefix: {_go_str(h['expect_body_prefix'])}, "
                       f"ExpectBodyContains: {_go_str(h['expect_body_contains'])},")
            if h["expect_header"]:
                eh = h["expect_header"]
                out.append(f"\t\t\tExpectHeader: &Header{{Name: {_go_str(eh['name'])}, Value: {_go_str(eh['value'])}}},")
            out.append("\t\t},")
        else:
            d = r["dns"]
            out.append(f"\t\tDNS: &DNSProbe{{Names: {_go_strs(d['names'])}, Control: {_go_str(d['control'])}}},")
        out.append("\t},")
    out += ["}", ""]
    return "\n".join(out)


def _rs_str(v: str) -> str:
    out = []
    for ch in v:
        if ch in '\\"':
            out.append("\\" + ch)
        elif ch.isprintable() and ch not in "\t\n\r":
            out.append(ch)
        else:
            out.append("\\u{%x}" % ord(ch))
    return '"' + "".join(out) + '"'


def _rs_opt(v: str | None) -> str:
    return "None" if v is None else f"Some({_rs_str(v)})"


def _rs_strs(vs: list[str]) -> str:
    return "&[" + ", ".join(_rs_str(v) for v in vs) + "]"


RS_MATCH = {"present": "Present", "equals": "Equals", "prefix": "Prefix", "suffix": "Suffix",
            "contains": "Contains", "domain": "Domain"}


def render_rust(companies: dict, rules: list[dict]) -> str:
    out = [
        "// Generated by tools/gen.py from spec/rules.toml. DO NOT EDIT.",
        "#![cfg_attr(rustfmt, rustfmt_skip)]",
        "use crate::{Company, Condition, Confidence, DnsProbe, Header, HttpProbe, Kind, MatchKind, Probe, Rule};",
        "",
        "/// The version of docs/spec.md the rule table follows.",
        "pub const SCHEMA_VERSION: u32 = 1;",
        "",
        "/// Every company the rules know about, keyed by id.",
        "pub static COMPANIES: &[Company] = &[",
    ]
    for k, v in companies.items():
        out.append(f"    Company {{ id: {_rs_str(k)}, name: {_rs_str(v['name'])}, homepage: {_rs_str(v['homepage'])} }},")
    out += ["];", "", "/// Every rule, in evaluation (and reporting) order.", "pub static RULES: &[Rule] = &["]
    conf = {"high": "High", "medium": "Medium", "low": "Low"}
    for r in rules:
        out.append("    Rule {")
        out.append(f"        id: {_rs_str(r['id'])}, company: {_rs_str(r['company'])},")
        out.append(f"        kind: Kind::{'Cloud' if r['kind'] == 'cloud' else 'Corporate'}, "
                   f"platform: {_rs_opt(r['platform'])}, service: {_rs_opt(r['service'])},")
        out.append(f"        confidence: Confidence::{conf[r['confidence']]},")
        out.append(f"        summary: {_rs_str(r['summary'])},")
        out.append(f"        references: {_rs_strs(r['references'])},")
        if r["mode"] == "passive":
            out.append("        when: &[")
            for c in r["when"]:
                out.append(f"            Condition {{ source: {_rs_str(c['source'])}, matcher: MatchKind::{RS_MATCH[c['match']]}, "
                           f"values: {_rs_strs(c.get('values', []))}, case_insensitive: {str(c['case_insensitive']).lower()} }},")
            out.append("        ],")
            out.append("        probe: None,")
        elif r["http"]:
            h = r["http"]
            hdrs = ", ".join(f"({_rs_str(k)}, {_rs_str(v)})" for k, v in h["headers"].items())
            eh = h["expect_header"]
            ehs = "None" if not eh else f"Some(Header {{ name: {_rs_str(eh['name'])}, value: {_rs_str(eh['value'])} }})"
            st = "None" if h["expect_status"] is None else f"Some({h['expect_status']})"
            out.append("        when: &[],")
            out.append(f"        probe: Some(Probe::Http(HttpProbe {{ method: {_rs_str(h['method'])}, url: {_rs_str(h['url'])}, "
                       f"headers: &[{hdrs}],")
            out.append(f"            expect_status: {st}, expect_header: {ehs}, "
                       f"expect_body_prefix: {_rs_opt(h['expect_body_prefix'])}, "
                       f"expect_body_contains: {_rs_opt(h['expect_body_contains'])} }})),")
        else:
            d = r["dns"]
            out.append("        when: &[],")
            out.append(f"        probe: Some(Probe::Dns(DnsProbe {{ names: {_rs_strs(d['names'])}, control: {_rs_str(d['control'])} }})),")
        out.append("    },")
    out += ["];", ""]
    return "\n".join(out)


def render_markdown(companies: dict, rules: list[dict]) -> str:
    def cond_text(c: dict) -> str:
        if c["match"] == "present":
            return f"`{c['source']}` is set"
        vals = " / ".join(f"`{v}`" for v in c["values"])
        ci = " (case-insensitive)" if c["case_insensitive"] else ""
        return f"`{c['source']}` {c['match']} {vals}{ci}"

    lines = [
        "# Rule catalogue",
        "",
        "Generated by `tools/gen.py` from [`spec/rules.toml`](../spec/rules.toml). Do not edit.",
        "",
        f"{len(rules)} rules: "
        f"{sum(r['mode'] == 'passive' for r in rules)} passive, {sum(r['mode'] == 'active' for r in rules)} active; "
        f"{sum(r['kind'] == 'cloud' for r in rules)} cloud, {sum(r['kind'] == 'corporate' for r in rules)} corporate.",
        "",
    ]
    for cid, c in companies.items():
        mine = [r for r in rules if r["company"] == cid]
        if not mine:
            continue
        lines += [f"## {c['name']} (`{cid}`)", ""]
        for r in mine:
            where = r["platform"] or "corporate"
            if r["service"]:
                where += f" / {r['service']}"
            lines.append(f"### `{r['id']}`")
            lines.append("")
            lines.append(f"*{r['kind']} · {where} · {r['mode']} · confidence **{r['confidence']}***")
            lines.append("")
            lines.append(r["summary"])
            lines.append("")
            if r["mode"] == "passive":
                lines.append("Signal: " + " **and** ".join(cond_text(c) for c in r["when"]))
            elif r["dns"]:
                names = " / ".join(f"`{n}`" for n in r["dns"]["names"])
                lines.append(f"Signal: DNS lookup of {names} resolves, while the control name "
                             f"`{r['dns']['control']}` does not")
            else:
                h = r["http"]
                sig = f"`{h['method']} {h['url']}`"
                if h["headers"]:
                    sig += " with " + ", ".join(f"`{k}: {v}`" for k, v in h["headers"].items())
                sig += (f" → status {h['expect_status']}" if h["expect_status"] is not None
                        else " → any HTTP response over a certificate-verified TLS connection")
                if h["expect_header"]:
                    sig += f", header `{h['expect_header']['name']}: {h['expect_header']['value']}`"
                if h["expect_body_prefix"]:
                    sig += f", body starts with `{h['expect_body_prefix']}`"
                if h["expect_body_contains"]:
                    sig += f", body contains `{h['expect_body_contains']}`"
                lines.append("Signal: " + sig)
            lines.append("")
            lines.append("References:")
            lines += [f"- <{u}>" for u in r["references"]]
            lines.append("")
    return "\n".join(lines)


def outputs() -> dict[Path, str]:
    companies, rules = load()
    flat = {"schema_version": 1, "companies": companies, "rules": rules}
    return {
        ROOT / "spec" / "rules.generated.json": render_json(flat),
        ROOT / "spec" / "fixtures" / "generated" / "synthetic.json":
            render_json({"generated_by": "tools/gen.py", "cases": synthesize(rules)}),
        ROOT / "python" / "src" / "bigtechdetector" / "_rules.py": render_python(companies, rules),
        ROOT / "go" / "rules_gen.go": render_go(companies, rules),
        ROOT / "rust" / "src" / "rules.rs": render_rust(companies, rules),
        ROOT / "docs" / "rules.md": render_markdown(companies, rules),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="fail if generated files are out of date")
    args = ap.parse_args()
    try:
        files = outputs()
    except SpecError as e:
        print(f"spec error: {e}", file=sys.stderr)
        return 2
    stale = []
    for path, content in files.items():
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current != content:
            stale.append(path)
            if not args.check:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
    rel = [str(p.relative_to(ROOT)) for p in stale]
    if args.check and stale:
        print("stale generated files (run `python3 tools/gen.py`):\n  " + "\n  ".join(rel), file=sys.stderr)
        return 1
    print(("updated: " + ", ".join(rel)) if rel else "generated files are up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main())
