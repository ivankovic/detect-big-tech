#!/usr/bin/env python3
"""Cross-language differential test: random environments through Python, Go and Rust.

    python3 tools/differential.py [--cases 3000] [--seed N] [--langs python,go,rust]

Generates random cases in the conformance-fixture format (docs/spec.md §8), built from the
rules' own patterns and then mangled (case, Unicode and ASCII whitespace, NUL, trailing dots,
near-miss domains, noise lines), with random options and random fake HTTP/DNS answers. Every
implementation evaluates every case with its fake environment and fakes; the full results
(every field of the result and of each match, in one comparison form) must be identical. Exits 1 on the first disagreement, printing the case.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python" / "src"))

from bigtechdetector import RULES, FakeEnvironment, Response, detect  # noqa: E402

# Characters that Unicode case mapping turns into ASCII letters: ASCII-only folding must not.
LOOKALIKES = {"k": "\u212a", "K": "\u212a", "s": "\u017f", "i": "\u0130", "a": "\u00c5"}
WS = [" ", "\t", "\r", "\v", "\f", "\u00a0", "\u2028", "\x1c", "\u3000", "\x00", ""]
NOISE = ["", "x", "X", ".", "..", "-", "\u00e9", "K", "\u212a", "evil.", ".evil", "\n"]


def mangle(rng: random.Random, s: str) -> str:
    r = rng.random()
    if r < 0.35:
        return s
    if r < 0.5:
        return "".join(c.upper() if rng.random() < 0.5 else c for c in s)
    if r < 0.65:
        return rng.choice(WS) + s + rng.choice(WS)
    if r < 0.75:
        return s + "."
    if r < 0.85:
        return rng.choice(NOISE) + s if rng.random() < 0.5 else s + rng.choice(NOISE)
    if r < 0.88 and s:
        i = rng.randrange(len(s))
        return s[:i] + rng.choice(WS + NOISE) + s[i:]
    if r < 0.94:
        return "".join(LOOKALIKES.get(c, c) if rng.random() < 0.5 else c for c in s)
    return ""


def text_file(rng: random.Random, lines: list[str]) -> str:
    pad, end = ["", " ", "\t", "\u00a0"], ["", " ", "\r", "\t"]
    out = [rng.choice(pad) + line + rng.choice(end) for line in lines]
    for noise in ["# comment " + rng.choice(NOISE), "; x", "", "[other]", "key = value"][: rng.randint(0, 5)]:
        out.insert(rng.randint(0, len(out)), noise)  # the meaningful lines keep their order...
    if rng.random() < 0.1:
        rng.shuffle(out)  # ...except sometimes
    return rng.choice(["\n", "\r\n", "\n\n", "\u2028"]).join(out) + rng.choice(["", "\n"])


def satisfy(rng: random.Random, rule: dict, case: dict) -> None:
    for c in rule.get("when") or []:
        src, vals = c["source"], c.get("values") or ["x"]
        v = mangle(rng, rng.choice(vals))
        if (c["match"] == "domain" or c.get("case_insensitive")) and rng.random() < 0.2:
            letter = rng.choice(sorted(LOOKALIKES))  # one kind at a time, so the rest still matches
            v = v.replace(letter, LOOKALIKES[letter])  # must not match: folding is ASCII-only
        if c["match"] == "domain" and rng.random() < 0.5:
            v = rng.choice(["corp.", "a.b.", "x", ""]) + v
        if src.startswith("env:"):
            case["env"][src[4:]] = v if c["match"] != "present" else rng.choice(["1", "true", ""])
        elif src.startswith("file:"):
            case["files"][src[5:].replace("~", "/home/u", 1)] = v + rng.choice(["", "\n", "\x00\n", " "])
        elif src.startswith("path_exists:"):
            case["files"][src[len("path_exists:"):].replace("~", "/home/u", 1)] = ""
        elif src.startswith("executable:"):
            d = rng.choice(["/usr/bin", "/opt/x/bin/", "bin", ""])
            case["env"]["PATH"] = rng.choice(["", "/sbin:", ":"]) + d
            case["files"][d.rstrip("/") + "/" + src.split(":", 1)[1]] = ""
        elif src == "hostname":
            case["hostname"] = rng.choice(["host.", "", "a.b."]) + v
        elif src == "dns_search":
            kw = rng.choice(["search", "domain", "SEARCH", "nameserver"])
            case["files"]["/etc/resolv.conf"] = text_file(rng, [f"{kw}{rng.choice(WS[:5])}{v} other.example"])
        elif src == "krb5_realm":
            sect = rng.choice(["[libdefaults]", "[ libdefaults ]", "[realms]", "[LIBDEFAULTS]"])
            case["files"]["/etc/krb5.conf"] = text_file(rng, [sect, f"default_realm{rng.choice([' = ', '=', ' =\t'])}{v}"])
        elif src == "git_email_domain":
            path = rng.choice(["/home/u/.gitconfig", "/home/u/.config/git/config", "/xdg/git/config"])
            if path.startswith("/xdg"):
                case["env"]["XDG_CONFIG_HOME"] = rng.choice(["/xdg", "/xdg/"])
            sect = rng.choice(["[user]", "[USER]", '[user "x"]', "[sendemail]"])
            case["files"][path] = text_file(rng, [sect, f"email = {rng.choice(['me@', 'a@b@', '\"me@'])}{v}"])


def http_answers(rng: random.Random, rule: dict) -> list[dict]:
    h = rule["http"]
    hdrs = {}
    if h["expect_header"] and rng.random() < 0.8:
        hdrs[mangle(rng, h["expect_header"]["name"]) or "X"] = mangle(rng, h["expect_header"]["value"])
    body = mangle(rng, h["expect_body_prefix"] or h["expect_body_contains"] or "") + rng.choice(["", "0abc", "\n"])
    status = rng.choice([h["expect_status"] or 200, 200, 401, 403, 404, 500])
    return [{"method": h["method"], "url": h["url"], "status": status, "headers": hdrs, "body": body}]


def gen_case(rng: random.Random, i: int) -> dict:
    case = {"name": f"diff-{i}", "env": {"HOME": "/home/u"} if rng.random() < 0.9 else {}, "files": {},
            "hostname": None, "http": [], "dns": {},
            "options": {"public_cloud": rng.random() < 0.6, "active": rng.random() < 0.3,
                        "min_confidence": rng.choice(["low", "medium", "medium", "high"])}}
    for rule in rng.sample(RULES, rng.randint(0, 4)):
        if rule["mode"] == "passive":
            satisfy(rng, rule, case)
        elif rule["http"]:
            case["http"] += http_answers(rng, rule)
        else:
            for n in rule["dns"]["names"] + [rule["dns"]["control"]]:
                if rng.random() < 0.4:
                    case["dns"][n] = ["10.0.0.1"]
    return case


def comparison_form(r) -> dict:
    """Every field of a result; the Go and Rust harnesses build the same structure."""
    return {"is_big_tech": r.is_big_tech, "company": r.company, "is_public_cloud": r.is_public_cloud,
            "mode": r.mode, "matches": [
                {"rule_id": m.rule_id, "company": m.company, "kind": m.kind, "platform": m.platform,
                 "service": m.service, "confidence": m.confidence, "evidence": m.evidence,
                 "references": list(m.references)} for m in r.matches]}


def run_python(cases: list[dict]) -> list[dict]:
    out = []
    for c in cases:
        o = c["options"]
        entries = {(e["method"], e["url"]): e for e in c["http"]}

        def transport(method, url, headers, timeout, entries=entries):
            e = entries.get((method, url))
            return None if e is None else Response(e["status"], {k.lower(): v for k, v in e["headers"].items()}, e["body"])

        def resolver(name, timeout, table=c["dns"]):
            return list(table[name]) if table.get(name) else None

        env = FakeEnvironment(env=c["env"], files=c["files"], hostname=c["hostname"])
        r = detect(public_cloud=o["public_cloud"], active=o["active"], min_confidence=o["min_confidence"],
                   environment=env, transport=transport, resolver=resolver)
        out.append(comparison_form(r))
    return out


def run_external(lang: str, cases_path: Path, out_path: Path) -> list[dict]:
    env = dict(os.environ, BTD_DIFF_IN=str(cases_path), BTD_DIFF_OUT=str(out_path))
    cmd = {"go": (["go", "test", "-count=1", "-run", "^TestDifferentialHarness$", "."], ROOT / "go"),
           "rust": (["cargo", "test", "-q", "--test", "differential"], ROOT / "rust")}[lang]
    proc = subprocess.run(cmd[0], cwd=cmd[1], env=env, capture_output=True, text=True)
    if proc.returncode != 0 or not out_path.exists():
        tail = "\n".join((proc.stdout + proc.stderr).splitlines()[-15:])
        raise SystemExit(f"{lang} failed to evaluate the cases (crash or build error):\n{tail}")
    return json.loads(out_path.read_text(encoding="utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--langs", default="python,go,rust")
    args = ap.parse_args()
    seed = args.seed if args.seed is not None else random.randrange(2**32)
    rng = random.Random(seed)
    cases = [gen_case(rng, i) for i in range(args.cases)]
    langs = args.langs.split(",")
    with tempfile.TemporaryDirectory(prefix="btd-diff-") as tmp:
        cases_path = Path(tmp) / "cases.json"
        cases_path.write_text(json.dumps({"cases": cases}, ensure_ascii=False), encoding="utf-8")
        results = {}
        for lang in langs:
            results[lang] = run_python(cases) if lang == "python" else run_external(lang, cases_path, Path(tmp) / f"{lang}.json")
    base = langs[0]
    for lang in langs[1:]:
        for case, a, b in zip(cases, results[base], results[lang]):
            if a != b:
                print(f"seed {seed}: {base} and {lang} disagree on case:\n{json.dumps(case, ensure_ascii=False, indent=1)}")
                print(f"{base}: {json.dumps(a, indent=1)}\n{lang}: {json.dumps(b, indent=1)}")
                return 1
    matched = sum(1 for r in results[base] if r["is_big_tech"])
    print(f"seed {seed}: {len(cases)} cases ({matched} matching) agree across {', '.join(langs)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
