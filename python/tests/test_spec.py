"""The rule spec itself: generated code is current, every rule is cited and covered by tests."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from bigtechdetector import COMPANIES, RULES

from conftest import FIXTURES, REPO, load_cases

needs_311 = pytest.mark.skipif(sys.version_info < (3, 11), reason="tools/gen.py needs tomllib")


@needs_311
def test_generated_files_are_current():
    proc = subprocess.run([sys.executable, str(REPO / "tools" / "gen.py"), "--check"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_python_table_matches_generated_json():
    flat = json.loads((REPO / "spec" / "rules.generated.json").read_text(encoding="utf-8"))
    assert list(RULES) == flat["rules"]
    assert COMPANIES == {k: {"name": v["name"], "homepage": v["homepage"]} for k, v in flat["companies"].items()}


@pytest.mark.parametrize("rule", RULES, ids=[r["id"] for r in RULES])
def test_rule_is_cited(rule):
    assert rule["references"] and all(u.startswith("https://") for u in rule["references"])
    assert rule["summary"].strip()


def test_every_rule_has_a_positive_and_a_negative_case():
    cases = [c for _, c in load_cases()]
    positive = {rid for c in cases for rid in c["expect"]["rule_ids"]}
    negative_names = {c["name"].split(":")[0] for c in cases if not c["expect"]["rule_ids"]}
    for r in RULES:
        assert r["id"] in positive, f"{r['id']} never fires in any fixture"
        assert r["id"] in negative_names, f"{r['id']} has no negative fixture"


def test_cloud_and_corporate_domains_are_disjoint():
    def domains(kind):
        return {v for r in RULES if r["kind"] == kind and r["mode"] == "passive"
                for c in r["when"] if c["match"] == "domain" for v in c["values"]}

    cloud, corp = domains("cloud"), domains("corporate")
    for c in cloud:
        for d in corp:
            assert not (c == d or c.endswith("." + d) or d.endswith("." + c)), (c, d)


def test_cloud_probes_only_target_link_local_ip_literals():
    for r in RULES:
        if r["mode"] == "active" and r["kind"] == "cloud":
            assert r["dns"] is None
            url = r["http"]["url"]
            assert url.split("/")[2] in ("169.254.169.254", "100.100.100.200"), url


def test_active_probes_only_use_get():
    for r in RULES:
        if r["mode"] == "active" and r["http"]:
            assert r["http"]["method"] == "GET", r["id"]


def test_fixture_files_are_valid_json():
    for path in FIXTURES.rglob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        for case in data["cases"]:
            assert set(case) <= {"name", "env", "files", "hostname", "options", "http", "dns", "expect"}, case["name"]
            assert set(case["expect"]) <= {"company", "is_public_cloud", "rule_ids", "evidence", "mode"}
            assert {"company", "is_public_cloud", "rule_ids"} <= set(case["expect"]), case["name"]
            assert set(case.get("options", {})) <= {"public_cloud", "active", "min_confidence"}, case["name"]


def test_corporate_probes_use_verified_https_or_dns_with_control():
    for r in RULES:
        if r["mode"] == "active" and r["kind"] == "corporate":
            if r["http"]:
                assert r["http"]["url"].startswith("https://"), r["id"]
            else:
                d = r["dns"]
                assert d["control"] not in d["names"]
                # The control must sit in the same zone as the probed names.
                zone = ".".join(d["control"].split(".")[1:])
                assert all(n.endswith("." + zone) for n in d["names"]), r["id"]


def test_references_are_pinned_where_they_point_at_code():
    for r in RULES:
        for u in r["references"]:
            if u.startswith("https://github.com/") and "/blob/" in u:
                ref = u.split("/blob/")[1].split("/")[0]
                assert len(ref) == 40, f"{r['id']}: pin GitHub code links to a commit: {u}"
