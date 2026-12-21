"""Runs every shared conformance case (spec/fixtures/**.json). Every language runs these same cases."""
from __future__ import annotations

import pytest

from bigtechdetector import detect

from conftest import FakeResolver, FakeTransport, env_from_case, load_cases

CASES = load_cases()


@pytest.mark.parametrize("case", [c for _, c in CASES], ids=[i for i, _ in CASES])
def test_case(case):
    opts = case.get("options", {})
    transport = FakeTransport(case.get("http", []))
    resolver = FakeResolver(case.get("dns", {}))
    result = detect(
        public_cloud=opts.get("public_cloud", False),
        active=opts.get("active", False),
        min_confidence=opts.get("min_confidence", "medium"),
        environment=env_from_case(case),
        transport=transport,
        resolver=resolver,
    )
    exp = case["expect"]
    mode = exp.get("mode", "active" if opts.get("active") else "passive")
    if mode == "passive":
        assert transport.calls == [] and resolver.calls == [], "no probe may be sent unless mode is active"
    elif not opts.get("public_cloud", False):
        hosts = {url.split("/")[2] for _, url, _ in transport.calls}
        assert not hosts & {"169.254.169.254", "100.100.100.200"}, "cloud probes need public_cloud=True"
    assert [m.rule_id for m in result.matches] == exp["rule_ids"]
    assert result.company == exp["company"]
    assert result.is_public_cloud is exp["is_public_cloud"]
    assert result.is_big_tech is (exp["company"] is not None)
    assert bool(result) is (exp["company"] is not None)
    by_id = {m.rule_id: m for m in result.matches}
    for rid, evidence in exp.get("evidence", {}).items():
        assert by_id[rid].evidence == evidence
    assert result.mode == mode


def test_suite_is_substantial():
    assert len(CASES) > 300
