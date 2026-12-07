from __future__ import annotations

import json
import os
import subprocess
import sys
import timeit

import pytest

import bigtechdetector
from bigtechdetector import COMPANIES, RULES, Detection, FakeEnvironment, detect
from bigtechdetector.__main__ import main


def test_simplest_usage():
    where = bigtechdetector.detect()
    assert isinstance(where, Detection)
    str(where)
    json.dumps(where.to_dict())


def test_result_shape():
    env = FakeEnvironment(env={"CODESPACES": "true"}, files={"/etc/krb5.conf": "[libdefaults]\ndefault_realm = CORP.MICROSOFT.COM\n"})
    r = detect(environment=env, public_cloud=True)
    assert r and r.is_big_tech
    assert r.company == "microsoft" and r.is_public_cloud is True
    assert str(r) == "microsoft (public cloud)"
    d = r.to_dict()
    assert d["matches"][0]["references"][0].startswith("https://")
    assert d["company"] == "microsoft" and d["is_public_cloud"] is True
    m = r.matches[0]
    assert m.company_name.startswith("Microsoft")


def test_public_cloud_defaults_to_false():
    env = FakeEnvironment(env={"CODESPACES": "true"}, files={"/etc/krb5.conf": "[libdefaults]\ndefault_realm = CORP.MICROSOFT.COM\n"})
    r = detect(environment=env)
    assert r.company == "microsoft" and r.is_public_cloud is False and str(r) == "microsoft"
    assert [m.kind for m in r.matches] == ["corporate"]
    assert not detect(environment=FakeEnvironment(env={"CODESPACES": "true"}))


def test_active_without_public_cloud_probes_only_corporate_endpoints():
    calls, lookups = [], []
    detect(active=True, environment=FakeEnvironment(),
           transport=lambda *a: calls.append(a), resolver=lambda n, t: lookups.append(n))
    hosts = {url.split("/")[2] for _, url, _, _ in calls}
    assert hosts and not hosts & {"169.254.169.254", "100.100.100.200"}
    assert all(url.startswith("https://") for _, url, _, _ in calls)
    assert "kcprr.ant.dev" in lookups and "bigtechdetector-control.ant.dev" in lookups


def test_not_big_tech():
    r = detect(environment=FakeEnvironment())
    assert not r and str(r) == "not big tech" and r.company is None and r.is_public_cloud is False


def test_result_is_immutable():
    r = detect(environment=FakeEnvironment())
    with pytest.raises(Exception):
        r.matches = ()  # type: ignore[misc]


@pytest.mark.parametrize("bad", ["HIGH", "", "none", None])
def test_invalid_confidence(bad):
    with pytest.raises(ValueError):
        detect(min_confidence=bad, environment=FakeEnvironment())  # type: ignore[arg-type]


def test_evidence_never_contains_raw_values():
    secret = "super-secret-app-name"
    env = FakeEnvironment(
        env={"WEBSITE_SITE_NAME": secret, "WEBSITE_INSTANCE_ID": secret, "HOME": "/h"},
        files={"/h/.gitconfig": f"[user]\nemail = {secret}@google.com\n"},
    )
    r = detect(environment=env, public_cloud=True, min_confidence="low")
    assert len(r.matches) == 2
    assert secret not in json.dumps(r.to_dict())


def test_exports():
    assert set(bigtechdetector.__all__) <= set(dir(bigtechdetector))
    assert len(RULES) > 100 and "anthropic" in COMPANIES
    required = {"google", "microsoft", "amazon", "openai", "anthropic", "palantir", "meta", "ibm", "oracle",
                "apple", "spacex", "tesla", "x"}
    assert required <= set(COMPANIES)


def test_cli_text(capsys):
    code = main([])
    out = capsys.readouterr().out
    assert code in (0, 1) and out


def test_cli_json(capsys):
    main(["--json", "--min-confidence", "high"])
    d = json.loads(capsys.readouterr().out)
    assert set(d) >= {"is_big_tech", "company", "is_public_cloud", "matches", "mode"}


def test_module_entry_point():
    env = {k: v for k, v in os.environ.items()}
    env["PYTHONPATH"] = os.pathsep.join(sys.path)
    proc = subprocess.run([sys.executable, "-m", "bigtechdetector", "--json"], capture_output=True, text=True, env=env)
    assert proc.returncode in (0, 1), proc.stderr
    json.loads(proc.stdout)


# --------------------------------------------------------------------------- performance budget

def test_passive_is_fast_on_real_machine():
    n = 200
    per_call = timeit.timeit(lambda: detect(), number=n) / n
    # Typically ~50-150 us in CPython. The budget is generous so CI noise never flakes.
    assert per_call < 0.002, f"passive detect() took {per_call * 1e6:.0f} us"


def test_passive_is_fast_with_everything_matching():
    env = FakeEnvironment(
        env={"K_SERVICE": "a", "K_REVISION": "b", "K_CONFIGURATION": "c", "CODESPACES": "true", "HOME": "/h"},
        files={"/etc/resolv.conf": "search " + " ".join(f"d{i}.example" for i in range(50)) + " corp.google.com\n",
               "/h/.gitconfig": "[user]\nemail=a@apple.com\n"},
        hostname="h.facebook.com",
    )
    n = 200
    per_call = timeit.timeit(lambda: detect(environment=env, public_cloud=True, min_confidence="low"), number=n) / n
    assert per_call < 0.002, f"{per_call * 1e6:.0f} us"
