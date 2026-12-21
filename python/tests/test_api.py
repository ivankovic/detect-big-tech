from __future__ import annotations

import timeit

import pytest

import bigtechdetector
from bigtechdetector import COMPANIES, RULES, Detection, FakeEnvironment, detect


def test_simplest_usage():
    where = bigtechdetector.detect()
    assert isinstance(where, Detection)
    str(where)


def test_result_shape():
    env = FakeEnvironment(env={"CODESPACES": "true"}, files={"/etc/krb5.conf": "[libdefaults]\ndefault_realm = CORP.MICROSOFT.COM\n"})
    r = detect(environment=env, public_cloud=True)
    assert r and r.is_big_tech
    assert r.company == "microsoft" and r.is_public_cloud is True
    assert str(r) == "microsoft (public cloud)"
    m = r.matches[0]
    assert m.references[0].startswith("https://") and [x.kind for x in r.matches] == ["cloud", "corporate"] and m.evidence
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
    assert secret not in repr(r) and all(secret not in m.evidence for m in r.matches)


def test_exports():
    assert set(bigtechdetector.__all__) <= set(dir(bigtechdetector))
    assert len(RULES) > 100 and "anthropic" in COMPANIES
    required = {"google", "microsoft", "amazon", "openai", "anthropic", "palantir", "meta", "ibm", "oracle",
                "apple", "spacex", "tesla", "x"}
    assert required <= set(COMPANIES)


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
