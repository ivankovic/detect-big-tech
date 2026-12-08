"""Deterministic fuzzing: hostile input must never raise or produce a match by accident."""
from __future__ import annotations

import random

import pytest

from bigtechdetector import FakeEnvironment, Response, detect
from bigtechdetector._engine import parse_git_user_email, parse_krb5_default_realm, parse_resolv_conf

ALPHABET = "abcxyz.-_@[]=\"#; \t\r\n\x00é\u212a�GOOGLE.com"
SEEDS = range(300)


def junk(rng: random.Random, n: int = 200) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, n)))


@pytest.mark.parametrize("seed", SEEDS)
def test_parsers_never_raise(seed):
    rng = random.Random(seed)
    for fn in (parse_resolv_conf, parse_krb5_default_realm, parse_git_user_email):
        fn(junk(rng))
        fn("[libdefaults]\n[user]\nsearch " + junk(rng))


@pytest.mark.parametrize("seed", SEEDS)
def test_detect_never_raises_on_junk_environment(seed):
    rng = random.Random(seed)
    paths = ["/etc/resolv.conf", "/etc/krb5.conf", "/h/.gitconfig", "/sys/class/dmi/id/product_name",
             "/sys/class/dmi/id/chassis_asset_tag", "/sys/hypervisor/uuid"]
    env = FakeEnvironment(
        env={"HOME": "/h", "K_SERVICE": junk(rng, 5), "GITHUB_ACTIONS": junk(rng, 5)},
        files={p: junk(rng) for p in paths if rng.random() < 0.7},
        hostname=junk(rng, 30) if rng.random() < 0.8 else None,
    )

    def transport(method, url, headers, timeout):
        roll = rng.random()
        if roll < 0.3:
            return None
        return Response(rng.choice([200, 301, 404, 500]), {junk(rng, 10).lower(): junk(rng, 10)}, junk(rng))

    def resolver(name, timeout):
        return [junk(rng, 15)] if rng.random() < 0.3 else None

    r = detect(environment=env, public_cloud=True, active=True, transport=transport, resolver=resolver,
               min_confidence="low")
    for m in r.matches:
        # Random junk can legitimately contain e.g. "google.com"; every match must still be explainable.
        assert m.evidence and m.references
