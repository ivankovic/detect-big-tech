from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Tuple

import pytest

from bigtechdetector import FakeEnvironment, Response

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "spec" / "fixtures"


def load_cases() -> List[Tuple[str, dict]]:
    out = []
    for path in sorted(FIXTURES.rglob("*.json")):
        for case in json.loads(path.read_text(encoding="utf-8"))["cases"]:
            out.append((f"{path.relative_to(FIXTURES)}::{case['name']}", case))
    return out


class FakeTransport:
    """Answers requests that exactly match a fixture entry; everything else is a refused connection."""

    def __init__(self, entries: List[Mapping]) -> None:
        self.entries = {(e["method"], e["url"]): e for e in entries}
        self.calls: List[Tuple[str, str, Dict[str, str]]] = []

    def __call__(self, method: str, url: str, headers: Mapping[str, str], timeout: float) -> Optional[Response]:
        self.calls.append((method, url, dict(headers)))
        e = self.entries.get((method, url))
        if e is None:
            return None
        return Response(e["status"], {k.lower(): v for k, v in e.get("headers", {}).items()}, e.get("body", ""))


class FakeResolver:
    """Resolves exactly the names in a fixture's `dns` map; everything else is NXDOMAIN."""

    def __init__(self, table: Mapping[str, List[str]]) -> None:
        self.table = dict(table)
        self.calls: List[str] = []

    def __call__(self, name: str, timeout: float) -> Optional[List[str]]:
        self.calls.append(name)
        return list(self.table[name]) if self.table.get(name) else None


def env_from_case(case: dict) -> FakeEnvironment:
    return FakeEnvironment(env=case.get("env"), files=case.get("files"), hostname=case.get("hostname"))


@pytest.fixture
def fake_transport():
    return FakeTransport
