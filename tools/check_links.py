#!/usr/bin/env python3
"""Check that every reference URL in spec/rules.generated.json still resolves.

    python3 tools/check_links.py            # all URLs
    python3 tools/check_links.py --quiet    # only print failures

Run weekly in CI (see .github/workflows/links.yml): documentation moves, and a rule
whose citation has rotted needs re-verification, not just a new URL.
Standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WARN: list[str] = []
UA = "Mozilla/5.0 (compatible; bigtechdetector-linkcheck; +https://github.com/)"


def check(url: str) -> tuple[str, str | None]:
    for method in ("HEAD", "GET"):  # some sites reject HEAD
        req = urllib.request.Request(url, method=method, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                if resp.status < 400:
                    return url, None
        except urllib.error.HTTPError as e:
            if method == "GET":
                if e.code in (403, 429):  # bot protection (e.g. tesla.com): not evidence of rot
                    WARN.append(f"{url} (HTTP {e.code}, bot-blocked?)")
                    return url, None
                return url, f"HTTP {e.code}"
        except Exception as e:  # noqa: BLE001 - report every failure kind
            if method == "GET":
                return url, f"{type(e).__name__}: {e}"
    return url, "unreachable"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    flat = json.loads((ROOT / "spec" / "rules.generated.json").read_text(encoding="utf-8"))
    urls = sorted({u for r in flat["rules"] for u in r["references"]} |
                  {c["homepage"] for c in flat["companies"].values()})
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(check, urls))
    bad = [(u, err) for u, err in results if err]
    for u, err in results:
        if err or not args.quiet:
            print(f"{'FAIL' if err else 'ok  '} {u}" + (f"  ({err})" if err else ""))
    for w in WARN:
        print(f"warn {w}")
    print(f"{len(urls) - len(bad)}/{len(urls)} reference URLs OK ({len(WARN)} unverifiable)", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
