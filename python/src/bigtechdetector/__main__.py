"""Command line: python -m bigtechdetector [--public-cloud] [--active] [--json] [--min-confidence LEVEL]"""
from __future__ import annotations

import argparse
import json
import sys

from . import detect


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="bigtechdetector", description="Detect Big Tech infrastructure.")
    ap.add_argument("--public-cloud", action="store_true",
                    help="also detect running on a Big Tech public cloud as a customer")
    ap.add_argument("--active", action="store_true",
                    help="also send network probes: company endpoints and internal DNS names; "
                         "with --public-cloud also link-local cloud metadata services")
    ap.add_argument("--json", action="store_true", help="print the full result as JSON")
    ap.add_argument("--min-confidence", default="medium", choices=("high", "medium", "low"))
    ap.add_argument("--timeout", type=float, default=1.0, help="active probe timeout in seconds")
    args = ap.parse_args(argv)
    result = detect(public_cloud=args.public_cloud, active=args.active, min_confidence=args.min_confidence, timeout=args.timeout)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(result)
        for m in result.matches:
            print(f"  [{m.confidence}] {m.rule_id}: {m.evidence}")
    return 0 if result else 1


if __name__ == "__main__":
    sys.exit(main())
