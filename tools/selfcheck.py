#!/usr/bin/env python3
"""Runs detection on this machine and prints the result in a fixed text form.

    python3 tools/selfcheck.py [--public-cloud] [--active] [--min-confidence LEVEL]

Not part of the library. Every language has the same small program (go/internal/selfcheck,
rust/examples/selfcheck.rs); tools/strace_check.py traces them, and CI compares their output
on real machines. Exit status: 0 if Big Tech, else 1.
"""
from __future__ import annotations

import sys

from bigtechdetector import detect


def main(argv: list[str]) -> int:
    opts = {"public_cloud": False, "active": False, "min_confidence": "medium"}
    args = iter(argv)
    for a in args:
        if a == "--public-cloud":
            opts["public_cloud"] = True
        elif a == "--active":
            opts["active"] = True
        elif a == "--min-confidence":
            opts["min_confidence"] = next(args)
        else:
            print(f"unknown argument {a}", file=sys.stderr)
            return 2
    r = detect(**opts)
    print(f"company: {r.company or 'none'}")
    print(f"public_cloud: {str(r.is_public_cloud).lower()}")
    print(f"mode: {r.mode}")
    for m in r.matches:
        print(f"match: {m.rule_id} {m.kind} {m.confidence} {m.evidence}")
    return 0 if r else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
