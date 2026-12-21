#!/usr/bin/env python3
"""Checks the guarantees of docs/spec.md §1 at the system-call level, for every language.

    python3 tools/strace_check.py NAME=COMMAND [NAME=COMMAND ...]

Each COMMAND is a language's selfcheck program (tools/selfcheck.py, go/internal/selfcheck,
rust/examples/selfcheck.rs), which calls the library's detect() and prints the result. Each is
run under strace(1) (Linux only) in passive mode with several option sets. It must not:

* create a socket, or call any other network system call (DNS included);
* open any file for writing, or create, remove, rename, link or truncate anything;
* start another program.

The rule is the same for an interpreter: whatever the process does counts. Exits 1 on a violation.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import tempfile

OPTION_SETS = [[], ["--public-cloud"], ["--public-cloud", "--min-confidence", "low"], ["--min-confidence", "high"]]
FORBIDDEN = ("%network,creat,mkdir,mkdirat,unlink,unlinkat,rmdir,rename,renameat,renameat2,link,linkat,"
             "symlink,symlinkat,truncate,ftruncate,chmod,fchmod,fchmodat,chown,fchown,lchown,fchownat,mknod,mknodat")
WRITE_FLAGS = re.compile(r"O_(WRONLY|RDWR|CREAT|TRUNC|APPEND)")


def check(name: str, command: list[str], options: list[str]) -> list[str]:
    with tempfile.TemporaryDirectory(prefix="btd-strace-") as tmp:
        log = os.path.join(tmp, "trace")
        trace = f"trace={FORBIDDEN},open,openat,openat2,execve,execveat"
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        # -ff: one log per thread, so calls are never split into "unfinished"/"resumed" halves.
        proc = subprocess.run(["strace", "-f", "-ff", "-qq", "-o", log, "-e", trace, *command, *options],
                              env=env, capture_output=True, text=True)
        if proc.returncode not in (0, 1):
            return [f"{name} {options}: exit status {proc.returncode}: {proc.stderr.strip()[-300:]}"]
        calls: list[str] = []
        for f in sorted(os.listdir(tmp)):
            with open(os.path.join(tmp, f), encoding="utf-8", errors="replace") as fh:
                calls += fh.read().splitlines()
    problems, execs = [], 0
    for call in calls:
        m = re.match(r"(\w+)\(", call)
        if not m:
            if not call.startswith(("+++", "---")):
                problems.append(f"unparsed strace line: {call}")
            continue
        fn = m.group(1)
        if fn in ("execve", "execveat"):
            execs += 1
            if execs > 1:
                problems.append(f"started a program: {call}")
        elif fn in ("open", "openat", "openat2"):
            if WRITE_FLAGS.search(call):
                problems.append(f"opened for writing: {call}")
        else:
            problems.append(f"forbidden system call: {call}")
    return [f"{name} {' '.join(options) or '(defaults)'}: {p}" for p in problems]


def main() -> int:
    if len(sys.argv) < 2 or not sys.platform.startswith("linux"):
        print(__doc__, file=sys.stderr)
        return 2
    problems = []
    for spec in sys.argv[1:]:
        name, _, command = spec.partition("=")
        for options in OPTION_SETS:
            problems += check(name, shlex.split(command), options)
        print(f"{name}: checked {len(OPTION_SETS)} option sets")
    for p in problems:
        print(p)
    print("guarantees hold" if not problems else f"{len(problems)} violation(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
