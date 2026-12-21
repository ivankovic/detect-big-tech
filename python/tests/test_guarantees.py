"""The passive-mode promises, checked against the REAL machine running the tests:
no network (not even DNS), no writes, no subprocesses, no exceptions."""
from __future__ import annotations

import builtins
import os
import socket
import subprocess

import pytest

import bigtechdetector
from bigtechdetector import SystemEnvironment, detect
from bigtechdetector._engine import COMPILED, _Sources


@pytest.fixture
def sandbox(monkeypatch):
    """Make every network, write and process-spawning primitive explode."""
    def boom(name):
        def f(*a, **k):
            raise AssertionError(f"passive detection called {name}")
        return f

    for name in ("connect", "connect_ex", "sendto", "send", "sendall", "bind"):
        monkeypatch.setattr(socket.socket, name, boom(f"socket.{name}"))
    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr", "getfqdn",
                 "create_connection", "getnameinfo"):
        monkeypatch.setattr(socket, name, boom(f"socket.{name}"))
    monkeypatch.setattr(subprocess, "Popen", boom("subprocess.Popen"))
    for name in ("system", "popen", "fork", "remove", "unlink", "rename", "replace", "mkdir", "makedirs",
                 "rmdir", "write", "truncate", "ftruncate", "symlink", "link", "chmod", "utime"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, boom(f"os.{name}"))

    real_open = os.open
    write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

    def guarded_os_open(path, flags, *a, **k):
        if flags & write_flags:
            raise AssertionError(f"passive detection opened {path!r} for writing")
        return real_open(path, flags, *a, **k)

    monkeypatch.setattr(os, "open", guarded_os_open)

    real_builtin_open = builtins.open

    def guarded_open(file, mode="r", *a, **k):
        if any(c in mode for c in "wax+"):
            raise AssertionError(f"passive detection opened {file!r} with mode {mode!r}")
        return real_builtin_open(file, mode, *a, **k)

    monkeypatch.setattr(builtins, "open", guarded_open)


@pytest.mark.parametrize("min_confidence", ["high", "medium", "low"])
def test_passive_on_real_machine_respects_guarantees(sandbox, min_confidence):
    result = detect(public_cloud=True, min_confidence=min_confidence)
    assert result.mode == "passive"
    assert isinstance(result.is_big_tech, bool)


def test_every_source_reads_safely_on_real_machine(sandbox):
    sources = _Sources(SystemEnvironment())
    for rule in COMPILED:
        for cond in rule.when:
            assert isinstance(sources.get(cond.source), tuple)


def test_sandbox_actually_catches_network(sandbox):
    with pytest.raises(AssertionError):
        socket.getaddrinfo("example.com", 80)
    with pytest.raises(AssertionError):
        open(os.devnull, "w")


def test_files_read_are_only_the_documented_ones(monkeypatch, tmp_path):
    seen = []
    real = SystemEnvironment.read_file
    monkeypatch.setattr(SystemEnvironment, "read_file", lambda self, p: (seen.append(p), real(self, p))[1])
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    detect(public_cloud=True, min_confidence="low")
    allowed_prefixes = ("/sys/class/dmi/id/", "/sys/hypervisor/uuid", "/etc/resolv.conf", "/etc/krb5.conf",
                        str(tmp_path) + "/.gitconfig", str(tmp_path) + "/.config/git/config")
    assert seen, "expected some reads"
    assert all(p.startswith(allowed_prefixes) for p in seen), seen
    assert len(seen) == len(set(seen)), "each source must be read at most once"


def test_git_config_not_opened_at_default_confidence(monkeypatch, tmp_path):
    seen = []
    real = SystemEnvironment.read_file
    monkeypatch.setattr(SystemEnvironment, "read_file", lambda self, p: (seen.append(p), real(self, p))[1])
    monkeypatch.setenv("HOME", str(tmp_path))
    detect()
    assert not [p for p in seen if "git" in p]


def test_unreadable_and_odd_files_never_raise(tmp_path):
    env = SystemEnvironment()
    assert env.read_file(str(tmp_path / "missing")) is None
    assert env.read_file(str(tmp_path)) is None  # a directory
    assert env.read_file("") is None
    assert env.read_file("bad\x00path") is None
    big = tmp_path / "big"
    big.write_bytes(b"\xff" * (200 * 1024))
    data = env.read_file(str(big))
    assert data is not None and len(data) == 64 * 1024  # capped, invalid UTF-8 replaced


def test_passive_detection_never_loads_networking_modules():
    code = (
        "import sys, bigtechdetector; bigtechdetector.detect(public_cloud=True, min_confidence='low'); "
        "bad = sorted(m for m in ('http.client', 'urllib.request', 'urllib.parse', 'ssl', "
        "'concurrent.futures.thread') if m in sys.modules); print(bad); sys.exit(1 if bad else 0)"
    )
    import sys

    real_run = subprocess.run  # not sandboxed in this test
    proc = real_run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                    env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)})
    assert proc.returncode == 0, proc.stdout + proc.stderr
