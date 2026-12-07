"""Passive detection engine. Implements docs/spec.md sections 3-6."""
from __future__ import annotations

import os
import socket
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ._rules import COMPANIES, RULES

MAX_READ = 64 * 1024
CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}
_TRIM = " \t\r\n\v\f\x00"


# --------------------------------------------------------------------------- environment


class Environment:
    """Where detection reads from. Subclass (or use FakeEnvironment) to test code that uses detect()."""

    def getenv(self, name: str) -> Optional[str]:
        raise NotImplementedError

    def read_file(self, path: str) -> Optional[str]:
        """Return up to 64 KiB of an absolute path's contents, or None if unreadable. Never raises."""
        raise NotImplementedError

    def hostname(self) -> Optional[str]:
        raise NotImplementedError

    def exists(self, path: str) -> bool:
        """Whether a path exists (file, directory, ...). Never raises."""
        raise NotImplementedError

    def is_executable(self, path: str) -> bool:
        """Whether a path is an executable regular file. Never raises."""
        raise NotImplementedError

    #: Separator of the PATH environment variable.
    path_separator = ":"

    def executable_suffixes(self) -> Tuple[str, ...]:
        """Suffixes tried when looking up executables on PATH (Windows: PATHEXT)."""
        return ("",)


class SystemEnvironment(Environment):
    """The real machine: os.environ, read-only file access, gethostname(). No network, no writes."""

    def getenv(self, name: str) -> Optional[str]:
        return os.environ.get(name)

    def read_file(self, path: str) -> Optional[str]:
        try:
            # O_RDONLY only. os.open avoids any buffering object that could ever write.
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0))
        except (OSError, ValueError):
            return None
        try:
            chunks = []
            remaining = MAX_READ
            while remaining > 0:
                chunk = os.read(fd, remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace")
        except OSError:
            return None
        finally:
            os.close(fd)

    def hostname(self) -> Optional[str]:
        try:
            return socket.gethostname()  # a syscall (uname/gethostname); never a DNS query
        except OSError:
            return None

    def exists(self, path: str) -> bool:
        try:
            os.stat(path)  # metadata only; the file is not opened
            return True
        except (OSError, ValueError):
            return False

    def is_executable(self, path: str) -> bool:
        try:
            return os.path.isfile(path) and os.access(path, os.X_OK)
        except (OSError, ValueError):
            return False

    path_separator = os.pathsep

    def executable_suffixes(self) -> Tuple[str, ...]:
        if os.name != "nt":
            return ("",)
        exts = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD")
        return ("",) + tuple(e for e in exts.split(";") if e)


class FakeEnvironment(Environment):
    """A fully controlled environment, for tests of this library and of code that calls detect()."""

    def __init__(
        self,
        env: Optional[Mapping[str, str]] = None,
        files: Optional[Mapping[str, str]] = None,
        hostname: Optional[str] = None,
    ) -> None:
        self.env = dict(env or {})
        self.files = dict(files or {})
        self._hostname = hostname
        self.reads: List[str] = []

    def getenv(self, name: str) -> Optional[str]:
        return self.env.get(name)

    def read_file(self, path: str) -> Optional[str]:
        self.reads.append(path)
        data = self.files.get(path)
        return None if data is None else data[:MAX_READ]

    def hostname(self) -> Optional[str]:
        return self._hostname

    def exists(self, path: str) -> bool:
        return path in self.files

    def is_executable(self, path: str) -> bool:
        return path in self.files


# --------------------------------------------------------------------------- parsers (spec §3)


def _ascii_lower(s: str) -> str:
    # Spec: ASCII-only case folding so every language agrees.
    return s.translate(_ASCII_LOWER)


_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def _norm_domain(s: str) -> str:
    s = _ascii_lower(s.strip(_TRIM))
    return s[:-1] if s.endswith(".") else s


def _is_comment(line: str) -> bool:
    return line.startswith("#") or line.startswith(";")


def parse_resolv_conf(text: str) -> List[str]:
    out: List[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or _is_comment(line):
            continue
        tokens = line.split()
        if tokens[0] in ("search", "domain"):
            out.extend(d for d in (_norm_domain(t) for t in tokens[1:]) if d)
    return out


def parse_krb5_default_realm(text: str) -> Optional[str]:
    section = None
    realm = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or _is_comment(line):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if section != "libdefaults" or "=" not in line:
            continue
        key, _, value = line.partition("=")
        if key.strip() == "default_realm":
            value = value.strip()
            if value and realm is None:  # krb5 uses the first definition
                realm = value
    return realm


def parse_git_user_email(text: str) -> Optional[str]:
    section = None
    email = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or _is_comment(line):
            continue
        if line.startswith("["):
            end = line.find("]")
            if end < 0:
                section = None
                continue
            header = line[1:end].strip()
            # [user] or [user "sub"]: only the plain [user] section holds user.email.
            section = _ascii_lower(header) if '"' not in header and " " not in header else None
            line = line[end + 1:].strip()
            if not line or _is_comment(line):
                continue
        if section != "user" or "=" not in line:
            continue
        key, _, value = line.partition("=")
        if _ascii_lower(key.strip()) != "email":
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        email = value.strip()  # later definitions override earlier ones
    return email


def _email_domain(email: Optional[str]) -> Optional[str]:
    if not email or "@" not in email:
        return None
    dom = _norm_domain(email.rsplit("@", 1)[1])
    return dom or None


# --------------------------------------------------------------------------- source reading


class _Sources:
    """Reads each source at most once per detect() call (spec §3)."""

    __slots__ = ("env", "cache")

    def __init__(self, env: Environment) -> None:
        self.env = env
        self.cache: Dict[str, Tuple[str, ...]] = {}

    def home(self) -> Optional[str]:
        return self.env.getenv("HOME") or self.env.getenv("USERPROFILE") or None

    def _path(self, path: str) -> Optional[str]:
        if path.startswith("~/"):
            home = self.home()
            if not home:
                return None
            return home.rstrip("/\\") + path[1:]
        return path

    def _read(self, path: str) -> Optional[str]:
        p = self._path(path)
        return None if p is None else self.env.read_file(p)

    def _find_executable(self, name: str) -> bool:
        path = self.env.getenv("PATH") or ""
        suffixes = self.env.executable_suffixes()
        for d in path.split(self.env.path_separator):
            if not (d.startswith("/") or (len(d) > 2 and d[1] == ":" and d[2] in "/\\")):
                continue  # empty or relative entries depend on the current directory: never look there
            base = d.rstrip("/\\") + "/" + name
            if any(self.env.is_executable(base + ext) for ext in suffixes):
                return True
        return False

    def get(self, source: str) -> Tuple[str, ...]:
        cached = self.cache.get(source)
        if cached is not None:
            return cached
        vals: Tuple[str, ...]
        if source.startswith("env:"):
            v = self.env.getenv(source[4:])
            vals = () if v is None else (v,)
        elif source.startswith("file:"):
            v = self._read(source[5:])
            vals = () if v is None else (v.strip(_TRIM),)
        elif source.startswith("path_exists:"):
            p = self._path(source[len("path_exists:"):])
            vals = ("exists",) if p is not None and self.env.exists(p) else ()
        elif source.startswith("executable:"):
            vals = ("found",) if self._find_executable(source[len("executable:"):]) else ()
        elif source == "hostname":
            v = self.env.hostname()
            d = _norm_domain(v) if v else ""
            vals = (d,) if d else ()
        elif source == "dns_search":
            v = self._read("/etc/resolv.conf")
            vals = tuple(parse_resolv_conf(v)) if v else ()
        elif source == "krb5_realm":
            v = self._read("/etc/krb5.conf")
            realm = parse_krb5_default_realm(v) if v else None
            vals = (realm,) if realm else ()
        elif source == "git_email_domain":
            xdg = self.env.getenv("XDG_CONFIG_HOME")
            paths = [(xdg.rstrip("/") + "/git/config") if xdg else "~/.config/git/config", "~/.gitconfig"]
            email = None
            for p in paths:
                text = self._read(p)
                if text:
                    email = parse_git_user_email(text) or email
            dom = _email_domain(email)
            vals = (dom,) if dom else ()
        else:  # pragma: no cover - rejected by tools/gen.py
            raise ValueError(f"unknown source {source!r}")
        self.cache[source] = vals
        return vals


# --------------------------------------------------------------------------- matching (spec §4)


def _matcher(match: str, ci: bool) -> Callable[[str, str], bool]:
    if match == "domain":
        def domain(value: str, pat: str) -> bool:
            v = _ascii_lower(value)
            return v == pat or v.endswith("." + pat)
        return domain
    fn = {
        "equals": lambda v, p: v == p,
        "prefix": lambda v, p: v.startswith(p),
        "suffix": lambda v, p: v.endswith(p),
        "contains": lambda v, p: p in v,
    }[match]
    if ci:
        return lambda v, p: fn(_ascii_lower(v), p)
    return fn


@dataclass(frozen=True)
class _Condition:
    source: str
    match: str
    patterns: Tuple[str, ...]  # pre-lowered when matching is case-insensitive
    shown: Tuple[str, ...]  # as written in the spec, for evidence
    test: Optional[Callable[[str, str], bool]] = field(compare=False, default=None)

    def evaluate(self, sources: _Sources) -> Optional[str]:
        """Return the evidence string if the condition holds, else None."""
        values = sources.get(self.source)
        if self.match == "present":
            return f"{self.source} present" if any(values) else None
        test = self.test
        for value in values:
            for pat, shown in zip(self.patterns, self.shown):
                if test(value, pat):  # type: ignore[misc]
                    return f"{self.source} {self.match} '{shown}'"
        return None


def _compile(cond: Mapping) -> _Condition:
    match = cond["match"]
    ci = bool(cond.get("case_insensitive")) or match == "domain"
    shown = tuple(cond.get("values", ()))
    pats = tuple(_ascii_lower(p) for p in shown) if ci else shown
    test = None if match == "present" else _matcher(match, ci)
    return _Condition(cond["source"], match, pats, shown, test)


# --------------------------------------------------------------------------- result types


@dataclass(frozen=True)
class Match:
    """One rule that fired."""

    rule_id: str
    company: str
    kind: str  # "cloud" (customer of the company's cloud) or "corporate" (the company's own machine/network)
    platform: Optional[str]
    service: Optional[str]
    confidence: str
    evidence: str
    references: Tuple[str, ...]

    @property
    def company_name(self) -> str:
        return COMPANIES[self.company]["name"]

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id, "company": self.company, "kind": self.kind,
            "platform": self.platform, "service": self.service, "confidence": self.confidence,
            "evidence": self.evidence, "references": list(self.references),
        }


@dataclass(frozen=True)
class Detection:
    """The result of detect(). Truthy when any Big Tech signal was found."""

    matches: Tuple[Match, ...]
    mode: str = "passive"

    @property
    def is_big_tech(self) -> bool:
        return bool(self.matches)

    def _best(self, kind: str) -> Optional[Match]:
        best: Optional[Match] = None
        for m in self.matches:
            if m.kind == kind and (best is None or CONFIDENCE_ORDER[m.confidence] > CONFIDENCE_ORDER[best.confidence]):
                best = m
        return best

    @property
    def company(self) -> Optional[str]:
        """The Big Tech company whose machine this is, else None.

        A corporate match (the company's own machine or network) takes precedence; otherwise the
        company running the public cloud you are on (only with detect(public_cloud=True)).
        """
        m = self._best("corporate") or self._best("cloud")
        return m.company if m else None

    @property
    def is_public_cloud(self) -> bool:
        """True if the code runs on a Big Tech public cloud as a customer (needs public_cloud=True)."""
        return any(m.kind == "cloud" for m in self.matches)

    def __bool__(self) -> bool:
        return self.is_big_tech

    def __str__(self) -> str:
        if not self.matches:
            return "not big tech"
        return f"{self.company} (public cloud)" if self.is_public_cloud else str(self.company)

    def to_dict(self) -> dict:
        return {
            "is_big_tech": self.is_big_tech, "company": self.company, "is_public_cloud": self.is_public_cloud,
            "mode": self.mode, "matches": [m.to_dict() for m in self.matches],
        }


# --------------------------------------------------------------------------- detect


@dataclass(frozen=True)
class _Rule:
    id: str
    company: str
    kind: str
    platform: Optional[str]
    service: Optional[str]
    confidence: str
    rank: int
    mode: str
    when: Tuple[_Condition, ...]
    http: Optional[Mapping]
    dns: Optional[Mapping]
    references: Tuple[str, ...]

    def to_match(self, evidence: str) -> Match:
        return Match(self.id, self.company, self.kind, self.platform, self.service,
                     self.confidence, evidence, self.references)


COMPILED: Tuple[_Rule, ...] = tuple(
    _Rule(
        id=r["id"], company=r["company"], kind=r["kind"], platform=r["platform"], service=r["service"],
        confidence=r["confidence"], rank=CONFIDENCE_ORDER[r["confidence"]], mode=r["mode"],
        when=tuple(_compile(c) for c in r.get("when", ())), http=r.get("http"), dns=r.get("dns"),
        references=tuple(r["references"]),
    )
    for r in RULES
)


def _passive_match(rule: _Rule, sources: _Sources) -> Optional[Match]:
    parts = []
    for cond in rule.when:
        ev = cond.evaluate(sources)
        if ev is None:
            return None
        parts.append(ev)
    return rule.to_match(" AND ".join(parts))


def evaluate(
    *,
    active: bool,
    public_cloud: bool,
    min_confidence: str,
    environment: Optional[Environment],
    probe: Optional[Callable[[Sequence[_Rule]], Dict[str, str]]],
) -> Detection:
    if min_confidence not in CONFIDENCE_ORDER:
        raise ValueError(f"min_confidence must be one of {tuple(CONFIDENCE_ORDER)}, not {min_confidence!r}")
    floor = CONFIDENCE_ORDER[min_confidence]
    sources = _Sources(environment if environment is not None else SystemEnvironment())
    # Public-cloud (customer) rules are opt-in. Corporate probes run whenever active=True.
    eligible = [r for r in COMPILED if r.rank >= floor and (public_cloud or r.kind != "cloud")]

    # Passive rules first. They are cheap and local, and decide whether probing is needed.
    passive: Dict[str, Match] = {}
    for rule in eligible:
        if rule.mode == "passive":
            m = _passive_match(rule, sources)
            if m is not None:
                passive[rule.id] = m

    # A high-confidence passive match settles its kind: a corporate one fixes the company, a cloud
    # one fixes is_public_cloud. Probes of a settled kind could not change the result, so they are
    # not sent. Probes of the other kind still run.
    settled = {m.kind for m in passive.values() if m.confidence == "high"}
    active_evidence: Dict[str, str] = {}
    probed = False
    if active:
        probes = [r for r in eligible if r.mode == "active" and r.kind not in settled]
        if probes and probe is not None:
            active_evidence = probe(probes)
            probed = True

    matches: List[Match] = []
    for rule in eligible:  # keep rule order
        if rule.id in passive:
            matches.append(passive[rule.id])
        elif rule.id in active_evidence:
            matches.append(rule.to_match(active_evidence[rule.id]))
    # "active" means probes were actually sent, not merely requested.
    return Detection(tuple(matches), "active" if probed else "passive")
