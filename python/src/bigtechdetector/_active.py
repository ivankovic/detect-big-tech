"""Active probes (docs/spec.md §7).

* Cloud probes: plain HTTP to IP-literal link-local metadata services.
* Corporate probes: HTTPS to a company's own endpoint (certificate and host name verified
  against the system trust store), or DNS lookups of names that exist only inside the
  company's network, checked against a control name to rule out resolvers that answer
  for nonexistent domains.

http.client is used directly so that no proxy (HTTP_PROXY, system settings) is ever
consulted. Every probe runs in a daemon thread and the whole active phase has a deadline,
so a hung DNS lookup can neither stall detect() nor delay interpreter exit.
"""
from __future__ import annotations

import threading
import time
from typing import Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

MAX_BODY = 64 * 1024
_WS = " \t\n\r\v\f"  # ASCII whitespace only, as everywhere in the spec


class Response(NamedTuple):
    status: int
    headers: Mapping[str, str]  # lower-cased names
    body: str


# (method, url, headers, timeout_seconds) -> Response, or None on any failure (incl. TLS errors).
Transport = Callable[[str, str, Mapping[str, str], float], Optional[Response]]
# (name, timeout_seconds) -> list of addresses, or None if the name does not resolve.
Resolver = Callable[[str, float], Optional[List[str]]]


def http_transport(method: str, url: str, headers: Mapping[str, str], timeout: float) -> Optional[Response]:
    import http.client  # imported lazily: passive detection never loads networking code
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn: Optional[http.client.HTTPConnection] = None
    try:
        if parts.scheme == "https":
            import ssl

            # Full verification: system trust store, certificate chain and host name.
            conn = http.client.HTTPSConnection(parts.hostname, port or 443, timeout=timeout,
                                               context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(parts.hostname, port or 80, timeout=timeout)
        conn.request(method, path, headers=dict(headers))
        resp = conn.getresponse()
        body = resp.read(MAX_BODY)
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return Response(resp.status, hdrs, body.decode("utf-8", errors="replace"))
    except (OSError, http.client.HTTPException, ValueError):  # ssl.SSLError is an OSError
        return None
    finally:
        if conn is not None:
            conn.close()


def dns_resolver(name: str, timeout: float) -> Optional[List[str]]:
    """Resolve with the system resolver. getaddrinfo has no timeout; the caller's deadline bounds it."""
    import socket

    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return None
    addrs = sorted({info[4][0] for info in infos})
    return addrs or None


def _parallel(jobs: Sequence[Tuple[str, Callable[[], Optional[str]]]], deadline: float) -> Dict[str, str]:
    """Run jobs in daemon threads; return {key: result} for jobs that finished with a result by `deadline`."""
    results: Dict[str, str] = {}
    lock = threading.Lock()

    def runner(key: str, fn: Callable[[], Optional[str]]) -> None:
        try:
            value = fn()
        except Exception:  # a probe failing in any way is simply a non-match (spec §7)
            return
        if value is not None:
            with lock:
                results[key] = value

    threads = []
    for key, fn in jobs:
        t = threading.Thread(target=runner, args=(key, fn), name=f"bigtechdetector-{key}", daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))
    with lock:
        return dict(results)


def run_http_probe(spec: Mapping, transport: Transport, timeout: float) -> Optional[str]:
    """Evaluate one rule's `http` block. Returns evidence on success, else None."""
    headers: Dict[str, str] = dict(spec.get("headers") or {})
    r = transport(spec["method"], spec["url"], headers, timeout)
    if r is None:
        return None
    expect_status = spec.get("expect_status")
    if expect_status is not None and r.status != expect_status:
        return None
    eh = spec.get("expect_header")
    if eh:
        got = {k.lower(): v for k, v in r.headers.items()}.get(eh["name"].lower())
        if got is None or got.strip(_WS) != eh["value"]:
            return None
    prefix = spec.get("expect_body_prefix")
    if prefix and not r.body.strip(_WS).startswith(prefix):
        return None
    contains = spec.get("expect_body_contains")
    if contains and contains not in r.body:
        return None
    return f"{spec['method']} {spec['url']} -> {r.status}"


# Kept for callers of the 0.1 API.
run_probe = run_http_probe


def run_dns_probe(spec: Mapping, resolver: Resolver, timeout: float) -> Optional[str]:
    """Evaluate one rule's `dns` block: some name resolves and the control name does not."""
    names = list(spec["names"])
    deadline = time.monotonic() + timeout
    jobs = [(n, (lambda n=n: "yes" if resolver(n, timeout) else None)) for n in names + [spec["control"]]]
    resolved = _parallel(jobs, deadline)
    if spec["control"] in resolved:
        return None  # the resolver invents answers (NXDOMAIN hijacking): the probe proves nothing
    for n in names:
        if n in resolved:
            return f"DNS {n} resolves"
    return None


def make_prober(transport: Optional[Transport], resolver: Optional[Resolver], timeout: float):
    tr = transport or http_transport
    res = resolver or dns_resolver

    def probe(rules: Sequence) -> Dict[str, str]:
        # One request per probe; DNS probes do their lookups in parallel. Leave room for
        # name resolution before an HTTPS connect, plus thread start-up.
        deadline = time.monotonic() + 2 * timeout + 0.25
        jobs = []
        for r in rules:
            if r.dns is not None:
                jobs.append((r.id, (lambda r=r: run_dns_probe(r.dns, res, timeout))))
            else:
                jobs.append((r.id, (lambda r=r: run_http_probe(r.http, tr, timeout))))
        return _parallel(jobs, deadline)

    return probe
