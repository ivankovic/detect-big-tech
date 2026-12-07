"""Detect whether code runs on Big Tech infrastructure — as a cloud customer or inside the company.

    import bigtechdetector
    where = bigtechdetector.detect()                 # passive: no network, no writes
    if where:
        print(where.company)                         # e.g. 'google': this is Google's own machine

    where = bigtechdetector.detect(public_cloud=True)  # also count running on AWS/GCP/Azure/... as a customer
    where.is_public_cloud
    where = bigtechdetector.detect(active=True)      # also probe company networks and endpoints

See https://github.com/OWNER/detect-big-tech and docs/spec.md for the exact semantics.
"""
from __future__ import annotations

from typing import Optional

from ._active import Resolver, Response, Transport
from ._engine import (
    Detection,
    Environment,
    FakeEnvironment,
    Match,
    SystemEnvironment,
    evaluate as _evaluate,
)
from ._rules import COMPANIES, RULES, SCHEMA_VERSION

__all__ = [
    "detect", "Detection", "Match", "Environment", "SystemEnvironment", "FakeEnvironment",
    "Response", "Transport", "Resolver", "COMPANIES", "RULES", "SCHEMA_VERSION", "__version__",
]
__version__ = "0.1.0"


def detect(
    *,
    public_cloud: bool = False,
    active: bool = False,
    min_confidence: str = "medium",
    timeout: float = 1.0,
    environment: Optional[Environment] = None,
    transport: Optional[Transport] = None,
    resolver: Optional[Resolver] = None,
) -> Detection:
    """Detect Big Tech infrastructure.

    public_cloud:    also detect running on a Big Tech public cloud as a customer (default False:
                     only the companies' own machines and networks count).
    active:          also send network probes (default False: passive mode sends no network
                     traffic and writes nothing). Corporate probes (HTTPS to company endpoints,
                     DNS lookups of internal-only names) leave the machine; cloud metadata probes
                     (link-local HTTP) run only with public_cloud=True. A high-confidence passive
                     match skips the probes of its kind (corporate or cloud), which could not
                     change the result. Detection.mode is "active" only if a probe was sent.
    min_confidence:  "high", "medium" (default) or "low". Rules below it are not evaluated.
    timeout:         per-request timeout in seconds for active probes; the whole active phase
                     is bounded by about twice this.
    environment:     override where signals are read from (e.g. FakeEnvironment in tests).
    transport:       override the HTTP client used by active probes (tests).
    resolver:        override the DNS resolver used by active probes (tests).
    """
    prober = None
    if active:
        from ._active import make_prober

        prober = make_prober(transport, resolver, timeout)
    return _evaluate(active=active, public_cloud=public_cloud, min_confidence=min_confidence, environment=environment, probe=prober)
