# Security and privacy

## Guarantees

In passive mode (the default) the library makes **no network requests** (DNS included),
**writes nothing**, **starts no processes** and needs **no privileges**. Active mode leaves the
machine, except for probes made unnecessary by a high-confidence passive match of the same kind: it sends DNS queries for a few company-internal names and HTTPS requests (certificate
verified) to a few company endpoints, and, with `public_cloud=True`, plain HTTP requests to
link-local cloud metadata addresses. It bypasses any configured proxy and sends no credentials,
cookies or data about the machine. Anyone observing the network (the DNS resolver, the
endpoint's owner) can see that the probes were made.

Results contain company ids and rule patterns, never the raw values read from the machine. The exact contract is in [docs/spec.md](docs/spec.md) §1, and the test suite enforces it.

A violation of any of these guarantees is a security bug.

## Reporting

Please report vulnerabilities privately through GitHub's "Report a vulnerability" (Security
Advisories) on this repository rather than in a public issue.

## Not a security boundary

Detection results are heuristics that anyone controlling the environment can spoof. Do not use
them to authorize access.
