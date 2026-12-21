# Big Tech Detector

Quickly check if your code is being run on Big Tech machines.

Why?

* Telemetry - Applying for a job at Amazon? Tell them how many of their engineers already use your
  tool.
* License compliance - Enforce your license automatically in code. Especially if you use a more
  esoteric license that Big Tech simply cannot comply with, like the Cooperative Nonviolent Public
  License (Software may only be used by worker cooperatives) or the JSON License (Cannot use
  Software for Evil).

Example:

```python
import bigtechdetector

# Passive: read-only, no network traffic, no file writing...
where = bigtechdetector.detect()
if where:
    print(where.company)              # 'google' ← this is Google's own machine or network

# Active: pings network hosts known to exist only inside specific corporate networks...
where = bigtechdetector.detect(active=True)
if where:
    print(where.company)              # 'microsoft' ← this is MicroSoft's own machine or network

# This will also detect customers that run on BigTech public clouds GCP, AWS, etc...
# This could be a customer, and not the cloud provider itself.
where = bigtechdetector.detect(public_cloud=True)
where.company                         # 'amazon'
where.is_public_cloud                 # True
```

Available in Python, Go and Rust.

**[How to use it in each language](docs/usage.md)**: installation, every option, the result,
and testing your own code with a fake environment.

## How Does It Work?

There are two ways to detect what environment code is running in:

*  Passive - Only reading information accessible to every binary, without modifying the state of the
   machine in any way.
*  Active - Gather more information, but possibly in a way that will change the state of the
   machine. Commonly, this would involve network requests to known hostnames. It is not a huge
   action, but it would for example be obvious to any packet capture. Ideally, as safe operations as
   possible must be used: DNS lookups, ICMP Echo requests or HTTP GET requests. Operations that are
   guaranteed to modify the state of the system (file writes, HTTP POST) are NOT allowed.

## Where Do The Rules Come From?

The companies provide the information in their documentation, or third party detectors (e.g.
cloud-init, systemd) document it, and occassionally they let pieces of information slip, e.g.
hostnames, in the code they open source.

**ONLY PUBLICLY ACCESSIBLE INFORMATION IS USED**.

Please don't file Issues suggesting any method based on internal knowledge. Each method *MUST* have
a citation pointing to the URL where it is disclosed.

However, _accidentally_ public information, or information the companies wish wasn't public is fair
game.

## Inside The Company Vs. Public Cloud Customer

By default only machines **inside** the company count. Many of these signals are the very
checks the companies use in their own published code.

Every company also has generic signals: corporate DNS search domains, the Kerberos realm, a
fully qualified host name in the company's domain, and (opt-in, low confidence) the domain of
the global git e-mail.

With `public_cloud=True`, running on a company's infrastructure **as a customer** counts too:
a VM, serverless function, container service, or hosted CI runner. Then `where.is_public_cloud`
is `True`, and `active=True` also asks the cloud's link-local metadata service.

`where.company` is a single company. Being inside a company outranks being its cloud customer,
so an Amazon engineer's VM on Google Cloud reports `company='amazon', is_public_cloud=True`.
Every individual signal stays available in `where.matches`, whose `kind` is `corporate` or
`cloud`, and whose `platform` names the cloud (`gcp`, `aws`, `azure`, `oci`, `github`, …).

## Companies

Supported companies: Meta (Facebook), Apple, Amazon, Netflix, Google, and many others...

Detected public cloud platforms:

*  Google Cloud
   *  Compute Engine
   *  Cloud Run (services and jobs)
   *  App Engine
*  Amazon Web Services
   *  EC2 (Nitro, Xen, bare metal)
   *  Lambda
   *  ECS / Fargate
   *  CodeBuild
*  Microsoft Azure
   *  Virtual Machines
   *  App Service / Functions
   *  Container Apps
   *  Azure Pipelines (low confidence, off by default)
*  GitHub (Microsoft)
   *  GitHub-hosted Actions runners
   *  Codespaces
*  Oracle Cloud Infrastructure
*  IBM Cloud Code Engine
*  Apple Xcode Cloud
*  Alibaba Cloud ECS
*  Huawei Cloud
*  Samsung Cloud Platform
*  Heroku (Salesforce; only when the app enabled runtime dyno metadata)

The full list, with every signal and its citations, is in **[docs/rules.md](docs/rules.md)**.

## Testing your own code

Pass a fake environment to see how your application behaves on any platform:

```python
from bigtechdetector import FakeEnvironment, detect

aws_lambda = FakeEnvironment(env={"AWS_LAMBDA_FUNCTION_NAME": "my-fn"})
where = detect(environment=aws_lambda, public_cloud=True)
assert where.company == "amazon" and where.is_public_cloud
```

## Limits

Detection is a heuristic built from documented signals. It can be fooled by anyone who
controls the environment (set an env var, edit `/etc/resolv.conf`, etc.) and companies can easily
deploy countermeasures.

Additionally, the library can have both false positives and false negatives. Use at your own risk.
Where possible, the library is designed to not report anything rather than report the wrong company,
in other words it favours false negatives.

**This is not a security library**. This is a telemetry and compliance library. **DO NOT USE FOR
SECURITY CRITICAL CODE**.

## License

[MIT](LICENSE)

## Commercial License

Not available. MIT only.
