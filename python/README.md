# bigtechdetector (Python)

Detect whether code runs on Big Tech infrastructure, as a cloud customer or inside the company.

```python
import bigtechdetector
where = bigtechdetector.detect()            # passive: no network, no writes
where = bigtechdetector.detect(active=True) # also asks link-local metadata services
```

Python ≥ 3.9, no dependencies. Documentation, rule citations and the other languages:
see the [project README](https://github.com/OWNER/detect-big-tech#readme). MIT licensed.
