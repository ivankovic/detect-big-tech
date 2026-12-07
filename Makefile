PYTHON ?= python3
VENV   ?= .venv
PY      = $(VENV)/bin/python

.PHONY: all gen check test links bench clean

all: gen test

$(PY):
	$(PYTHON) -m venv $(VENV)
	$(PY) -m pip install -q -e 'python[test]'

gen:            ## regenerate rule tables, docs/rules.md and synthetic fixtures
	$(PYTHON) tools/gen.py

check:          ## fail if generated files are stale
	$(PYTHON) tools/gen.py --check

test: check $(PY)
	$(PY) -m pytest python/tests

links:          ## verify every citation URL resolves
	$(PYTHON) tools/check_links.py --quiet

bench: $(PY)
	$(PY) -c "import timeit, bigtechdetector as b; n=5000; print(f'passive detect(): {timeit.timeit(b.detect, number=n)/n*1e6:.1f} us')"

clean:
	rm -rf $(VENV) python/build python/src/*.egg-info .pytest_cache python/.pytest_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
