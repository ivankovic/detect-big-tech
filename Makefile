PYTHON ?= python3
VENV   ?= .venv
PY      = $(VENV)/bin/python
GO     ?= go
CARGO  ?= cargo

.PHONY: all gen check test test-python test-go test-rust lint diff strace links bench clean

all: gen test

$(PY):
	$(PYTHON) -m venv $(VENV)
	$(PY) -m pip install -q -e 'python[test]'

gen:            ## regenerate rule tables, docs/rules.md and synthetic fixtures
	$(PYTHON) tools/gen.py

check:          ## fail if generated files are stale
	$(PYTHON) tools/gen.py --check

test: check test-python test-go test-rust   ## every language, against the same fixtures

test-python: $(PY)
	$(PY) -m pytest python/tests

test-go:
	cd go && $(GO) vet ./... && $(GO) test -race ./...

test-rust:
	cd rust && $(CARGO) test -q && $(CARGO) test -q --no-default-features

lint:           ## formatting and lints for Go and Rust
	test -z "$$(gofmt -l go)" || { gofmt -l go; exit 1; }
	cd rust && $(CARGO) fmt --check
	cd rust && $(CARGO) clippy -q --all-targets -- -D warnings
	cd rust && $(CARGO) clippy -q --all-targets --no-default-features -- -D warnings

diff: $(PY)     ## random environments through every language; results must be identical
	$(PY) tools/differential.py --cases 20000

strace: $(PY)   ## Linux: passive detection makes no network calls, writes nothing, starts nothing
	cd go && $(GO) build -o ../.build/selfcheck-go ./internal/selfcheck
	cd rust && $(CARGO) build -q --release --example selfcheck
	$(PYTHON) tools/strace_check.py "python=$(PY) -B tools/selfcheck.py" \
		go=.build/selfcheck-go rust=rust/target/release/examples/selfcheck

links:          ## verify every citation URL resolves
	$(PYTHON) tools/check_links.py --quiet

bench: $(PY)
	$(PY) -c "import timeit, bigtechdetector as b; n=5000; print(f'python passive detect(): {timeit.timeit(b.detect, number=n)/n*1e6:.1f} us')"
	cd go && $(GO) test -run '^$$' -bench BenchmarkDetect -benchtime 5000x . | grep Benchmark

clean:
	rm -rf $(VENV) python/build python/src/*.egg-info .pytest_cache python/.pytest_cache .build rust/target
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
