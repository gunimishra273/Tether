# Tether: task-bound contracts for AI coding agents
PY ?= python
.PHONY: audit install test lint lint-rules types types-check frozen contracts-check mypy ownership-check check serve mock sandbox-image demo bench dashboard dashboard-check fixtures baseline help

help:
	@echo "targets: audit install test lint lint-rules types types-check frozen contracts-check mypy ownership-check check serve mock sandbox-image demo bench dashboard dashboard-check fixtures baseline"

# Dependency advisories (needs network). Not part of `make check` so offline work still passes.
audit:
	cd dashboard && npm audit --audit-level=high
	$(PY) -m pip install -q pip-audit && $(PY) -m pip_audit --skip-editable

install:
	$(PY) -m pip install -e ".[dev]"
	cd dashboard && npm ci

test:
	$(PY) -m pytest -m "not docker and not live"

lint:
	$(PY) -m ruff check .

lint-rules:
	$(PY) scripts/lint_rules.py

types:
	$(PY) scripts/gen_ts_types.py

types-check:
	$(PY) scripts/gen_ts_types.py --check

frozen:
	$(PY) scripts/check_frozen.py

contracts-check:
	$(PY) scripts/gen_contracts_doc.py --check
	$(PY) scripts/make_fixtures.py --check

mypy:
	python -m mypy --platform linux tether scripts
	python -m mypy --platform win32 tether scripts

dashboard-check:
	cd dashboard && npm test && npm run typecheck && npm run build

# Check that the committed WP7 benchmark corpus remains within its declared ownership.
ownership-check:
	@printf '%s\n' Makefile .github/workflows/ci.yml | $(PY) scripts/check_ownership.py --wp WP0 --paths-file /dev/stdin
	@paths=$$(mktemp); trap 'rm -f "$$paths"' EXIT; git ls-files -- bench/repos bench/scenarios > "$$paths"; $(PY) scripts/check_ownership.py --wp WP7 --paths-file "$$paths"

# Full CI validation. Dependencies are installed by `make install`.
check: test lint lint-rules mypy types-check frozen contracts-check ownership-check dashboard-check

fixtures:
	$(PY) scripts/make_fixtures.py

serve:
	$(PY) -m tether.cli serve

mock:
	$(PY) scripts/mock_gateway.py

sandbox-image:
	docker build -t tether-sandbox:latest tether/sandbox

demo:
	@echo "available after WP12 (scripted harness)"; exit 1

bench:
	@echo "available after WP12 (benchmark runner)"; exit 1

dashboard:
	cd dashboard && npm run dev

baseline:
	@echo "usage: $(PY) scripts/make_baseline.py --version vNN --out ../tether-baseline-vNN.zip"
