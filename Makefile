PYTHON ?= .venv/bin/python

.PHONY: test stress check coverage sast verify tools install-tools install-dev format

test:
	$(PYTHON) -m unittest discover -s tests -v

stress:
	$(PYTHON) -m unittest discover -s tests -p 'test_stress.py' -v

check:
	$(PYTHON) -m compileall -q scanner.py scope_scanner tests
	.venv/bin/ruff check scope_scanner tests scanner.py
	.venv/bin/mypy scope_scanner scanner.py
	.venv/bin/bandit -r scope_scanner -x tests -q

coverage:
	.venv/bin/coverage run -m unittest discover -s tests
	.venv/bin/coverage report

sast:
	mkdir -p reports/security && chmod 700 reports reports/security
	.venv/bin/bandit -r scope_scanner -x tests -f json -o reports/security/bandit.json
	SEMGREP_SEND_METRICS=off .venv/bin/semgrep scan --config p/python --config p/security-audit --config p/owasp-top-ten --config p/cwe-top-25 --error --json -o reports/security/semgrep.json scope_scanner scanner.py
	.venv/bin/pip-audit -f json -o reports/security/pip-audit.json

verify: check test coverage sast

tools:
	$(PYTHON) scanner.py --check-tools

install-tools:
	./scripts/install-tools.sh

install-dev:
	python3 -m venv .venv
	.venv/bin/python -m pip install pip==26.2.0
	.venv/bin/python -m pip install -e . -r requirements-dev.txt
	.venv/bin/python -m pip install --no-deps -r constraints.txt

format:
	.venv/bin/ruff check --fix scope_scanner tests scanner.py
	.venv/bin/ruff format scope_scanner tests scanner.py
