.PHONY: test check tools install-tools

test:
	python3 -m unittest discover -s tests -v

check:
	python3 -m compileall -q scanner.py scope_scanner tests

tools:
	python3 scanner.py --check-tools

install-tools:
	./scripts/install-tools.sh
