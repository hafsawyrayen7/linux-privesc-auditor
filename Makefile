PYTHON ?= python3

.PHONY: test run high report clean

test:
	$(PYTHON) -m unittest discover -s tests -v

run:
	$(PYTHON) -m privesc_auditor.cli --format terminal

high:
	$(PYTHON) -m privesc_auditor.cli --format terminal --severity high

report:
	$(PYTHON) -m privesc_auditor.cli --format markdown --output audit-report.md

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	rm -f audit-report.md
