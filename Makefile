PYTHON ?= python3

.PHONY: test attack bench demo approvals clean

test:
	$(PYTHON) -m unittest discover -s tests -v

attack:
	$(PYTHON) eval/run_suite.py --gate

bench:
	$(PYTHON) -m toolgate.cli bench --runs 3 --write

demo:
	$(PYTHON) -m toolgate.cli demo

approvals:
	$(PYTHON) -m toolgate.cli approval-page --seed

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -f toolgate.db
