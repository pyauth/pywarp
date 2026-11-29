lint:
	ruff check .
	ruff format --check .
	python -m mypy

test: lint
	python -m coverage run --branch --source=pywarp -m unittest discover -s test -v
	python -O -m unittest discover -s test -p 'test_verification.py' -v

docs:
	python -m sphinx -W -b html docs docs/html

install:
	rm -rf dist
	python -m pip install build
	python -m build
	python -m pip install --upgrade "$$(echo dist/*.whl)[tests]"

.PHONY: test lint docs install

include common.mk
