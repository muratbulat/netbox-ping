VENV     := venv
PYTHON   := $(VENV)/bin/python
PIP      := $(VENV)/bin/pip
TWINE    := $(VENV)/bin/twine
BUILD    := $(VENV)/bin/python -m build

.PHONY: setup clean build check

## First-time dev setup (run once after apt packages are installed)
setup:
	python3 -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install build twine
	@echo ""
	@echo "=== Dev environment ready ==="
	@echo "Activate with:  source $(VENV)/bin/activate"

## Remove all build artifacts
clean:
	rm -rf dist/ build/ *.egg-info netbox_ping_ng.egg-info netbox_ping/__pycache__

## Build sdist + wheel
build: clean
	$(BUILD)

## Validate the built package
check: build
	$(TWINE) check dist/*

# Releases are published only by .github/workflows/publish.yml (PyPI Trusted Publishing).
