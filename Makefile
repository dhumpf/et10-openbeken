.DEFAULT_GOAL := help

##@ General

help: ## Print this help
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} \
		/^[a-zA-Z_-]+:.*?##/ { printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2 } \
		/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)
	@echo

##@ Setup

setup: ## Create a venv, install deps, seed the config files
	@python3 -m venv .venv
	@.venv/bin/python -m pip install -q --upgrade pip
	@.venv/bin/python -m pip install -q -r requirements.txt
	@for f in devices.json app-secrets.json; do \
		if [ ! -f $$f ]; then cp tools/$$f.example $$f; chmod 600 $$f; fi; \
	done
	@echo "setup: done. Fill devices.json and app-secrets.json (mode 600),"
	@echo "           then run the tools with .venv/bin/python."

##@ Checks

test: lint compile ## Run every gate

compile: ## Byte-compile the tools
	@python3 -m compileall -q tools >/dev/null && echo "compile: clean"

lint: ## Text rules - no em dashes, no internal references
	@python3 tools/lint.py

##@ Housekeeping

clean: ## Remove scratch output
	@rm -rf scratch
	@echo "clean: done"

.PHONY: help setup test compile lint clean
