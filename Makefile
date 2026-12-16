# JyuneslyMer developer shortcuts.  Run `make help` for the list.
#
# Uses the virtualenv in .venv when it exists, otherwise the python on PATH.

VENV        ?= .venv
PYTHON      ?= $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python,python3)
DATA_DIR    ?= $(or $(JYM_DATA_DIR),data)
URL         ?= http://localhost:8080
TRUST_PROXY ?= false

.DEFAULT_GOAL := help
.PHONY: help venv install lint format test train serve demo docker-build docker-up docker-down clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-13s\033[0m %s\n", $$1, $$2}'

venv: ## Create the .venv virtualenv
	test -d $(VENV) || python3 -m venv $(VENV)

install: venv ## Install the package (editable) with dev extras into .venv
	$(VENV)/bin/python -m pip --version >/dev/null 2>&1 || $(VENV)/bin/python -m ensurepip --upgrade
	$(VENV)/bin/python -m pip install --upgrade pip
	$(VENV)/bin/python -m pip install -e ".[dev]"

lint: ## Run ruff
	$(PYTHON) -m ruff check src tests

format: ## Auto-fix ruff findings (safe fixes only)
	$(PYTHON) -m ruff check --fix src tests

test: ## Run the test suite with coverage
	$(PYTHON) -m pytest --cov=jyuneslymer --cov-report=term-missing

train: ## Train the detection models on simulated traffic and print the report
	JYM_DATA_DIR=$(DATA_DIR) $(PYTHON) -m jyuneslymer train

serve: ## Run the gateway locally (make serve TRUST_PROXY=true for the live demo)
	JYM_DATA_DIR=$(DATA_DIR) JYM_TRUST_PROXY_HEADERS=$(TRUST_PROXY) $(PYTHON) -m jyuneslymer serve

# The admin token comes from $$JYM_ADMIN_TOKEN when set, else from the file `serve` generated.
demo: ## Attack a running gateway (start it with: make serve TRUST_PROXY=true)
	$(PYTHON) -m jyuneslymer demo --url $(URL) $(if $(JYM_ADMIN_TOKEN),,--admin-token-file $(DATA_DIR)/admin.token)

docker-build: ## Build the gateway image
	docker build -t jyuneslymer:local .

docker-up: ## Start MinIO + gateway with docker compose
	docker compose up -d --build
	@echo "Dashboard: http://localhost:8080   MinIO console: http://127.0.0.1:9001"
	@echo "Admin token: docker compose exec gateway cat /data/admin.token"

docker-down: ## Stop the docker compose stack (data volumes are kept)
	docker compose down

clean: ## Remove caches and build artefacts (keeps data/)
	rm -rf .pytest_cache .ruff_cache .coverage coverage.xml htmlcov build dist
	find . -path ./$(VENV) -prune -o -name __pycache__ -type d -exec rm -rf {} +
