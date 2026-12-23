SHELL := /bin/sh
.DEFAULT_GOAL := help

COMPOSE := docker compose --profile security
PULL_COMPOSE := docker compose -f docker-compose.pull.yml --profile security
TRIVY_UI_PORT ?= 8088
TRIVY_UI_IMAGE ?= ghcr.io/johncamil168-sys/trivy-ui:latest
IMAGE ?=
TIMESTAMP := $(shell date -u +%Y%m%dT%H%M%SZ)

.PHONY: help pull run build up down restart logs ps status scan scan-table scan-workspace update-db sync-reports clean clean-all

help: ## Show available Docker-only Trivy UI & scanner commands
	@printf "\nTrivy Guard — Containerized Trivy UI & Scanner\n"
	@printf "Everything runs inside Docker containers (no host Node/Trivy required).\n\n"
	@awk 'BEGIN {FS = ":.*##"; printf "Usage:\n  make <target> [IMAGE=<image:tag>] [TRIVY_UI_PORT=8088] [TRIVY_UI_IMAGE=<ref>]\n\nTargets:\n"} /^[a-zA-Z0-9_-]+:.*?##/ { printf "  %-18s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@printf "\nExamples:\n"
	@printf "  make run                              # Pull prebuilt GHCR image & run locally (no build)\n"
	@printf "  make up                               # Build from local source & run\n"
	@printf "  make scan IMAGE=alpine:3.16           # Run trivy-scan CLI & sync into UI\n"
	@printf "  make scan-workspace                   # Scan .:/workspace:ro via trivy-scan\n\n"

pull: ## Pull prebuilt trivy-ui package from GHCR (and aquasec/trivy:latest)
	TRIVY_UI_IMAGE=$(TRIVY_UI_IMAGE) $(PULL_COMPOSE) pull

run: ## Pull prebuilt GHCR package and start trivy-ui locally (zero local build)
	TRIVY_UI_IMAGE=$(TRIVY_UI_IMAGE) TRIVY_UI_PORT=$(TRIVY_UI_PORT) $(PULL_COMPOSE) pull trivy-ui
	TRIVY_UI_IMAGE=$(TRIVY_UI_IMAGE) TRIVY_UI_PORT=$(TRIVY_UI_PORT) $(PULL_COMPOSE) up -d --no-build trivy-ui
	@printf "\nTrivy UI (image: %s) is running on port %s\n" "$(TRIVY_UI_IMAGE)" "$(TRIVY_UI_PORT)"

build: ## Build the trivy-ui container image from local source
	$(COMPOSE) build trivy-ui

up: ## Build from local source and start trivy-ui container on port $(TRIVY_UI_PORT)
	TRIVY_UI_PORT=$(TRIVY_UI_PORT) $(COMPOSE) up -d --build trivy-ui
	@printf "\nTrivy UI is running inside Docker on port %s\n" "$(TRIVY_UI_PORT)"

down: ## Stop and remove Trivy containers (keeps cache & history volumes)
	$(COMPOSE) down

restart: ## Restart trivy-ui container
	TRIVY_UI_PORT=$(TRIVY_UI_PORT) $(COMPOSE) restart trivy-ui

logs: ## Follow trivy-ui container logs
	$(COMPOSE) logs -f trivy-ui

ps: ## Show status of security profile containers
	$(COMPOSE) ps

status: ps ## Check trivy-ui container health from inside Docker
	@$(COMPOSE) exec -T trivy-ui curl -fsS http://127.0.0.1:8080/api/system/status && printf "\n"

scan: ## Run trivy-scan CLI on IMAGE=<name:tag> and auto-import report into Trivy UI
	@if [ -z "$(IMAGE)" ]; then \
		printf "Error: IMAGE is required. Example: make scan IMAGE=alpine:3.16\n" >&2; \
		exit 1; \
	fi
	@SAFE_NAME=$$(printf "%s" "$(IMAGE)" | tr '/:@' '___'); \
	OUT_FILE="/reports/cli-$${SAFE_NAME}-$(TIMESTAMP).json"; \
	printf "Scanning %s via trivy-scan container -> %s\n" "$(IMAGE)" "$$OUT_FILE"; \
	$(COMPOSE) run --rm trivy-scan image \
		--format json \
		--list-all-pkgs \
		--scanners vuln,secret \
		--output "$$OUT_FILE" \
		"$(IMAGE)"
	@$(COMPOSE) exec -T trivy-ui curl -fsS -X POST http://127.0.0.1:8080/api/reports/sync >/dev/null 2>&1 || true
	@printf "Report saved to shared trivy-reports volume and synced to Trivy UI.\n"

scan-table: ## Run trivy-scan CLI on IMAGE=<name:tag> with readable terminal table output
	@if [ -z "$(IMAGE)" ]; then \
		printf "Error: IMAGE is required. Example: make scan-table IMAGE=alpine:3.16\n" >&2; \
		exit 1; \
	fi
	$(COMPOSE) run --rm trivy-scan image --scanners vuln,secret "$(IMAGE)"

scan-workspace: ## Scan mounted .:/workspace:ro via trivy-scan and import into Trivy UI
	@OUT_FILE="/reports/cli-workspace-$(TIMESTAMP).json"; \
	printf "Scanning /workspace via trivy-scan container -> %s\n" "$$OUT_FILE"; \
	$(COMPOSE) run --rm trivy-scan fs \
		--format json \
		--list-all-pkgs \
		--scanners vuln,secret,misconfig \
		--output "$$OUT_FILE" \
		/workspace
	@$(COMPOSE) exec -T trivy-ui curl -fsS -X POST http://127.0.0.1:8080/api/reports/sync >/dev/null 2>&1 || true
	@printf "Workspace report saved and synced to Trivy UI.\n"

update-db: ## Download/refresh Trivy vulnerability DB in shared trivy-cache volume
	$(COMPOSE) run --rm trivy-scan image --download-db-only

sync-reports: ## Trigger Trivy UI to immediately import any new JSON reports in /reports
	$(COMPOSE) exec -T trivy-ui curl -fsS -X POST http://127.0.0.1:8080/api/reports/sync && printf "\n"

clean: ## Stop containers and remove scan history & reports volumes (keeps trivy-cache)
	$(COMPOSE) down
	-docker volume rm $$(docker volume ls -q --filter name=trivy-ui-data) $$(docker volume ls -q --filter name=trivy-reports) 2>/dev/null || true

clean-all: ## Stop containers and remove ALL volumes including trivy-cache
	$(COMPOSE) down -v
