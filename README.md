# Trivy Guard — Containerized Trivy UI

A fully containerized, self-hosted security dashboard designed to work seamlessly alongside your `trivy-scan` (`aquasec/trivy:latest`) Docker Compose service. **Everything builds and runs inside Docker containers — zero host Node.js, Python, or Trivy installation required.**

## Pull & Run Prebuilt Package (Recommended)

Once published via GitHub Actions (`.github/workflows/docker-publish.yml`), you only need `docker-compose.pull.yml` (or a single `docker run` command) to pull and run locally with **zero local build**:

```bash
# Using Makefile (pulls ghcr.io/johncamil168-sys/trivy-ui:latest and starts on port 8088)
make run

# Or directly with Docker Compose (only docker-compose.pull.yml needed in any project)
docker compose -f docker-compose.pull.yml --profile security pull trivy-ui
docker compose -f docker-compose.pull.yml --profile security up -d trivy-ui

# Or run a custom tag / fork
make run TRIVY_UI_IMAGE=ghcr.io/<your-user>/trivy-ui:v1.0.0 TRIVY_UI_PORT=9090
```

> **Private GHCR package?** Authenticate once with a GitHub PAT (`read:packages`):
> ```bash
> echo "$GITHUB_TOKEN" | docker login ghcr.io -u <your-github-username> --password-stdin
> ```
> Or set the package visibility to **Public** under **GitHub Repo → Packages → trivy-ui → Package settings** so anyone can pull without logging in.

## GitHub Actions CI/CD (`.github/workflows/docker-publish.yml`)

Every push to `main`/`master` or semver tag (`v1.0.0`) automatically:
1. **Verifies** the Docker build, boots the container with `/var/run/docker.sock:ro`, smoke-tests `/api/health`, `/api/system/status`, `/api/docker/images`, and the web UI, and self-scans the image with Trivy.
2. **Publishes** a multi-arch (`linux/amd64`, `linux/arm64`) image with SBOM & build provenance attestations to `ghcr.io/<owner>/<repo>` (`:latest`, `:vX.Y.Z`, `:sha-...`).
3. **Pull Requests** run the full `verify` smoke test without pushing packages.

## Local Development Build (Inside Docker)

```bash
# Build from local source and start inside Docker
make up

# Run a CLI scan via the trivy-scan container (auto-syncs into Trivy UI)
make scan IMAGE=alpine:3.16

# Scan your mounted workspace (.:/workspace:ro)
make scan-workspace

# Check health, follow logs, or stop
make status
make logs
make down
```

## Features

- **Smart Local Docker Image Autocomplete (`⌘K`)**: Focus or type in the search bar to see live local images from `/var/run/docker.sock:ro`. Click an already-scanned image to jump straight to its report, click **Re-scan** for a fresh run, or press `Enter` on any unscanned/custom image reference.
- **One-Click Batch Scan**: Scan all unscanned local Docker images in a single click via the serialized Trivy queue, with an expandable **Live Scan Console** showing real-time Trivy progress logs.
- **Reports Grouped by Image & Date History**:
  - **Images Overview**: Expandable per-image date buckets (`Expand All / Collapse All`), Security Score, Grade (`A`–`F`), Quality Gate status, sparkline trend, and quick actions.
  - **Scan History by Date**: Calendar-grouped timeline (`Today`, `Last 7 Days`, `Last 30 Days`, `All Dates`) nested by image with scan-over-scan CVE deltas and side-by-side **Diff Comparison** (`+Added` vs `-Resolved` CVEs).
- **Developer-Friendly Remediation Workbench**:
  - **Clickable Severity Badges**: Click any Critical/High/Medium/Low count in the report header to jump straight to filtered CVEs.
  - **Copyable Fix Commands**: Ready-to-paste package upgrade commands (`apk`, `apt-get`, `npm`, `pip`, etc.) per package plus a 1-click **Copy All Fixes** button.
  - **Image Layers + Vulnerabilities / Packages Split View**: Filter CVEs by Dockerfile layer, severity, fixability, or target, with expandable CVE detail panels and JSON/CSV exports.
  - **CLI Helper Modal**: One-click copy for `make scan`, `docker compose run trivy-scan`, and standalone `docker run` commands.
