# Stage 1: Official Trivy binary (same image as trivy-scan service)
FROM aquasec/trivy:latest AS trivy-bin

# Stage 2: Build React + Vite frontend completely inside Docker
FROM node:22-alpine AS frontend-builder
WORKDIR /build
COPY frontend/package.json ./
RUN npm install --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 3: Production runtime container (API + UI + Trivy CLI)
FROM node:22-alpine AS runtime
RUN apk add --no-cache ca-certificates curl

# Copy official Trivy binary so scans run inside container using shared trivy-cache
COPY --from=trivy-bin /usr/local/bin/trivy /usr/local/bin/trivy

WORKDIR /app/backend
COPY backend/package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY backend/src ./src

# Copy built frontend static assets
COPY --from=frontend-builder /build/dist /app/public

RUN mkdir -p /data /reports /root/.cache

ENV NODE_ENV=production \
    PORT=8080 \
    DATA_DIR=/data \
    REPORTS_DIR=/reports \
    WORKSPACE_DIR=/workspace \
    PUBLIC_DIR=/app/public \
    DOCKER_SOCKET=/var/run/docker.sock \
    TRIVY_CACHE_DIR=/root/.cache

LABEL org.opencontainers.image.title="Trivy Guard UI" \
      org.opencontainers.image.description="Containerized Trivy security UI with local Docker image autocomplete, layer CVE inspection, and date-grouped scan history" \
      org.opencontainers.image.source="https://github.com/johncamil168-sys/trivy-ui" \
      org.opencontainers.image.licenses="MIT"

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/api/health || exit 1

CMD ["node", "--no-warnings", "/app/backend/src/server.js"]
