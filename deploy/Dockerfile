# syntax=docker/dockerfile:1.7
# Triad by Veklom — Hardened Multi-Stage Enterprise Runtime Image
# Compiles Rust triad-core-mcp, Go triadd/triad, and React dist/ Web Console
# into a minimal non-root Debian slim container (ACSC ISM Dec 2026 aligned).

# --- Stage 1: Rust Core Kernel ---
FROM rust:1-bookworm AS rust-builder
WORKDIR /src/triad-core
COPY triad-core/Cargo.toml triad-core/Cargo.lock* ./
COPY triad-core/src ./src
RUN cargo build --release --locked

# --- Stage 2: Go Unified Daemon & CLI ---
FROM golang:1.22-bookworm AS go-builder
WORKDIR /src/triadd
COPY triadd/go.mod triadd/go.sum ./
RUN go mod download
COPY triadd/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/triadd ./cmd/triadd && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/triad ./cmd/triad

# --- Stage 3: Web Console Frontend ---
FROM node:22-bookworm-slim AS web-builder
WORKDIR /src
COPY package.json package-lock.json tsconfig.json vite.config.ts index.html ./
COPY src ./src
COPY public ./public
RUN npm ci && npx vite build

# --- Stage 4: Hardened Minimal Runtime ---
FROM debian:bookworm-slim AS runtime
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 triad && \
    useradd --system --uid 10001 --gid triad --home-dir /opt/triad --shell /usr/sbin/nologin triad && \
    mkdir -p /opt/triad/bin /opt/triad/dist /var/lib/triad && \
    chown -R triad:triad /opt/triad /var/lib/triad

WORKDIR /opt/triad
COPY --from=rust-builder --chown=triad:triad /src/triad-core/target/release/triad-core-mcp /opt/triad/bin/triad-core-mcp
COPY --from=go-builder   --chown=triad:triad /out/triadd /opt/triad/bin/triadd
COPY --from=go-builder   --chown=triad:triad /out/triad  /opt/triad/bin/triad
COPY --from=web-builder  --chown=triad:triad /src/dist   /opt/triad/dist

ENV NODE_ENV=production \
    TRIAD_DAEMON_LISTEN=0.0.0.0:7000 \
    TRIAD_CORE_BIN=/opt/triad/bin/triad-core-mcp \
    TRIAD_WEB_DIR=/opt/triad/dist

USER triad:triad
EXPOSE 7000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:7000/api/health || exit 1

ENTRYPOINT ["/opt/triad/bin/triadd"]
CMD ["--listen", "0.0.0.0:7000", "--core-bin", "/opt/triad/bin/triad-core-mcp", "--web-dir", "/opt/triad/dist"]
