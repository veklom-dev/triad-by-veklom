# Multi-stage Google Cloud Run image for Triad by Veklom
FROM rust:1.82-slim AS rust-builder
WORKDIR /build/triad-core
COPY triad-core/ ./
RUN cargo build --release --bin triad-core-mcp

FROM node:22-slim AS node-builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build && npx esbuild gcloud-native/src/cloudrun-entry.ts --bundle --platform=node --format=cjs --packages=external --outfile=dist/cloudrun.cjs

FROM node:22-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    PORT=8080 \
    TRIAD_CORE_BIN=/app/bin/triad-core-mcp
COPY --from=node-builder /app/package.json /app/package-lock.json ./
RUN npm ci --omit=dev
COPY --from=node-builder /app/dist ./dist
COPY --from=rust-builder /build/triad-core/target/release/triad-core-mcp /app/bin/triad-core-mcp
EXPOSE 8080
CMD ["node", "dist/cloudrun.cjs"]
