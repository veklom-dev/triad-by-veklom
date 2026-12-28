#!/usr/bin/env bash
# 1-command local quickstart for Triad by Veklom (Linux / macOS).
# Generates ephemeral 256-bit CSPRNG env-kms keys (never hardcoded) and boots
# bin/triadd serving the 5-face Web Console (dist/) against Redis.
set -euo pipefail

BUNDLE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LISTEN="${TRIAD_DAEMON_LISTEN:-127.0.0.1:7000}"
TRIADD_BIN="${BUNDLE_ROOT}/bin/triadd"
CORE_BIN="${BUNDLE_ROOT}/bin/triad-core-mcp"
WEB_DIR="${BUNDLE_ROOT}/dist"

if [[ -z "${REDIS_URL:-}" ]]; then
  echo "Error: REDIS_URL is required (fail-closed). Start Redis with --maxmemory-policy noeviction." >&2
  exit 1
fi

export TRIAD_KMS_PROVIDER="${TRIAD_KMS_PROVIDER:-env-kms}"
if [[ "${TRIAD_KMS_PROVIDER}" == "env-kms" ]]; then
  if [[ -z "${TRIAD_SESSION_HMAC_KEY:-}" ]]; then
    export TRIAD_SESSION_HMAC_KEY="$(openssl rand -hex 32)"
    echo "Generated ephemeral 256-bit TRIAD_SESSION_HMAC_KEY for this local session."
  fi
  if [[ -z "${TRIAD_LICENSE_VERIFY_KEY:-}" ]]; then
    export TRIAD_LICENSE_VERIFY_KEY="$(openssl rand -hex 32)"
    echo "Generated ephemeral 256-bit TRIAD_LICENSE_VERIFY_KEY for this local session."
  fi
fi

export TRIAD_CORE_BIN="${CORE_BIN}"
echo "Starting Triad unified daemon on http://${LISTEN} ..."
exec "${TRIADD_BIN}" --listen "${LISTEN}" --core-bin "${CORE_BIN}" --web-dir "${WEB_DIR}"
