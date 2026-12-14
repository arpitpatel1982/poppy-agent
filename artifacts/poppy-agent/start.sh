#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

if [ ! -x ".venv/bin/uvicorn" ]; then
  uv venv .venv
  uv pip install --python .venv/bin/python \
    -e packages/poppy-sdk \
    -e packages/poppy-mock-company \
    -e artifacts/poppy-agent/backend
fi

if [ ! -f "artifacts/poppy-agent/frontend/dist/index.html" ]; then
  (cd artifacts/poppy-agent/frontend && pnpm install --ignore-workspace && pnpm run build)
fi

cd artifacts/poppy-agent/backend
exec "$ROOT_DIR/.venv/bin/uvicorn" main:app --host 0.0.0.0 --port "${PORT:-8000}"
