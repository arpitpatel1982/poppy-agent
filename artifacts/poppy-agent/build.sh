#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

uv venv .venv --allow-existing
uv pip install --python .venv/bin/python \
  -e packages/poppy-sdk \
  -e packages/poppy-mock-company \
  -e artifacts/poppy-agent/backend

(cd artifacts/poppy-agent/frontend && pnpm install --ignore-workspace && pnpm run build)
