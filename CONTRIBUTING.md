# Contributing to Poppy Agent

Thank you for contributing to **poppy-agent**! We welcome bug reports, Poppy v1.0 spec compliance improvements, new extension implementations, UI enhancements, and documentation updates.

## Development Setup

```bash
# 1. Create Python virtual environment and install all workspace packages in editable mode
uv venv .venv
uv pip install --python .venv/bin/python \
  -e packages/poppy-sdk \
  -e packages/poppy-mock-company \
  -e artifacts/poppy-agent/backend \
  pytest pytest-asyncio ruff

# 2. Build the React frontend
cd artifacts/poppy-agent/frontend
pnpm install --ignore-workspace
pnpm run build
cd ../../..
```

## Running Checks Locally

```bash
# Run all unit, mock company, conformance, and web backend tests
.venv/bin/pytest -v

# Run Python linter
.venv/bin/ruff check packages/ tests/ artifacts/poppy-agent/backend/

# Type-check and build the React frontend
(cd artifacts/poppy-agent/frontend && pnpm run build)
```

## Project Layout

- `packages/poppy-sdk/` — Core Poppy v1.0 Python SDK and `poppy` CLI (`poppy_sdk`)
- `packages/poppy-mock-company/` — Manzanita Supply Poppy v1.0 mock company server (`poppy_mock_company`)
- `tests/conformance/` — End-to-end Poppy v1.0 conformance tests
- `artifacts/poppy-agent/` — FastAPI Personal Agent runtime (`backend/`) and React 19 UI (`frontend/`)
- `docs/ARCHITECTURE.md` — Shared architecture and interface contract

## Pull Request Guidelines

1. Keep changes focused and include tests for new behavior or bug fixes.
2. Ensure `pytest`, `ruff check`, and `pnpm run build` (frontend) all pass with zero errors.
3. Never commit secrets, real user credentials, or unredacted tokens in tests or fixtures.
4. Reference the relevant section of the Personal Agent Protocol (Poppy v1.0) spec when changing protocol behavior.

## License

By contributing to `poppy-agent`, you agree that your contributions will be licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**.
