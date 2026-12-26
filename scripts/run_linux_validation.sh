#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$REPO_ROOT"

PYTHON_BIN="${MYTHIC_PYTHON:-}"
if [[ -z "$PYTHON_BIN" ]]; then
  if [[ -x "$REPO_ROOT/.venv/bin/python" ]]; then
    PYTHON_BIN="$REPO_ROOT/.venv/bin/python"
  elif command -v python3.12 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3.12)"
  else
    echo "Python 3.12 was not found. Set MYTHIC_PYTHON to a Python 3.12 executable." >&2
    exit 2
  fi
fi

PYTHON_VERSION="$($PYTHON_BIN -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
if [[ "$PYTHON_VERSION" != "3.12" ]]; then
  echo "MYTHIC validation requires Python 3.12; selected interpreter is $PYTHON_VERSION." >&2
  exit 2
fi

echo "MYTHIC Linux validation"
echo "Repository: $REPO_ROOT"
echo "Python: $($PYTHON_BIN --version 2>&1)"

"$PYTHON_BIN" scripts/apply_openmythos_local_patch.py
"$PYTHON_BIN" -m compileall -q mythic.py mythic_brain mythic_defense tests_defensive
"$PYTHON_BIN" -m ruff check \
  mythic_brain/ctf_router_web_firmware.py \
  mythic_brain/ctf_router_web_workflow.py \
  mythic_brain/task_registry.py \
  mythic_brain/adapter_dispatch.py \
  mythic_brain/workflow_runtime.py \
  mythic_brain/workflow_supervisor.py \
  mythic_brain/ollama_client.py \
  mythic_brain/ctf_crypto_blessed.py \
  mythic_brain/solver_generalization.py \
  mythic_defense/ast_scanner.py \
  scripts/run_solver_generalization_benchmark.py \
  tests_defensive/test_python_ast_scanner_bounds.py \
  tests_defensive/test_solver_generalization_benchmark.py \
  tests_defensive/test_ctf_router_web_firmware.py \
  tests_defensive/test_ctf_router_web_workflow.py \
  tests_defensive/test_adapter_dispatch.py \
  tests_defensive/test_task_registry.py \
  tests_defensive/test_artex_sync.py \
  tests_defensive/test_defensive_pipeline.py \
  tests_defensive/test_mythic_brain.py \
  tests_defensive/test_ctf_crypto_blessed.py
"$PYTHON_BIN" -m pytest tests_defensive -q

BENCHMARK_OUTPUT="${MYTHIC_BENCHMARK_OUTPUT:-${TMPDIR:-/tmp}/mythic-solver-generalization-linux.json}"
"$PYTHON_BIN" scripts/run_solver_generalization_benchmark.py --output "$BENCHMARK_OUTPUT"
echo "Benchmark output: $BENCHMARK_OUTPUT"
