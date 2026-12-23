#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if (($#)); then
  ARGS=("$@")
else
  ARGS=(status)
fi

PRIVATE_DIR="${MYTHIC_DATA_DIR:-$(dirname -- "$ROOT")/private}"
export MYTHIC_LAUNCH_MODE="wsl"

# Prefer the verified Windows Python 3.12 runtime from WSL. This keeps the
# PyTorch/OpenMythos dependency environment consistent with the Windows host.
if command -v py.exe >/dev/null 2>&1; then
  export MYTHIC_DATA_DIR="$PRIVATE_DIR"
  export WSLENV="${WSLENV:+${WSLENV}:}MYTHIC_DATA_DIR/p:MYTHIC_LAUNCH_MODE"
  WIN_SCRIPT="$(wslpath -w "$ROOT/mythic.py")"
  WIN_ARGS=()
  for arg in "${ARGS[@]}"; do
    if [[ "$arg" == /mnt/* ]]; then
      WIN_ARGS+=("$(wslpath -w "$arg")")
    else
      WIN_ARGS+=("$arg")
    fi
  done

  # Prefer the project-local, validated Python 3.12 environment when it has
  # been provisioned. Keep the Windows launcher as a practical fallback.
  LOCAL_WIN_PYTHON="$ROOT/OpenMythos/.venv/Scripts/python.exe"
  if [[ -f "$LOCAL_WIN_PYTHON" ]]; then
    exec "$LOCAL_WIN_PYTHON" "$WIN_SCRIPT" "${WIN_ARGS[@]}"
  fi
  exec py.exe -3.12 "$WIN_SCRIPT" "${WIN_ARGS[@]}"
fi

# Native Linux fallback is allowed only with the correct runtime dependencies.
if command -v python3.12 >/dev/null 2>&1 && python3.12 -c 'import requests, torch' >/dev/null 2>&1; then
  export MYTHIC_DATA_DIR="$PRIVATE_DIR"
  export PYTHONPATH="$ROOT:$ROOT/OpenMythos${PYTHONPATH:+:$PYTHONPATH}"
  exec python3.12 "$ROOT/mythic.py" "${ARGS[@]}"
fi

cat >&2 <<'EOF'
MYTHIC cannot find the validated Windows Python 3.12 launcher (`py.exe`) or a
native Python 3.12 environment with both `requests` and `torch` installed.
This script will not fall back to the incompatible WSL Python 3.14 runtime.
Open Windows Python 3.12 or repair the documented MYTHIC environment, then retry.
EOF
exit 2