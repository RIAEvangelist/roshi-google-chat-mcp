#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_PLUGIN=0
INSTALL_CHROMIUM=0

for arg in "$@"; do
  case "$arg" in
    --install-plugin) INSTALL_PLUGIN=1 ;;
    --install-chromium) INSTALL_CHROMIUM=1 ;;
    *) echo "Unknown option: $arg" >&2; exit 1 ;;
  esac
done

echo "==> Checking Python..."
PYTHON_BIN="$(command -v python3 || command -v python)"
echo "    Found: $PYTHON_BIN"

if [[ "$INSTALL_PLUGIN" -eq 1 ]]; then
  TARGET="$HOME/.gemini/config/plugins/roshi-google-chat-mcp"
  echo "==> Installing Roshi's Google Chat MCP plugin to $TARGET ..."
  mkdir -p "$TARGET"
  for item in plugin.json mcp_config.json pyproject.toml README.md LICENSE bootstrap_mcp.py run_mcp.py setup.ps1 setup.sh gchat-tool.ps1 assets rules skills gchat_mcp; do
    if [[ -e "$REPO_ROOT/$item" ]]; then
      rm -rf "$TARGET/$item"
      cp -R "$REPO_ROOT/$item" "$TARGET/$item"
    fi
  done
  find "$TARGET" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
  echo "    Plugin installed!"
fi

VENV_DIR="${ROSHI_GCHAT_VENV_DIR:-$HOME/.cache/roshi-google-chat-mcp/venv}"
echo "==> Pre-warming Python environment at $VENV_DIR ..."
if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  "$PYTHON_BIN" -m venv "$VENV_DIR"
fi
"$VENV_DIR/bin/python" -m pip install --quiet --upgrade pip
"$VENV_DIR/bin/python" -m pip install --quiet "mcp>=2.0.0" "httpx>=0.27.0" "cryptography>=42.0.0" "playwright>=1.48.0"
printf "ok\n" > "$VENV_DIR/.deps_ready_v1"

if [[ "$INSTALL_CHROMIUM" -eq 1 ]]; then
  echo "==> Installing Playwright Chromium..."
  "$VENV_DIR/bin/python" -m playwright install chromium
fi

echo ""
echo "All set! Run: python3 -m gchat_mcp.cli doctor"
