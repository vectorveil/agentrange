#!/usr/bin/env bash
# Unified interactive wizard; native Bash on macOS/Linux, Bash under WSL2 on Windows.
set -euo pipefail
cd "$(dirname "$0")"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) printf '%s\n' 'Windows 请在 WSL2 中运行本脚本，并启用 Docker Desktop 的 WSL 集成。' >&2; exit 1 ;;
esac
for candidate in "${PYTHON_BIN:-}" .venv/bin/python python3.12 python3.11 python3; do
  [ -n "$candidate" ] || continue
  if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys;sys.exit(0 if sys.version_info >= (3,11) else 1)' >/dev/null 2>&1; then
    exec "$candidate" launcher.py "$@"
  fi
done
if command -v uv >/dev/null 2>&1; then
  uv venv --python 3.12 --seed .venv
  exec .venv/bin/python launcher.py "$@"
fi
printf '%s\n' '请安装 Python 3.11+ 或 uv，然后重新执行 ./run.sh。' >&2
exit 1
