#!/usr/bin/env bash
# 兼容旧命令；部署逻辑统一维护在 run.sh。
set -euo pipefail
exec bash "$(dirname "$0")/run.sh" --docker "$@"
