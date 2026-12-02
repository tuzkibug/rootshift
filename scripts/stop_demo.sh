#!/usr/bin/env bash
# 停止 Demo 全部组件。
# 用法：bash scripts/stop_demo.sh [profile]

set -euo pipefail

DEMO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DEMO_ROOT"

PROFILE="${1:-${DNSMAS_PROFILE:-demo}}"
export DNSMAS_PROFILE="$PROFILE"
PY="$DEMO_ROOT/.venv/bin/python"
[[ -x "$PY" ]] || PY="python3"

"$PY" -m src.orchestrator stop --profile "$PROFILE"
rm -f var/run/*.pid
echo "Demo 已停止（profile=$PROFILE）"
