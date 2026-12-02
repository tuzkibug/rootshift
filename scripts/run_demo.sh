#!/usr/bin/env bash
# 启动 Demo 并等待看板可用；已在运行则直接复用。
# 用法：bash scripts/run_demo.sh [profile]

set -euo pipefail

DEMO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DEMO_ROOT"

PROFILE="${1:-${DNSMAS_PROFILE:-demo}}"
export DNSMAS_PROFILE="$PROFILE"
PY="$DEMO_ROOT/.venv/bin/python"
[[ -x "$PY" ]] || PY="python3"
DASHBOARD_URL="${DASHBOARD_URL:-http://127.0.0.1:8080}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

info "启动 Demo（profile=$PROFILE）"
"$PY" -m src.orchestrator start --profile "$PROFILE" || die "启动失败"

info "等待看板就绪"
for i in $(seq 1 60); do
  if curl -fsS --max-time 2 "${DASHBOARD_URL}/health" 2>/dev/null \
      | grep -q '"latest_ms":[1-9]'; then
    echo
    echo "看板：${DASHBOARD_URL}/"
    echo "递归服务：127.0.0.21:53"
    echo "停止：bash scripts/stop_demo.sh"
    exit 0
  fi
  sleep 1
done

"$PY" -m src.orchestrator status --profile "$PROFILE" || true
die "看板未在 60s 内就绪，请查看 var/log/dashboard.out"
