#!/usr/bin/env bash
# 重置 Demo 到干净基线：停止全部进程、清理运行态、重新启动并等待看板就绪。
# 用法：bash scripts/reset_demo.sh [profile]
# 说明：var/reports 中的历史报告会保留，便于多次验收对比。

set -euo pipefail

DEMO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DEMO_ROOT"

PROFILE="${1:-${DNSMAS_PROFILE:-demo}}"
export DNSMAS_PROFILE="$PROFILE"
PY="$DEMO_ROOT/.venv/bin/python"
[[ -x "$PY" ]] || PY="python3"

DASHBOARD_URL="${DASHBOARD_URL:-http://127.0.0.1:8080}"
READY_TIMEOUT_S="${READY_TIMEOUT_S:-150}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ OK ]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

info "1/4 停止现有组件（profile=$PROFILE）"
"$PY" -m src.orchestrator stop --profile "$PROFILE" >/dev/null 2>&1 || true
# 清理可能残留的 PID 文件与旧进程组
if compgen -G "var/run/*.pid" >/dev/null; then
  while IFS= read -r pidfile; do
    pid="$(cat "$pidfile" 2>/dev/null || true)"
    if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
    fi
  done < <(find var/run -maxdepth 1 -name '*.pid' -print)
  sleep 1
fi
rm -f var/run/*.pid

info "2/4 清理运行态（保留 var/reports）"
mkdir -p var/log var/state var/evidence var/reports var/run var/unbound
# 递归清理：存证目录含 rec-agent 子目录，只删第一层会因目录非空而静默失败。
find var/state -mindepth 1 -delete 2>/dev/null || true
find var/evidence -mindepth 1 -delete 2>/dev/null || true
find var/log -maxdepth 1 -type f -name '*.out' -delete 2>/dev/null || true
find var/run -maxdepth 1 -type f -delete 2>/dev/null || true

info "3/4 启动全部组件"
"$PY" -m src.orchestrator start --profile "$PROFILE" || die "组件启动失败"

info "4/4 等待看板与各组件就绪（最多 ${READY_TIMEOUT_S}s）"
ready=0
for i in $(seq 1 "$READY_TIMEOUT_S"); do
  state="$(curl -fsS --max-time 2 "${DASHBOARD_URL}/api/state" 2>/dev/null || true)"
  if [[ -n "$state" ]]; then
    if printf '%s' "$state" | "$PY" -c '
import json, sys
d = json.load(sys.stdin)
rec = d.get("recursive") or {}
sched = d.get("schedulers") or {}
probes = d.get("probes") or {}
loadgen = d.get("loadgen") or {}
avail = loadgen.get("availability")
# 除进程就绪外，还要求负载已越过渐升期且 10s 窗口可用率达标，
# 否则 S0 的 30s 历史窗口会包含冷启动毛刺。
ok = (
    rec.get("online") is True
    and int(sched.get("alive") or 0) == 5
    and int(probes.get("count") or 0) == 9
    and loadgen.get("running") is True
    and float(loadgen.get("uptime_s") or 0) >= 90
    and avail is not None
    and float(avail) >= 0.99
)
sys.exit(0 if ok else 1)
' 2>/dev/null; then
      ready=1
      ok "Demo 已就绪（${i}s）"
      break
    fi
  fi
  sleep 1
done

if [[ "$ready" -ne 1 ]]; then
  echo
  echo "---- 各组件状态 ----"
  "$PY" -m src.orchestrator status --profile "$PROFILE" || true
  echo
  echo "---- 最近日志 ----"
  for f in var/log/dashboard.out var/log/recursive.out var/log/loadgen.out var/log/probe.out; do
    [[ -f "$f" ]] && { echo "## $f"; tail -n 20 "$f"; }
  done
  die "Demo 未在 ${READY_TIMEOUT_S}s 内就绪"
fi

echo "看板：${DASHBOARD_URL}/"
echo "递归：127.0.0.21:53    负载：127.0.0.51:18070"
