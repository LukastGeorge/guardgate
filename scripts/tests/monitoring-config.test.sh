#!/usr/bin/env bash
# Cổng chặn tĩnh cho cấu hình giám sát (không cần chạy Prometheus/Grafana):
#  - promtool check config + check rules + test rules (alert rule được unit test như code, D23)
#  - dashboard: JSON hợp lệ, đủ 5 panel theo spec, mọi metric trong `expr` thuộc tập metric có thật
# Dùng: bash scripts/tests/monitoring-config.test.sh
set -uo pipefail
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1

PROM_IMAGE=prom/prometheus:v3.16.0@sha256:e04987641b57704f408e31f6373ba4138ecf27cb4a165d24aabb6c38fddd0f06
DASHBOARD=monitoring/grafana/dashboards/guardgate-security.json
fails=0; fail() { echo "FAIL: $*"; fails=$((fails + 1)); }

[[ -f monitoring/prometheus/prometheus.yml ]] || { echo "FAIL: monitoring/prometheus/prometheus.yml not found"; exit 1; }
[[ -f "$DASHBOARD" ]] || { echo "FAIL: $DASHBOARD not found"; exit 1; }

promtool() {
  docker run --rm -v "$PWD/monitoring/prometheus:/etc/prometheus:ro" -w /etc/prometheus \
    --entrypoint promtool "$PROM_IMAGE" "$@"
}
promtool check config /etc/prometheus/prometheus.yml >/tmp/promtool.out 2>&1 || { fail "promtool check config"; cat /tmp/promtool.out; }
promtool check rules /etc/prometheus/rules/guardgate.rules.yml >/tmp/promtool.out 2>&1 || { fail "promtool check rules"; cat /tmp/promtool.out; }
promtool test rules /etc/prometheus/rules/guardgate.rules.test.yml >/tmp/promtool.out 2>&1 || { fail "promtool test rules"; cat /tmp/promtool.out; }

# Mỗi alert trong spec phải có trong rule file
for alert in GuardGateLoginFailureSpike GuardGateRefreshTokenReuse GuardGateHigh5xxRatio GuardGateTargetDown; do
  grep -q "alert: $alert\$" monitoring/prometheus/rules/guardgate.rules.yml || fail "missing alert rule $alert"
  grep -q "alertname: $alert\$" monitoring/prometheus/rules/guardgate.rules.test.yml || fail "alert $alert has no promtool test case"
done

jq -e . "$DASHBOARD" >/dev/null 2>&1 || { fail "$DASHBOARD is not valid JSON"; echo "$fails monitoring config check(s) failed"; exit 1; }

# 5 panel theo spec (mục 6, Giai đoạn 6)
for title in "Blocked requests by reason" "Login failures" "Accounts locked" "HTTP 4xx / 5xx" "Latency p95"; do
  jq -e --arg t "$title" '[.panels[].title] | index($t) != null' "$DASHBOARD" >/dev/null || fail "dashboard has no panel \"$title\""
done
jq -e '[.panels[] | (.datasource.uid // "")] | all(. == "prometheus")' "$DASHBOARD" >/dev/null \
  || fail "every panel must use the provisioned datasource uid \"prometheus\""

# Metric trong expr phải thuộc tập có thật (kiểm tra runtime đối chiếu thêm với Prometheus đang chạy)
allowed='^(guardgate_auth_login_failures_total|guardgate_auth_accounts_locked_total|guardgate_auth_refresh_reuse_total|guardgate_gateway_blocked_requests_total|http_server_requests_seconds_(count|bucket|sum)|jvm_[a-z_]+|process_[a-z_]+|up)$'
metrics=$(jq -r '.panels[].targets[]?.expr' "$DASHBOARD" \
  | grep -oE '\b(guardgate_[a-z_]+|[a-z_]+_(total|count|bucket|sum|seconds|bytes)|up)\b' | sort -u)
[[ -n "$metrics" ]] || fail "dashboard has no PromQL expressions"
while read -r m; do
  [[ -z "$m" ]] && continue
  [[ "$m" =~ $allowed ]] || fail "dashboard uses unknown metric $m"
done <<<"$metrics"

if (( fails )); then echo "$fails monitoring config check(s) failed"; exit 1; fi
echo "monitoring config tests passed ($(wc -l <<<"$metrics" | tr -d ' ') metrics referenced by the dashboard)"
