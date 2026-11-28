#!/usr/bin/env bash
# Kiểm tra stack giám sát ĐANG CHẠY (compose profile monitoring, hoặc k3d qua port-forward), sau khi đã chạy
# scripts/smoke-test.sh để có dữ liệu:
#  - 3 target của job guardgate đều up; 4 alert rule đã được nạp
#  - metric bảo mật có giá trị thật; mọi metric mà dashboard dùng đều tồn tại trong Prometheus
#  - Grafana: anonymous bị chặn, dashboard được provision; gateway KHÔNG phục vụ /actuator/prometheus
# Dùng: bash scripts/tests/monitoring-runtime.test.sh [prometheus-url] [grafana-url] [gateway-url]
# Mật khẩu Grafana: biến GRAFANA_ADMIN_PASSWORD hoặc key cùng tên trong .env (không bao giờ in ra).
set -uo pipefail
cd "$(dirname "$0")/../.."

PROM=${1:-http://127.0.0.1:9090}
GRAFANA=${2:-http://127.0.0.1:3000}
GATEWAY=${3:-http://localhost:8080}
DASHBOARD=monitoring/grafana/dashboards/guardgate-security.json
fails=0; checks=0
ok()   { checks=$((checks + 1)); printf '  ok  %s\n' "$1"; }
fail() { checks=$((checks + 1)); echo "FAIL: $1"; fails=$((fails + 1)); }

query() {  # in ra giá trị (số) của kết quả đầu tiên, rỗng nếu không có
  curl -fsS -G "$PROM/api/v1/query" --data-urlencode "query=$1" | jq -r '.data.result[0].value[1] // empty'
}

# 1. Target: Prometheus cần 1-2 chu kỳ scrape sau khi khởi động
up=""
for _ in $(seq 1 30); do
  up=$(query 'sum(up{job="guardgate"})')
  [[ "$up" == 3 ]] && break
  sleep 2
done
[[ "$up" == 3 ]] && ok "3/3 guardgate targets are up" || fail "expected 3 targets up, got '${up:-none}'"

rules=$(curl -fsS "$PROM/api/v1/rules" | jq -r '[.data.groups[].rules[] | select(.type == "alerting") | .name] | sort | join(",")')
[[ "$rules" == "GuardGateHigh5xxRatio,GuardGateLoginFailureSpike,GuardGateRefreshTokenReuse,GuardGateTargetDown" ]] \
  && ok "4 alert rules loaded" || fail "alert rules loaded: '$rules'"

# 2. Metric bảo mật có dữ liệu thật (smoke test vừa tạo login sai và vượt rate limit).
#    Chờ tối đa ~45s: giá trị chỉ vào Prometheus ở lần scrape kế tiếp (15s/lần).
positive() {  # positive <mô tả> <PromQL>
  local v=""
  for _ in $(seq 1 15); do
    v=$(query "$2")
    awk -v v="${v:-0}" 'BEGIN{exit !(v > 0)}' && { ok "$1 ($v)"; return; }
    sleep 3
  done
  fail "$1: $2 is ${v:-missing}"
}
positive "login failures recorded"   'sum(guardgate_auth_login_failures_total{reason="bad_credentials"})'
positive "rate-limited logins recorded" 'sum(guardgate_gateway_blocked_requests_total{reason="rate_limit_auth_ip"})'
positive "unauthenticated requests recorded" 'sum(guardgate_gateway_blocked_requests_total{reason="unauthenticated"})'

# 3. Mọi metric trong dashboard tồn tại thật (panel trống mà không ai biết = giám sát mù)
for m in $(jq -r '.panels[].targets[]?.expr' "$DASHBOARD" \
           | grep -oE '\b(guardgate_[a-z_]+|[a-z_]+_(total|count|bucket|sum|seconds|bytes)|up)\b' | sort -u); do
  n=$(query "count({__name__=\"$m\"})")
  [[ -n "$n" && "$n" != 0 ]] && ok "dashboard metric exists: $m ($n series)" || fail "dashboard metric not found in Prometheus: $m"
done

# 4. Grafana
[[ "$(curl -s -o /dev/null -w '%{http_code}' "$GRAFANA/api/health")" == 200 ]] && ok "grafana healthy" || fail "grafana /api/health"
code=$(curl -s -o /dev/null -w '%{http_code}' "$GRAFANA/api/dashboards/uid/guardgate-security")
[[ "$code" == 401 ]] && ok "grafana rejects anonymous access (401)" || fail "anonymous dashboard access returned $code, expected 401"

pw=${GRAFANA_ADMIN_PASSWORD:-}
[[ -z "$pw" && -f .env ]] && pw=$(sed -n 's/^GRAFANA_ADMIN_PASSWORD=//p' .env | tail -1 | tr -d '\r"'"'")
if [[ -n "$pw" ]]; then
  netrc=$(mktemp); chmod 600 "$netrc"; trap 'rm -f "$netrc"' EXIT
  host=${GRAFANA#*://}; host=${host%%/*}; host=${host%%:*}
  printf 'machine %s login admin password %s\n' "$host" "$pw" > "$netrc"
  title=$(curl -fsS --netrc-file "$netrc" "$GRAFANA/api/dashboards/uid/guardgate-security" | jq -r '.dashboard.title // empty')
  [[ -n "$title" ]] && ok "dashboard provisioned: $title" || fail "dashboard guardgate-security not provisioned"
else
  fail "GRAFANA_ADMIN_PASSWORD not available (env or .env) to check provisioning"
fi

# 5. Metrics không lộ qua điểm vào công khai
# (401 khi không có token vì cổng app deny-by-default; 404 khi có token vì không có route — đều không có dữ liệu)
body=$(curl -s -w '
%{http_code}' "$GATEWAY/actuator/prometheus"); code=${body##*$'
'}; body=${body%$'
'*}
if [[ "$code" != 200 ]] && ! grep -q '^# HELP' <<<"$body"; then ok "gateway does not serve /actuator/prometheus ($code)"
else fail "$GATEWAY/actuator/prometheus returned $code with metrics data"; fi

if (( fails )); then echo "$fails/$checks monitoring runtime check(s) failed"; exit 1; fi
echo "monitoring runtime checks passed ($checks)"
