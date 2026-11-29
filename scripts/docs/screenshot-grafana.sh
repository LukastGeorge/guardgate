#!/usr/bin/env bash
# Chụp dashboard "GuardGate — Security overview" ra docs/images/grafana-security.png (D26).
# Cần Grafana đang chạy và có dữ liệu (chạy scripts/smoke-test.sh trước):
#   compose: docker compose --profile monitoring up -d --wait       (Grafana ở 127.0.0.1:3000)
#   k3d:     kubectl -n guardgate port-forward svc/grafana 3000:3000
# Dùng: bash scripts/docs/screenshot-grafana.sh [grafana-url-seen-from-a-container]
#   mặc định http://host.docker.internal:3000 (Docker Desktop; trên Linux thêm --add-host bên dưới đã lo)
#
# Chuỗi cung ứng: image Playwright pin digest; gói playwright cài bằng pip --require-hashes (requirements có hash).
# Mật khẩu Grafana: biến GRAFANA_ADMIN_PASSWORD hoặc key cùng tên trong .env; truyền vào container bằng
# `-e GRAFANA_ADMIN_PASSWORD` (KHÔNG kèm giá trị trên dòng lệnh) và không bao giờ in ra.
set -euo pipefail
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1

IMAGE=mcr.microsoft.com/playwright/python:v1.65.1-noble@sha256:0ab41a37431309d72b7a26f40ef1fdb464a62740196b2143965a2f59dc090409
export GRAFANA_URL=${1:-http://host.docker.internal:3000}

if [[ -z "${GRAFANA_ADMIN_PASSWORD:-}" && -f .env ]]; then
  GRAFANA_ADMIN_PASSWORD=$(sed -n 's/^GRAFANA_ADMIN_PASSWORD=//p' .env | tail -1 | tr -d '\r"'"'")
fi
[[ -n "${GRAFANA_ADMIN_PASSWORD:-}" ]] || { echo "FAIL: GRAFANA_ADMIN_PASSWORD not set (env or .env)"; exit 1; }
export GRAFANA_ADMIN_PASSWORD

mkdir -p docs/images
work=$(pwd -W 2>/dev/null || pwd)
docker run --rm --user pwuser --add-host host.docker.internal:host-gateway \
  -e GRAFANA_ADMIN_PASSWORD -e GRAFANA_URL -e OUT=/out/grafana-security.png \
  -v "$work/scripts/docs:/work:ro" -v "$work/docs/images:/out" \
  "$IMAGE" sh -c '
    pip install -q --disable-pip-version-check --require-hashes --no-deps --target /tmp/pkgs \
         -r /work/requirements-screenshot.txt \
    && PYTHONPATH=/tmp/pkgs python3 /work/screenshot-grafana.py'
