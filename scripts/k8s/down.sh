#!/usr/bin/env bash
# Xoá cluster k3d "guardgate" (kèm toàn bộ dữ liệu Postgres/Redis trong cluster) và kubeconfig riêng của nó.
# Dùng: bash scripts/k8s/down.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

if [[ -x .tools/k3d.exe ]]; then K3D=.tools/k3d.exe; elif [[ -x .tools/k3d ]]; then K3D=.tools/k3d; else K3D=k3d; fi
# Không có cluster (vd. bước deploy trong CI fail trước khi tạo) thì không có gì để xoá: không báo lỗi thừa (GĐ8)
if "$K3D" cluster list guardgate >/dev/null 2>&1; then
  "$K3D" cluster delete guardgate
else
  echo "no k3d cluster named guardgate, nothing to delete"
fi
rm -f .tools/kubeconfig
