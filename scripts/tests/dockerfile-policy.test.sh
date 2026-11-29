#!/usr/bin/env bash
# Chuỗi cung ứng của image (GĐ8):
#  - mọi image nền trong Dockerfile ghim theo digest (tag có thể bị trỏ sang image khác)
#  - Maven wrapper kiểm tra SHA-256 của bản Maven tải về
#  - .dockerignore loại file secret ở MỌI cấp thư mục (chứng minh bằng một lần build thật)
# Dùng: bash scripts/tests/dockerfile-policy.test.sh
set -uo pipefail
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1
fails=0; fail() { echo "FAIL: $*"; fails=$((fails + 1)); }
ok() { echo "  ok  $*"; }

# ---- 1. Image nền theo digest ----
refs=$( { grep -E '^FROM ' Dockerfile | awk '{print $2}'; grep -E '^ARG [A-Z_]*IMAGE=' Dockerfile | cut -d= -f2-; } )
while read -r ref; do
  [[ -z "$ref" || "$ref" == '${'* ]] && continue          # FROM ${RUNTIME_IMAGE}: kiểm tra ở giá trị của ARG
  if [[ "$ref" =~ @sha256:[0-9a-f]{64}$ ]]; then ok "pinned: ${ref%%@*}"; else fail "base image not pinned by digest: $ref"; fi
done <<<"$refs"

# ---- 2. Maven wrapper ----
props=.mvn/wrapper/maven-wrapper.properties
grep -qE '^distributionSha256Sum=[0-9a-f]{64}$' "$props" \
  && ok "maven wrapper verifies the distribution checksum" \
  || fail "$props has no distributionSha256Sum"

# Build trong image dùng mvn của image (đã xác minh qua digest). mvnw trong image không có unzip sẽ tải bản .tar.gz,
# không khớp checksum của bản .zip (lỗi thật ở CI GĐ8) -> cấm gọi mvnw trong Dockerfile.
if grep -qE '^RUN .*mvnw' Dockerfile; then fail "Dockerfile runs mvnw (checksum is for the .zip; the image has no unzip)"
else ok "Dockerfile builds with the image's own, digest-verified Maven"; fi

# ---- 3. .dockerignore ở mọi cấp thư mục ----
for pattern in '**/.env' '**/.env.*' '**/*.pem' '**/*.key' '**/*.p12' '**/*.jks' '**/*.keystore' '**/id_rsa*'; do
  grep -qxF -- "$pattern" .dockerignore || fail ".dockerignore is missing $pattern"
done

# Bằng chứng thật: build context chứa secret nằm sâu trong thư mục con, xuất context ra ngoài và kiểm tra
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/ctx/nested/dir" "$tmp/out"
cp .dockerignore "$tmp/ctx/"
for f in nested/dir/leak.jks nested/dir/server.keystore nested/.env nested/dir/id_rsa nested/dir/tls.pem; do
  echo "fake-secret" > "$tmp/ctx/$f"
done
echo "keep" > "$tmp/ctx/nested/dir/App.java"
printf 'FROM scratch\nCOPY . /\n' > "$tmp/ctx/Dockerfile.probe"
ctx=$(cd "$tmp/ctx" && (pwd -W 2>/dev/null || pwd)); out=$(cd "$tmp/out" && (pwd -W 2>/dev/null || pwd))
if docker build -q -f "$ctx/Dockerfile.probe" --output "type=local,dest=$out" "$ctx" >/dev/null 2>"$tmp/build.err"; then
  leaked=$(cd "$tmp/out" && find . -type f \( -name '*.jks' -o -name '*.keystore' -o -name '.env' -o -name 'id_rsa' -o -name '*.pem' \) | sort)
  [[ -z "$leaked" ]] && ok "nested secrets stay out of the build context" || fail "secrets reached the build context: $leaked"
  [[ -f "$tmp/out/nested/dir/App.java" ]] || fail "probe build lost a normal file (test is broken)"
else
  fail "probe build failed: $(head -3 "$tmp/build.err")"
fi

if (( fails )); then echo "$fails dockerfile policy check(s) failed"; exit 1; fi
echo "dockerfile policy tests passed"
