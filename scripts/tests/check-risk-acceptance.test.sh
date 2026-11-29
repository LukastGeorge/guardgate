#!/usr/bin/env bash
# Test cho scripts/check-risk-acceptance.sh (GĐ8):
#  - repo thật -> PASS
#  - không tìm thấy mã nguồn nào để quét -> FAIL (không được "xanh" vì glob không khớp gì)
#  - dùng tính năng bị ảnh hưởng trong .java hoặc trong cấu hình XML/Kotlin script -> FAIL
set -uo pipefail
cd "$(dirname "$0")/../.."
fails=0; fail() { echo "FAIL: $*"; fails=$((fails + 1)); }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

bash scripts/check-risk-acceptance.sh . >/dev/null 2>&1 || fail "the real repository should pass"

mkdir -p "$tmp/empty"
bash scripts/check-risk-acceptance.sh "$tmp/empty" >/dev/null 2>&1 && fail "an empty tree must fail (nothing was scanned)"

mkdir -p "$tmp/java/svc/src/main/java"
echo 'class A { org.springframework.web.servlet.mvc.method.annotation.SseEmitter e; }' > "$tmp/java/svc/src/main/java/A.java"
bash scripts/check-risk-acceptance.sh "$tmp/java" >/dev/null 2>&1 && fail "SseEmitter in Java must fail"

mkdir -p "$tmp/xml/svc/src/main/resources"
echo '<bean class="org.springframework.web.servlet.view.xslt.XsltViewResolver"/>' > "$tmp/xml/svc/src/main/resources/views.xml"
bash scripts/check-risk-acceptance.sh "$tmp/xml" >/dev/null 2>&1 && fail "XsltViewResolver in XML config must fail"

mkdir -p "$tmp/kts/svc/src/main/kotlin"
echo 'val r = coRouter { }' > "$tmp/kts/svc/src/main/kotlin/routes.kts"
bash scripts/check-risk-acceptance.sh "$tmp/kts" >/dev/null 2>&1 && fail "coRouter in a Kotlin script must fail"

if (( fails )); then echo "$fails risk-acceptance test(s) failed"; exit 1; fi
echo "risk-acceptance guard tests passed"
