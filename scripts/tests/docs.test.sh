#!/usr/bin/env bash
# Giữ tài liệu khớp với code (GĐ7). Kiểm tra README.md và SECURITY.md:
#  (a) mọi đường dẫn repo và tên file được nhắc tới đều tồn tại
#  (b) bảng OWASP Top 10 (2021) có đủ A01..A10
#  (c) mỗi dòng OWASP trỏ tới ít nhất một test có thật, và mọi test được nhắc đều tồn tại
#  (d) cổng app/quản trị nhắc trong README khớp charts/guardgate/values.yaml
#  (e) không có email nào ngoài các domain dành cho ví dụ
# Dùng: bash scripts/tests/docs.test.sh
set -uo pipefail
cd "$(dirname "$0")/../.."
DOCS=(README.md SECURITY.md)
fails=0; fail() { echo "FAIL: $*"; fails=$((fails + 1)); }

# File trong repo: đã track + chưa track nhưng không bị .gitignore (file mới trước khi commit)
tracked=$( { git ls-files; git ls-files --others --exclude-standard; } | sort -u)
top=$(cut -d/ -f1 <<<"$tracked" | sort -u)
basenames=$(sed 's|.*/||' <<<"$tracked" | sort -u)
# Đường dẫn sinh ra lúc chạy (gitignored) mà tài liệu được phép nhắc tới
generated='^(\.tools/|target/|\.env$)'

# ---- (a) đường dẫn và tên file ----
for doc in "${DOCS[@]}"; do
  [[ -f "$doc" ]] || { fail "$doc not found"; continue; }
  # Token dạng đường dẫn (có '/'), bỏ dấu câu ở cuối; bỏ URL, glob, placeholder
  while read -r tok; do
    tok=${tok%%[.,:;)\`\'\"]}; tok=${tok%%[.,:;)]}
    [[ -z "$tok" || "$tok" == *'*'* || "$tok" == *'<'* || "$tok" == *'{'* || "$tok" == *'$'* ]] && continue
    first=${tok%%/*}
    grep -qxF -- "$first" <<<"$top" || continue          # chỉ xét token bắt đầu bằng mục gốc có thật của repo
    [[ "$tok" =~ $generated ]] && continue
    [[ -e "$tok" ]] || fail "$doc mentions missing path: $tok"
  done < <(grep -v '://' "$doc" | grep -oE '(^|[ `(\[])\.?[A-Za-z0-9_.-]+(/[A-Za-z0-9_.*-]+)+/?' | sed -E 's/^[ `(\[]//' | sort -u)

  # Tên file đứng một mình trong backtick, vd. `AuthMetrics.java`
  while read -r name; do
    [[ "$name" =~ $generated ]] && continue
    grep -qxF -- "$name" <<<"$basenames" || fail "$doc mentions missing file: $name"
  done < <(grep -oE '`[A-Za-z0-9_.-]+\.(java|sh|yml|yaml|json|tsv|md)`' "$doc" | tr -d '`' | sort -u)
done

# ---- (b) + (c) bảng OWASP ----
rows=$(grep -E '^\| *A(0[1-9]|10)\b' README.md)
for n in 01 02 03 04 05 06 07 08 09 10; do
  c=$(grep -cE "^\| *A$n\b" <<<"$rows")
  [[ "$c" == 1 ]] || fail "OWASP table must have exactly one row A$n (found $c)"
done
while IFS= read -r row; do
  [[ -z "$row" ]] && continue
  id=$(grep -oE 'A(0[1-9]|10)' <<<"$row" | head -1)
  found=0
  for t in $(grep -oE '\b[A-Z][A-Za-z0-9]*(Test|IT)\b|\b[a-z0-9-]+\.test\.sh\b' <<<"$row" | sort -u); do
    if [[ "$t" == *.test.sh ]]; then path="scripts/tests/$t"; [[ -f "$path" ]] && found=1 || fail "$id mentions missing test $t"
    elif grep -qE "/src/test/java/.*/$t\.java$" <<<"$tracked"; then found=1
    else fail "$id mentions missing test class $t"; fi
  done
  # Class#method: method phải có thật trong class (test đổi tên thì bảng không được trỏ vào khoảng trống)
  for ref in $(grep -oE '[A-Z][A-Za-z0-9]*(Test|IT)#[a-zA-Z0-9]+' <<<"$row" | sort -u); do
    cls=${ref%%#*}; method=${ref#*#}
    file=$(grep -E "/src/test/java/.*/$cls\.java$" <<<"$tracked" | head -1)
    [[ -n "$file" ]] && grep -qE "void $method\(" "$file" || fail "$id mentions missing test method $ref"
  done
  (( found )) || fail "$id has no test proving the control"
done <<<"$rows"

# ---- (d) cổng ----
values=charts/guardgate/values.yaml
known=$(grep -E '^\s+(port|managementPort): [0-9]+' "$values" | grep -oE '[0-9]+' | sort -u)
for p in $(grep -ohE '\b(80[0-9]{2}|90[0-9]{2})\b' README.md | sort -u); do
  case $p in 8088|9090) continue ;; esac                 # Ingress của k3d, Prometheus
  grep -qxF "$p" <<<"$known" || fail "README mentions port $p, not defined in $values"
done

# ---- (e) email ----
for doc in "${DOCS[@]}"; do
  while read -r email; do
    [[ "$email" =~ @(example\.com|[A-Za-z0-9.-]*\.invalid|guardgate\.test|users\.noreply\.github\.com)$ ]] && continue
    fail "$doc contains a non-example email address: ${email%%@*}@…"
  done < <(grep -oE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' "$doc" | sort -u)
done

if (( fails )); then echo "$fails documentation check(s) failed"; exit 1; fi
echo "docs tests passed ($(wc -l <<<"$rows" | tr -d ' ') OWASP rows)"
