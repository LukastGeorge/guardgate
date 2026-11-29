# Giai đoạn 8: Hardening — xử lý các mục "Known limitations" — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Trạng thái: ✅ HOÀN THÀNH 2026-11-29** (đã duyệt cùng ngày; D28 chỉ 10 mục nhỏ, D29 tách publish thành 3 job).

**Goal:** Đóng các điểm yếu nhỏ đã ghi trong README (mục "Known limitations"), mỗi điểm đi kèm một test hoặc một cổng CI. Như vậy lỗi đó không thể quay lại mà không bị phát hiện.

**Architecture:** Bốn nhóm thay đổi độc lập:
- code ứng dụng
- chuỗi cung ứng của image
- quyền và độ tin cậy của pipeline
- tài liệu

Không đổi kiến trúc. Spring Boot 4 và quét API đã xác thực bằng ZAP nằm ngoài GĐ8, trừ khi D28 nói khác.

**Tech Stack:** như hiện tại (Spring Boot 3.5, Micrometer, Docker, GitHub Actions, bash tests).

**Spec:** `docs/superpowers/specs/2026-11-27-guardgate-design.md`; danh sách gốc ở README, mục "Known limitations".

## Global Constraints

- Mỗi mục được sửa phải có test hoặc luật CI fail **trước** khi sửa và pass **sau** khi sửa (TDD). Luật dạng script phải được thử ngược ít nhất một lần.
- Không làm yếu cổng chặn nào đang có. Mọi digest và hash mới phải lấy từ nguồn chính thức và được đối chiếu chéo.
- Image nền ghim theo digest, và Dependabot (ecosystem `docker`) vẫn cập nhật được digest đó.
- Job có quyền `packages: write` hoặc `id-token: write` không được chạy action hay công cụ quét của bên thứ ba (D29).
- README: mục nào đã sửa thì bỏ khỏi "Known limitations". `docs.test.sh` vẫn phải xanh.

## Review Focus

1. **Gom /64 cho IPv6 làm gộp nhầm IPv4:** IPv4 phải giữ nguyên /32; IPv4-mapped IPv6 (`::ffff:1.2.3.4`) phải được coi là IPv4. → `ClientIpResolverTest` (Task 1).
2. **Loại probe khỏi metric làm mất luôn metric của API:** chỉ `/livez` và `/readyz` bị loại; `/api/**` vẫn được đếm. → `ManagementPortIT` (Task 1).
3. **Tách job publish làm đứt chuỗi "quét → ký → `:latest`":** ký một digest khác với digest đã quét, hoặc gắn `latest` khi chưa ký. → `workflow-policy.test.sh` kiểm tra digest đi xuyên các job qua `outputs` (Task 3).
4. **Glob của risk guard không khớp gì nên pass ngầm:** chạy guard trên một thư mục rỗng phải FAIL. → `check-risk-acceptance.test.sh` (Task 3).
5. **Ghim digest image nền làm hỏng build đa kiến trúc:** dùng digest của *index* (manifest list), không dùng digest của riêng image amd64. → kiểm tra bằng `docker buildx imagetools inspect` (Task 2).

---

### Task 1: Code ứng dụng

**Files:**
- Modify: `gateway/.../web/ClientIpResolver.java`: thêm `String rateLimitKey(ServerWebExchange)` (IPv4 → địa chỉ đầy đủ; IPv6 → prefix `/64`, dạng `2001:db8:1:2::/64`; IPv4-mapped → IPv4). `IpRateLimitWebFilter` dùng hàm này thay cho `resolve`.
- Modify: `auth-service/.../user/AdminBootstrap.java`: từ chối mật khẩu bootstrap dài hơn 72 byte UTF-8 (dùng lại logic của `MaxUtf8BytesValidator`). App fail khi khởi động, thông báo không chứa mật khẩu.
- Create: `ProbeMetricsFilter` (một `MeterFilter` mỗi service, hoặc cấu hình chung): bỏ `http.server.requests` có tag `uri` là `/livez` hoặc `/readyz`.
- Test:
  - `ClientIpResolverTest`: thêm `ipv6ClientsShareA64Bucket`, `ipv4StaysFullAddress`, `ipv4MappedIpv6IsTreatedAsIpv4`
  - `GatewayRoutingSecurityIT#unsignedAlgNoneTokenIsRejected`: token `alg=none` → 401, không request nào tới downstream
  - `AdminBootstrapTest#rejectsPasswordOver72Utf8Bytes`
  - `ManagementPortIT#probesAreNotCountedInHttpMetrics` ở cả 3 service: sau khi gọi `/readyz`, scrape không có `uri="/readyz"`, nhưng có `uri` của một API đã gọi

- [x] Step 1: viết các test trên → chạy, FAIL (riêng test `alg=none` của gateway có thể pass ngay vì Nimbus đã chặn; khi đó ghi nhận là test hồi quy).
- [x] Step 2: cài đặt → `./mvnw verify` xanh.
  - *as-built (phát hiện thêm):* `XForwardedRemoteAddressResolver` của Spring Cloud Gateway tạo
    `new InetSocketAddress(host, port)` nên **tra DNS** cho giá trị không phải IP trong X-Forwarded-For. Test
    `hostnameInForwardedForIsNeverResolved` bắt được. `ClientIpResolver` giờ tự parse header (giữ nguyên ngữ nghĩa
    của SCG, có test) và chỉ chấp nhận IP literal, không bao giờ tra DNS.
- [ ] Step 3: Commit `fix: IPv6 /64 rate-limit buckets, bootstrap password byte limit, probes out of HTTP metrics`

### Task 2: Chuỗi cung ứng của image

**Files:**
- Modify: `Dockerfile` (`maven:3.9-eclipse-temurin-21@sha256:<index>`, `eclipse-temurin:21-jre-alpine@sha256:<index>`)
  - *as-built:* `maven:3.9.11-…` đã một năm không được build lại, nên giữ tag `3.9-…` (JDK mới) và ghim digest. Maven thật sự dùng là bản của `mvnw`.
- Modify: `.mvn/wrapper/maven-wrapper.properties` (`distributionSha256Sum`)
  - *as-built:* không tới được các host `apache.org`, nên đối chiếu bằng SHA-512 của Maven Central cộng chữ ký PGP của release manager (khoá lấy từ keys.openpgp.org)
  - thử ngược: checksum sai thì wrapper từ chối
- Modify: `.dockerignore` (các pattern secret viết dạng `**/…` để khớp mọi cấp thư mục: `**/.env`, `**/*.pem`, `**/*.key`, `**/*.p12`, `**/*.jks`, `**/*.keystore`, `**/id_rsa*`)
- Modify: `scripts/verify-image.sh` (tìm thêm `*.jks`, `*.keystore`, `id_rsa*`)
- Create: `scripts/tests/dockerfile-policy.test.sh`:
  - mọi `FROM`/`ARG *_IMAGE` có `@sha256:`
  - wrapper có `distributionSha256Sum`
  - mọi pattern secret trong `.dockerignore` có dạng `**/`
  - **chứng minh bằng build thật**: một file `nested/dir/leak.jks` giả nằm trong build context tạm sẽ không lọt vào context (dùng `docker build` với một Dockerfile thử chạy `find`)

- [x] Step 1: viết `dockerfile-policy.test.sh` → FAIL. Thêm vào job `pin-check`; thêm luật tương ứng vào `workflow-policy.test.sh`.
- [x] Step 2: sửa các file → test xanh. `docker build` cả 3 image + `verify-image.sh` xanh. `./mvnw -v` vẫn chạy (checksum đúng).
- [ ] Step 3: Commit `build: pin base images by digest, verify the Maven distribution, recursive dockerignore`

### Task 3: Quyền và độ tin cậy của pipeline

**Files:**
- Modify: `scripts/check-risk-acceptance.sh`:
  - quét thêm `*.xml`, `*.kts`, `*.json` trong `src/main`
  - FAIL nếu không tìm thấy thư mục `*/src/main` nào (chống pass ngầm)
- Create: `scripts/tests/check-risk-acceptance.test.sh`: thư mục rỗng → FAIL; dùng `SseEmitter` trong một file `.xml` hay `.java` giả → FAIL; repo thật → PASS
- Modify: `.github/workflows/ci.yml` (D29), tách job `publish` thành 3 job, digest truyền qua **artifact** `digest-<module>`:
  - *as-built:* matrix job không có `outputs` riêng cho từng phần tử, nên dùng artifact
  1. `publish` (`packages: write`): chỉ build và push theo tag SHA
  2. `scan-published` (`packages: read`): Trivy chạy bằng image pin digest trên đúng digest đó; tạo SBOM
  3. `sign` (`packages: write`, `id-token: write`): chỉ chạy cosign (sign, attest với SBOM đã tải về), rồi gắn `:latest`
- Modify: staging:
  - ZAP: exit code `1` (có cảnh báo mức FAIL) cũng làm job fail, không chỉ code `3`
  - `scripts/k8s/down.sh`: không báo lỗi khi cluster không tồn tại; bước teardown không còn lỗi thừa
- Modify: `scripts/tests/workflow-policy.test.sh`:
  - không job nào có `id-token: write` hoặc `packages: write` dùng `aquasecurity/trivy-action`
  - `sign` cần `scan-published`
  - digest trong lệnh ký lấy từ `needs.*.outputs`
  - ZAP: `rc -eq 1` dẫn tới fail
  - pin-check chạy `check-risk-acceptance.test.sh` và `dockerfile-policy.test.sh`

- [x] Step 1: viết các test và luật → FAIL.
- [x] Step 2: sửa script và workflow → test + actionlint xanh.
- [ ] Step 3: Commit `ci: no third-party code with publish rights, stricter risk guard and ZAP gate`

### Task 4: Tài liệu + đóng giai đoạn

- [x] README:
  - bỏ các mục đã sửa khỏi "Known limitations", chỉ giữ những mục còn lại
  - cập nhật sơ đồ và bảng pipeline (job `scan-published` và `sign`)
  - `docs.test.sh` xanh
- [x] Spec: thêm D28/D29, GĐ8 → as-built.
- [ ] Push nhánh → CI xanh → merge vào main (hỏi user) → run trên main xanh (publish, scan, sign, staging).
- [ ] Commit `docs: phase 8 hardening`
