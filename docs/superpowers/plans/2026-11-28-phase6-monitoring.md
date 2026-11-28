# Giai đoạn 6: Giám sát (Prometheus + Grafana) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Trạng thái: ✅ HOÀN THÀNH 2026-11-28** (đã duyệt cùng ngày; D19 cổng quản trị riêng, D22 compose + chart tối giản, D23, D24).

**Goal:** Mỗi service xuất metric Prometheus trên một cổng quản trị không lộ ra ngoài. Có thêm metric nghiệp vụ về các sự kiện bảo mật (đăng nhập thất bại, khoá tài khoản, refresh reuse, request bị gateway chặn). Prometheus thu thập và cảnh báo, Grafana hiển thị dashboard dựng sẵn. Chạy được ở cả compose và k3d.

**Architecture:** Actuator chuyển sang `management.server.port` = cổng app + 1000. Probe ở lại cổng app qua `/livez` và `/readyz`. Metric nghiệp vụ nằm trong `AuthMetrics` (auth-service) và `BlockedRequestMetrics` (gateway, đã có). Mọi counter được đăng ký sẵn với giá trị 0. Một bộ cấu hình dùng chung ở `monitoring/` (prometheus.yml, alert rules kèm unit test, provisioning Grafana, dashboard JSON) được mount vào compose (profile `monitoring`) và được chart nhúng vào ConfigMap (`monitoring.enabled`). Test sẽ fail nếu bản trong chart lệch với bản gốc.

**Tech Stack:** Micrometer + `micrometer-registry-prometheus` (BOM của Boot 3.5), Prometheus 3.x, Grafana 12.x (image pin theo digest), promtool, jq.

**Spec:** `docs/superpowers/specs/2026-11-27-guardgate-design.md`, mục 4 (D19, D22–D24) và mục 6 (Giai đoạn 6)

## Global Constraints

- Cổng quản trị: gateway `9080`, auth-service `9081`, demo-service `9082`. Chỉ mở `health,info,prometheus`. `show-details: never` giữ nguyên.
- Cổng app chỉ còn `/livez`, `/readyz` (permitAll). `/actuator/**` trên cổng app → 404.
- Tên metric (sau khi Prometheus chuẩn hoá):
  - `guardgate_auth_login_failures_total{reason}`, với reason ∈ `bad_credentials`, `unknown_account`, `locked`, `disabled`
  - `guardgate_auth_accounts_locked_total`
  - `guardgate_auth_refresh_reuse_total`
  - `guardgate_gateway_blocked_requests_total{reason}`, với reason ∈ `rate_limit_ip`, `rate_limit_auth_ip`, `rate_limit_user`, `unauthenticated`, `forbidden`, `body_too_large`
- D24: label không bao giờ chứa email, user id, IP hay token. Mọi cặp (metric, reason) ở trên phải có mặt với giá trị 0 ngay khi khởi động.
- `management.metrics.distribution.percentiles-histogram.http.server.requests: true` (để tính p95 bằng `histogram_quantile`). Tag chung `application=<tên service>`.
- Alert rule (D23), nằm trong `monitoring/prometheus/rules/guardgate.rules.yml`:
  - `GuardGateLoginFailureSpike`: `sum(rate(guardgate_auth_login_failures_total[2m])) * 60 > 20` (*as-built:* 2m, vì range của Prometheus 3 mở bên trái), kéo dài 1 phút, severity warning
  - `GuardGateRefreshTokenReuse`: `increase(guardgate_auth_refresh_reuse_total[5m]) > 0`, severity critical
  - `GuardGateHigh5xxRatio`: tỉ lệ 5xx của `http_server_requests_seconds_count` theo `application` > 0.05, kéo dài 5 phút
  - `GuardGateTargetDown`: `up == 0`, kéo dài 1 phút
- Prometheus và Grafana:
  - Image pin theo digest. Chạy non-root (Prometheus 65534, Grafana 472), root FS chỉ đọc (thư mục ghi dùng volume/emptyDir).
  - Compose bind `127.0.0.1:9090` và `127.0.0.1:3000`.
  - Grafana: `GF_AUTH_ANONYMOUS_ENABLED=false`, `GF_USERS_ALLOW_SIGN_UP=false`, mật khẩu admin lấy từ `GRAFANA_ADMIN_PASSWORD` (`.env`, hoặc Secret `guardgate-grafana`).
- K8s:
  - Prometheus không có ServiceAccount token, scrape bằng static target `<service>:<mgmt-port>`.
  - NetworkPolicy chỉ mở prometheus → cổng 9080/9081/9082 và grafana → prometheus:9090.
  - Grafana không có Ingress (truy cập bằng `kubectl port-forward`).

## Review Focus

1. **Lộ metrics ra ngoài:** gọi `/actuator/prometheus` qua gateway hay Ingress, hoặc gọi cổng app, đều phải ra 404. Metric chứa thông tin nhạy cảm như tên route và lượng lỗi. → IT của từng service (Task 1) và bước smoke test qua Ingress (Task 5).
2. **Sự kiện đầu tiên bị bỏ sót:** counter chỉ xuất hiện khi lần đầu tăng, nên `increase()` không thấy bước 0 → 1, và alert refresh reuse không bao giờ bắn trong lần đầu. → test "counter có sẵn với giá trị 0" (Task 2, 3) và test promtool dùng chuỗi giá trị bắt đầu từ 0 (Task 4).
3. **Dữ liệu cá nhân trong label:** một ai đó thêm tag `email` cho tiện debug. → test duyệt toàn bộ output `/actuator/prometheus`, cấm các label `email|user|userId|ip|token|sub` và cấm chuỗi email/IP của request vừa gửi (Task 2).
4. **Probe hỏng sau khi actuator đổi cổng:** HEALTHCHECK của Docker và probe của K8s vẫn trỏ `/actuator/health/*` trên cổng app → container unhealthy, pod restart liên tục. → `verify-image.sh` kiểm tra HEALTHCHECK dùng `/readyz`; helm-policy kiểm tra probe path; up.sh dựng lại từ đầu với 0 restart (Task 1, 5).
5. **Dashboard dùng metric không tồn tại:** panel trống nhưng không ai biết. → test lấy mọi `expr` trong dashboard JSON và đối chiếu tên metric với `/actuator/prometheus` thật (Task 4).

---

### Task 1: Cổng quản trị + Prometheus registry cho 3 service

**Files:**
- Modify: `auth-service/pom.xml`, `gateway/pom.xml`, `demo-service/pom.xml` (thêm `io.micrometer:micrometer-registry-prometheus`, version theo BOM)
- Modify: `*/src/main/resources/application.yml` (`management.server.port: ${MANAGEMENT_PORT:<port>}`, exposure, `probes.add-additional-paths: true`, histogram, tag `application`)
- Modify: 3 `SecurityConfig`:
  - permitAll cho `/livez`, `/readyz`
  - thêm chain `managementChain` ưu tiên cao nhất, khớp theo cổng cục bộ so với `local.management.port` (`ManagementPortRequestMatcher` / `ManagementPortExchangeMatcher`), permitAll
  - *as-built:* so theo cổng tường minh hơn `EndpointRequest`; endpoint không mở trả 404 chứ không phải 401
  - IT bật exporter bằng `@AutoConfigureObservability(tracing = false)`, vì `@SpringBootTest` mặc định tắt exporter
- Modify: `Dockerfile` (HEALTHCHECK → `http://127.0.0.1:${PORT}/readyz`), `scripts/verify-image.sh` (kiểm tra HEALTHCHECK chứa `/readyz`)
- Modify: `charts/guardgate/templates/app-deployment.yaml` (probe `/livez`, `/readyz`; thêm containerPort `metrics`), `values.yaml` (`apps.*.managementPort`), `app-service.yaml` (port `metrics`)
- Modify: `scripts/tests/helm-policy.test.sh` (probe path phải là `/livez` hoặc `/readyz`)
- Test: `auth-service/src/test/java/com/guardgate/auth/ManagementPortIT.java`, `gateway/src/test/java/com/guardgate/gateway/ManagementPortIT.java`, `demo-service/src/test/java/com/guardgate/demo/ManagementPortIT.java`

**Interfaces:**
- Produces: `GET :<mgmt>/actuator/prometheus` (200, `text/plain`, không cần token); `GET :<app>/livez|/readyz` (200).

- [x] **Step 1: Viết `ManagementPortIT`** (mỗi service; `management.server.port=0`, lấy cổng bằng `@LocalManagementPort`):
  - `prometheusOnManagementPortNeedsNoToken`: 200, body chứa `jvm_memory_used_bytes` và `application="<tên service>"`.
  - `actuatorIsNotServedOnAppPort`: `/actuator/prometheus` và `/actuator/health` trên cổng app không trả 200.
  - `probesOnAppPort`: `/livez`, `/readyz` → 200, body không có `components`/`details`.
  - `sensitiveEndpointsStayClosed`: `/actuator/env`, `/actuator/heapdump` trên cổng quản trị → 404.
  - Gateway có thêm `actuatorIsNotRoutedToDownstream`: `/actuator/prometheus` đi qua route của gateway → 404.
- [x] **Step 2: Chạy** `./mvnw -q verify -pl auth-service,gateway,demo-service` → FAIL (chưa có registry, chưa có cổng quản trị).
- [x] **Step 3: Cấu hình + SecurityConfig + Dockerfile + chart** đến khi pass. `verify-image.sh` thêm điều kiện: `Healthcheck.Test` chứa `/readyz`.
- [x] **Step 4: Chạy** `./mvnw -q verify`, `bash scripts/tests/helm-policy.test.sh`, build lại một image rồi `bash scripts/verify-image.sh <image>` → tất cả xanh.
- [ ] **Step 5: Commit:** `feat(metrics): prometheus on a dedicated management port, probes on /livez /readyz`

### Task 2: Metric nghiệp vụ của auth-service

**Files:**
- Create: `auth-service/src/main/java/com/guardgate/auth/audit/AuthMetrics.java`
- Modify: `auth/AuthService.java` (đường đăng nhập thất bại và khoá tài khoản), `auth/RefreshTokenService.java` (reuse)
- Test: `auth-service/src/test/java/com/guardgate/auth/audit/AuthMetricsTest.java`, `auth-service/src/test/java/com/guardgate/auth/AuthMetricsIT.java`

**Interfaces:**
- Produces:
  - `enum LoginFailureReason { BAD_CREDENTIALS, UNKNOWN_ACCOUNT, LOCKED, DISABLED }`, mỗi giá trị có `tag()` trả về dạng snake_case.
  - `AuthMetrics(MeterRegistry)` với các method `void loginFailure(LoginFailureReason)`, `void accountLocked()`, `void refreshReuse()`. Constructor đăng ký sẵn mọi counter.

- [x] **Step 1: `AuthMetricsTest`** (dùng `SimpleMeterRegistry`):
  - `allCountersExistAtZero`: 4 counter `guardgate.auth.login.failures` (mỗi reason một counter) + `guardgate.auth.accounts.locked` + `guardgate.auth.refresh.reuse`, tất cả có `count() == 0.0`.
  - `loginFailureIncrementsOnlyItsReason`.
- [x] **Step 2: `AuthMetricsIT`** (Testcontainers, gọi qua HTTP):
  - Sai mật khẩu → `bad_credentials` +1.
  - Email lạ → `unknown_account` +1.
  - Sai đủ 5 lần → `accounts_locked` +1, lần đăng nhập sau đó → `locked` +1.
  - Dùng lại refresh token cũ → `refresh_reuse` +1.
  - `noPersonalDataInLabels`: output của `/actuator/prometheus` không có label key nào khớp `(?i)email|user|ip|token|sub`, và không chứa email hay `X-Forwarded-For` của request vừa gửi.
- [x] **Step 3: Chạy** → FAIL. **Step 4: Cài đặt** (gọi metrics ngay cạnh từng `audit.record(LOGIN_FAILURE/ACCOUNT_LOCKED/REFRESH_TOKEN_REUSE_DETECTED)` hiện có) → PASS.
- [ ] **Step 5: Commit:** `feat(metrics): auth security counters (login failures, lockouts, refresh reuse)`

### Task 3: Lý do chặn bổ sung ở gateway

**Files:**
- Modify: `gateway/.../ratelimit/BlockedRequestMetrics.java` (đăng ký sẵn cả 6 reason; đổi method thành `increment(BlockReason)`)
- Create: `gateway/.../ratelimit/BlockReason.java` (`enum`; `RateLimitPolicy.metricReason()` trả về `BlockReason`)
- Modify: `security/ProblemDetailServerAuthenticationEntryPoint.java` (`UNAUTHENTICATED`), `security/ProblemDetailServerAccessDeniedHandler.java` (`FORBIDDEN`), `web/RequestBodySizeLimitFilter.java` (`BODY_TOO_LARGE`)
- Test: `gateway/src/test/java/com/guardgate/gateway/ratelimit/BlockedRequestMetricsTest.java`, `gateway/src/test/java/com/guardgate/gateway/BlockedRequestMetricsIT.java` (*as-built:* IT riêng thay vì thêm assertion vào `GatewayRoutingSecurityIT`)

**Interfaces:**
- Produces: `enum BlockReason { RATE_LIMIT_IP, RATE_LIMIT_AUTH_IP, RATE_LIMIT_USER, UNAUTHENTICATED, FORBIDDEN, BODY_TOO_LARGE }`, mỗi giá trị có `tag()`.

- [x] **Step 1: Test:**
  - `allReasonsExistAtZero`.
  - Trong `GatewayRoutingSecurityIT`: không có token → `unauthenticated` +1; USER gọi route admin → `forbidden` +1; body 2 MB → `body_too_large` +1; token bị thu hồi → `unauthenticated` +1.
- [x] **Step 2: Chạy** → FAIL. **Step 3: Cài đặt** → PASS (các IT rate limit hiện có vẫn xanh).
- [ ] **Step 4: Commit:** `feat(metrics): gateway counts auth, authorization and body-size rejections`

### Task 4: Cấu hình Prometheus + Grafana dùng chung, compose profile `monitoring`

**Files:**
- Create: `monitoring/prometheus/prometheus.yml` (scrape 15s; job `guardgate`, `static_configs` `auth-service:9081`, `gateway:9080`, `demo-service:9082`)
  - *as-built:* tên Service trên K8s trùng với compose, nên một file dùng cho cả hai môi trường, không cần `targets/`
- Create: `monitoring/prometheus/rules/guardgate.rules.yml`, `monitoring/prometheus/rules/guardgate.rules.test.yml`
- Create: `monitoring/grafana/provisioning/datasources/prometheus.yml`, `monitoring/grafana/provisioning/dashboards/guardgate.yml`, `monitoring/grafana/dashboards/guardgate-security.json`
- Modify: `docker-compose.yml` (service `prometheus`, `grafana` với `profiles: [monitoring]`), `.env.example` (`GRAFANA_ADMIN_PASSWORD=`)
- Create: `scripts/tests/monitoring-config.test.sh` (tĩnh), `scripts/tests/monitoring-runtime.test.sh` (`[prometheus-url]`)

**Interfaces:**
- Produces: thư mục `monitoring/` mà Task 5 nhúng vào chart. Job Prometheus tên `guardgate`, label `application` lấy từ tag của Micrometer.

- [x] **Step 1: `guardgate.rules.test.yml`:** với mỗi alert, một case bắn và một case không bắn. Có case: refresh reuse đi từ `0 0 1` → bắn; login failures 30/phút trong 2 phút → bắn, 10/phút → không bắn; 5xx 10% → bắn, 1% → không bắn.
- [x] **Step 2: `monitoring-config.test.sh`:**
  - Chạy `promtool check config`, `promtool check rules`, `promtool test rules` trong image Prometheus (pin digest).
  - Dashboard JSON hợp lệ.
  - Mọi tên metric trong các `expr` thuộc tập: metric ở Global Constraints, `http_server_requests_seconds_*`, `jvm_*`, `process_*`, `up`.
  - Dashboard có đủ 5 panel theo spec: blocked theo reason, login failure theo thời gian, accounts locked, 4xx/5xx, latency p95.
  → chạy, FAIL.
- [x] **Step 3: Viết config + dashboard + compose** → `monitoring-config.test.sh` PASS.
- [x] **Step 4: Runtime:**
  - `docker compose --profile monitoring up -d --build --wait`, rồi `bash scripts/smoke-test.sh`.
  - `bash scripts/tests/monitoring-runtime.test.sh http://127.0.0.1:9090` phải thấy:
    - 3 target `up == 1`
    - `guardgate_auth_login_failures_total{reason="bad_credentials"} > 0`
    - `guardgate_gateway_blocked_requests_total{reason="rate_limit_auth_ip"} > 0`
    - Grafana `/api/health` OK; đăng nhập không có mật khẩu → 401; dashboard `guardgate-security` tồn tại (gọi API với mật khẩu admin từ `.env`, không in ra)
    - `curl 127.0.0.1:8080/actuator/prometheus` → không phải 200, body không có dữ liệu metric (*as-built:* 401 khi không có token, vì cổng app áp dụng deny-by-default)
- [ ] **Step 5: Commit:** `feat(monitoring): prometheus rules with unit tests, grafana dashboard, compose profile`

### Task 5: Giám sát trên K8s (chart) + CI

**Files:**
- Create: `charts/guardgate/templates/monitoring-prometheus.yaml`, `monitoring-grafana.yaml`, `monitoring-configmaps.yaml` (`.Files.Glob "files/monitoring/**"`)
- Create: `charts/guardgate/files/monitoring/` (bản sao y hệt `monitoring/`), `charts/guardgate/ci/monitoring-values.yaml`
- Modify: `templates/networkpolicy.yaml` (cạnh prometheus → 9080/9081/9082, grafana → prometheus:9090; khi `monitoring.enabled`), `values.yaml` (`monitoring.enabled: false`, image, resources), `scripts/k8s/create-secrets.sh` (Secret `guardgate-grafana`: `GRAFANA_ADMIN_PASSWORD`), `scripts/k8s/up.sh` (`GG_MONITORING=1` → `--set monitoring.enabled=true`)
- Modify: `scripts/tests/helm-policy.test.sh`:
  - render thêm một lần với `monitoring.enabled=true`; prometheus/grafana qua toàn bộ luật securityContext
  - prometheus không có ClusterRole/RoleBinding
  - grafana chỉ được dùng `guardgate-grafana`
  - bản trong chart giống hệt `monitoring/`, trừ thư mục targets
- Modify: `scripts/tests/k8s-netpol.test.sh` (khi có prometheus: prometheus → auth:9081 OPEN, prometheus → postgres BLOCKED, stranger → auth:9081 BLOCKED)
- Modify: `.github/workflows/ci.yml`:
  - job `helm` chạy `monitoring-config.test.sh`
  - staging bật `GG_MONITORING=1`, chạy `monitoring-runtime.test.sh` qua `kubectl port-forward`
  - thêm bước smoke: `$BASE_URL/actuator/prometheus` → 404
- Modify: `scripts/tests/workflow-policy.test.sh`

- [x] **Step 1: Mở rộng `helm-policy.test.sh`, `workflow-policy.test.sh`** → FAIL.
- [x] **Step 2: Viết template + script + workflow** → helm-policy, workflow-policy, actionlint, trivy config xanh.
- [x] **Step 3: `GG_MONITORING=1 bash scripts/k8s/up.sh`** từ cluster mới:
  - 0 restart, 0 vi phạm PSA
  - smoke test qua Ingress pass, `k8s-netpol.test.sh` pass
  - `monitoring-runtime.test.sh` qua port-forward pass
- [ ] **Step 4: Commit:** `feat(helm): optional prometheus and grafana with scrape-only network policy`

### Task 6: Tài liệu

- [x] README:
  - mục "Giám sát": sơ đồ scrape, cách bật (compose profile / `GG_MONITORING=1`), danh sách metric và alert
  - *as-built:* chưa có ảnh chụp dashboard; muốn chụp tự động cần cài Grafana image renderer, để lại cho GĐ7
  - bảng OWASP: A09 → GĐ6 ✅
- [ ] Spec: GĐ6 → as-built, D19/D22/D23/D24 → ✅. Merge vào main (hỏi user) → run trên main xanh.
- [ ] Commit: `docs: monitoring guide`
