# GuardGate

[![CI](https://github.com/LukastGeorge/guardgate/actions/workflows/ci.yml/badge.svg)](https://github.com/LukastGeorge/guardgate/actions/workflows/ci.yml)

**An API gateway and authentication service built secure by default, with a DevSecOps pipeline that fails the build
instead of trusting good intentions.** Java 21 · Spring Boot 3 · Spring Cloud Gateway · PostgreSQL · Redis ·
Docker · Helm · Kubernetes (k3d) · Prometheus · Grafana · GitHub Actions.

Every security claim below is backed by a test or a CI gate: see the [OWASP Top 10 mapping](#owasp-top-10-2021-mapping).

## Security highlights

- **Stateless JWT (RS256) with real revocation.** Short-lived access tokens, opaque refresh tokens stored only as
  SHA-256 hashes, rotation on every refresh, and **reuse detection that revokes the whole token family**. Logout puts
  the access token's `jti` on a Redis denylist that the gateway checks **fail-closed**.
- **Brute-force resistance.** Account lockout after 5 failures (one atomic SQL update, so it stays correct under
  concurrent requests), identical errors and timing for unknown accounts, and per-IP and per-user token-bucket rate
  limits that a spoofed `X-Forwarded-For` cannot reset (IPv6 clients are bucketed per /64, and the gateway never
  makes a DNS lookup for a value a client controls).
- **Defense in depth.** The gateway verifies every JWT, and each downstream service verifies it again. Only the gateway
  is reachable from outside; in Kubernetes every other connection is denied by NetworkPolicy.
- **Least privilege everywhere.** Non-root, read-only containers with all capabilities dropped; Pod Security
  `restricted`; one Secret per component (the internet-facing gateway never holds the JWT signing key or a database
  password); no ServiceAccount tokens mounted; no RBAC needed by any workload.
- **Supply chain.** Every GitHub Action is pinned by commit SHA, every base and tool image by digest, and every downloaded binary
  (Maven, Helm, k3d) by SHA-256.
  Images are scanned in a read-only job, then signed with cosign (keyless) in a separate job that runs no
  third-party scanner, and given an SBOM attestation. Staging deploys **exactly the
  digest that was verified**.
- **Observable attacks, private data.** Prometheus metrics count failed logins, lockouts, refresh-token reuse and
  blocked requests, with alert rules that have their own unit tests. Labels never carry an email, IP or user id, and
  metrics live on a management port that is never exposed.

## Quick start

Requirements: JDK 21+, Docker, OpenSSL (Git Bash on Windows has it), `curl` and `jq`.

```bash
cp .env.example .env
# Set every password in .env, then generate the JWT signing key and paste it into JWT_PRIVATE_KEY:
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 | openssl pkcs8 -topk8 -nocrypt -outform DER | openssl base64 -A

docker compose up -d --build --wait     # Postgres, Redis, auth-service, demo-service, gateway
bash scripts/smoke-test.sh              # end-to-end checks through http://localhost:8080
docker compose down                     # stop (keeps data); add -v to delete volumes
```

| Want to… | Run |
|---|---|
| Add Prometheus + Grafana | `docker compose --profile monitoring up -d --build --wait` (needs `GRAFANA_ADMIN_PASSWORD`) |
| Run on Kubernetes (k3d) | `bash scripts/k8s/up.sh`, then `bash scripts/smoke-test.sh http://guardgate.localhost:8088` |
| Run the unit tests | `./mvnw test` (no Docker needed) |
| Run all tests | `./mvnw verify` (integration tests use Testcontainers, so Docker is needed) |
| Run the CI scanners locally | `bash scripts/security-scan.sh` |

`scripts/ci-staging-env.sh > .env` creates a throwaway `.env` with random passwords and a fresh key, which is what CI
uses. On Windows PowerShell use `.\mvnw.cmd`. If port 5432 is taken by a local Postgres, set `POSTGRES_PORT=5433`.

The smoke test covers registration, login, USER and ADMIN authorization, token revocation on logout, login rate
limiting and spoofed `X-Forwarded-For`. The login limit is about 10 requests per minute per IP, so running the
script twice in a row can hit 429 on registration: wait a minute.

## Architecture

```mermaid
flowchart LR
    client([Client / browser / curl])

    subgraph edge["Edge (the only public component)"]
        gw["gateway :8080<br/>Spring Cloud Gateway (WebFlux)<br/>JWT verify · rate limit · CORS · errors"]
    end

    subgraph internal["Internal network"]
        auth["auth-service :8081<br/>register · login · refresh · logout<br/>RBAC · lockout · audit · JWKS"]
        demo["demo-service :8082<br/>public / user / admin"]
        pg[("PostgreSQL 17<br/>users · refresh_tokens · audit_logs")]
        redis[("Redis 7.4<br/>rate-limit buckets<br/>revoked jti")]
    end

    gh[[GitHub OAuth2]]

    client -->|HTTPS| gw
    gw -->|/api/auth, /api/users, /api/admin, /oauth2| auth
    gw -->|/api/demo| demo
    gw -.->|JWKS public key| auth
    gw -->|token buckets + denylist| redis
    auth --> pg
    auth -->|denylist on logout| redis
    demo -.->|JWKS| auth
    auth <-->|OAuth2 code flow| gh
```

- **Only the gateway is public.** The services, Postgres and Redis are reachable only on the internal network
  (Docker network in compose, NetworkPolicy in Kubernetes).
- **Asymmetric keys.** Only auth-service holds the private key; everyone else fetches the public key from
  `/.well-known/jwks.json`, which the gateway does not route to the outside.
- **Management ports.** Each service also listens on its app port + 1000 (9080, 9081, 9082) for actuator and
  Prometheus. The app port only serves `/livez` and `/readyz`.

### Refresh token rotation and reuse detection

```mermaid
sequenceDiagram
    participant U as Real user
    participant X as Token thief
    participant A as auth-service
    U->>A: refresh(R1)
    A-->>U: R2 (R1 is now "rotated")
    X->>A: refresh(R1), a rotated token
    A->>A: reuse detected, revoke the whole family {R1, R2}
    A-->>X: 401
    U->>A: refresh(R2)
    A-->>U: 401, the user must log in again
```

The reuse also raises the `GuardGateRefreshTokenReuse` alert.

### Authenticated request through the gateway

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant G as Gateway
    participant R as Redis
    participant D as demo-service

    C->>G: GET /api/demo/user (Bearer JWT)
    G->>R: token bucket "ip:{ip}"
    G->>G: verify signature (cached JWKS), iss, aud, exp
    G->>R: is the jti revoked?
    alt invalid / expired / revoked / Redis down
        G-->>C: 401 problem+json
    else valid
        G->>R: token bucket "user:{sub}"
        G->>G: route role check (ADMIN for /admin)
        G->>D: forward with Authorization
        D->>D: verify the JWT again + method security
        D-->>C: 200 (through the gateway)
    end
```

## Repository layout

```
guardgate/
├── pom.xml                  # parent POM (Spring Boot + Spring Cloud BOMs, enforcer)
├── auth-service/            # :8081  registration, login, JWT, refresh rotation, RBAC, lockout, audit, OAuth2
├── gateway/                 # :8080  Spring Cloud Gateway, JWT verification, rate limiting, error handling
├── demo-service/            # :8082  sample resource server (public / user / admin)
├── infra/postgres/init/     # creates the least-privilege database user for auth-service
├── Dockerfile               # one multi-stage build for all three services (non-root, layered jar)
├── docker-compose.yml       # the whole system; profile "monitoring" adds Prometheus + Grafana
├── charts/guardgate/        # Helm chart: PSA restricted, default-deny NetworkPolicy, per-component Secrets
├── monitoring/              # Prometheus config, alert rules + unit tests, Grafana provisioning and dashboard
├── scripts/                 # smoke test, image verification, scanners, k3d up/down, secret creation
│   └── tests/               # tests for the gates themselves (policies, secrets, network, monitoring, docs)
├── .github/workflows/ci.yml # the DevSecOps pipeline
└── docs/superpowers/        # design spec and one implementation plan per phase
```

## API

All errors are [RFC 9457 Problem Details](https://www.rfc-editor.org/rfc/rfc9457) (`application/problem+json`)
and never echo the submitted values or a stack trace.

| Method | Path | Access | Description |
|---|---|---|---|
| POST | `/api/auth/register` | public | Register (`email`, `password` 12–64 characters, at most 72 UTF-8 bytes) |
| POST | `/api/auth/login` | public | Returns `accessToken` (JWT RS256, 15 min) and `refreshToken` (7 days) |
| POST | `/api/auth/refresh` | public | Exchanges a refresh token for a new pair (rotation) |
| POST | `/api/auth/logout` | USER | Revokes the access token (Redis) and the refresh token family |
| GET | `/api/users/me` | USER | Current account |
| GET | `/api/admin/audit-logs` | ADMIN | Audit log, filter `?eventType=`, paging `?page=&size=` |
| POST | `/api/admin/users/{id}/unlock` | ADMIN | Unlock an account |
| GET | `/api/demo/public`, `/api/demo/user`, `/api/demo/admin` | public, USER, ADMIN | Sample endpoints |
| GET | `/oauth2/authorization/github` | public | GitHub login (profile `github`) |

```bash
curl -X POST localhost:8080/api/auth/register -H 'Content-Type: application/json' \
     -d '{"email":"alice@example.com","password":"Correct-Horse-Battery-1"}'
curl -X POST localhost:8080/api/auth/login -H 'Content-Type: application/json' \
     -d '{"email":"alice@example.com","password":"Correct-Horse-Battery-1"}'
curl localhost:8080/api/users/me -H "Authorization: Bearer <accessToken>"
```

**GitHub login:** create an OAuth App whose callback goes **through the gateway**
(`http://localhost:8080/login/oauth2/code/github`), put `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` in `.env`, and
start auth-service with the `github` profile. A GitHub account is never linked automatically to an existing local
account with the same email (this prevents pre-account takeover).

## Gateway

| Route | Target | Access at the gateway |
|---|---|---|
| `POST /api/auth/{register,login,refresh}` | auth-service | public, ≈10 requests/min per IP |
| other `/api/auth/**` (logout), `/api/users/**` | auth-service | token required |
| `/api/admin/**` | auth-service | ADMIN |
| `/oauth2/**`, `/login/oauth2/**` | auth-service | public (GitHub flow) |
| `GET /api/demo/public` | demo-service | public |
| `/api/demo/admin/**` | demo-service | ADMIN |
| other `/api/demo/**` | demo-service | token required |
| anything else | no route | 401 without a token, 404 with one |

The gateway also replaces the client's `X-Forwarded-*` headers with values it computed itself (trusting only the
configured number of proxies), applies a CORS allow-list, limits request bodies to 1 MB (including chunked bodies),
times out slow upstreams after 5 seconds, adds security headers, and propagates a sanitised `X-Request-Id`.

## CI/CD pipeline

```mermaid
flowchart LR
    A[build + test<br/>unit + Testcontainers] --> F
    B[Semgrep SAST] --> F
    C[Gitleaks<br/>full history] --> F
    D[Trivy fs<br/>secrets, misconfig] --> F
    E[pin-check + actionlint<br/>+ gate-script tests] --> F
    E2[Helm gates<br/>lint, kubeconform, policy,<br/>trivy config, promtool] --> F
    F[images x3: build →<br/>verify-image → Trivy] --> G{main?}
    G -- yes --> H1[push to GHCR<br/>packages: write]
    H1 -->|digest artifact| H2[scan the pushed digest<br/>Trivy + SBOM, read-only]
    H2 -->|digest + SBOM| H[cosign sign + attest<br/>then tag latest]
    H --> I[staging on k3d + Helm:<br/>cosign verify → deploy that digest<br/>→ smoke, NetworkPolicy, monitoring]
    I --> J[OWASP ZAP baseline<br/>fails on High]
```

| Gate | Tooling | Fails when |
|---|---|---|
| Tests | JUnit 5, Mockito, Testcontainers, WireMock | any test fails |
| SAST | Semgrep (`p/java`, `p/owasp-top-ten`, `p/secrets`) | any ERROR finding |
| Secrets | Gitleaks over the full git history | a leak, **or** zero commits scanned (no silent "green") |
| Dependencies | Trivy fs (offline) and Trivy image | fixable HIGH or CRITICAL CVE |
| Images | `scripts/verify-image.sh` | runs as root, contains secrets, source or build tools, no healthcheck on `/readyz` |
| Pipeline supply chain | pin-check, actionlint, `workflow-policy.test.sh`, `dockerfile-policy.test.sh` | an action not pinned by SHA; a base image not pinned by digest; a secret pattern that misses nested files; a scanner in a job that can push or sign; scan after sign; deploy by tag |
| Helm chart | helm lint, kubeconform `-strict`, `helm-policy.test.sh`, Trivy config | missing hardening, a Secret in the manifests or on the wrong pod, missing NetworkPolicy, any RBAC |
| Monitoring | `promtool check` and `promtool test rules`, `monitoring-config.test.sh` | invalid config, an alert that does not fire as specified, a dashboard metric that does not exist |
| Docs | `docs.test.sh` | a path or test mentioned in this README or SECURITY.md does not exist |
| Staging | cosign verify, smoke test, `k8s-netpol.test.sh`, `monitoring-runtime.test.sh` | unsigned image or different digest; any control broken on the live cluster |
| DAST | OWASP ZAP baseline + `scripts/zap-gate.sh` | a High alert, **or** a missing report |

Semgrep and Trivy results are uploaded as SARIF to **Security → Code scanning**.

**Verify that an image was built by this repository's pipeline** (keyless, Sigstore):

```bash
cosign verify ghcr.io/lukastgeorge/guardgate-gateway:latest \
  --certificate-identity "https://github.com/LukastGeorge/guardgate/.github/workflows/ci.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation --type cyclonedx ...   # same identity flags: the CycloneDX SBOM attached to the image
```

**A lesson from 2026:** early that year Trivy suffered a supply-chain attack (releases deleted, `trivy-action` tags
repointed at credential-stealing code). That is why actions are pinned by commit SHA, tool images by digest, and the
Helm and k3d binaries by SHA-256, all checked before use.

## Kubernetes

The chart in `charts/guardgate` deploys the whole system with secure defaults:

```mermaid
flowchart LR
    client((client)) -->|guardgate.localhost:8088| traefik[Traefik<br/>kube-system]
    subgraph ns[namespace guardgate · PSA restricted · default-deny]
      traefik -->|8080| gw[gateway]
      gw -->|8081| auth[auth-service]
      gw -->|8082| demo[demo-service]
      gw -->|6379| redis[(redis)]
      demo -->|8081 JWKS| auth
      auth -->|5432| pg[(postgres)]
      auth -->|6379| redis
      prom[prometheus] -.->|9080-9082| gw & auth & demo
      graf[grafana] -.->|9090| prom
    end
```

Every arrow is a NetworkPolicy rule; every other connection, including egress to the internet, is denied. Prometheus
and Grafana (dashed) exist only when `monitoring.enabled=true`.

| Layer | How | Proven by |
|---|---|---|
| Pod Security | namespace enforces `restricted`; every container non-root, read-only root FS, `drop: [ALL]`, seccomp `RuntimeDefault`, no ServiceAccount token | `helm-policy.test.sh`; a fresh cluster shows zero PodSecurity violations |
| Network | `default-deny` plus DNS; one policy per workload, generated from a single call graph so ingress and egress can never disagree | `k8s-netpol.test.sh`: allow and deny checks from the real pods and from an unlabeled "stranger" pod |
| Secrets | one Secret per component, created from `.env` by `scripts/k8s/create-secrets.sh` (values never printed or put on a command line); the chart contains no secret | per-workload Secret allow-list in `helm-policy.test.sh`, `create-secrets.test.sh` |
| Entry point | a single Ingress that routes only to the gateway | `helm-policy.test.sh` |
| Images | tag = commit SHA (`latest` is rejected); CI also pins the cosign-verified digest | `workflow-policy.test.sh` |

```bash
bash scripts/k8s/up.sh                   # cluster, build and import images, Secrets from .env, helm --wait (~3 min)
GG_MONITORING=1 bash scripts/k8s/up.sh   # the same, plus Prometheus and Grafana
bash scripts/smoke-test.sh http://guardgate.localhost:8088
bash scripts/tests/k8s-netpol.test.sh
export KUBECONFIG=.tools/kubeconfig      # a private kubeconfig, ~/.kube/config is untouched
kubectl -n guardgate get pods
bash scripts/k8s/down.sh                 # delete the cluster and its data
```

You need Docker, `kubectl`, `helm` and [k3d](https://k3d.io): put the k3d binary in `.tools/` or on your PATH, and
check its SHA-256 against the release's `checksums.txt`. `bash scripts/tests/helm-policy.test.sh` checks the chart
without any cluster.

**What deploying for real taught us:**
- Kubernetes injects Docker-link variables such as `AUTH_SERVICE_PORT=tcp://…`, which clash with the apps' own
  configuration names, so the chart sets `enableServiceLinks: false`.
- Kubernetes has no `depends_on`. A `wait-for-deps` init container gives a fresh cluster zero restarts.
- Traefik drops a client-supplied `X-Forwarded-For` by default. Together with `GATEWAY_TRUSTED_PROXIES=1` on the
  gateway that is two independent layers against IP spoofing, and the smoke test proves it through the Ingress.

## Monitoring

```mermaid
flowchart LR
    subgraph apps[services: app port 808x · management port 908x]
      gw[gateway<br/>:9080]
      auth[auth-service<br/>:9081]
      demo[demo-service<br/>:9082]
    end
    prom[(Prometheus<br/>alert rules)] -->|scrape /actuator/prometheus| gw & auth & demo
    graf[Grafana<br/>provisioned dashboard] --> prom
    you((you)) -.127.0.0.1 / port-forward.-> graf & prom
```

**Security metrics** (every counter exists at zero from startup, so the first event is never missed):

| Metric | Labels |
|---|---|
| `guardgate_auth_login_failures_total` | `reason`: `bad_credentials`, `unknown_account`, `locked`, `disabled` |
| `guardgate_auth_accounts_locked_total` | none |
| `guardgate_auth_refresh_reuse_total` | none |
| `guardgate_gateway_blocked_requests_total` | `reason`: `rate_limit_ip`, `rate_limit_auth_ip`, `rate_limit_user`, `unauthenticated`, `forbidden`, `body_too_large` |

Labels never contain an email, IP or user id (a test scans the scrape output for that); those details stay in the
audit log, which has access control.

**Alerts** (evaluated by Prometheus; each rule has fire and no-fire cases in
`monitoring/prometheus/rules/guardgate.rules.test.yml`):

| Alert | Condition | Severity |
|---|---|---|
| `GuardGateLoginFailureSpike` | more than 20 failed logins per minute for 1 minute | warning |
| `GuardGateRefreshTokenReuse` | any refresh-token reuse | critical |
| `GuardGateHigh5xxRatio` | more than 5% of responses are 5xx for 5 minutes | warning |
| `GuardGateTargetDown` | a service cannot be scraped | critical |

The provisioned dashboard **GuardGate — Security overview** shows blocked requests by reason, failed logins,
lockouts, refresh-token reuse, 4xx and 5xx rates and p95 latency:

![GuardGate security dashboard in Grafana after a few smoke-test runs: blocked requests by reason, failed logins, three locked accounts, 4xx and 5xx rates and p95 latency](docs/images/grafana-security.png)

The screenshot is reproducible: `bash scripts/docs/screenshot-grafana.sh` runs Playwright in a digest-pinned container
(the Python package is installed with `--require-hashes` from `scripts/docs/requirements-screenshot.txt`).

```bash
docker compose --profile monitoring up -d --build --wait
bash scripts/smoke-test.sh                       # produce some data
bash scripts/tests/monitoring-runtime.test.sh    # targets up, rules loaded, metrics present, Grafana rejects anonymous
# Prometheus http://127.0.0.1:9090 · Grafana http://127.0.0.1:3000 (admin / GRAFANA_ADMIN_PASSWORD)
```

On k3d, run `kubectl -n guardgate port-forward svc/grafana 3000:3000`: Grafana has no Ingress, and Prometheus
scrapes fixed service names, so it needs no RBAC and no ServiceAccount token. The configuration lives in
`monitoring/`; the chart carries an identical copy and `helm-policy.test.sh` fails if the two drift apart.

## OWASP Top 10 (2021) mapping

Each row names the controls, where they live, and the tests that prove them. `docs.test.sh` fails the build if a
file or test named here stops existing.

| Risk | Controls | Where | Proven by |
|---|---|---|---|
| A01 Broken Access Control | Deny by default at the gateway and in every service; role checks per route and per method; user identity taken from the token's `sub` (no IDOR); role in the registration payload ignored; path tricks normalised; NetworkPolicy deny-all | `SecurityConfig.java` (all three services), `UserController.java`, `networkpolicy.yaml` | `AuthFlowIT#registerIgnoresRoleInPayload`, `GatewayRoutingSecurityIT#pathTricksDoNotBypassAdminRule`, `DemoControllerSecurityTest`, `k8s-netpol.test.sh` |
| A02 Cryptographic Failures | RS256 with keys of at least 2048 bits; only public key material in JWKS; refresh tokens stored as SHA-256; BCrypt (cost 12) with a 72-byte limit; SCRAM-SHA-256 for Postgres; secrets never in images, manifests or logs | `RsaKeyLoader.java`, `RefreshTokenService.java`, `MaxUtf8Bytes.java`, `create-secrets.sh` | `RsaKeyLoaderTest`, `AuthFlowIT#jwksExposesOnlyPublicKeyMaterial`, `RefreshTokenServiceTest`, `MaxUtf8BytesValidatorTest`, `create-secrets.test.sh` |
| A03 Injection | Parameterised JPA queries; Bean Validation on every input; log-injection sanitising in the audit log; psql variables in the init script; errors never echo input | `AuditService.java`, `GlobalExceptionHandler.java`, `01-create-auth-db.sh` | `AuditServiceTest#sanitizeNeutralisesLogInjection`, `AuthFlowIT#invalidInputReturnsProblemDetailWithoutEchoingValues`, `AuthFlowIT#malformedJsonDoesNotLeakParserDetails` |
| A04 Insecure Design | Lockout after 5 failures (atomic, race-free); refresh rotation with family revocation on reuse; per-IP, per-login and per-user rate limits; threat model in the design spec | `LoginAttemptService.java`, `RefreshTokenService.java`, `RateLimiterService.java` | `ConcurrencyIT`, `RateLimitIT`, `ClientIpResolverTest#ipv6ClientsShareA64Bucket`, `AuthFlowIT#refreshRotatesTokenAndReuseRevokesWholeFamily` |
| A05 Security Misconfiguration | No stack traces; actuator only on an unexposed management port; security headers; non-root read-only containers; Pod Security `restricted`; each container gets only its own secrets | `application.yml` (each service), `Dockerfile`, `docker-compose.yml`, `charts/guardgate/` | `ManagementPortIT`, `AuthFlowIT#responsesCarrySecurityHeaders`, `helm-policy.test.sh`, `compose-secrets.test.sh` |
| A06 Vulnerable and Outdated Components | Trivy on dependencies and on the exact published digest; Dependabot; Maven enforcer dependency convergence; time-boxed risk acceptance with a guard; base images pinned by digest | `ci.yml`, `.github/dependabot.yml`, `.trivyignore.yaml`, `check-risk-acceptance.sh` | `workflow-policy.test.sh`, `check-risk-acceptance.test.sh`, `dockerfile-policy.test.sh` |
| A07 Identification and Authentication Failures | Same error and same BCrypt work for unknown accounts; NIST-style password policy; lockout; revocation of access and refresh tokens on logout; `alg=none` and forged tokens rejected | `AuthService.java`, `PasswordPolicy.java`, `AccessTokenDenylist.java`, `RevocationCheckingJwtDecoder.java` | `AuthServiceTest#unknownEmailStillPerformsPasswordHashToEqualiseTiming`, `AuthFlowIT#unsignedAlgNoneTokenIsRejected`, `GatewayRoutingSecurityIT#unsignedAlgNoneTokenIsRejected`, `AuthFlowIT#logoutRevokesAccessTokenAndRefreshToken`, `RevocationCheckingJwtDecoderTest`, `GatewayRoutingSecurityIT#forgedTokensAreRejected` |
| A08 Software and Data Integrity Failures | No automatic linking of OAuth2 accounts to local accounts; actions pinned by SHA; Maven distribution verified by SHA-256; images signed with cosign and SBOM-attested in a job without third-party code; staging deploys only the verified digest | `OAuth2AccountService.java`, `ci.yml` | `OAuth2AccountServiceTest#refusesToLinkGithubAccountToExistingLocalAccount`, `workflow-policy.test.sh` |
| A09 Security Logging and Monitoring Failures | Audit log for every security event; metrics for failed logins, lockouts, refresh reuse and blocked requests without personal data; unit-tested alert rules | `AuditService.java`, `AuthMetrics.java`, `BlockedRequestMetrics.java`, `guardgate.rules.yml` | `AuthMetricsIT#noPersonalDataInLabels`, `BlockedRequestMetricsIT`, `monitoring-config.test.sh` |
| A10 Server-Side Request Forgery | The gateway only routes to fixed URIs from configuration; JWKS and GitHub API URLs are fixed; values from `X-Forwarded-For` are never resolved through DNS; unknown routes return 404; egress to the internet denied by NetworkPolicy | `gateway/src/main/resources/application.yml`, `networkpolicy.yaml` | `GatewayRoutingSecurityIT#unknownRouteReturns404Problem`, `ClientIpResolverTest#hostnameInForwardedForIsNeverResolved`, `k8s-netpol.test.sh` |

## Known limitations

This is a portfolio project. These are known and deliberate:

- **Risk accepted until 2027-02-26:** three Spring Framework 6.2 CVEs are fixed only in 7.x (Spring Boot 4). They are
  listed with the reasons they are not exploitable here in `.trivyignore.yaml`, and `scripts/check-risk-acceptance.sh`
  fails CI if the code starts using an affected feature. The Spring Boot 4 migration is future work.
- **DAST depth:** the ZAP baseline scan is passive and mostly sees 401 responses. An OpenAPI description
  (springdoc) plus `zap-api-scan` would test the authenticated API.
- **Data stores in the chart are for dev and staging only:** single replica, no backups, Prometheus data on an
  `emptyDir`. Production should use managed Postgres and Redis and an external secrets manager (External Secrets or
  Sealed Secrets) instead of `create-secrets.sh`.
- **No Alertmanager:** alerts are visible in Prometheus and Grafana but are not sent anywhere.
- **Client IP on local k3d:** the k3d load balancer rewrites the source address, so all local clients share one rate
  limit bucket. A production ingress would need `externalTrafficPolicy: Local` or the PROXY protocol.
- **Local Kubernetes is plain HTTP:** the chart supports a TLS Secret (`ingress.tlsSecretName`) but k3d runs without
  one.
- **Fixed in the hardening phase:** the items found in earlier reviews (IPv6 buckets, the bootstrap password byte
  limit, probe traffic in metrics, base images and the Maven distribution pinned, nested secrets in the Docker
  context, the risk-acceptance guard, scanner and signing permissions, the ZAP exit code) are closed, each
  with a test. See `docs/superpowers/plans/2026-11-29-phase8-hardening.md`.

## Design documents

Decisions were written, discussed and approved before any code, one phase at a time:

- Design spec with decisions D1–D29, threat model and diagrams: [`docs/superpowers/specs/2026-11-27-guardgate-design.md`](docs/superpowers/specs/2026-11-27-guardgate-design.md)
- Implementation plans, one per phase, in [`docs/superpowers/plans/`](docs/superpowers/plans/): bootstrap, auth-service,
  gateway, Docker and CI/CD, Helm and Kubernetes, monitoring, documentation, hardening.

Security reports: see [SECURITY.md](SECURITY.md).
