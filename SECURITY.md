# Security Policy

## Supported versions

GuardGate is a portfolio project. Only the latest commit on `main` receives fixes.

## Reporting a vulnerability

Please **do not** open a public issue for security problems.
Use GitHub's private reporting instead: **Security → Advisories → Report a vulnerability** on this repository.

Include the affected component (auth-service, gateway, demo-service, Helm chart, monitoring, CI pipeline), steps to
reproduce, and the impact you expect. You will get an acknowledgement within 7 days.

## What is in scope

- Authentication and authorization bypass, token forgery or replay, refresh-token reuse that goes undetected,
  rate-limit bypass (including through spoofed `X-Forwarded-For`)
- Information leakage in error responses, logs or metrics (metrics must never carry an email, IP, user id or token)
- Reaching anything other than the gateway from outside, or reaching a management port (9080–9082) from anything
  other than Prometheus
- Kubernetes manifests that weaken Pod Security `restricted`, give a pod a Secret it does not need, or open a
  NetworkPolicy hole
- Container or CI/CD pipeline weaknesses: a scan that can pass without scanning, an unpinned action or tool, a
  deployment of an image other than the verified digest

## Known, accepted risks

Time-boxed risk acceptances are listed with their justification and expiry date in
[`.trivyignore.yaml`](.trivyignore.yaml). A CI guard (`scripts/check-risk-acceptance.sh`) fails the build
if the code starts using a feature that an accepted CVE depends on. Other known limitations are listed in the
"Known limitations" section of the [README](README.md#known-limitations).

## Verifying release artifacts

Container images on GHCR are signed with Sigstore cosign (keyless) by this repository's workflow and carry a
CycloneDX SBOM attestation. See the "CI/CD pipeline" section of the [README](README.md#cicd-pipeline) for the
`cosign verify` command.
