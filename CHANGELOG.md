# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2025-06-13

### Added
- Initial release of the **api-security-review** Agent Skill.
- `skill.md` methodology with a 6-step workflow: intake & scope, severity
  model, OWASP API Top 10 (2023) review passes, cross-cutting checks
  (JWT / OAuth / CORS / GraphQL), red-flags quick scan, and a structured
  output format with verdict, findings table, per-finding detail
  (description + impact + curl PoC + code-level fix), coverage matrix, and
  suggested CI test artefacts.
- **Full OWASP API Top 10 (2023) coverage** using the exact official IDs and
  names: API1:2023 Broken Object Level Authorization, API2:2023 Broken
  Authentication, API3:2023 Broken Object Property Level Authorization,
  API4:2023 Unrestricted Resource Consumption, API5:2023 Broken Function Level
  Authorization, API6:2023 Unrestricted Access to Sensitive Business Flows,
  API7:2023 Server-Side Request Forgery, API8:2023 Security Misconfiguration,
  API9:2023 Improper Inventory Management, API10:2023 Unsafe Consumption of
  APIs.
- **Severity model** (🔴 Critical / 🟠 High / 🟡 Medium / 🟢 Low / ℹ️ Info)
  scored by blast radius × likelihood.
- **JWT deep-dive** — `alg=none`, algorithm confusion (HMAC verify with the
  RSA public key), weak HS256, missing `iss`/`aud`/`exp`, long-lived tokens,
  PII in claims, no scope check, with a PyJWT fix snippet.
- **OAuth 2.0 / OIDC** — Authorization Code + PKCE, redirect_uri allowlist,
  no implicit flow, state/nonce.
- **CORS** — origin reflection, `*` + credentials, `null` origin, pre-flight
  enforcement.
- **GraphQL** — introspection off in prod, depth and complexity limits,
  per-resolver field-level authz, aliases + batching, persisted queries.
- **Rate-limit pragmatics** — token-keyed > IP-keyed, separate per-user /
  per-IP / per-endpoint / per-tenant buckets, body / JSON-depth / array-length
  caps, pagination `limit ≤ 100`, endpoint timeouts, cost budgets.
- **SSRF defense** — strict URL allowlist + reject private/loopback/link-local
  ranges (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, IPv6 ULA fc00::/7,
  ::1, fe80::/10) with a Python fix snippet.
- **Output report** — verdict banner (✅ / 🟡 / 🟠 / ⛔), findings table,
  per-finding detail with curl PoC + code-level fix, coverage matrix, and
  CI test artefacts (pytest BOLA regression + GitHub Action wiring 42Crunch,
  OWASP ZAP baseline, Schemathesis).
- Two worked example reports: an OpenAPI 3.0 SaaS spec excerpt (BOLA + mass
  assignment + broken function authz + SSRF) and a FastAPI JWT decode + CORS
  middleware audit (algorithm confusion + CORS reflection with credentials).
- "Educational security guidance — not a pen-test, not legal/compliance
  advice" disclaimer in both `skill.md` and `README.md`.
- CI validator (`scripts/validate_skill.py`) and GitHub Actions workflow
  (`.github/workflows/validate.yml`).

[1.0.0]: https://github.com/Viprasol-Tech/api-security-review/releases/tag/v1.0.0
