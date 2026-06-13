# API Security Review — Agent Skill

> Before you ship the API: a disciplined review against the **OWASP API
> Security Top 10 (2023)** — BOLA, broken auth, mass assignment, rate limiting,
> SSRF, GraphQL depth/complexity — with severity-rated findings, curl test
> snippets, and code-level fixes.

[![GitHub stars](https://img.shields.io/github/stars/Viprasol-Tech/api-security-review?style=social)](https://github.com/Viprasol-Tech/api-security-review)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Agent Skills](https://img.shields.io/badge/Agent%20Skills-Compatible-blueviolet)](https://github.com/Viprasol-Tech/api-security-review)
[![OWASP API Top 10](https://img.shields.io/badge/OWASP%20API%20Top%2010-2023-green)](skill.md)
[![Covers](https://img.shields.io/badge/REST%20%2B%20GraphQL-blue)](skill.md)
[![Version](https://img.shields.io/badge/version-1.0.0-informational)](CHANGELOG.md)

**Works with:** Claude Code · OpenAI Codex · Cursor · GitHub Copilot · Gemini
CLI · 26+ tools that support portable agent skills.

---

## Quick Install

Clone the skill into your agent's skills directory:

```bash
# Claude Code
git clone https://github.com/Viprasol-Tech/api-security-review \
  ~/.claude/skills/api-security-review

# OpenAI Codex
git clone https://github.com/Viprasol-Tech/api-security-review \
  ~/.codex/skills/api-security-review

# Cursor / Gemini CLI / other tools — clone anywhere your tool loads skills from, e.g.
git clone https://github.com/Viprasol-Tech/api-security-review \
  ~/.config/skills/api-security-review
```

The skill is a single self-contained `skill.md` (plus examples) — no
dependencies, no install step, nothing to build.

## Try It

Paste an OpenAPI spec, a route handler, or a request/response sample and ask:

```
Review this API for OWASP API Top 10 (2023) issues — { openapi: 3.0.0, paths: { ... } }
```

The skill will scope the review (spec / source / diff / sample, stack, auth
model, REST vs GraphQL, exposure), pass it against **every OWASP API Top 10
2023 item** plus JWT / OAuth / CORS / GraphQL cross-cutting checks, and return
a verdict banner (✅ / 🟡 / 🟠 / ⛔), a findings table with curl PoCs and
code-level fixes, and a coverage matrix that shows what was actually checked
versus not reviewed.

---

## Why This Exists

Most API breaches are not zero-days — they are the same handful of bugs over
and over. **Broken Object Level Authorization alone is roughly 40% of observed
API attacks.** Mass assignment, missing rate limits, permissive CORS,
unverified JWTs, and SSRF account for most of the rest. The fix is a
*consistent* pre-deploy checklist that names each class, finds it in the spec
or the code, and gives the engineer the exact one-line patch. This skill
encodes that checklist — the OWASP API Top 10 (2023), grounded in the original
list and the real-world breach data — so your agent runs it the same way every
time, with severity, a curl PoC, and a code-level fix on every finding.

## What It Does

1. **Scopes** the review — an OpenAPI spec, route source, a PR diff, a sample
   request, or a gateway config; identifies stack, auth model, REST vs
   GraphQL, and exposure tier.
2. **Runs the OWASP API Top 10 (2023) passes** — one pass per item, each with
   *what it is · how to spot it · exploit scenario · code-level fix*.
3. **Cross-cuts** the most common breach vectors — **JWT** pitfalls (alg=none,
   algorithm confusion, missing aud/iss/exp), **OAuth / OIDC** (PKCE, redirect
   allowlist, state/nonce), **CORS** (origin reflection, `*` + credentials,
   `null` origin), and **GraphQL** (introspection, depth, complexity,
   per-resolver authz, aliases/batching).
4. **Runs a red-flag quick scan** — full-row user responses, schemaless PATCH
   bodies, `verify=False` JWT, CORS reflection, unguarded `/admin/*`,
   `/login`-only rate limits, body-URL SSRF, introspection on prod, public
   `internal/` routes.
5. **Outputs a verdict** (✅ / 🟡 / 🟠 / ⛔), a findings table with **curl test
   snippets** and **code-level fixes**, and a **coverage matrix** so callers
   see what was reviewed vs not.
6. **Drops in test artefacts** — a pytest BOLA regression and a GitHub Action
   wiring **42Crunch**, **OWASP ZAP baseline**, and **Schemathesis**.

## Features

- **OWASP API Top 10 (2023) coverage** — exact IDs and names (API1:2023 through
  API10:2023), one review pass per item, with code-level fixes.
- **Severity model** — 🔴 Critical / 🟠 High / 🟡 Medium / 🟢 Low / ℹ️ Info,
  scored by blast radius × likelihood.
- **REST and GraphQL** — separate GraphQL pass for introspection, depth,
  complexity, per-resolver authz, aliases, and N+1 amplification.
- **Stack-agnostic fixes** — Python (FastAPI / Pydantic / PyJWT / slowapi),
  TypeScript / JavaScript (Express / Zod / express-rate-limit), with idioms for
  Rails, Django REST Framework, Spring, and Go also recognised.
- **Coverage matrix** — every OWASP API Top 10 row × pass / fail / n-a / not
  reviewed, so nothing is silently skipped.

### OWASP API Top 10 (2023) at a glance

| ID | Name | One-line meaning |
|---|---|---|
| API1:2023 | Broken Object Level Authorization | Endpoint operates on `/orders/{id}` without verifying the caller owns it. **~40% of attacks.** |
| API2:2023 | Broken Authentication | Weak login / token validation — `alg=none`, algorithm confusion, missing `aud`/`iss`/`exp`, weak HS256. |
| API3:2023 | Broken Object Property Level Authorization | Excessive data exposure + mass assignment — leaks `password_hash`, accepts `isAdmin`. |
| API4:2023 | Unrestricted Resource Consumption | No rate limit / no body cap / unbounded query → DoS or cost blow-up. |
| API5:2023 | Broken Function Level Authorization | Admin endpoints reachable by non-admins; UI-only role check. |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | Bot abuse of signup / coupon / withdraw / purchase. |
| API7:2023 | Server-Side Request Forgery | User-supplied URL fetched server-side hits internal services / cloud metadata. |
| API8:2023 | Security Misconfiguration | Default creds, verbose errors, missing TLS, missing headers, permissive CORS. |
| API9:2023 | Improper Inventory Management | Forgotten `v0` / `staging` / `internal` endpoints with weaker auth still reachable. |
| API10:2023 | Unsafe Consumption of APIs | Your API trusts third-party responses without validation. |

*Recognize the class first; the fix follows from the OWASP ID.*

See full worked reports in **[examples/](examples/)**:
- [OpenAPI spec review](examples/openapi-spec-review.md) — a SaaS API excerpt
  with BOLA, mass assignment of `isAdmin`, broken function-level authz on
  `/admin/users`, an SSRF candidate on `/webhooks/fetch`, missing rate limits
  and headers → ⛔ Critical, block deploy.
- [JWT & CORS audit](examples/jwt-and-cors-audit.md) — a FastAPI snippet
  decoding a JWT with no `algorithms=` allowlist and a CORS middleware with
  origin reflection + credentials → 🟠 High risk.

---

## Not Security-Audited Advice

This skill provides **educational security guidance only** — not financial,
legal, or compliance advice, and **not a guarantee of safety**. It is **static
reasoning** over the artefacts you provide (OpenAPI spec, source, samples,
diffs); it cannot hit a live server, observe runtime behaviour, or attest to
PCI / HIPAA / SOC 2 conformance — those require qualified auditors. Treat the
output as **leads + a hardening plan**, and run a live DAST scan (42Crunch /
OWASP ZAP / Schemathesis / Burp) before high-value deploys. **Not affiliated
with or endorsed by Anthropic.**

---

## Contact — Viprasol Tech Private Limited
- 🌐 Website: [viprasol.com](https://viprasol.com)
- ✉️ Email: [support@viprasol.com](mailto:support@viprasol.com)
- 💬 Telegram: [t.me/viprasol_help](https://t.me/viprasol_help) · 📱 WhatsApp: +91 96336 52112
- 🐙 GitHub: [@Viprasol-Tech](https://github.com/Viprasol-Tech) · 💼 [LinkedIn](https://www.linkedin.com/in/viprasol/) · 𝕏 [@viprasol](https://twitter.com/viprasol)

> *Viprasol Tech — fintech software, AI agents, algorithmic trading systems, and B2B SaaS.*

## License
[MIT](LICENSE) © 2025 Viprasol Tech Private Limited
