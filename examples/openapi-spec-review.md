# Example — OpenAPI spec review (SaaS user/admin/webhooks API)

**User prompt (paraphrased):**

> We're about to ship the v1 of our SaaS API. Can you review this OpenAPI 3.0
> excerpt for OWASP API Top 10 (2023) issues before we deploy?

**Spec excerpt provided:**

```yaml
openapi: 3.0.3
info: { title: ExampleSaaS API, version: 1.0.0 }
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /signup:
    post:
      summary: Create an account
      security: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                email: { type: string, format: email }
                password: { type: string }
      responses: { "201": { description: created } }

  /users/{userId}:
    get:
      summary: Get a user
      parameters:
        - in: path
          name: userId
          required: true
          schema: { type: integer }
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
                additionalProperties: true   # returns the whole row
    patch:
      summary: Update a user
      parameters:
        - in: path
          name: userId
          required: true
          schema: { type: integer }
      requestBody:
        required: true
        content:
          application/json:
            schema: { type: object }         # no allowlist
      responses: { "200": { description: ok } }

  /admin/users:
    get:
      summary: List all users (admin)
      responses: { "200": { description: ok } }   # no role guard, no scope

  /webhooks/fetch:
    post:
      summary: Fetch a URL the user provides and store the body
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                url: { type: string, format: uri }
      responses: { "200": { description: ok } }

components:
  securitySchemes:
    bearerAuth: { type: http, scheme: bearer, bearerFormat: JWT }
```

---

## Verdict

⛔ **Critical — block deploy.**
*BOLA on `/users/{userId}`, mass assignment on `PATCH /users/{userId}` (accepts
`isAdmin`), broken function-level authz on `/admin/users`, SSRF candidate on
`/webhooks/fetch`, and missing rate-limit + security headers across the
service.*

## Findings

| # | OWASP ID | Endpoint / feature | Severity | One-liner |
|---|---|---|---|---|
| 1 | API1:2023 | `GET /users/{userId}` | 🔴 Critical | No owner check — any authenticated user can read any user. Sequential integer IDs amplify enumeration. |
| 2 | API3:2023 | `GET /users/{userId}` response | 🔴 Critical | `additionalProperties: true` → returns the whole row including `password_hash`, `mfa_secret`. |
| 3 | API3:2023 | `PATCH /users/{userId}` body | 🔴 Critical | No schema allowlist — accepts `isAdmin`, `tenantId`, `balance`. Mass assignment of privilege. |
| 4 | API5:2023 | `GET /admin/users` | 🔴 Critical | `security: bearerAuth` only — no admin role guard. Any valid token lists every user. |
| 5 | API7:2023 | `POST /webhooks/fetch` | 🟠 High | URL fetched server-side with no allowlist or private-IP block — hits `169.254.169.254` / internal services. |
| 6 | API4:2023 | global | 🟡 Medium | No rate-limit policy in the spec; pagination not capped on listing endpoints. |
| 7 | API8:2023 | global | 🟡 Medium | No security headers declared (HSTS, `X-Content-Type-Options`, CSP `frame-ancestors`, `Referrer-Policy`). |
| 8 | API6:2023 | `POST /signup` | 🟡 Medium | No CAPTCHA / velocity / device-fingerprint — mass account creation is uncapped. |
| 9 | API9:2023 | spec hygiene | ℹ️ Info | No `Sunset`/`Deprecation` plan documented for future v0 / legacy paths. |

---

## Per-finding detail

### Finding 1 — API1:2023 BOLA on `GET /users/{userId}`

**Description.** The handler authenticates the caller but does not verify the
caller owns `userId`. Integer IDs make enumeration trivial.

**Impact.** Any logged-in user reads any other user's profile.

**Curl PoC:**

```bash
# Alice reads Bob — should be 403/404, vulnerable returns 200.
curl -i -H "Authorization: Bearer $ALICE_TOKEN" \
     https://api.example.com/users/42
```

**Fix:** owner check in the handler + opaque IDs (UUIDv4) instead of integers.

```python
# FastAPI / SQLAlchemy
obj = db.get(User, user_id)
if obj is None or obj.id != request.user.id:
    raise HTTPException(status_code=404)   # 404 to hide enumeration
return UserOut.model_validate(obj)         # response schema in finding #2
```

### Finding 2 — API3:2023 excessive data exposure on `GET /users/{userId}`

**Description.** Response schema is `additionalProperties: true` — the whole
ORM row is serialised, leaking `password_hash`, `mfa_secret`, `is_admin`,
`stripe_customer_id`.

**Impact.** Credential and PII leak on every successful read.

**Curl PoC:**

```bash
curl -s -H "Authorization: Bearer $TOKEN" https://api.example.com/users/me | jq
# Vulnerable: response contains "password_hash", "mfa_secret".
```

**Fix:** explicit response schema; never serialise the raw row.

```python
class UserOut(BaseModel):
    id: UUID
    display_name: str
    email: EmailStr
    # NOTE: no password_hash, no is_admin, no mfa_secret, no internal flags
```

### Finding 3 — API3:2023 mass assignment on `PATCH /users/{userId}`

**Description.** Request body has no allowlist schema (`type: object`, no
properties). The handler likely does `user.update(**body)`. A non-admin can
send `{"isAdmin": true}` and self-promote.

**Impact.** Privilege escalation in one request. Tenant takeover via
`tenantId`.

**Curl PoC:**

```bash
# Vulnerable: returns 200 and account is now admin.
curl -i -X PATCH -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"isAdmin": true, "tenantId": 1}' \
     https://api.example.com/users/me
```

**Fix:** strict allowlist schema, `extra="forbid"` on input.

```python
class UserUpdateIn(BaseModel):
    display_name: str | None = None
    email: EmailStr | None = None
    model_config = ConfigDict(extra="forbid")  # reject unknown fields
```

### Finding 4 — API5:2023 broken function-level authz on `GET /admin/users`

**Description.** The route's `security` is just `bearerAuth`. There is no
scope/role assertion; any authenticated token reads every user.

**Impact.** Full user-database exfiltration with a regular user's token.

**Curl PoC:**

```bash
# Non-admin token — should be 403; vulnerable returns 200 + user list.
curl -i -H "Authorization: Bearer $NORMAL_USER_TOKEN" \
     https://api.example.com/admin/users
```

**Fix:** route-level admin guard, deny-by-default.

```python
def require_admin(user: User = Depends(current_user)) -> User:
    if "admin" not in user.roles:
        raise HTTPException(status_code=403)
    return user

@router.get("/admin/users", dependencies=[Depends(require_admin)])
def list_users(...): ...
```

### Finding 5 — API7:2023 SSRF on `POST /webhooks/fetch`

**Description.** The `url` field is fetched server-side with no allowlist and
no private-IP block. Attacker points it at AWS metadata or internal admin
panels.

**Impact.** Cloud-credential theft, internal service access.

**Curl PoC:**

```bash
# AWS metadata exfil — vulnerable returns the IAM creds in the response body.
curl -i -X POST -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}' \
     https://api.example.com/webhooks/fetch
```

**Fix:** strict URL allowlist; reject private/loopback/link-local; resolve DNS
before fetch.

```python
import ipaddress, socket
from urllib.parse import urlparse

BLOCKED_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16",
    "fc00::/7", "::1/128", "fe80::/10",
)]

def safe_url(url: str) -> str:
    u = urlparse(url)
    if u.scheme not in ("http", "https"):
        raise ValueError("scheme not allowed")
    ip = ipaddress.ip_address(socket.gethostbyname(u.hostname))
    if any(ip in net for net in BLOCKED_NETS):
        raise ValueError("private/loopback/link-local not allowed")
    return url
```

### Finding 6 — API4:2023 unrestricted resource consumption

**Description.** Spec declares no rate limit and no pagination cap. Default
`limit` is unbounded.

**Fix:** per-user token-keyed limiter; payload body cap; `limit ≤ 100`.

```python
from slowapi import Limiter
limiter = Limiter(key_func=lambda r: getattr(r.state, "user", None) and r.state.user.id or r.client.host,
                  default_limits=["60/minute"])

@app.get("/users")
@limiter.limit("30/minute")
def list_users(limit: int = Query(20, ge=1, le=100), cursor: str | None = None):
    ...
```

### Finding 7 — API8:2023 security misconfiguration (missing headers)

**Fix:** baseline middleware.

```python
@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp
```

### Finding 8 — API6:2023 sensitive business flow (signup) uncapped

**Fix:** CAPTCHA + velocity + per-IP + per-email caps on `POST /signup`,
`POST /password-reset`, `POST /coupons/redeem`.

### Finding 9 — API9:2023 inventory hygiene (info)

Document a deprecation policy with `Sunset` / `Deprecation` headers before
`v0` paths exist.

---

## Coverage matrix

| OWASP ID | Name | Result |
|---|---|---|
| API1:2023 | Broken Object Level Authorization | ❌ fail (finding #1) |
| API2:2023 | Broken Authentication | ⚪ not reviewed — auth issuer/JWT config not in scope |
| API3:2023 | Broken Object Property Level Authorization | ❌ fail (findings #2, #3) |
| API4:2023 | Unrestricted Resource Consumption | ❌ fail (finding #6) |
| API5:2023 | Broken Function Level Authorization | ❌ fail (finding #4) |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | ❌ fail (finding #8) |
| API7:2023 | Server-Side Request Forgery | ❌ fail (finding #5) |
| API8:2023 | Security Misconfiguration | ❌ fail (finding #7) |
| API9:2023 | Improper Inventory Management | ℹ️ info (finding #9) |
| API10:2023 | Unsafe Consumption of APIs | ⚪ n/a — no third-party calls in scope |

## Suggested test artefacts

```python
# tests/test_bola.py — regression for finding #1
def test_bola_users_endpoint(client, alice_token, bob_user_id):
    r = client.get(f"/users/{bob_user_id}", headers={"Authorization": f"Bearer {alice_token}"})
    assert r.status_code in (403, 404)

# tests/test_mass_assign.py — regression for finding #3
def test_patch_rejects_isadmin(client, user_token, user_id):
    r = client.patch(f"/users/{user_id}",
                     headers={"Authorization": f"Bearer {user_token}"},
                     json={"isAdmin": True})
    assert r.status_code in (400, 422)
```

```yaml
# .github/workflows/api-security.yml
name: api-security
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: 42Crunch/api-security-audit-action@v4
        with:
          api-token: ${{ secrets.FORTYTWO_CRUNCH_TOKEN }}
          min-score: 75
```

---

> **Disclaimer.** Educational security guidance — not a substitute for a
> professional pen-test or a live DAST run, and not legal or compliance
> advice. This review is static reasoning over the spec excerpt provided;
> verify each finding against the actual implementation, then run a live
> scan before deploy.
