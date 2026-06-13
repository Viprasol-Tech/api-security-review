# Example — JWT decode + CORS audit (FastAPI service)

**User prompt (paraphrased):**

> Quick security pass on our FastAPI auth middleware and CORS setup before we
> open the API to a partner — anything dangerous?

**Code provided:**

```python
# auth.py
import jwt
from fastapi import HTTPException, Request

PUBLIC_KEY = open("/etc/keys/issuer.pub").read()

def current_user(request: Request):
    token = request.headers["Authorization"].removeprefix("Bearer ")
    payload = jwt.decode(token, PUBLIC_KEY)        # ← no algorithms, no aud, no iss
    return payload

# main.py
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=".*",          # ← reflects any origin
    allow_credentials=True,           # ← with credentials!
    allow_methods=["*"],
    allow_headers=["*"],
)
```

---

## Verdict

🟠 **High risk — patch before the next deploy.**
*JWT decoded with no algorithm allowlist and no `aud`/`iss` checks (algorithm
confusion + token-reuse risk), and a CORS middleware that reflects any origin
with credentials — combined, this is a full cross-origin auth bypass.*

## Findings

| # | OWASP ID | Endpoint / feature | Severity | One-liner |
|---|---|---|---|---|
| 1 | API2:2023 | `auth.current_user` | 🔴 Critical | `jwt.decode(token, key)` with no `algorithms=`, no `audience=`, no `issuer=` → algorithm confusion + cross-tenant token reuse. |
| 2 | API8:2023 | CORS middleware | 🟠 High | `allow_origin_regex=".*"` + `allow_credentials=True` — origin reflection on an authenticated API. |
| 3 | API8:2023 | CORS middleware | 🟡 Medium | `allow_methods=["*"]`, `allow_headers=["*"]` — over-broad even after the allowlist fix. |

---

## Per-finding detail

### Finding 1 — API2:2023 broken JWT validation (algorithm confusion + missing aud/iss/exp)

**Description.** `jwt.decode(token, PUBLIC_KEY)` does not pin the algorithm or
require an audience/issuer. Two distinct attacks land here:

1. **Algorithm confusion.** PyJWT will try HS-family algorithms if the token
   header says so. An attacker takes the RSA public key (which is, by
   definition, public), signs a token with `alg: HS256` using the *public key*
   bytes as the HMAC secret, and PyJWT verifies it as valid. Result: forge any
   user.
2. **Missing `aud` / `iss` / `exp`.** A token issued for a *different* service
   (or expired) is accepted here as long as the signature checks out.

**Impact.** Authentication bypass — forge any user, or replay a token from
another tenant / another service / an old session.

**Curl PoC — algorithm confusion (illustrative):**

```bash
# 1) Grab the issuer's public key (it's public by design).
curl -sO https://auth.example.com/.well-known/jwks.json

# 2) Forge an HS256 token signed with the *public key* bytes as the secret,
#    setting whatever sub/role claims you want.
python - <<'PY'
import jwt, json, pathlib
pub = pathlib.Path("issuer.pem").read_bytes()       # PEM of the public key
forged = jwt.encode({"sub": "victim-user-id", "role": "admin"}, pub, algorithm="HS256")
print(forged)
PY

# 3) Use it. Vulnerable: 200; secure: 401 (algorithm not allowed).
curl -i -H "Authorization: Bearer <forged>" https://api.example.com/admin/users
```

**Fix (PyJWT) — pin the algorithm, require aud/iss/exp:**

```python
def current_user(request: Request):
    token = request.headers["Authorization"].removeprefix("Bearer ")
    try:
        payload = jwt.decode(
            token,
            PUBLIC_KEY,
            algorithms=["RS256"],                # pin — blocks alg=none + HS-confusion
            audience="my-api",                   # this service's aud
            issuer="https://auth.example.com",   # trusted issuer
            options={"require": ["exp", "iat", "iss", "aud"]},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401)
    return payload
```

Also: short-lived access tokens (5–15 min), refresh-token rotation, revocation
by `jti`, and no PII in claims you wouldn't log.

### Finding 2 — API8:2023 CORS origin reflection with credentials

**Description.** `allow_origin_regex=".*"` makes Starlette's CORS middleware
echo whatever the caller's `Origin` is into `Access-Control-Allow-Origin`,
**and** `allow_credentials=True` tells the browser to attach cookies / auth
headers. Browsers normally refuse `*` + credentials — but the **reflection**
variant satisfies the "matching origin" rule, so the browser proceeds.

**Impact.** Any malicious site the victim visits while logged in can read
authenticated responses from your API — full cross-origin data exfiltration.

**Curl PoC — confirm reflection:**

```bash
# Pre-flight from an arbitrary "evil" origin.
curl -is -X OPTIONS \
     -H "Origin: https://evil.example" \
     -H "Access-Control-Request-Method: GET" \
     https://api.example.com/users/me | grep -i "access-control"
# Vulnerable response:
#   Access-Control-Allow-Origin: https://evil.example
#   Access-Control-Allow-Credentials: true
```

**Fix — explicit origin allowlist, no reflection:**

```python
app.add_middleware(
    CORSMiddleware,
    allow_origins=[                                # explicit, exact origins
        "https://app.example.com",
        "https://partner-portal.example.com",
    ],
    allow_credentials=True,                        # OK with a fixed allowlist
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
    max_age=600,
)
```

Also: reject `Origin: null`; for partner endpoints that don't need cookies,
keep `allow_credentials=False` and you can be more permissive on origins.

### Finding 3 — API8:2023 over-broad CORS methods/headers (defence in depth)

**Description.** Even after fixing the origin allowlist, `allow_methods=["*"]`
and `allow_headers=["*"]` are wider than this API needs.

**Fix.** Enumerate only what's used (see snippet above). A partner integration
rarely needs `DELETE` or arbitrary custom headers.

---

## Coverage matrix

| OWASP ID | Name | Result |
|---|---|---|
| API1:2023 | Broken Object Level Authorization | ⚪ not reviewed — route handlers not in scope |
| API2:2023 | Broken Authentication | ❌ fail (finding #1) |
| API3:2023 | Broken Object Property Level Authorization | ⚪ not reviewed |
| API4:2023 | Unrestricted Resource Consumption | ⚪ not reviewed |
| API5:2023 | Broken Function Level Authorization | ⚪ not reviewed |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | ⚪ not reviewed |
| API7:2023 | Server-Side Request Forgery | ⚪ n/a |
| API8:2023 | Security Misconfiguration | ❌ fail (findings #2, #3) |
| API9:2023 | Improper Inventory Management | ⚪ not reviewed |
| API10:2023 | Unsafe Consumption of APIs | ⚪ n/a |

## Suggested test artefacts

```python
# tests/test_jwt_alg_confusion.py — regression for finding #1
import jwt, pathlib

def test_hs256_with_public_key_is_rejected(client, public_key_pem):
    forged = jwt.encode({"sub": "x"}, public_key_pem, algorithm="HS256")
    r = client.get("/users/me", headers={"Authorization": f"Bearer {forged}"})
    assert r.status_code == 401

# tests/test_cors.py — regression for finding #2
def test_cors_does_not_reflect_arbitrary_origin(client):
    r = client.options("/users/me", headers={
        "Origin": "https://evil.example",
        "Access-Control-Request-Method": "GET",
    })
    assert r.headers.get("access-control-allow-origin") != "https://evil.example"
```

```yaml
# .github/workflows/api-security.yml
name: api-security
on: [push, pull_request]
jobs:
  zap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: zaproxy/action-baseline@v0.12.0
        with:
          target: https://staging.api.example.com
```

---

> **Disclaimer.** Educational security guidance — not a substitute for a
> professional pen-test or a live DAST run, and not legal or compliance
> advice. Verify the algorithm-confusion behaviour against your installed
> PyJWT version (newer releases harden against some variants by default), then
> run a live scan before exposing the API to a partner.
