"""
BurpAI Pro — Localhost-Only Defensive Demo & Testing Lab (127.0.0.1:8088).

Strictly simulated in-memory HTTP endpoints designed to test and demonstrate all 14 features
of BurpAI Pro v2.1.1 safely offline without touching public websites:
  - Toggleable VULNERABLE <-> HARDENED security headers & cookie flags (Feature #11 Re-Check Fix)
  - Session & Auth ASVS V2/V3 signals: 401 Bearer, 403 CSRF, 302 login redirect, Max-Age=0, weak cookies (#13)
  - Passive API Surface Inventory: JS routes, OpenAPI 3.0 spec, GraphQL + Introspection (#12)
  - Multi-parameter endpoints for Parameter Risk Profiler (#7), Context-Aware (#6), Role-Aware Cache (#3),
    AI Passive Analyze (#1), History/Export (#4/#5), Repeater (#8), and Dashboard (#14).

SAFETY: Binds only to 127.0.0.1. Contains NO real SQL queries, NO OS command execution,
NO filesystem reads, and NO outbound network calls.
"""

from __future__ import annotations

from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

app = FastAPI(
    title="BurpAI Pro Local Demo Lab",
    version="1.0.0",
    description="Localhost-only mock web/API sandbox for testing BurpAI Pro v2.1.1 features safely.",
    openapi_url="/openapi.json",
)

# In-memory state for 1-click Before vs After hardening demo (#11 Re-Check Fix)
LAB_STATE = {"hardened": False}

MOCK_ORDERS = {
    101: {"order_id": 101, "owner": "alice", "item": "CyberSec Lab Kit", "total": 120},
    102: {"order_id": 102, "owner": "bob", "item": "Hardware Security Key", "total": 85},
}


@app.middleware("http")
async def apply_security_posture_headers(request: Request, call_next):
    response = await call_next(request)
    if LAB_STATE["hardened"]:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        response.headers["Access-Control-Allow-Origin"] = "http://127.0.0.1:8088"
        if "x-powered-by" in response.headers:
            del response.headers["x-powered-by"]
        if "server" in response.headers:
            del response.headers["server"]
    else:
        # Intentionally weak configuration for passive audit & Re-Check Fix demonstrations
        response.headers["Server"] = "DemoLab-Apache/2.4.49"
        response.headers["X-Powered-By"] = "DemoPHP/8.1.0"
        response.headers["Access-Control-Allow-Origin"] = "*"
    return response


def _set_lab_session_cookie(response, token_value: str) -> None:
    if LAB_STATE["hardened"]:
        response.headers.append(
            "Set-Cookie",
            f"lab_session={token_value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600",
        )
        response.headers.append(
            "Set-Cookie",
            "XSRF-TOKEN=csrf_demo_ok_991; Path=/; Secure; SameSite=Lax; Max-Age=3600",
        )
    else:
        # Missing Secure, HttpOnly, and SameSite flags (triggers ASVS V3.4.1 / V3.4.2 / V3.4.3)
        response.headers.append("Set-Cookie", f"lab_session={token_value}; Path=/; Max-Age=3600")
        response.headers.append("Set-Cookie", "XSRF-TOKEN=csrf_demo_ok_991; Path=/; Max-Age=3600")


@app.get("/", response_class=HTMLResponse)
async def home():
    mode_badge = "HARDENED (Aman)" if LAB_STATE["hardened"] else "VULNERABLE (Default Demo)"
    mode_color = "#15803d" if LAB_STATE["hardened"] else "#c2410c"
    next_mode = "VULNERABLE" if LAB_STATE["hardened"] else "HARDENED"

    html = f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <title>BurpAI Pro — Local Testing Lab</title>
  <style>
    body {{ font-family: -apple-system, Segoe UI, sans-serif; max-width: 920px; margin: 28px auto; padding: 0 18px; color: #1e293b; background: #f8fafc; }}
    .card {{ background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 16px 20px; margin-bottom: 16px; }}
    .badge {{ display: inline-block; padding: 4px 10px; border-radius: 999px; color: #fff; font-weight: 700; font-size: 13px; background: {mode_color}; }}
    button, a.btn {{ display: inline-block; margin: 6px 8px 6px 0; padding: 8px 14px; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: #fff; text-decoration: none; cursor: pointer; font-size: 13px; }}
    button.alt, a.btn.alt {{ background: #fff; color: #0f172a; }}
    pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 12px; }}
    h1 {{ margin-bottom: 4px; }}
    h3 {{ margin-top: 0; }}
  </style>
</head>
<body>
  <h1>BurpAI Pro v2.1.1 — Local Testing Lab</h1>
  <p>Status Posture Header & Cookie saat ini: <span class="badge">{mode_badge}</span></p>

  <div class="card">
    <h3>1. Toggle Hardening (Untuk Tes #11 Re-Check Fix Before vs After)</h3>
    <p>Tangkap salah satu endpoint saat mode <b>VULNERABLE</b>, lalu ubah ke <b>HARDENED</b> dan klik <b>Re-Check Fix...</b> di tab History BurpAI Pro untuk melihat verdict <b>IMPROVED</b>!</p>
    <form method="post" action="/toggle-hardening" style="display:inline">
      <button type="submit">Switch ke Mode {next_mode}</button>
    </form>
  </div>

  <div class="card">
    <h3>2. Tes Session & Auth Diagnostics (#13 ASVS V2/V3 — Local 0ms)</h3>
    <a class="btn" href="/login?user=alice">Login User Alice (Set-Cookie)</a>
    <a class="btn alt" href="/login?user=bob">Login User Bob (Beda Role Cache #3)</a>
    <a class="btn alt" href="/api/v1/profile">401 Bearer Challenge (/api/v1/profile)</a>
    <a class="btn alt" href="/admin">302 Login Redirect (/admin)</a>
    <button class="alt" onclick="triggerCsrf403()">403 CSRF Denial (POST /api/v1/settings)</button>
    <a class="btn alt" href="/logout">Logout / Cookie Expire (Max-Age=0)</a>
  </div>

  <div class="card">
    <h3>3. Tes Parameter Risk Profiler (#7), Passive AI Analyze (#1/#6/#9) & Cache (#3)</h3>
    <a class="btn" href="/api/v1/orders/101?q=laptop&next=/home&file=invoice.pdf&webhook_url=https://hooks.lab.local/cb">GET Order #101 (Multi-Param)</a>
    <a class="btn alt" href="/api/v1/orders/102?q=key&next=/orders&file=receipt.pdf">GET Order #102 (Normalized ID)</a>
    <button class="alt" onclick="triggerJsonOrder()">POST JSON Order (order_id + role + webhook_url)</button>
  </div>

  <div class="card">
    <h3>4. Tes Passive API Surface, OpenAPI & GraphQL Inventory (#12)</h3>
    <a class="btn" href="/openapi.json">OpenAPI 3.0 Spec (/openapi.json)</a>
    <button class="alt" onclick="triggerGraphql()">GraphQL Introspection (POST /graphql)</button>
    <a class="btn alt" href="/static/app.js">Client JS Bundle (/static/app.js)</a>
  </div>

  <div class="card">
    <h3>Output Respons Cepat (AJAX)</h3>
    <pre id="out">Klik salah satu tombol di atas sambil Burp Proxy aktif...</pre>
  </div>

  <script src="/static/app.js"></script>
</body>
</html>"""
    return HTMLResponse(content=html)


@app.post("/toggle-hardening")
async def toggle_hardening():
    LAB_STATE["hardened"] = not LAB_STATE["hardened"]
    return RedirectResponse(url="/", status_code=303)


@app.get("/static/app.js", response_class=PlainTextResponse)
async def client_js():
    js = """// Simulated SPA bundle for BurpAI Pro #12 Passive JS Route Discovery
const API_ROUTES = {
  orders: '/api/v1/orders/101',
  auditLogs: '/api/v1/admin/audit-logs',
  exportReport: '/api/v1/reports/export',
  settings: '/api/v1/settings',
  graphql: '/graphql'
};

async function triggerCsrf403() {
  const r = await fetch('/api/v1/settings', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ theme: 'dark', role: 'user' })
  });
  document.getElementById('out').textContent = r.status + ' ' + await r.text();
}

async function triggerJsonOrder() {
  const r = await fetch('/api/v1/orders', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      order_id: 101,
      role: 'admin',
      price: 10,
      webhook_url: 'https://hooks.lab.local/notify'
    })
  });
  document.getElementById('out').textContent = r.status + ' ' + await r.text();
}

async function triggerGraphql() {
  const r = await fetch('/graphql', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      operationName: 'IntrospectionQuery',
      query: 'query IntrospectionQuery { __schema { queryType { name } types { kind name } } }'
    })
  });
  document.getElementById('out').textContent = r.status + ' ' + await r.text();
}
"""
    return PlainTextResponse(content=js, media_type="application/javascript")


@app.get("/login")
async def login(user: str = Query(default="alice")):
    clean_user = "bob" if user.lower() == "bob" else "alice"
    resp = JSONResponse(
        {
            "status": "authenticated",
            "user": clean_user,
            "hardened_mode": LAB_STATE["hardened"],
            "note": "Session cookie issued for local lab testing.",
        }
    )
    _set_lab_session_cookie(resp, f"demo_session_{clean_user}_998877")
    return resp


@app.get("/logout")
async def logout():
    resp = JSONResponse({"status": "logged_out", "message": "Session cookie invalidated."})
    resp.headers.append("Set-Cookie", "lab_session=deleted; Path=/; Max-Age=0")
    return resp


@app.get("/admin")
async def admin_redirect(request: Request):
    if "lab_session" not in request.cookies:
        return RedirectResponse(url="/login?next=/admin", status_code=302)
    return JSONResponse({"panel": "admin", "status": "ok"})


@app.get("/api/v1/profile")
async def profile(request: Request):
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return JSONResponse(
            status_code=401,
            content={"error": "unauthorized", "detail": "Bearer token missing or expired"},
            headers={"WWW-Authenticate": 'Bearer realm="demo-lab", error="expired_token"'},
        )
    return JSONResponse({"user": "alice", "role": "analyst", "plan": "lab"})


@app.post("/api/v1/settings")
async def update_settings(request: Request):
    if not request.headers.get("x-csrf-token"):
        return JSONResponse(
            status_code=403,
            content={"error": "Invalid CSRF token", "hint": "Supply X-CSRF-Token header"},
        )
    return JSONResponse({"status": "updated"})


@app.get("/api/v1/orders/{order_id}")
async def get_order(
    order_id: int,
    q: str = Query(default=""),
    next: str = Query(default="/"),
    file: str = Query(default=""),
    webhook_url: str = Query(default=""),
):
    item = MOCK_ORDERS.get(order_id, {"order_id": order_id, "owner": "demo", "item": "Sample", "total": 50})
    return JSONResponse(
        {
            "order": item,
            "echo_query": q,
            "next_route": next,
            "requested_file": file,
            "webhook_configured": bool(webhook_url),
            "hardened_mode": LAB_STATE["hardened"],
        }
    )


@app.post("/api/v1/orders")
async def create_order(payload: dict):
    return JSONResponse(
        {
            "status": "simulated_created",
            "received_keys": sorted(payload.keys()),
            "note": "In-memory mock endpoint for BurpAI Pro passive parameter & JSON analysis.",
        }
    )


@app.post("/graphql")
async def graphql_endpoint(payload: dict):
    query = str(payload.get("query", ""))
    if "__schema" in query:
        return JSONResponse(
            {
                "data": {
                    "__schema": {
                        "queryType": {"name": "Query"},
                        "types": [
                            {"kind": "OBJECT", "name": "Query"},
                            {"kind": "OBJECT", "name": "User"},
                            {"kind": "OBJECT", "name": "Order"},
                            {"kind": "OBJECT", "name": "Invoice"},
                            {"kind": "OBJECT", "name": "__Schema"},
                        ],
                    }
                }
            }
        )
    return JSONResponse({"data": {"orders": list(MOCK_ORDERS.values())}})


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8088)
