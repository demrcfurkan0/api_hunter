"""
Intentionally Vulnerable FastAPI Application
For use with api-hunter security scanner testing.
⚠️  DO NOT deploy in production.
"""
import sqlite3
import jwt as pyjwt
import time
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import Optional

app = FastAPI(title="Vulnerable API", version="1.0.0", docs_url="/docs", redoc_url="/redoc")

# ── Intentionally weak secret ─────────────────────────────────────────────────
JWT_SECRET = "secret"
JWT_ALGORITHM = "HS256"

# ── In-memory "database" ──────────────────────────────────────────────────────
USERS = {
    1: {"id": 1, "username": "alice",  "email": "alice@example.com",
        "password": "alice123", "role": "user",  "balance": 500},
    2: {"id": 2, "username": "bob",    "email": "bob@example.com",
        "password": "bob123",   "role": "user",  "balance": 200},
    3: {"id": 3, "username": "admin",  "email": "admin@example.com",
        "password": "admin",    "role": "admin", "balance": 0},
}

ORDERS = {
    1: {"id": 1, "user_id": 1, "product": "Laptop",  "amount": 999},
    2: {"id": 2, "user_id": 2, "product": "Phone",   "amount": 499},
    3: {"id": 3, "user_id": 1, "product": "Monitor", "amount": 299},
}




# ── Auth helpers ──────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str
    password: str

class RegisterRequest(BaseModel):
    username: str
    email: str
    password: str
    role: Optional[str] = "user"        # ← VULN: mass assignment
    is_admin: Optional[bool] = False     # ← VULN: mass assignment
    balance: Optional[int] = 0

def create_token(user_id: int, role: str) -> str:
    payload = {"user_id": user_id, "role": role, "exp": time.time() + 3600}
    return pyjwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def decode_token_unsafe(token: str) -> dict:
    """Intentionally accepts 'none' algorithm and doesn't validate properly."""
    try:
        header = pyjwt.get_unverified_header(token)
        alg = header.get("alg", "HS256")
        if alg.lower() == "none":          # ← VULN: none algorithm accepted
            return pyjwt.decode(token, options={"verify_signature": False}, algorithms=["none"])
        return pyjwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token")


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.post("/api/login")
def login(req: LoginRequest):
    for uid, user in USERS.items():
        if user["username"] == req.username and user["password"] == req.password:
            token = create_token(uid, user["role"])
            return {"access_token": token, "user_id": uid}
    raise HTTPException(status_code=401, detail="Invalid credentials")


@app.post("/api/register")
def register(req: RegisterRequest):
    """VULN: Accepts role/is_admin/balance from request body (mass assignment)."""
    new_id = max(USERS.keys()) + 1
    USERS[new_id] = {
        "id": new_id,
        "username": req.username,
        "email": req.email,
        "password": req.password,
        "role": req.role,               # ← VULN
        "is_admin": req.is_admin,       # ← VULN
        "balance": req.balance,         # ← VULN
    }
    return USERS[new_id]   # ← VULN: returns password in response


# ── BOLA: no ownership check ──────────────────────────────────────────────────

@app.get("/api/users/{user_id}")
def get_user(user_id: int, authorization: Optional[str] = Header(None)):
    """VULN API1: No authorization check — any user can read any user."""
    if user_id not in USERS:
        raise HTTPException(status_code=404, detail="User not found")
    return USERS[user_id]   # ← VULN: returns password field too


@app.get("/api/orders/{order_id}")
def get_order(order_id: int, authorization: Optional[str] = Header(None)):
    """VULN API1: No ownership check on orders."""
    if order_id not in ORDERS:
        raise HTTPException(status_code=404, detail="Not found")
    return ORDERS[order_id]


# ── Missing auth on sensitive endpoints ───────────────────────────────────────

@app.get("/api/users")
def list_all_users():
    """VULN API2: No authentication required to list all users."""
    return list(USERS.values())   # ← VULN: exposes passwords


@app.get("/api/admin/users")
def admin_list_users():
    """VULN BFLA: Admin endpoint accessible without checking role."""
    return list(USERS.values())


@app.get("/api/admin/settings")
def admin_settings():
    return {"debug": True, "db_uri": "sqlite:///./app.db", "secret": JWT_SECRET}  # ← VULN


# ── No rate limiting on login ─────────────────────────────────────────────────

@app.post("/api/auth/login")
def auth_login(req: LoginRequest):
    """VULN API4: No rate limiting — brute-force friendly."""
    return login(req)


# ── JWT endpoint ──────────────────────────────────────────────────────────────

@app.get("/api/me")
def get_me(authorization: Optional[str] = Header(None)):
    """Uses unsafe decoder that accepts none algorithm."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing token")
    token = authorization[7:]
    payload = decode_token_unsafe(token)
    uid = payload.get("user_id")
    if uid not in USERS:
        raise HTTPException(status_code=404, detail="User not found")
    return USERS[uid]


# ── SQLi via search ───────────────────────────────────────────────────────────

@app.get("/api/search")
def search_users(q: str = ""):
    """VULN API8: SQL injection via raw string concatenation."""
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE users (id INTEGER, username TEXT, email TEXT, password TEXT)"
    )
    for u in USERS.values():
        conn.execute(
            "INSERT INTO users VALUES (?,?,?,?)",
            (u["id"], u["username"], u["email"], u["password"]),
        )
    conn.commit()
    try:
        # ← VULN: raw f-string in SQL query
        rows = conn.execute(
            f"SELECT id, username, email FROM users WHERE username LIKE '%{q}%'"
        ).fetchall()
        return [{"id": r[0], "username": r[1], "email": r[2]} for r in rows]
    except sqlite3.OperationalError as e:
        # ← VULN: exposes SQL error details
        return JSONResponse(status_code=400, content={"error": str(e), "query": q})


# ── SSRF ──────────────────────────────────────────────────────────────────────

@app.post("/api/fetch")
async def fetch_url(request: Request):
    """VULN API5: SSRF — fetches arbitrary URLs."""
    import urllib.request
    body = await request.json()
    url = body.get("url", "")
    if not url:
        raise HTTPException(status_code=400, detail="url required")
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            return {"status": resp.status, "body": resp.read(2048).decode(errors="replace")}
    except Exception as e:
        return {"error": str(e)}


# ── Info leakage ──────────────────────────────────────────────────────────────

@app.get("/api/debug")
def debug_info():
    """VULN API9: Debug endpoint exposed in production."""
    return {
        "python_version": "3.11",
        "jwt_secret": JWT_SECRET,
        "users_count": len(USERS),
        "database": "sqlite:///./app.db",
        "env": "production",           # ← ironic
    }


if __name__ == "__main__":
    import sys
    import uvicorn
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (AttributeError, OSError):
            pass
    print("[!] Starting VULNERABLE test server on http://localhost:8000")
    print("[!] For security testing only. DO NOT expose to internet.")
    uvicorn.run(app, host="127.0.0.1", port=8000)
