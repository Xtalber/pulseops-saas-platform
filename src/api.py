"""Multi-tenant FastAPI SaaS Incident & Telemetry Hub."""
import sqlite3
from pathlib import Path
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from src.auth import hash_password, issue_token, verify_token

app = FastAPI(title="PulseOps SaaS Platform", version="1.0.0")
DB_PATH = Path("data/pulseops.db")
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
CONN = sqlite3.connect(str(DB_PATH), check_same_thread=False)
CONN.execute("CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY, tenant_id TEXT, title TEXT, severity TEXT, status TEXT)")
CONN.commit()


def current_user(authorization: str = Header(...)) -> dict:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    claims = verify_token(authorization.split(" ", 1)[1])
    if not claims:
        raise HTTPException(status_code=401, detail="Invalid token")
    return claims


class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=160)
    severity: str = Field(pattern="^(SEV1|SEV2|SEV3)$")


@app.get("/", response_class=HTMLResponse)
def ui():
    return "<html><body style='background:#0d1117;color:#e6edf3;font-family:sans-serif'><h1>PulseOps SaaS</h1><p>Multi-Tenant Incident & SLA Platform</p></body></html>"


@app.post("/api/v1/auth/demo-token")
def demo_token(tenant_id: str, username: str, role: str = "admin"):
    return {"access_token": issue_token(tenant_id, username, role)}


@app.post("/api/v1/incidents", status_code=201)
def create_incident(inc: IncidentIn, user: dict = Depends(current_user)):
    cur = CONN.execute(
        "INSERT INTO incidents (tenant_id, title, severity, status) VALUES (?, ?, ?, ?)",
        (user["tenant_id"], inc.title, inc.severity, "open"),
    )
    CONN.commit()
    return {"id": cur.lastrowid, "tenant_id": user["tenant_id"], "title": inc.title, "severity": inc.severity, "status": "open"}


@app.get("/api/v1/incidents")
def list_incidents(user: dict = Depends(current_user)):
    rows = CONN.execute("SELECT id, title, severity, status FROM incidents WHERE tenant_id = ?", (user["tenant_id"],)).fetchall()
    return {"tenant_id": user["tenant_id"], "incidents": [{"id": r[0], "title": r[1], "severity": r[2], "status": r[3]} for r in rows]}
